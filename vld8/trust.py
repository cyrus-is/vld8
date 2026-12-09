"""Trust boundaries, external run state, PR fetches, config, and evidence (#128).

Implements design §6 (``<git-common-dir>/vld8`` state directory), §9/§10
(fetching a PR's ``headRefOid`` as git objects, fork/bot detection,
base-ref/external TOML config loading, and ``--evidence`` tree-id enforcement)
using the Python 3.14 standard library plus
:mod:`vld8.checks` and :mod:`vld8.findings`.
"""

import copy
import errno
import json
import os
import re
import secrets
import stat
import subprocess
import time
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import checks, findings, report

SCHEMA_VERSION = "1.0"

MAX_CONFIG_BYTES = 1024 * 1024
MAX_EVIDENCE_BYTES = findings.MAX_FINDINGS_BYTES
MAX_EVIDENCE_ITEMS = 10_000
MAX_SARIF_RUNS = 32
MAX_REMOTE_URL_LENGTH = 2048
# Linux's limit on symlinks followed while resolving one path.
_MAX_SYMLINK_HOPS = 40

_SSH_SCP_URL_RE = re.compile(
    r"^git@[A-Za-z0-9][A-Za-z0-9._-]*:[A-Za-z0-9._/@-]+\Z", re.ASCII
)

_EVIDENCE_DOC_KEYS = frozenset(
    {"schemaVersion", "treeId", "tools", "exclusions", "findings"}
)

# Where fetches land for the moment it takes to check them (see new_tmp_ref).
TMP_REF_PREFIX = "refs/vld8/tmp/"
# A run holds its temporary ref for one fetch and one check, each bounded by
# checks.MAX_COMMAND_TIMEOUT_S. One stamped this far from now was left by a
# run that ended before it could delete it.
TMP_REF_STALE_AFTER_S = 3600
_TMP_REF_RE = re.compile(r"(?:pr-[0-9]+|base)-([0-9]{1,12})-[0-9a-f]{16}\Z", re.ASCII)


class TrustError(ValueError):
    """Raised when a trust, state-dir, PR fetch, config, or evidence check fails."""


@dataclass(frozen=True)
class PRMetadata:
    """Validated GitHub pull-request metadata and computed trust status."""

    number: int
    title: str
    body: str
    url: str
    author_login: str
    author_is_bot: bool
    head_ref_name: str
    head_ref_oid: str
    base_ref_name: str
    is_cross_repository: bool
    trusted: bool
    untrusted_reasons: tuple[str, ...]


def _scrubbed_git_env() -> dict[str, str]:
    """Return process env without git repo/worktree override variables."""
    return checks._scrubbed_git_env()


def _run_git_or_gh(
    argv: list[str],
    *,
    cwd: Path,
    timeout: float = checks.MAX_COMMAND_TIMEOUT_S,
    max_stdout_bytes: int = checks.MAX_COMMAND_STDOUT_BYTES,
    env: dict[str, str] | None = None,
) -> bytes:
    try:
        return checks._run_command(
            argv,
            cwd=cwd,
            timeout=timeout,
            max_stdout_bytes=max_stdout_bytes,
            env=_scrubbed_git_env() if env is None else env,
        )
    except checks.ChecksError as exc:
        raise TrustError(str(exc)) from exc


def _run_git(
    repo: Path,
    *args: str,
    max_stdout_bytes: int = checks.MAX_COMMAND_STDOUT_BYTES,
) -> bytes:
    """Run ``git <args>`` against ``repo`` as :func:`checks.git_command` builds it."""
    try:
        argv, env = checks.git_command(repo, *args)
    except checks.ChecksError as exc:
        raise TrustError(str(exc)) from exc
    return _run_git_or_gh(argv, cwd=repo, max_stdout_bytes=max_stdout_bytes, env=env)


def _run_git_quietly(repo: Path, *args: str) -> None:
    """Run a cleanup git command against ``repo``, ignoring any failure."""
    try:
        argv, env = checks.git_command(repo, *args)
        subprocess.run(
            argv,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=checks.MAX_COMMAND_TIMEOUT_S,
        )
    except OSError, subprocess.SubprocessError, checks.ChecksError:
        pass


def _validate_single_git_ref(ref: Any, *, label: str = "ref") -> str:
    try:
        cleaned = checks.validate_git_ref_or_range(ref)
    except checks.ChecksError as exc:
        raise TrustError(f"{label}: {exc}") from exc
    if ".." in cleaned:
        raise TrustError(
            f"{label}: expected single git ref without '..' "
            f"(got {checks.safe_error_text(cleaned)})"
        )
    return cleaned


def _validate_tree_id_value(tree_id: Any) -> str:
    errors: list[str] = []
    if not findings._validate_tree_id(tree_id, "treeId", errors):
        raise TrustError(errors[0])
    return str(tree_id)


def _validate_run_id_value(run_id: Any) -> str:
    if not isinstance(run_id, str) or not findings._TREE_ID_RE.match(run_id):
        raise TrustError(
            f"runId: must be a safe single-segment identifier "
            f"(got {checks.safe_error_text(run_id)})"
        )
    return run_id


def _reject_symlink(path: Path, *, label: str) -> None:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise TrustError(
            f"cannot inspect {label}: {checks.safe_error_text(exc)}"
        ) from exc
    if stat.S_ISLNK(st.st_mode):
        raise TrustError(f"{label} must not be a symlink")


def _validate_path_string(raw_path: str | Path, *, label: str) -> str:
    raw = os.fspath(raw_path) if isinstance(raw_path, Path) else raw_path
    if not isinstance(raw, str) or not raw.strip():
        raise TrustError(f"{label} must be a non-empty path")
    if findings._has_control_char(raw) or findings._has_surrogate(raw):
        raise TrustError(f"{label} contains invalid control characters or surrogates")
    return raw


def _safe_resolve(path: Path, *, label: str) -> Path:
    try:
        return path.resolve()
    except (OSError, RuntimeError) as exc:
        raise TrustError(
            f"cannot resolve {label}: {checks.safe_error_text(exc)}"
        ) from exc


def _ensure_safe_dir_tree(
    root: Path,
    parts: tuple[str, ...],
    *,
    label: str,
    exclusive_leaf: bool = False,
) -> Path:
    """Create ``parts`` under ``root`` while refusing any symlink component.

    With ``exclusive_leaf``, the last segment must not exist yet.
    """
    _reject_symlink(root, label=label)
    if root.exists() and not root.is_dir():
        raise TrustError(f"{label} is not a directory")
    try:
        root.mkdir(parents=True, exist_ok=True)
        cur = root
        for idx, segment in enumerate(parts):
            cur = cur / segment
            _reject_symlink(cur, label=f"{label}/{segment}")
            if cur.exists() and not cur.is_dir():
                raise TrustError(f"{label}/{segment} is not a directory")
            if exclusive_leaf and idx == len(parts) - 1:
                try:
                    cur.mkdir(exist_ok=False)
                except FileExistsError:
                    raise TrustError(
                        f"{label}/{checks.safe_error_text(segment)} already exists"
                    ) from None
            else:
                cur.mkdir(exist_ok=True)
    except (OSError, RuntimeError) as exc:
        raise TrustError(
            f"cannot prepare {label} directory: {checks.safe_error_text(exc)}"
        ) from exc
    resolved_root = _safe_resolve(root, label=label)
    resolved_cur = _safe_resolve(cur, label=label)
    if not resolved_cur.is_relative_to(resolved_root):
        raise TrustError(f"{label} escapes base directory")
    return resolved_cur


def _dir_identity(path: Path) -> tuple[int, int]:
    """The device and inode of ``path``. Raises OSError."""
    st = os.stat(path)
    return st.st_dev, st.st_ino


def _ancestor_with_identity(resolved: Path, identity: tuple[int, int]) -> Path | None:
    """The first of ``resolved`` and its parents that is the directory ``identity``.

    Compared by device and inode, not by spelling, so another spelling of the
    directory on a case-insensitive file system still matches. A path that
    can't be stat'ed is skipped: it can't be opened through either.
    """
    for path in (resolved, *resolved.parents):
        try:
            st = os.stat(path)
        except OSError:
            continue
        if (st.st_dev, st.st_ino) == identity:
            return path
    return None


def _follows_repo_symlink(candidate: Path, repo_identity: tuple[int, int]) -> bool:
    """True when reaching ``candidate`` follows a symlink that sits in the repo.

    Walks the path as realpath does: one component at a time, ``..`` included
    (``os.path.abspath`` would drop a symlink together with the ``..`` after
    it), splicing in each symlink's target, where an absolute target restarts
    from the root. Every symlink followed counts, whether the path names it or
    another link's target leads to it. A missing component is taken as a plain
    name, as :meth:`Path.resolve` takes it. Raises OSError when an entry can't
    be inspected, or past ``_MAX_SYMLINK_HOPS`` links.
    """
    absolute = candidate.absolute()
    current = Path(absolute.anchor)
    pending = list(reversed(absolute.parts[1:]))
    hops = 0
    while pending:
        name = pending.pop()
        if name == os.pardir:
            current = current.parent
            continue
        entry = current / name
        try:
            mode = os.lstat(entry).st_mode
        except FileNotFoundError, NotADirectoryError:
            current = entry
            continue
        if not stat.S_ISLNK(mode):
            current = entry
            continue
        if _ancestor_with_identity(current, repo_identity) is not None:
            return True
        hops += 1
        if hops > _MAX_SYMLINK_HOPS:
            raise OSError(errno.ELOOP, "too many levels of symbolic links")
        target = Path(os.readlink(entry))
        if target.is_absolute():
            current = Path(target.anchor)
            pending.extend(reversed(target.parts[1:]))
        else:
            pending.extend(reversed(target.parts))
    return False


def _path_reaches_repo(candidate: Path, resolved_repo: Path) -> bool:
    """True when the path leads into the reviewed repository, or through it.

    That is, when its target, or a directory it names on the way (with ``..``
    removed), resolves in the repo, or when reaching it follows a symlink the
    repo holds: even one that a later ``..`` steps back out of, or one that
    another link's target leads to (:func:`_follows_repo_symlink`). Directories are
    compared by identity, so on a case-insensitive file system a path that
    spells the repo in another case still counts. Fails closed: a path that
    can't be inspected counts as reaching the repo.
    """
    try:
        repo_identity = _dir_identity(resolved_repo)
        abs_candidate = Path(os.path.abspath(candidate))
        targets = (Path(candidate), abs_candidate, *abs_candidate.parents)
        if any(
            _ancestor_with_identity(path.resolve(), repo_identity) is not None
            for path in targets
        ):
            return True
        return _follows_repo_symlink(Path(candidate), repo_identity)
    except OSError, RuntimeError:
        return True


def _repo_relative_path(resolved: Path, resolved_repo: Path) -> str | None:
    """``resolved`` relative to the repo's top level, or None when it's outside.

    The top level is found by identity, as in :func:`_path_reaches_repo`.
    """
    try:
        top = _ancestor_with_identity(resolved, _dir_identity(resolved_repo))
    except OSError:
        return None
    return None if top is None else resolved.relative_to(top).as_posix()


def _validate_external_path(
    raw_path: str | Path,
    resolved_repo: Path,
    *,
    label: str,
) -> tuple[Path, Path]:
    """Validate an external path, reject symlinks, and keep it outside repo."""
    raw = _validate_path_string(raw_path, label=label)
    candidate = Path(raw)
    _reject_symlink(candidate, label=label)
    resolved_candidate = _safe_resolve(candidate, label=label)
    if _path_reaches_repo(candidate, resolved_repo):
        raise TrustError(f"{label} must reside outside the reviewed repository")
    return candidate, resolved_candidate


def _atomic_write_bytes(out_path: Path, data: bytes) -> None:
    """Atomically write ``data`` to ``out_path`` (checks.atomic_write_bytes)."""
    try:
        checks.atomic_write_bytes(out_path, data)
    except ValueError as exc:
        raise TrustError(str(exc)) from exc
    except OSError as exc:
        name = checks.safe_error_text(out_path.name)
        raise TrustError(
            f"cannot write output file {name}: {checks.safe_error_text(exc)}"
        ) from exc


def atomic_write_text(out_path: Path, text: str) -> None:
    """Atomically write UTF-8 text to ``out_path``."""
    if not isinstance(text, str):
        raise TrustError(f"expected str content, got {type(text).__name__}")
    if "\x00" in text or findings._has_surrogate(text):
        raise TrustError("output text must not contain NUL bytes or surrogates")
    _atomic_write_bytes(out_path, text.encode("utf-8"))


def render_json(data: Any) -> str:
    """``data`` as deterministic, formatted camelCase JSON, for a file."""
    try:
        return (
            json.dumps(
                data,
                indent=2,
                sort_keys=True,
                ensure_ascii=False,
                allow_nan=False,
            )
            + "\n"
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise TrustError(
            f"cannot serialize JSON output: {checks.safe_error_text(exc)}"
        ) from exc


def _git_common_dir(resolved_repo: Path) -> Path:
    """The repository's resolved git common dir, which must not be a symlink."""
    raw_out = _run_git(
        resolved_repo, "rev-parse", "--path-format=absolute", "--git-common-dir"
    )
    common_str = raw_out.decode("utf-8", errors="replace").strip()
    if not common_str:
        raise TrustError("git rev-parse --git-common-dir returned empty output")
    common_path = Path(common_str)
    raw_common = (
        common_path if common_path.is_absolute() else resolved_repo / common_path
    )
    _reject_symlink(raw_common, label="git-common-dir")
    return _safe_resolve(raw_common, label="git-common-dir")


def _in_git_dir_outside_worktree(
    candidate: Path, resolved: Path, resolved_repo: Path
) -> bool:
    """Whether ``resolved``, which ``candidate`` names, is in the git common dir
    and not in the worktree.

    The common dir must be the inner of the two, since a worktree nested in a
    bare repository's directory is still the worktree, and it must be reached
    without following a symlink in the repository. Raises OSError or TrustError
    when that can't be worked out.
    """
    repo_identity = _dir_identity(resolved_repo)
    common_top = _ancestor_with_identity(
        resolved, _dir_identity(_git_common_dir(resolved_repo))
    )
    repo_top = _ancestor_with_identity(resolved, repo_identity)
    return (
        common_top is not None
        and (repo_top is None or common_top.is_relative_to(repo_top))
        and not _follows_repo_symlink(candidate, repo_identity)
    )


def _state_dir_allowed(candidate: Path, resolved: Path, resolved_repo: Path) -> bool:
    """Whether review state may go in ``resolved``, which ``candidate`` names.

    It must be outside the reviewed repository, or in its git common dir and not
    in the worktree; and the worktree must not sit at or under the ``runs`` dir
    that run directories are made in. Fails closed.
    """
    try:
        try:
            runs_identity = _dir_identity(resolved / "runs")
        except FileNotFoundError, NotADirectoryError:
            pass
        else:
            if _ancestor_with_identity(resolved_repo, runs_identity) is not None:
                return False
        if not _path_reaches_repo(candidate, resolved_repo):
            return True
        return _in_git_dir_outside_worktree(candidate, resolved, resolved_repo)
    except OSError, RuntimeError, TrustError:
        return False


def resolve_state_dir(
    repo_root: str | Path,
    state_dir: str | Path | None = None,
) -> Path:
    """Resolve the state directory (``<git-common-dir>/vld8`` by default).

    An explicit ``--state-dir`` must not be a symlink, and must be outside the
    reviewed repository or in its git common dir, where the default lives,
    reached without following a symlink in the repository. A worktree nested in
    the common dir's directory doesn't count as the common dir, and no state
    dir may hold the worktree in its ``runs`` dir, the default included. So
    review state never lands in the worktree.
    """
    try:
        resolved_repo, _ = checks.resolve_repo_root(repo_root)
    except checks.ChecksError as exc:
        raise TrustError(str(exc)) from exc

    if state_dir is None:
        target = _git_common_dir(resolved_repo) / "vld8"
        _reject_symlink(target, label="state-dir")
        if not _state_dir_allowed(target, target, resolved_repo):
            raise TrustError(
                "the default state dir, <git-common-dir>/vld8, would put review "
                "runs in the reviewed worktree; pass --state-dir outside it"
            )
        return target

    raw = _validate_path_string(state_dir, label="state-dir")
    candidate = Path(raw)
    _reject_symlink(candidate, label="state-dir")
    resolved = _safe_resolve(candidate, label="state-dir")
    if _state_dir_allowed(candidate, resolved, resolved_repo):
        return resolved
    raise TrustError(
        "state-dir must reside outside the reviewed repository, or in its git "
        "common dir without passing through a symlink, and must not hold the "
        "worktree in its runs dir"
    )


def prepare_run_dir(
    state_dir: str | Path,
    tree_id: str,
    run_id: str | None = None,
    *,
    exclusive: bool = False,
) -> Path:
    """Create ``<state-dir>/runs/<treeId>/<runId>/`` safely.

    With ``exclusive``, refuse a run directory that already exists, so two runs
    never share an output directory.
    """
    raw_state = _validate_path_string(state_dir, label="state-dir")
    clean_tree_id = _validate_tree_id_value(tree_id)
    clean_run_id = (
        secrets.token_hex(8) if run_id is None else _validate_run_id_value(run_id)
    )
    base = Path(raw_state)
    return _ensure_safe_dir_tree(
        base,
        ("runs", clean_tree_id, clean_run_id),
        label="state-dir",
        exclusive_leaf=exclusive,
    )


def compute_tree_id(repo_root: str | Path, ref: str = "HEAD") -> str:
    """Resolve the git tree OID for ``ref`` as the reviewed ``treeId``."""
    try:
        resolved_repo, _ = checks.resolve_repo_root(repo_root)
    except checks.ChecksError as exc:
        raise TrustError(str(exc)) from exc
    clean_ref = _validate_single_git_ref(ref, label="tree ref")
    out = _run_git(resolved_repo, "rev-parse", "--verify", f"{clean_ref}^{{tree}}")
    tree_oid = out.decode("utf-8", errors="replace").strip()
    if not checks._GIT_OID_RE.match(tree_oid):
        raise TrustError(f"unexpected git tree OID: {checks.safe_error_text(tree_oid)}")
    return tree_oid


def _loads_strict_json_object(raw: bytes, *, source_label: str) -> dict[str, Any]:
    """Decode UTF-8 and parse a strict JSON object rejecting duplicate keys/NaN."""
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=findings._reject_duplicate_keys,
            parse_constant=findings._reject_json_constant,
        )
    except (
        UnicodeDecodeError,
        json.JSONDecodeError,
        RecursionError,
        ValueError,
    ) as exc:
        raise TrustError(
            f"invalid JSON from {source_label}: {checks.safe_error_text(exc)}"
        ) from exc
    if not isinstance(data, dict):
        raise TrustError(f"{source_label} output must be a JSON object")
    return data


def _is_bot_author(author: Any) -> tuple[str, bool]:
    if author is None:
        return "", False
    if not isinstance(author, dict):
        raise TrustError("gh pr view author must be a JSON object")
    login_raw = author.get("login")
    login = login_raw if isinstance(login_raw, str) else ""
    if findings._has_control_char(login) or findings._has_surrogate(login):
        raise TrustError("PR author login contains unsafe characters")
    is_bot_flag = author.get("is_bot") is True
    author_type = author.get("type")
    bot_by_type = isinstance(author_type, str) and author_type.lower() == "bot"
    bot_by_login = login.endswith("[bot]") or login.startswith("app/")
    return login, bool(is_bot_flag or bot_by_type or bot_by_login)


def fetch_pr_metadata(
    repo_root: str | Path,
    pr_number: int,
    *,
    force_untrusted: bool = False,
) -> PRMetadata:
    """Fetch PR metadata via ``gh pr view`` and determine trust status."""
    try:
        resolved_repo, _ = checks.resolve_repo_root(repo_root)
        valid_pr = checks.validate_pr_number(pr_number)
    except checks.ChecksError as exc:
        raise TrustError(str(exc)) from exc

    raw = _run_git_or_gh(
        [
            "gh",
            "pr",
            "view",
            str(valid_pr),
            "--json",
            "number,title,body,url,author,headRefName,headRefOid,baseRefName,"
            "isCrossRepository",
        ],
        cwd=resolved_repo,
    )
    data = _loads_strict_json_object(raw, source_label="gh pr view")
    required = (
        "number",
        "title",
        "body",
        "url",
        "author",
        "headRefName",
        "headRefOid",
        "baseRefName",
        "isCrossRepository",
    )
    for field in required:
        if field not in data:
            raise TrustError(f"gh pr view output missing required field {field}")

    number_val = data["number"]
    if not findings._is_strict_int(number_val) or number_val != valid_pr:
        raise TrustError("gh pr view returned mismatched PR number")

    title = data["title"]
    body = data["body"]
    url = data["url"]
    if (
        not isinstance(title, str)
        or findings._has_control_char(title)
        or findings._has_surrogate(title)
    ):
        raise TrustError("gh pr view title is invalid")
    if not isinstance(body, str) or "\x00" in body or findings._has_surrogate(body):
        raise TrustError("gh pr view body is invalid")
    body = report._sanitize_text(body, allow_newlines=True)
    if (
        not isinstance(url, str)
        or not url.startswith("https://")
        or len(url) > MAX_REMOTE_URL_LENGTH
        or findings._has_control_char(url)
        or findings._has_surrogate(url)
        or any(ch.isspace() for ch in url)
    ):
        raise TrustError("gh pr view url must be a safe https:// URL")
    try:
        parsed_url = urlsplit(url)
    except ValueError as exc:
        raise TrustError("gh pr view url must be a safe https:// URL") from exc
    if (
        parsed_url.scheme != "https"
        or not parsed_url.hostname
        or parsed_url.hostname.startswith("-")
        or parsed_url.username is not None
        or parsed_url.password is not None
    ):
        raise TrustError("gh pr view url must be a safe https:// URL")

    head_oid = data["headRefOid"]
    if not isinstance(head_oid, str) or not checks._GIT_OID_RE.match(head_oid):
        raise TrustError("gh pr view headRefOid must be a 40-64 char hex OID")

    head_ref = _validate_single_git_ref(data["headRefName"], label="headRefName")
    base_ref = _validate_single_git_ref(data["baseRefName"], label="baseRefName")

    cross_repo = data["isCrossRepository"]
    if not isinstance(cross_repo, bool):
        raise TrustError("gh pr view isCrossRepository must be a boolean")

    author_login, author_is_bot = _is_bot_author(data["author"])

    reasons: list[str] = []
    if cross_repo:
        reasons.append("fork")
    if author_is_bot:
        reasons.append("bot")
    if force_untrusted:
        reasons.append("forced-untrusted")
    trusted = not reasons

    return PRMetadata(
        number=valid_pr,
        title=title,
        body=body,
        url=url,
        author_login=author_login,
        author_is_bot=author_is_bot,
        head_ref_name=head_ref,
        head_ref_oid=head_oid,
        base_ref_name=base_ref,
        is_cross_repository=cross_repo,
        trusted=trusted,
        untrusted_reasons=tuple(reasons),
    )


def _is_safe_git_fetch_url(url: str) -> bool:
    if (
        not isinstance(url, str)
        or not url
        or len(url) > MAX_REMOTE_URL_LENGTH
        or url.startswith("-")
        or findings._has_control_char(url)
        or findings._has_surrogate(url)
        or any(ch.isspace() for ch in url)
    ):
        return False
    if url.startswith(("https://", "ssh://")):
        try:
            parsed = urlsplit(url)
        except ValueError:
            return False
        if (
            not parsed.hostname
            or parsed.hostname.startswith("-")
            or parsed.password is not None
        ):
            return False
        if parsed.scheme == "https" and parsed.username is not None:
            return False
        if (
            parsed.scheme == "ssh"
            and parsed.username is not None
            and parsed.username.startswith("-")
        ):
            return False
        return True
    if _SSH_SCP_URL_RE.match(url) is None:
        return False
    scp_path = url.split(":", 1)[1]
    if scp_path.startswith("-") or ".." in scp_path.split("/"):
        return False
    return True


def _try_fetch_pr_ref(
    repo_root: Path,
    remote_or_url: str,
    pr_number: int,
    expected_oid: str,
) -> tuple[bool, str | None]:
    if (
        not isinstance(remote_or_url, str)
        or not remote_or_url
        or remote_or_url.startswith("-")
        or findings._has_control_char(remote_or_url)
        or findings._has_surrogate(remote_or_url)
        or any(ch.isspace() for ch in remote_or_url)
    ):
        return False, "invalid git remote or URL"
    # A private, per-run ref instead of FETCH_HEAD, which a concurrent fetch in
    # the same repo can overwrite; --refmap= keeps a configured refs/pull/*
    # refspec from also moving the user's remote-tracking refs.
    tmp_ref = new_tmp_ref(repo_root, f"pr-{pr_number}")
    try:
        _run_git(
            repo_root,
            "fetch",
            "--no-tags",
            "--no-write-fetch-head",
            "--refmap=",
            remote_or_url,
            f"+refs/pull/{pr_number}/head:{tmp_ref}",
        )
        out = _run_git(repo_root, "rev-parse", "--verify", tmp_ref)
    except TrustError as exc:
        return False, str(exc)
    finally:
        delete_tmp_ref(tmp_ref)
    fetched_oid = out.decode("utf-8", errors="replace").strip()
    if fetched_oid != expected_oid:
        return (
            False,
            f"the fetched PR head ({checks.safe_error_text(fetched_oid)}) "
            f"did not match headRefOid ({expected_oid})",
        )
    return True, None


def new_tmp_ref(
    repo_root: Path, kind: str, *, env: Mapping[str, str] | None = None
) -> str:
    """A new temporary ref's name, stamped with the time it's made.

    ``kind`` is ``base`` or ``pr-<number>``. The stamp tells
    sweep_stale_tmp_refs a ref a run left behind from one a run still holds.
    The name is recorded before any fetch can write it (see
    checks.register_temporary_ref), so the ref is deleted as the run ends,
    on SIGTERM or Ctrl-C too, with one more try if git doesn't delete it
    the first time. One SIGKILL or a failed delete leaves is swept by a
    later run (see sweep_stale_tmp_refs).
    """
    name = f"{TMP_REF_PREFIX}{kind}-{int(time.time())}-{secrets.token_hex(8)}"
    return checks.register_temporary_ref(repo_root, name, env=env)


def delete_tmp_ref(tmp_ref: str) -> None:
    """Delete a ref new_tmp_ref named; a SIGTERM or Ctrl-C waits until it's gone.

    The ref keeps what was fetched reachable, a fork's commits included, and
    a ``git push --mirror`` would push it. A failure is ignored: the next
    ``--pr`` run sweeps the ref (see sweep_stale_tmp_refs).
    """
    checks.delete_temporary_ref(tmp_ref)


def sweep_stale_tmp_refs(repo_root: Path, *, now: float | None = None) -> None:
    """Delete the temporary refs runs left behind, as SIGKILL or a crash can.

    A ref under TMP_REF_PREFIX is stale when its stamp is more than
    TMP_REF_STALE_AFTER_S from ``now`` (default: the time now), or when it has
    none: only vld8 writes there. A ref a concurrent run still holds is newer,
    and stays. A symbolic ref is left alone: vld8 makes none, and deleting
    one could reach the branch it names. Best effort: a failure leaves the
    refs for the next run.
    """
    now = time.time() if now is None else now
    try:
        out = _run_git(
            repo_root, "for-each-ref", "--format=%(refname)%00%(symref)", TMP_REF_PREFIX
        )
    except TrustError:
        return
    stale: list[bytes] = []
    for line in out.splitlines():
        raw, _, symref = line.partition(b"\0")
        if symref:
            continue
        name = raw.decode("utf-8", "surrogateescape")
        stamp = _TMP_REF_RE.match(name.removeprefix(TMP_REF_PREFIX))
        if stamp is None or abs(now - int(stamp.group(1))) > TMP_REF_STALE_AFTER_S:
            stale.append(raw)
    if not stale:
        return
    # One transaction, with no old value: a ref that is already gone, as a
    # concurrent sweep can leave it, is deleted without error. --no-deref:
    # the ref itself, never a branch it names, should it have become a
    # symbolic ref since it was listed.
    with checks._sigterm_held():
        try:
            argv, env = checks.git_command(
                repo_root, "update-ref", "--no-deref", "--stdin", "-z"
            )
            checks._run_command(
                argv,
                cwd=repo_root,
                env=env,
                stdin=b"".join(b"delete " + name + b"\0\0" for name in stale),
            )
        except checks.ChecksError:
            pass


def _resolve_gh_repo_url(repo_root: Path) -> str | None:
    use_ssh = False
    try:
        origin_raw = _run_git(repo_root, "remote", "get-url", "origin")
        origin_url = origin_raw.decode("utf-8", errors="replace").strip()
        use_ssh = origin_url.startswith("git@") or origin_url.startswith("ssh://")
    except TrustError:
        use_ssh = False

    view_raw = _run_git_or_gh(
        ["gh", "repo", "view", "--json", "url,sshUrl"],
        cwd=repo_root,
    )
    data = _loads_strict_json_object(view_raw, source_label="gh repo view")
    chosen = data.get("sshUrl") if use_ssh else data.get("url")
    if not isinstance(chosen, str) or not chosen:
        chosen = data.get("url") or data.get("sshUrl")
    if isinstance(chosen, str) and _is_safe_git_fetch_url(chosen):
        return chosen
    return None


def _fetch_pr_head(
    repo_root: Path,
    pr_number: int,
    expected_oid: str,
) -> tuple[bool, str | None, str | None]:
    """Fetch PR head using #108 chain (origin -> upstream -> gh resolved URL)."""
    failures: list[str] = []

    ok, err = _try_fetch_pr_ref(repo_root, "origin", pr_number, expected_oid)
    if ok:
        return True, "origin", None
    if err:
        failures.append(f"origin: {err}")

    try:
        _run_git(repo_root, "remote", "get-url", "upstream")
        ok, err = _try_fetch_pr_ref(repo_root, "upstream", pr_number, expected_oid)
        if ok:
            return True, "upstream", None
        if err:
            failures.append(f"upstream: {err}")
    except TrustError:
        pass

    try:
        gh_url = _resolve_gh_repo_url(repo_root)
    except TrustError as exc:
        failures.append(f"gh-repo: {exc}")
        gh_url = None
    if gh_url is not None:
        ok, err = _try_fetch_pr_ref(repo_root, gh_url, pr_number, expected_oid)
        if ok:
            return True, "gh-url", None
        if err:
            failures.append(f"gh-url: {err}")

    reason = "; ".join(failures) if failures else "could not fetch PR headRefOid"
    return False, None, reason


def _parse_toml_bytes(raw: bytes, *, source_label: str) -> dict[str, Any]:
    try:
        return tomllib.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as exc:
        raise TrustError(
            f"invalid TOML in {source_label}: {checks.safe_error_text(exc)}"
        ) from exc


def load_trusted_file(
    repo_root: str | Path,
    *,
    base_ref: str | None = None,
    external_path: str | Path | None = None,
    rel_path: str | None = None,
    max_bytes: int = MAX_CONFIG_BYTES,
    label: str = "trusted file",
) -> tuple[bytes | None, dict[str, Any]]:
    """Read raw config, pack, query, or command spec from base_ref or external_path."""
    if (base_ref is None) == (external_path is None):
        raise TrustError("exactly one of base_ref or external_path must be specified")
    try:
        resolved_repo, _ = checks.resolve_repo_root(repo_root)
    except checks.ChecksError as exc:
        raise TrustError(str(exc)) from exc

    if external_path is not None:
        ext_path, _ = _validate_external_path(external_path, resolved_repo, label=label)
        try:
            raw = checks._read_explicit_regular_file(
                ext_path, max_bytes=max_bytes, label=label
            )
        except checks.ChecksError as exc:
            raise TrustError(str(exc)) from exc
        return raw, {
            "source": "external",
            "ref": None,
            "path": checks.safe_error_text(ext_path.name or label),
        }

    if rel_path is None:
        raise TrustError(f"rel_path is required when reading {label} from base_ref")
    try:
        clean_rel = checks.validate_repo_relative_path(rel_path)
    except checks.ChecksError as exc:
        raise TrustError(str(exc)) from exc
    git_ref = _validate_single_git_ref(base_ref, label="baseRef")
    try:
        raw_git = checks._read_git_tree_regular_file(
            resolved_repo,
            git_ref,
            clean_rel,
            max_bytes=max_bytes,
            raise_on_oversized=True,
            env=_scrubbed_git_env(),
        )
    except checks.ChecksError as exc:
        raise TrustError(str(exc)) from exc
    if raw_git is None:
        return None, {
            "source": "default",
            "ref": git_ref,
            "path": None,
        }
    return raw_git, {
        "source": "base-ref",
        "ref": git_ref,
        "path": clean_rel,
    }


def load_trusted_config(
    repo_root: str | Path,
    *,
    base_ref: str | None = None,
    external_config: str | Path | None = None,
    config_rel_path: str = ".vld8.toml",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load TOML configuration strictly from an external path or trusted git base ref.

    Never reads working-tree files or defaults implicitly to ``HEAD``; callers
    must pass ``base_ref`` or ``external_config``.
    """
    raw, prov = load_trusted_file(
        repo_root,
        base_ref=base_ref,
        external_path=external_config,
        rel_path=config_rel_path,
        max_bytes=MAX_CONFIG_BYTES,
        label="trusted config",
    )
    if raw is None:
        return {}, prov
    source_label = (
        "external config"
        if prov["source"] == "external"
        else f"{prov['path']} at {prov['ref']}"
    )
    return _parse_toml_bytes(raw, source_label=source_label), prov


def _parse_sarif_evidence(
    data: dict[str, Any],
) -> tuple[Any, list[str], list[Any], bool]:
    version = data.get("version")
    if version != "2.1.0":
        raise TrustError(
            f"evidence SARIF version must be '2.1.0', got "
            f"{checks.safe_error_text(version)}"
        )
    runs = data.get("runs")
    if not isinstance(runs, list):
        raise TrustError("evidence SARIF runs must be an array")
    if len(runs) > MAX_SARIF_RUNS:
        raise TrustError(f"evidence SARIF runs exceed max {MAX_SARIF_RUNS}")

    top_tree_id: Any = None
    has_top_tree_id = False
    top_props = data.get("properties")
    if isinstance(top_props, dict) and "treeId" in top_props:
        top_tree_id = top_props.get("treeId")
        has_top_tree_id = True

    tools: list[str] = []
    results_out: list[dict[str, Any]] = []
    run_tree_ids: list[Any] = []
    execution_failed = False
    for idx, run in enumerate(runs):
        if not isinstance(run, dict):
            raise TrustError(f"evidence SARIF runs[{idx}] must be an object")
        run_props = run.get("properties")
        if isinstance(run_props, dict) and "treeId" in run_props:
            run_tree_ids.append(run_props.get("treeId"))
        raw_invocations = run.get("invocations")
        if raw_invocations is not None:
            if not isinstance(raw_invocations, list):
                raise TrustError(
                    f"evidence SARIF runs[{idx}].invocations must be an array"
                )
            if len(raw_invocations) > MAX_EVIDENCE_ITEMS:
                raise TrustError(
                    f"evidence SARIF runs[{idx}].invocations exceed max "
                    f"{MAX_EVIDENCE_ITEMS}"
                )
            for inv_idx, inv in enumerate(raw_invocations):
                if not isinstance(inv, dict):
                    raise TrustError(
                        f"evidence SARIF runs[{idx}].invocations[{inv_idx}] "
                        "must be an object"
                    )
                if "executionSuccessful" not in inv:
                    execution_failed = True
                else:
                    exec_ok = inv["executionSuccessful"]
                    if not isinstance(exec_ok, bool):
                        raise TrustError(
                            f"evidence SARIF runs[{idx}].invocations[{inv_idx}]."
                            "executionSuccessful must be a boolean"
                        )
                    if exec_ok is False:
                        execution_failed = True
        driver = (
            run.get("tool", {}).get("driver", {})
            if isinstance(run.get("tool"), dict)
            else {}
        )
        driver_name = driver.get("name") if isinstance(driver, dict) else None
        if isinstance(driver_name, str) and driver_name.strip():
            tools.append(checks.safe_error_text(driver_name.strip(), max_len=128))
        raw_results = run.get("results", [])
        if not isinstance(raw_results, list):
            raise TrustError(f"evidence SARIF runs[{idx}].results must be an array")
        if len(results_out) + len(raw_results) > MAX_EVIDENCE_ITEMS:
            raise TrustError(f"evidence SARIF results exceed max {MAX_EVIDENCE_ITEMS}")
        for entry in raw_results:
            if not isinstance(entry, dict):
                raise TrustError("evidence SARIF result entry must be an object")
            rule_id = entry.get("ruleId")
            if rule_id is not None and not isinstance(rule_id, str):
                raise TrustError("evidence SARIF result ruleId must be a string")
            level = entry.get("level")
            if level is not None and not isinstance(level, str):
                raise TrustError("evidence SARIF result level must be a string")
            msg_obj = entry.get("message")
            msg_text = msg_obj.get("text") if isinstance(msg_obj, dict) else None
            results_out.append(
                {
                    "ruleId": (
                        checks.safe_error_text(rule_id, max_len=128)
                        if rule_id is not None
                        else None
                    ),
                    "level": (
                        checks.safe_error_text(level, max_len=32)
                        if level is not None
                        else None
                    ),
                    "message": (
                        checks.safe_error_text(msg_text, max_len=512)
                        if isinstance(msg_text, str)
                        else None
                    ),
                }
            )

    if any(not isinstance(val, str) for val in run_tree_ids):
        raise TrustError("evidence SARIF run treeId must be a string")
    if has_top_tree_id and not isinstance(top_tree_id, str):
        raise TrustError("evidence SARIF properties.treeId must be a string")
    all_tree_ids = ([top_tree_id] if has_top_tree_id else []) + run_tree_ids
    if len(set(all_tree_ids)) > 1:
        raise TrustError(
            "evidence SARIF contains conflicting treeId values across runs"
        )
    if not has_top_tree_id and runs and len(run_tree_ids) != len(runs):
        tree_id = None
    else:
        tree_id = all_tree_ids[0] if all_tree_ids else None
    return tree_id, sorted(set(tools)), results_out, execution_failed


def _validate_bounded_str_list(raw_list: Any, *, label: str) -> list[str]:
    if not isinstance(raw_list, list) or len(raw_list) > MAX_EVIDENCE_ITEMS:
        raise TrustError(f"evidence {label} must be a bounded array")
    cleaned: list[str] = []
    for idx, item in enumerate(raw_list):
        if (
            not isinstance(item, str)
            or not item.strip()
            or len(item) > findings.MAX_IDENTIFIER_LENGTH
        ):
            raise TrustError(
                f"evidence {label}[{idx}] must be a bounded non-empty string"
            )
        if findings._has_control_char(item) or findings._has_surrogate(item):
            raise TrustError(f"evidence {label}[{idx}] contains unsafe characters")
        cleaned.append(item)
    return cleaned


def load_evidence(
    evidence_path: str | Path,
    *,
    expected_tree_id: str,
) -> dict[str, Any]:
    """Load ``--evidence`` JSON/SARIF and accept exclusions only on matching treeId."""
    clean_expected = _validate_tree_id_value(expected_tree_id)
    raw_ev_path = _validate_path_string(evidence_path, label="evidence file")
    ev_path = Path(raw_ev_path)
    try:
        raw = checks._read_explicit_regular_file(
            ev_path, max_bytes=MAX_EVIDENCE_BYTES, label="evidence file"
        )
    except checks.ChecksError as exc:
        raise TrustError(str(exc)) from exc

    data = _loads_strict_json_object(raw, source_label="evidence file")
    skipped_findings: dict[str, int] = {}
    skipped_names: dict[str, set[str]] = {}
    skipped_reason: str | None = None

    if "runs" in data:
        fmt = "sarif"
        tree_id, tools, sarif_results, execution_failed = _parse_sarif_evidence(data)
        exclusions: list[str] = []
        ev_findings: list[dict[str, Any]] = []
    else:
        fmt = "vld8"
        execution_failed = False
        unknown = sorted(set(data) - _EVIDENCE_DOC_KEYS)
        if unknown:
            shown = [checks.safe_error_text(key, max_len=64) for key in unknown[:5]]
            extra = f" (+{len(unknown) - 5} more)" if len(unknown) > 5 else ""
            raise TrustError(
                f"unknown keys in evidence object: {', '.join(shown)}{extra}"
            )
        sv = data.get("schemaVersion")
        if sv is not None and sv != SCHEMA_VERSION:
            raise TrustError(
                f"unsupported evidence schemaVersion {checks.safe_error_text(sv)}"
            )
        tree_id = data.get("treeId")
        if tree_id is not None and not isinstance(tree_id, str):
            raise TrustError("evidence treeId must be a string")
        tools = _validate_bounded_str_list(data.get("tools", []), label="tools")
        exclusions = _validate_bounded_str_list(
            data.get("exclusions", []), label="exclusions"
        )
        findings_raw = data.get("findings", [])
        if not isinstance(findings_raw, list) or len(findings_raw) > MAX_EVIDENCE_ITEMS:
            raise TrustError("evidence findings must be a bounded array")

        ev_findings = []
        for idx, item in enumerate(findings_raw):
            prefix = f"evidence.findings[{idx}]"
            errs = findings.validate_finding(item, prefix=prefix)
            unsafe = _unsafe_finding_paths(item) if errs else []
            if (
                unsafe
                and not findings.validate_finding(_with_safe_paths(item), prefix=prefix)
                and item["source"] == "code"
            ):
                # Only its file names are refused: leave this finding out, as
                # listings leave such a name out, and count its files.
                lens = item["lens"]
                skipped_findings[lens] = skipped_findings.get(lens, 0) + 1
                skipped_names.setdefault(lens, set()).update(unsafe)
                skipped_reason = skipped_reason or errs[0]
                continue
            if errs:
                preview = "; ".join(errs[:3])
                extra = f" (+{len(errs) - 3} more)" if len(errs) > 3 else ""
                raise TrustError(f"{preview}{extra}")
            if item["source"] != "code":
                raise TrustError(
                    f"evidence.findings[{idx}].source must be 'code', "
                    f"got {item['source']!r}"
                )
            ev_findings.append(item)
        sarif_results = []

    if fmt == "sarif" and execution_failed:
        got_label = (
            checks.safe_error_text(tree_id, max_len=128)
            if isinstance(tree_id, str)
            else None
        )
        return {
            "schemaVersion": SCHEMA_VERSION,
            "accepted": False,
            "format": fmt,
            "treeId": got_label,
            "expectedTreeId": clean_expected,
            "tools": [],
            "exclusions": [],
            "findings": [],
            "sarifResults": [],
            "reason": (
                "evidence SARIF includes an invocation without executionSuccessful=true"
            ),
        }

    if not isinstance(tree_id, str) or not tree_id or tree_id != clean_expected:
        got_label = (
            checks.safe_error_text(tree_id, max_len=128)
            if tree_id is not None
            else None
        )
        return {
            "schemaVersion": SCHEMA_VERSION,
            "accepted": False,
            "format": fmt,
            "treeId": got_label,
            "expectedTreeId": clean_expected,
            "tools": [],
            "exclusions": [],
            "findings": [],
            "sarifResults": [],
            "reason": (
                f"evidence treeId ({got_label!r}) does not match reviewed "
                f"treeId ({clean_expected!r})"
            ),
        }

    return {
        "schemaVersion": SCHEMA_VERSION,
        "accepted": True,
        "format": fmt,
        "treeId": clean_expected,
        "expectedTreeId": clean_expected,
        "tools": tools,
        "exclusions": exclusions,
        "findings": ev_findings,
        "sarifResults": sarif_results,
        "reason": None,
        # Findings left out for a file name the path rule refuses, by lens,
        # the names they cite by lens (to be counted, never shown), and the
        # rule's reason for the first.
        "unsafePathFindings": skipped_findings,
        "unsafePathNames": {
            lens: frozenset(names) for lens, names in skipped_names.items()
        },
        "unsafePathReason": skipped_reason,
    }


def _finding_path_slots(item: Any) -> list[tuple[dict[str, Any], str]]:
    """Where a finding names a file: its own ``file``, and its class's sites."""
    if not isinstance(item, dict):
        return []
    slots: list[dict[str, Any]] = [item]
    cls = item.get("class")
    if isinstance(cls, dict):
        sites = cls.get("sites")
        if isinstance(sites, list):
            slots.extend(site for site in sites if isinstance(site, dict))
        if isinstance(cls.get("fixSite"), dict):
            slots.append(cls["fixSite"])
    return [(slot, "file") for slot in slots if isinstance(slot.get("file"), str)]


def _is_refused_name(value: str) -> bool:
    """A file name checks._is_safe_repo_path refuses; an empty one names none."""
    return bool(value) and not checks._is_safe_repo_path(value)


def _unsafe_finding_paths(item: Any) -> list[str]:
    """The file names in ``item`` that checks._is_safe_repo_path refuses."""
    return [
        slot[key]
        for slot, key in _finding_path_slots(item)
        if _is_refused_name(slot[key])
    ]


def _with_safe_paths(item: dict[str, Any]) -> dict[str, Any]:
    """A copy of ``item`` with each refused file name replaced by a safe one."""
    clean = copy.deepcopy(item)
    for slot, key in _finding_path_slots(clean):
        if _is_refused_name(slot[key]):
            slot[key] = "x"
    return clean


def can_run_repo_tools(trusted: Any) -> bool:
    """Return True only when execution against the reviewed PR/repo is permitted."""
    return trusted is True
