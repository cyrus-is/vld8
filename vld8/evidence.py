"""Hash a service map's ``evidence[]`` citations (``vld8 map hash``).

/vld8-map records each citation in the map without its ``sha256``, then runs
``vld8 map hash`` on the map and copies the hashes in, so no file name from
the repository passes through a shell command. The map is read, this
repository named, and the cited lines read and hashed by the bundled
validator's own functions, so each hash is the one ``vld8 map validate
--check-evidence`` recomputes.
"""

import functools
import importlib.util
import json
import sys
from collections.abc import Mapping
from pathlib import Path

from . import checks, paths
from .servicemap import check_map_path, resolve_repo

_VALIDATOR_MODULE = "_vld8_map_validator"


@functools.cache
def _map_validator():
    """vld8's bundled map validator, loaded as a module.

    `vld8 map hash` reads the map, names the repository and reads and hashes
    cited lines with the validator's own functions, so the hash it prints is
    the one `vld8 map validate --check-evidence` recomputes. ValueError if
    the validator is missing.
    """
    script = paths.SERVICEMAP_VALIDATOR
    if not script.is_file():
        raise ValueError(
            "the bundled map validator is missing: "
            f"{checks.safe_error_text(str(script))}"
        )
    spec = importlib.util.spec_from_file_location(_VALIDATOR_MODULE, script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # Its dataclasses look their module up in sys.modules as they are built.
    sys.modules[_VALIDATOR_MODULE] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules[_VALIDATOR_MODULE]
        raise
    return module


def _load_map(validator, location: Path) -> object:
    """The parsed map at ``location``, read within the validator's limits.

    ValueError with a one-line reason that repeats none of the file's text.
    """
    shown = checks.safe_error_text(str(location))
    try:
        raw = checks.read_regular_file_nofollow(
            location, max_bytes=validator.MAX_MAP_BYTES
        )
    except FileNotFoundError:
        raise ValueError(f"there is no map at {shown}") from None
    except OSError as exc:
        raise ValueError(
            f"cannot read the map {shown}: "
            f"{checks.safe_error_text(exc.strerror or exc)}"
        ) from None
    except ValueError as exc:
        raise ValueError(f"cannot read the map {shown}: {exc}") from None
    too_deep = f"the map {shown} nests more than {validator.MAX_MAP_DEPTH} levels deep"
    try:
        data = json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise ValueError(f"the map {shown} is not UTF-8") from None
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"the map {shown} is not valid JSON (line {exc.lineno}, column {exc.colno})"
        ) from None
    except RecursionError:
        raise ValueError(too_deep) from None
    if validator._nests_deeper_than(data, validator.MAX_MAP_DEPTH):
        raise ValueError(too_deep)
    return data


def _origin_repo_name(
    validator, root: Path, env: Mapping[str, str] | None = None
) -> str | None:
    """The repository name ``root``'s origin remote points at, or None.

    The validator's own lookup, but with git run through
    :func:`checks.git_command`, as vld8's other commands run it in a
    repository it doesn't trust, starting from ``env`` (default: vld8's
    own). None when there is no ``.git``, no origin, or git refuses or fails,
    as the validator's lookup returns.
    """
    if not (root / ".git").exists():
        return None
    try:
        argv, git_env = checks.git_command(root, "remote", "get-url", "origin", env=env)
        out = checks._run_command(argv, cwd=root, env=git_env, timeout=5)
    except checks.ChecksError:
        return None
    return validator._repo_name_from_url(out.decode("utf-8", "replace"))


def _needs_hash(validator, entry: dict) -> bool:
    """True unless an evidence entry's ``sha256`` is a digest the validator takes.

    So a missing, null, empty or placeholder value, or an uppercase digest, is
    hashed rather than skipped, and then refused by `vld8 map validate`.
    """
    value = entry.get("sha256")
    return not (isinstance(value, str) and validator.SHA256_RE.match(value))


def _map_citations(
    validator, data: object, root: Path, repo_name: str | None
) -> list[tuple[str, str, int, int]]:
    """``(label, file, start, end)`` for each entry of this repo still to hash.

    The entries are those of ``components[]`` and ``connections[]``, in map
    order, labelled by position, such as ``components[2].evidence[0]``. An
    entry that already has a valid ``sha256`` is left alone, whichever
    repository it cites, and so is all of a stale component's evidence:
    re-hashing it would hide drift that `--check-evidence` reports. Of the
    rest, those of this repository are taken, the one the validator's
    :func:`resolve_repo_name` names, as `--check-evidence` does. ValueError
    for the first entry still to hash that isn't well formed.
    """
    if not isinstance(data, dict):
        raise ValueError("the map is not a JSON object")
    version = validator._rules_version(data.get("schema_version", ""))
    is_v1_1_plus = version is not None and version[:2] >= (1, 1)
    current = validator.resolve_repo_name(
        data,
        is_v1_1_plus,
        root,
        explicit_name=repo_name,
        origin_lookup=functools.partial(_origin_repo_name, validator),
    )
    declared = validator._declared_repos(data, is_v1_1_plus)
    if repo_name is not None and declared and current not in declared:
        raise ValueError(
            f"--repo-name {checks.safe_error_text(repo_name)} is not one of the "
            "map's repositories"
        )
    cited: list[tuple[str, str, int, int]] = []
    for key in ("components", "connections"):
        items = data.get(key, [])
        if not isinstance(items, list):
            raise ValueError(f"{key} is not an array")
        for i, item in enumerate(items):
            if not isinstance(item, dict) or "evidence" not in item:
                continue
            # A stale component keeps its evidence as it was, so the drift
            # --check-evidence reports in it stays visible.
            if key == "components" and item.get("stale") is True:
                continue
            evidence = item["evidence"]
            if not isinstance(evidence, list):
                raise ValueError(f"{key}[{i}].evidence is not an array")
            for j, entry in enumerate(evidence):
                label = f"{key}[{i}].evidence[{j}]"
                if not isinstance(entry, dict):
                    raise ValueError(f"{label} is not an object")
                if not _needs_hash(validator, entry):
                    continue
                if not validator._is_non_empty_str(entry.get("repo")):
                    raise ValueError(f"{label}.repo must be a non-empty string")
                if current is None:
                    raise ValueError(
                        "can't tell which of the map's repositories this checkout "
                        "is; pass --repo-name with its name in the map"
                    )
                if entry["repo"] != current:
                    continue
                rel = entry.get("file")
                if isinstance(rel, str):
                    # A leading "./" names the same path, as the validator reads it.
                    rel = validator.LEADING_DOT_SLASH_RE.sub("", rel)
                try:
                    checks.validate_repo_relative_path(rel)
                except checks.ChecksError as exc:
                    raise ValueError(f"{label}.file: {exc}") from None
                lines = entry.get("lines")
                if not (
                    isinstance(lines, list)
                    and len(lines) == 2
                    and all(validator._is_strict_int(n) for n in lines)
                    and 1 <= lines[0] <= lines[1]
                ):
                    raise ValueError(
                        f"{label}.lines must be [start, end] with 1 <= start <= end"
                    )
                # A file within the read cap has no more lines than bytes, so a
                # range past that is refused before it can use up the budget.
                if lines[1] > validator.MAX_EVIDENCE_FILE_BYTES:
                    raise ValueError(
                        f"{label}.lines run past the end of any file "
                        "`vld8 map validate --check-evidence` reads"
                    )
                cited.append((label, rel, lines[0], lines[1]))
    return cited


def _cited_lines(validator, root: Path, rel: str) -> list[str]:
    """The lines of ``rel`` in ``root``, as the validator reads them for evidence.

    ValueError when the file, with its symlinks resolved, lies outside ``root``
    or in a ``.git`` directory, or the validator's reader refuses it: missing,
    not a regular file, over its size cap, or unreadable.
    """
    try:
        resolved = checks.resolve_links(root / rel)
    except OSError as exc:
        raise ValueError(
            f"the file can't be resolved: {checks.safe_error_text(exc.strerror or exc)}"
        ) from None
    if not checks.in_repo_tree(resolved, root):
        where = (
            "into a .git directory"
            if checks.repo_relative(resolved, root) is not None
            else "outside the repository"
        )
        raise ValueError(f"the file leads {where}")
    status, lines = validator._safe_read_evidence_lines(root, rel, {})
    if status == "ok" and lines is not None:
        return lines
    reasons = {
        "missing": "no such file in the repository",
        "escape": "the file leads outside the repository",
        "gitdir": "the file is in a .git directory",
        "nonregular": "the file is not a regular file",
        "swapped": "the file changed while being read",
        "oversized": "the file is larger than "
        f"{validator.MAX_EVIDENCE_FILE_BYTES} bytes, the most "
        "`vld8 map validate --check-evidence` reads",
    }
    raise ValueError(reasons.get(status, "the file cannot be read"))


def hash_map_evidence(
    repo: str | Path, map_path: str, repo_name: str | None = None
) -> list[str]:
    """``<sha256>  <label>  <file>:<start>-<end>`` for each citation still to hash.

    The map at ``map_path`` is held to :func:`check_map_path`'s rule, as
    /vld8-map holds it, and read within the validator's limits. Its
    ``evidence[]`` entries for this repository that have no valid ``sha256``
    yet, outside stale components (see :func:`_map_citations`), are hashed in
    map order; the others are left alone, and nothing is written.
    The cited lines are read and hashed by the validator's own code (see
    :func:`_map_validator`), so `vld8 map validate --check-evidence` finds
    each hash verified while the lines are unchanged. A symlink is followed
    only within ``repo``, outside any ``.git`` directory, each file is read
    once and only up to the validator's size cap, and the ranges hashed stay
    within the validator's budget of hashed lines.

    ValueError, with one line escaping every part taken from the map or the
    repository, naming the first malformed entry still to hash; else the one
    that takes the hashed lines past the budget; else the first, in map order,
    whose file or range is refused.
    Nothing is returned then.
    """
    root = resolve_repo(repo)
    if repo_name is not None and not repo_name.strip():
        raise ValueError("--repo-name is empty")
    validator = _map_validator()
    location, _ = check_map_path(map_path, root)
    cited = _map_citations(validator, _load_map(validator, location), root, repo_name)

    def shown(rel: str) -> str:
        return checks.safe_error_text(rel, max_len=1 << 16)

    # The same budget as --check-evidence, over the distinct ranges hashed here.
    budget = validator.MAX_TOTAL_EXACT_HASH_LINES
    spans: set[tuple[str, int, int]] = set()
    used = 0
    for label, rel, start, end in cited:
        if (rel, start, end) not in spans:
            spans.add((rel, start, end))
            used += end - start + 1
            if used > budget:
                raise ValueError(
                    f"{label} ({shown(rel)}): the evidence passes the {budget} "
                    "lines `vld8 map validate --check-evidence` hashes; cite "
                    "shorter ranges"
                )

    # Each file is read once, in the order the map first cites it. The error
    # reported is the earliest in map order: once one is found, a file first
    # cited after it can't hold an earlier one.
    by_file: dict[str, list[int]] = {}
    for index, (_, rel, _, _) in enumerate(cited):
        by_file.setdefault(rel, []).append(index)
    digests: dict[tuple[str, int, int], str] = {}
    first: tuple[int, str] | None = None
    for rel, indices in by_file.items():
        if first is not None and indices[0] > first[0]:
            break
        try:
            lines = _cited_lines(validator, root, rel)
        except ValueError as exc:
            first = (indices[0], f"{cited[indices[0]][0]} ({shown(rel)}): {exc}")
            continue
        for index in indices:
            if first is not None and index > first[0]:
                break
            label, _, start, end = cited[index]
            if end > len(lines):
                first = (
                    index,
                    f"{label} ({shown(rel)}): the range runs past the end of the "
                    f"file, which has {len(lines)} lines",
                )
                break
            if (rel, start, end) not in digests:
                digests[rel, start, end] = validator.hash_lines(lines[start - 1 : end])
    if first is not None:
        raise ValueError(first[1])
    return [
        f"{digests[rel, start, end]}  {label}  {shown(rel)}:{start}-{end}"
        for label, rel, start, end in cited
    ]
