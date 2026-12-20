"""Code-first check routing (``vld8 checks``) and diff sizing (``vld8 review size``).

Selects matching platform guidance blocks from installed toolkit YAML assets
without executing or trusting code/config inside ``--repo``, and sizes diffs or
pull requests using bounded ``git`` / ``gh`` invocations and optional service-map
partitioning.
"""

from __future__ import annotations

import contextlib
import errno
import fnmatch
import functools
import itertools
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO, Any

import yaml

from . import findings, paths

SCHEMA_VERSION = "1.0"
VALID_LENSES = frozenset({"code", "security", "both"})

MAX_REF_LENGTH = 1024
MAX_COMMAND_TIMEOUT_S = 60.0
MAX_COMMAND_STDOUT_BYTES = 10 * 1024 * 1024
MAX_COMMAND_STDERR_BYTES = 1024 * 1024
MAX_PR_API_BYTES = 50 * 1024 * 1024
MAX_PR_LISTED_FILES = 3500
MAX_CONTENT_FILE_BYTES = 1024 * 1024
# Content routing reads at most this many bytes, and this many files, in one
# run; the files past either are listed in contentCapPaths, unscanned.
MAX_CONTENT_READ_BYTES = 64 * 1024 * 1024
MAX_CONTENT_READ_FILES = 10_000
# Names given to one git command as pathspecs, at most this many characters
# in all, so its command line stays short.
MAX_PATHSPEC_CHARS = 64 * 1024
# A service map's size and nesting caps: those of `vld8 map validate`
# (MAX_MAP_BYTES, MAX_MAP_DEPTH), which the generators hold too, so every
# command reads the maps the validator reads. tests/test_servicemap.py holds
# the copies equal.
MAX_SERVICEMAP_BYTES = 50 * 1024 * 1024
MAX_SERVICEMAP_DEPTH = 256
# Components a service map's warnings name one by one; the rest are counted.
MAX_SERVICEMAP_NAMED = 10
MAX_GUIDANCE_BYTES = 10 * 1024 * 1024
MAX_GLOB_STARS = 8

LARGE_FILES_THRESHOLD = 150
MEDIUM_FILES_THRESHOLD = 50
LARGE_COMMITS_THRESHOLD = 20

CONTENT_EXTS = frozenset(
    {
        ".swift",
        ".m",
        ".mm",
        ".h",
        ".hh",
        ".kt",
        ".java",
        ".py",
        ".go",
        ".rs",
        ".rb",
        ".php",
        ".cs",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".vue",
        ".svelte",
        ".mjs",
        ".cjs",
        ".mts",
        ".cts",
        ".dart",
        ".scala",
        ".ex",
        ".exs",
        ".c",
        ".cc",
        ".cpp",
        ".cxx",
        ".hpp",
        ".hxx",
        ".sh",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".tf",
        ".plist",
        ".entitlements",
        ".xcconfig",
        ".xcprivacy",
        ".pbxproj",
        ".resolved",
        ".gradle",
        ".kts",
    }
)

_NON_PLATFORM_SECTIONS = frozenset({"cross_cutting", "verification"})
_MILESTONE_RE = re.compile(r"^\d+\.\d+\Z", re.ASCII)
_GIT_OID_RE = re.compile(r"^[0-9a-f]{40,64}\Z")


class ChecksError(ValueError):
    """Raised when check selection or diff sizing input or execution fails."""


class OutputTooLargeError(ChecksError):
    """A command wrote more than the output vld8 reads from it."""


class OversizedFileError(ChecksError):
    """Raised when a file is larger than the caller's byte cap."""


class CommandFailedError(ChecksError):
    """Raised when a command exits non-zero; ``stderr`` is what it printed there."""

    def __init__(self, message: str, *, stderr: bytes = b"") -> None:
        super().__init__(message)
        self.stderr = stderr


@dataclass(frozen=True)
class _FileStat:
    path: str
    additions: int
    deletions: int
    binary: bool = False


@dataclass(frozen=True)
class _UnsafeStats:
    """Changed files left out of a listing: their names aren't safe to print."""

    files: int = 0
    additions: int = 0
    deletions: int = 0
    binary: int = 0


# Characters that hide text or change how it reads. findings.py defines them,
# for findings._safe_label; these names stay for the callers that use checks.
HIDDEN_CATEGORIES = findings.HIDDEN_CATEGORIES
IGNORABLE_RANGES = findings.IGNORABLE_RANGES
is_hidden_char = findings.is_hidden_char


def safe_error_text(
    value: Any, *, max_len: int = 240, escape_backslash: bool = True
) -> str:
    """Render untrusted strings safely without terminal escape or control chars.

    ``escape_backslash=False`` is for already-escaped text, such as the str of a
    ChecksError; see findings._safe_label.
    """
    return findings._safe_label(
        value, max_len=max_len, escape_backslash=escape_backslash
    )


def validate_repo_relative_path(path_str: Any) -> str:
    """Validate a strict repo-relative POSIX path."""
    errors: list[str] = []
    if not findings._validate_repo_relative_path(path_str, "path", errors):
        raise ChecksError(errors[0])
    return str(path_str)


def _is_safe_repo_path(path_str: str) -> bool:
    """Whether validate_repo_relative_path accepts a path git listed.

    git allows names it refuses: names vld8 won't print, or that aren't plain
    repo-relative paths, such as one with a control character, a backslash, a
    drive prefix, bytes that aren't UTF-8, or more than
    findings.MAX_PATH_LENGTH characters. Listings skip and count such a path,
    so one name in a pull request can't stop its review.
    """
    return findings._validate_repo_relative_path(path_str, "path", [])


def validate_git_ref_or_range(value: Any) -> str:
    """Validate a git ref or range, rejecting flag injection and control chars."""
    if not isinstance(value, str):
        raise ChecksError(f"ref/range: expected string, got {type(value).__name__}")
    if not value:
        raise ChecksError("ref/range: must not be empty")
    if len(value) > MAX_REF_LENGTH:
        raise ChecksError(
            f"ref/range: length {len(value)} exceeds max {MAX_REF_LENGTH}"
        )
    if value.startswith("-"):
        raise ChecksError(
            f"ref/range: must not start with '-' (got {safe_error_text(value)})"
        )
    if findings._has_control_char(value):
        raise ChecksError("ref/range: control characters are not allowed")
    if findings._has_surrogate(value):
        raise ChecksError("ref/range: unpaired UTF-16 surrogates are not allowed")
    if any(ch.isspace() for ch in value):
        raise ChecksError("ref/range: whitespace is not allowed")
    return value


def _validate_diff_range(value: Any) -> str:
    """validate_git_ref_or_range, refusing ":" as well.

    ``<rev>:<path>`` names a tree inside a commit, whose paths are relative to
    that subdirectory rather than the top level, and ``:/<text>`` searches
    commit messages. vld8 needs neither.
    """
    validate_git_ref_or_range(value)
    if ":" in value:
        raise ChecksError(
            f"ref/range: ':' is not allowed (got {safe_error_text(value)})"
        )
    return value


def validate_pr_number(value: Any) -> int:
    """Validate a GitHub PR number (>= 1, non-bool int)."""
    if not findings._is_strict_int(value) or value < 1:
        raise ChecksError(
            f"pr: expected positive integer >= 1, got {safe_error_text(value)}"
        )
    return int(value)


def resolve_repo_root(
    repo: str | Path,
    *,
    toplevel: bool = False,
    env: Mapping[str, str] | None = None,
) -> tuple[Path, str]:
    """Validate ``--repo`` directory exists and return (resolved_path, safe_label).

    With ``toplevel`` the path is the top level of the git working tree that
    holds ``repo``, as the paths git prints are relative to it; a ``--repo``
    naming a subdirectory would otherwise read each file under that
    subdirectory instead. The label then names the top level too.
    """
    if isinstance(repo, Path):
        raw = str(repo)
    elif isinstance(repo, str):
        raw = repo
    else:
        raise ChecksError(f"repo: expected path, got {type(repo).__name__}")
    if not raw or findings._has_control_char(raw) or findings._has_surrogate(raw):
        raise ChecksError("repo: invalid directory path")
    candidate = Path(raw)
    try:
        if not candidate.exists():
            raise ChecksError(f"repo directory does not exist: {safe_error_text(raw)}")
        if not candidate.is_dir():
            raise ChecksError(f"repo path is not a directory: {safe_error_text(raw)}")
        resolved = resolve_repo_path(candidate)
    except OSError as exc:
        raise ChecksError(
            f"cannot access repo directory {safe_error_text(raw)}: "
            f"{safe_error_text(exc)}"
        ) from exc
    if toplevel:
        resolved = _git_toplevel(resolved, env)
    label = (
        "."
        if raw == "."
        else safe_error_text(
            resolved.name or ".", max_len=findings.MAX_IDENTIFIER_LENGTH
        )
    )
    return resolved, label


def resolve_repo_path(path: Path) -> Path:
    """``path`` with its links resolved, but for a ``.git`` that links out.

    A ``.git`` on ``path`` that links to a git directory outside its checkout
    stays on it, under that checkout with its links resolved, so that
    :func:`checkout_root` still finds the checkout, and programs are found
    outside it, as they are for any other path in it.
    """
    resolved = path.resolve()
    try:
        written = _as_written(path)
        holder = _dot_git_holder(written)
        if holder is None:
            return resolved
        checkout = resolve_links(holder)
    except OSError:
        return resolved
    if checkout_root(resolved) == checkout:
        return resolved
    return checkout.joinpath(*written.parts[len(holder.parts) :])


def _git_toplevel(repo: Path, env: Mapping[str, str] | None) -> Path:
    """The top level of the git working tree that holds ``repo``, else ``repo``.

    A directory in no working tree, such as a bare repository or a .git
    directory, is used as given: a range diff reads only objects, and gh can
    find its repository from GH_REPO. A git that can't run fails the next
    command just the same. The top level must be the checkout that holds
    ``repo`` (see :func:`own_worktree_top`).
    """
    argv, git_env = git_command(repo, "rev-parse", "--show-toplevel", env=env)
    try:
        out = _run_command(argv, cwd=repo, env=git_env)
    except ChecksError:
        return repo
    raw = os.fsdecode(out.removesuffix(b"\n"))
    if not raw or findings._has_control_char(raw) or findings._has_surrogate(raw):
        raise ChecksError("git printed an unusable working tree top level")
    try:
        top = Path(raw).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ChecksError(
            f"cannot resolve the working tree top level: {safe_error_text(exc)}"
        ) from exc
    return own_worktree_top(repo, top)


def _in_git_dir(repo: Path) -> bool:
    """Whether ``repo`` lies in the .git directory of the checkout holding it."""
    checkout = checkout_root(repo)
    if checkout is None:
        return False
    try:
        return repo_relative(resolve_links(repo), checkout / ".git") is not None
    except OSError:
        return False


def own_worktree_top(repo: Path, top: Path) -> Path:
    """``top``, the top level git printed for ``repo``, if it holds ``repo``.

    git prints the directory the repository's own ``core.worktree`` names,
    which can be any directory: every later command would then run there,
    find programs by that directory, and read its files, or another
    repository's. So the top level must be the checkout that holds ``repo``
    (see :func:`checkout_root`), which is also where git's working-tree reads
    go; raises ChecksError when it isn't, and for any ``repo`` in a .git
    directory (see :func:`refuse_git_dir_worktree`).
    """
    refuse_git_dir_worktree(repo)
    checkout = checkout_root(repo)
    try:
        same = checkout is not None and os.path.samefile(checkout, top)
    except OSError:
        same = False
    if not same:
        raise ChecksError(_MOVED_WORKTREE)
    return top


_MOVED_WORKTREE = (
    "git's working tree isn't the checkout that holds --repo; vld8 reviews only "
    "that checkout"
)


def refuse_git_dir_worktree(repo: Path) -> None:
    """Raise ChecksError when ``repo``, which git gives a working tree, is in .git.

    A ``--repo`` that is a checkout's .git directory or inside it, such as a
    submodule's git directory or a linked worktree's, is used only as a git
    directory, with no working tree, and programs are found outside that
    whole checkout. The working tree git gives one comes from its own config
    (``core.worktree``, or a linked worktree's ``config.worktree``), which can
    name any directory, even one in the checkout laid out to look like a
    checkout of its own, or is ``repo`` itself, for a linked worktree made
    inside .git. Call this once git has printed a top level for it.
    """
    if _in_git_dir(repo):
        raise ChecksError(
            "--repo is in a .git directory that git gives a working tree; vld8 "
            "reviews only a working tree outside .git"
        )


def _as_bytes(data: bytes | str | None) -> bytes:
    if data is None:
        return b""
    if isinstance(data, bytes):
        return data
    return data.encode("utf-8", "surrogateescape")


_PIPE_READ_CHUNK = 64 * 1024


def _read_pipe_capped(
    pipe: IO[bytes], cap: int, out: bytearray, *, stop_at_cap: bool
) -> None:
    """Read ``pipe`` to EOF into ``out``, keeping at most ``cap + 1`` bytes.

    With ``stop_at_cap`` the read ends once ``out`` passes ``cap``. Without it
    the rest is read and dropped, so a command that writes more isn't left
    blocked on a full pipe. The pipe is closed either way.
    """
    with pipe:
        while chunk := pipe.read1(_PIPE_READ_CHUNK):
            if len(out) <= cap:
                out += chunk[: cap + 1 - len(out)]
            if stop_at_cap and len(out) > cap:
                return


def _read_pipe_into(
    pipe: IO[bytes], sink: Callable[[bytes], None], failed: list[Exception]
) -> None:
    """Hand ``pipe``'s output to ``sink`` a chunk at a time, to EOF.

    What ``sink`` raises ends the read and is kept in ``failed`` for the
    thread that waits for this one. The pipe is closed either way.
    """
    with pipe:
        try:
            while chunk := pipe.read1(_PIPE_READ_CHUNK):
                sink(chunk)
        except Exception as exc:  # noqa: BLE001 - raised again by the waiter
            failed.append(exc)


def _write_stdin(pipe: IO[bytes], data: bytes) -> None:
    try:
        pipe.write(data)
    except OSError:
        pass  # The command exited without reading all of it.
    finally:
        with contextlib.suppress(OSError):
            pipe.close()


def _run_bounded(
    argv: list[str],
    *,
    cwd: Path,
    env: Mapping[str, str] | None,
    stdin: bytes | None,
    timeout: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    stdout_sink: Callable[[bytes], None] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run ``argv``, holding at most ``max + 1`` bytes of each output stream.

    Output is read as it arrives. Once stdout passes its cap the command is
    killed and the call returns, so a command that prints without end costs
    neither memory nor the whole timeout; stderr past its cap is read and
    dropped. With ``stdout_sink``, stdout is handed to it as it arrives, in
    chunks, and none is held here: the sink bounds what it keeps, and
    ``timeout`` how long the command runs. Raises what Popen raises, what the
    sink raises, RuntimeError when a reader thread can't start, and
    TimeoutExpired when the command or its output outlasts ``timeout``.
    Whatever is raised, the command is killed and reaped first. A pipe a
    lingering child still holds open is left to its thread, which closes it
    when that child is done. A SIGTERM whose raise was lost ends the run
    before the command starts (see :func:`_raise_if_terminated`).
    """
    _raise_if_terminated()
    deadline = time.monotonic() + timeout
    out, err = bytearray(), bytearray()
    # (pipe, thread) pairs; a thread that never started holds its pipe open.
    jobs: list[tuple[IO[bytes], threading.Thread]] = []

    def left() -> float:
        return max(deadline - time.monotonic(), 0.0)

    sink_failed: list[Exception] = []
    proc: subprocess.Popen[bytes] | None = None

    try:
        # A SIGTERM or Ctrl-C waits until Popen has returned, so a command it
        # started is always here to be killed.
        with _sigterm_held():
            proc = subprocess.Popen(
                argv,
                cwd=str(cwd),
                env=env,
                stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        assert proc.stdout is not None and proc.stderr is not None
        jobs.append(
            (
                proc.stdout,
                threading.Thread(
                    target=_read_pipe_capped,
                    args=(proc.stdout, max_stdout_bytes, out),
                    kwargs={"stop_at_cap": True},
                    daemon=True,
                )
                if stdout_sink is None
                else threading.Thread(
                    target=_read_pipe_into,
                    args=(proc.stdout, stdout_sink, sink_failed),
                    daemon=True,
                ),
            )
        )
        jobs.append(
            (
                proc.stderr,
                threading.Thread(
                    target=_read_pipe_capped,
                    args=(proc.stderr, max_stderr_bytes, err),
                    kwargs={"stop_at_cap": False},
                    daemon=True,
                ),
            )
        )
        if stdin is not None:
            assert proc.stdin is not None
            jobs.append(
                (
                    proc.stdin,
                    threading.Thread(
                        target=_write_stdin, args=(proc.stdin, stdin), daemon=True
                    ),
                )
            )
        # With SIGTERM blocked, which they keep: the system then hands it to
        # the main thread, where Python runs its handler (see
        # _cleanup_on_sigterm).
        with _sigterm_blocked():
            for _, thread in jobs:
                thread.start()
        reader = jobs[0][1]
        reader.join(left())
        if sink_failed:
            raise sink_failed[0]
        if len(out) > max_stdout_bytes:
            # Over the cap: the result is an error whatever else is written,
            # so nothing waits for the other streams.
            proc.kill()
            returncode = proc.wait()
        else:
            for _, thread in jobs[1:]:
                thread.join(left())
            if any(thread.is_alive() for _, thread in jobs):
                raise subprocess.TimeoutExpired(argv, timeout)
            returncode = proc.wait(left())
    except BaseException:
        if proc is not None:
            started = proc
            try:
                _run_held(lambda: (started.kill(), started.wait()))
            except _Terminated, KeyboardInterrupt:
                # Taken at _run_held's own start, before its hold, if the
                # command is still running; killing it again does nothing.
                started.kill()
                started.wait()
                raise
        raise
    finally:
        for pipe, thread in jobs:
            if not thread.is_alive():
                with contextlib.suppress(OSError):
                    pipe.close()
    return subprocess.CompletedProcess(argv, returncode, bytes(out), bytes(err))


def _run_command(
    argv: list[str],
    *,
    cwd: Path,
    timeout: float = MAX_COMMAND_TIMEOUT_S,
    max_stdout_bytes: int = MAX_COMMAND_STDOUT_BYTES,
    max_stderr_bytes: int = MAX_COMMAND_STDERR_BYTES,
    env: dict[str, str] | None = None,
    stdin: bytes | None = None,
    stdout_sink: Callable[[bytes], None] | None = None,
) -> bytes:
    """Run a subprocess with list argv only, bounded output, and safe errors.

    ``stdin`` is written to the command's standard input; without it the
    command reads an empty one, so a config file naming /dev/stdin can't stall
    it. With ``stdout_sink``, the output is handed to it as it arrives instead
    of returned (see :func:`_run_bounded`), and ``max_stdout_bytes`` doesn't
    apply. git asks for credentials on the terminal, not on stdin; git_command()
    turns git's terminal prompts and askpass programs off, while ssh's own
    prompts still apply.

    A program named without a directory, such as ``gh``, is looked up by
    :func:`find_program` for the checkout that holds ``cwd``, and runs with
    that search path as its PATH, and with the settings of _GIT_CONFIG_ARGS
    for the git it runs in turn.
    """
    if (
        not isinstance(argv, list)
        or not argv
        or not all(isinstance(part, str) for part in argv)
    ):
        raise ChecksError("command arguments must be a non-empty list of strings")
    if any("\x00" in part for part in argv):
        raise ChecksError("command arguments must not contain NUL bytes")
    # By name: git_command() gives git's full path, which errors needn't repeat.
    cmd_name = safe_error_text(os.path.basename(argv[0]) or argv[0])
    if not os.path.dirname(argv[0]):
        program, search = find_program(argv[0], cwd, env)
        argv = [program, *argv[1:]]
        env = {**(os.environ if env is None else env), "PATH": search}
        # gh runs git to find its repository: no fsmonitor or hook the
        # repository's config names runs there either.
        pins = " ".join(
            f"{_sq(key)}={_sq(value)}"
            for key, _, value in (a.partition("=") for a in _GIT_CONFIG_ARGS[1::2])
        )
        caller = env.get("GIT_CONFIG_PARAMETERS")
        env["GIT_CONFIG_PARAMETERS"] = f"{caller} {pins}" if caller else pins
    try:
        proc = _run_bounded(
            argv,
            cwd=cwd,
            env=env,
            stdin=stdin,
            timeout=timeout,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
            stdout_sink=stdout_sink,
        )
    except FileNotFoundError as exc:
        raise ChecksError(f"required command not found: {cmd_name}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ChecksError(f"{cmd_name} timed out after {timeout:.0f}s") from exc
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        # RuntimeError: a reader thread couldn't start.
        raise ChecksError(f"{cmd_name} failed: {safe_error_text(exc)}") from exc

    stdout = _as_bytes(proc.stdout)
    stderr = _as_bytes(proc.stderr)
    # Checked first: a command killed for its output exits with a signal.
    if len(stdout) > max_stdout_bytes:
        raise OutputTooLargeError(
            f"{cmd_name} output exceeds max {max_stdout_bytes} bytes"
        )
    if proc.returncode != 0:
        err_slice = stderr[:max_stderr_bytes].decode("utf-8", "replace").strip()
        detail = safe_error_text(err_slice, max_len=240) if err_slice else ""
        msg = f"{cmd_name} exited with status {proc.returncode}"
        if detail:
            msg = f"{msg}: {detail}"
        raise CommandFailedError(msg, stderr=stderr[:max_stderr_bytes])
    return stdout


def _inside(entry: str, root: Path) -> bool:
    """True if the directory ``entry`` lies inside ``root``, or can't be resolved."""
    try:
        resolved = resolve_links(Path(entry))
    except OSError:
        return True
    return repo_relative(resolved, root) is not None


def _search_path(
    target: Path | None = None, *, env: Mapping[str, str] | None = None
) -> str:
    """PATH without its empty or relative entries, nor any inside ``target``.

    A relative entry names a directory relative to wherever a lookup runs,
    and git, gh and the crawl run in the target. An absolute one inside the
    target, as a project's virtualenv or direnv can add, is the target's too.
    Through either, a ``git``, ``claude``, ``go`` or other tool the repo ships
    would run in place of the real one. ``env`` is the environment whose PATH
    is read (default: vld8's own).
    """
    entries = [d for d in os.get_exec_path(env) if os.path.isabs(d)]
    if target is not None:
        root = target.resolve()
        entries = [d for d in entries if not _inside(d, root)]
    return os.pathsep.join(entries)


def checkout_root(path: Path) -> Path | None:
    """The nearest of ``path`` and its parents that holds a ``.git``, or None.

    That is the working tree git finds from ``path`` when nothing in the
    environment points it elsewhere. The repository's own config can't move
    it, as ``core.worktree`` moves what ``rev-parse --show-toplevel`` prints.
    A path inside a ``.git`` directory is in the checkout that holds the
    first ``.git`` on it, counted from the filesystem root: nothing inside a
    ``.git`` directory, such as another ``.git`` laid out there, counts. That
    ``.git`` is looked for on ``path`` as written first (see
    :func:`_as_written`), and then with its links resolved, so a ``.git``
    that links to a git directory elsewhere still counts as its checkout's.
    """
    try:
        start = resolve_links(path)
        holder = _dot_git_holder(_as_written(path)) or _dot_git_holder(start)
        if holder is not None:
            return resolve_links(holder)
    except OSError:
        return None
    for candidate in (start, *start.parents):
        if os.path.lexists(candidate / ".git"):
            return candidate
    return None


def _as_written(path: Path) -> Path:
    """``path`` made absolute, with its links resolved only up to its last ``..``.

    The system follows a link before the ``..`` after it, so what precedes a
    ``..`` is resolved, and what follows the last one is kept as written.
    """
    absolute = path.absolute()
    parts = absolute.parts
    if ".." not in parts:
        return absolute
    last = len(parts) - parts[::-1].index("..")
    return resolve_links(Path(*parts[:last])).joinpath(*parts[last:])


def _dot_git_holder(path: Path) -> Path | None:
    """The directory that holds the first ``.git`` on ``path``, or None."""
    parts = path.parts
    for i in range(1, len(parts)):
        holder = Path(*parts[:i])
        if _is_dot_git(holder, parts[i]):
            return holder
    return None


def _is_dot_git(holder: Path, name: str) -> bool:
    """Whether ``name`` in ``holder`` is its ``.git``, in any case it folds."""
    if name == ".git":
        return True
    if name.casefold() != ".git":
        return False
    try:
        named, dot_git = os.lstat(holder / name), os.lstat(holder / ".git")
    except OSError:
        return False
    return (named.st_dev, named.st_ino) == (dot_git.st_dev, dot_git.st_ino)


def program_search_path(where: Path, env: Mapping[str, str] | None = None) -> str:
    """The search path :func:`find_program` looks in for a program run in ``where``.

    :func:`_search_path` for the checkout that holds ``where`` (see
    :func:`checkout_root`), or for ``where`` itself when none does, and the
    same for where ``where``'s links lead, when that's elsewhere. ``env`` is
    the environment whose PATH is read (default: vld8's own).
    """
    root = checkout_root(where) or where
    search = _search_path(root, env=env)
    try:
        target = resolve_links(where)
        led_to = checkout_root(target) or target
    except OSError:
        led_to = None
    if led_to is not None and led_to != root:
        search = os.pathsep.join(
            d for d in search.split(os.pathsep) if not _inside(d, led_to)
        )
    return search


def find_program(
    name: str, where: Path, env: Mapping[str, str] | None = None
) -> tuple[str, str]:
    """``name``'s absolute path, and the search path it was found in.

    vld8 runs git and gh in a repository it doesn't trust, so they are looked
    up in :func:`program_search_path` for ``where``. Callers
    give the program that search path as its PATH too, for the programs it
    runs in turn, such as ssh. ``env`` is the environment whose PATH is read
    (default: vld8's own). Raises ChecksError when the program isn't there.
    Found once per directory and PATH while git_config_cache() is active.
    """
    key = ("program", name, str(where), os.pathsep.join(os.get_exec_path(env)))
    if _run_cache is not None and key in _run_cache:
        return _run_cache[key]
    search = program_search_path(where, env)
    found = shutil.which(name, path=search)
    if found is None:
        raise ChecksError(
            f"required command not found: {safe_error_text(name)} (vld8 looks for "
            "it only in PATH's absolute directories outside the repository)"
        )
    if _run_cache is not None:
        _run_cache[key] = (found, search)
    return found, search


# A reviewed repository's .git directory can come from anyone: a downloaded
# archive or a vendored nested repository ships its own config and hooks, and
# git runs the commands they name. Every git command vld8 runs against a
# reviewed repository or worktree is built by git_command(); a test fails if
# other code in vld8/ starts an argv with "git". It runs the git find_program()
# finds, never one from the repository.
#
# This needs git 2.31 or later (GIT_CONFIG_COUNT). Objects a partial clone
# fetches on demand are only safe with the May 2024 security releases (see
# _GIT_LAZY_FETCH_FIXES); with an older git, git_command() reads from https and
# ssh remotes only, refuses a partial clone whose config names an uploadpack,
# and allows no transport at all where it must not fetch, since such a git
# ignores GIT_NO_LAZY_FETCH.

# What `git rev-parse --local-env-vars` lists: variables from the calling
# process that point git at a repository, index, object store or config other
# than the one under -C. Older git, 2.31 among them, also lists
# GIT_INTERNAL_SUPER_PREFIX, which makes most commands fail when set.
_GIT_LOCAL_ENV_VARS = frozenset(
    {
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_CONFIG",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_DIR",
        "GIT_GRAFT_FILE",
        "GIT_IMPLICIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_INTERNAL_SUPER_PREFIX",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_OBJECT_DIRECTORY",
        "GIT_PREFIX",
        "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE",
        "GIT_WORK_TREE",
    }
)
# Of those, the ones that carry the caller's own config (a container's
# safe.directory, say), not the repository's. They are kept, and vld8's own
# entries go after them, so vld8's win.
_GIT_CALLER_CONFIG_VARS = frozenset({"GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS"})
# Variables that change how git reads a pathspec: GIT_LITERAL_PATHSPECS would
# turn the :(literal) pathspecs vld8 passes into names that match nothing.
_GIT_PATHSPEC_ENV_VARS = frozenset(
    {
        "GIT_GLOB_PATHSPECS",
        "GIT_ICASE_PATHSPECS",
        "GIT_LITERAL_PATHSPECS",
        "GIT_NOGLOB_PATHSPECS",
    }
)

# Passed with -c to every command. Command-line config outranks every config
# file, and git hands it to every git process it starts, in submodules too. A
# hooksPath that isn't a directory leaves git no hook files to run. A fetch,
# including the one a partial clone starts for a missing object, would end by
# running `git maintenance run --auto`, whose gc runs gc.recentObjectsHook.
_GIT_CONFIG_ARGS = (
    "-c",
    "core.fsmonitor=false",
    "-c",
    f"core.hooksPath={os.devnull}",
    "-c",
    "maintenance.auto=false",
)

# Flags inserted right after these subcommands.
_GIT_SUBCOMMAND_FLAGS: dict[tuple[str, ...], tuple[str, ...]] = {
    # No external diff or textconv command from config. A working-tree diff
    # would also run `git status` inside each submodule under that submodule's
    # own config; a submodule whose commit changed is still listed.
    ("diff",): ("--no-ext-diff", "--no-textconv", "--ignore-submodules=dirty"),
    ("diff-files",): ("--ignore-submodules=dirty",),
    # remote.<name>.uploadpack is a command for local and ssh remotes, and git
    # keeps the first one it reads, so config can't override the repo's; this
    # flag can. A fetch would also fetch in submodules, under their own config.
    ("fetch",): ("--no-recurse-submodules", "--upload-pack=git-upload-pack"),
    # submodule.<name>.update in .git/config may be "!command".
    ("submodule", "update"): ("--checkout",),
}

# Transports git may use; GIT_ALLOW_PROTOCOL outranks every protocol.*.allow
# setting. vld8 fetches from origin, upstream or the gh-resolved https or ssh
# URL, and any command that reads an object a partial clone lacks fetches it
# from the promisor remote, which may be a local mirror. upload-pack refuses a
# lazy fetch of its own in the repository it serves, so a local path is as safe
# to read from as any remote, but only on a git with those fixes. git:// is left
# out because core.gitProxy names a command. Submodule clones keep git's own
# refusal of local paths.
_GIT_PROTOCOLS = "file:https:ssh"
_GIT_REMOTE_PROTOCOLS = "https:ssh"

# The first release on each line whose upload-pack refuses to lazily fetch in
# the repository it serves and whose git honours GIT_NO_LAZY_FETCH.
_GIT_LAZY_FETCH_FIXES = {39: 4, 40: 2, 41: 1, 42: 2, 43: 4, 44: 1, 45: 1}

# Config scopes read from the repository's own files. Every other scope is the
# user's: system, global, the caller's own -c entries, and the built-in
# defaults some git builds report as "unknown" (where a macOS git keeps its
# keychain credential helper).
_GIT_REPO_SCOPES = frozenset({"local", "worktree"})
_GIT_FILTER_COMMANDS = ("clean", "smudge", "process")

# A fetch, including the one a partial clone starts for a missing object, asks
# the user's credential helper for the remote's credentials, so where the
# connection goes and how it is checked must be the user's choice, not the
# repository's. Settings with one value that can be written out: a value from
# the repository's config is replaced by the user's, or by git's default.
_GIT_TRANSPORT_DEFAULTS = {
    "http.sslverify": "true",
    "http.cookiefile": "",
    "http.savecookies": "false",
    "http.followredirects": "initial",
    "http.delegation": "none",
}
# git applies every credential.<url>.<var> that matches a URL, in order, so one
# command-line value, after all of them, overrides them all.
_GIT_CREDENTIAL_DEFAULTS = {"protectprotocol": "true", "sanitizeprompt": "true"}
# http.<var> and http.<url>.<var> settings the repository's config may keep,
# none of which changes where a request goes or how the connection is checked:
# extra request headers (actions/checkout keeps its token in
# http.<url>.extraheader, in the repository's own config); the User-Agent and
# HTTP version; when credentials go to the remote (emptyAuth, proactiveAuth),
# which is only ever the host the request goes to; and retries, timeouts,
# connection reuse, parallel requests (maxRequests) and buffer sizes. From the
# repository, any other http setting, a url.<base>.insteadOf, a remote's proxy
# or a bundle URI stops a fetch: there's no value that means "unset", or (for
# http.<url>.<var>) the URL's own value outranks any vld8 could set.
# pushInsteadOf rewrites only pushes, which vld8 never makes.
_GIT_HTTP_KEPT = frozenset(
    {
        "extraheader",
        "emptyauth",
        "keepalivecount",
        "keepaliveidle",
        "keepaliveinterval",
        "lowspeedlimit",
        "lowspeedtime",
        "maxrequests",
        "maxretries",
        "maxretrytime",
        "minsessions",
        "postbuffer",
        "proactiveauth",
        "useragent",
        "version",
    }
)
# credential.<var> and credential.<url>.<var> settings the repository's config
# may keep: they choose which of the user's credentials for the remote's host
# the helper gives, for that host. Any other, from the repository, stops a
# fetch as above: credential helpers such as Git Credential Manager read their
# own settings there, such as a file to trace to. (Helpers themselves, and the
# settings _GIT_CREDENTIAL_DEFAULTS names, are overridden instead.)
_GIT_CREDENTIAL_KEPT = frozenset({"username", "usehttppath"})
# Commands that fetch by design, which such a setting stops outright.
_GIT_FETCH_COMMANDS = (("fetch",), ("submodule", "update"))


def _steers_transport(section: str, sub: str, var: str) -> bool:
    """Whether a setting, from the repository, would steer a fetch it can't undo.

    See _GIT_HTTP_KEPT and _GIT_CREDENTIAL_KEPT. The single-valued settings
    _GIT_TRANSPORT_DEFAULTS names are overridden instead, and never get here.
    """
    if section == "http":
        return var not in _GIT_HTTP_KEPT
    if section == "credential":
        return var not in _GIT_CREDENTIAL_KEPT
    return (
        (section == "url" and bool(sub) and var == "insteadof")
        or (section == "remote" and var in ("proxy", "proxyauthmethod"))
        or (section == "fetch" and var == "bundleuri")
    )


def _setting_name(section: str, sub: str, var: str) -> str:
    """A setting's name for a message, without its subsection.

    A subsection is often a URL, which may hold a password.
    """
    return f"{section}.<...>.{var}" if sub else f"{section}.{var}"


@dataclass(frozen=True)
class _GitConfigScan:
    """What git_command() needs from a repository's effective config."""

    overrides: tuple[tuple[str, str], ...]
    names_uploadpack: bool
    partial_clone: bool
    conditional_include: bool
    # Settings from the repository's config that would steer a fetch.
    steers_transport: tuple[str, ...] = ()


# One config scan per repository path while git_config_cache() is active.
_git_scan_cache: dict[str, _GitConfigScan] | None = None
# Programs found and bare-repository checks, likewise (find_program, _pins_bare).
_run_cache: dict[tuple[str, ...], Any] | None = None


@contextmanager
def git_config_cache() -> Iterator[None]:
    """Read each repository's config once while the block runs.

    For one CLI command, during which neither the repositories' config nor the
    environment changes.
    """
    global _git_scan_cache, _run_cache
    _git_scan_cache = {}
    _run_cache = {}
    try:
        yield
    finally:
        _git_scan_cache = None
        _run_cache = None


def _parse_git_version(text: str) -> tuple[int, int, int] | None:
    """(major, minor, patch) from `git version` output, or None."""
    match = re.search(r"\bgit version (\d+)\.(\d+)\.(\d+)", text)
    if match is None:
        return None
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def _git_has_lazy_fetch_fixes(version: tuple[int, int, int] | None) -> bool:
    if version is None:
        return False
    major, minor, patch = version
    if major != 2:
        return major > 2
    fixed_patch = _GIT_LAZY_FETCH_FIXES.get(minor)
    return minor > max(_GIT_LAZY_FETCH_FIXES) or (
        fixed_patch is not None and patch >= fixed_patch
    )


@functools.cache
def _git_lazy_fetch_is_safe(git: str) -> bool:
    """Whether the git at ``git`` has the May 2024 lazy-fetch fixes; asked once."""
    try:
        out = subprocess.run(
            [git, "version"],
            env=_scrubbed_git_env(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=MAX_COMMAND_TIMEOUT_S,
            check=False,
        ).stdout
    except OSError, subprocess.SubprocessError:
        return False
    return _git_has_lazy_fetch_fixes(_parse_git_version(_as_bytes(out).decode()))


def _scrubbed_git_env(base: Mapping[str, str] | None = None) -> dict[str, str]:
    """``base`` (default: vld8's environment) minus variables that aim git elsewhere."""
    dropped = (_GIT_LOCAL_ENV_VARS - _GIT_CALLER_CONFIG_VARS) | _GIT_PATHSPEC_ENV_VARS
    return {
        k: v
        for k, v in (os.environ if base is None else base).items()
        if k not in dropped
    }


def _sq(text: str) -> str:
    """Quote for GIT_CONFIG_PARAMETERS, which takes each key and value whole.

    `-c filter.a=b.clean=` would split at the first "=" and set filter.a.
    """
    return "'" + text.replace("'", "'\\''") + "'"


def _git_argv(
    git: str, repo: Path, *args: str, env: Mapping[str, str] | None = None
) -> list[str]:
    """``git`` with vld8's -c settings and subcommand flags, run in ``repo``.

    A working tree can hold a directory laid out as a bare repository, as
    tracked files, and git run in it would use it as the repository, its
    config included. In a working tree, git uses a bare repository only when
    named explicitly, which vld8 never does (see :func:`_pins_bare`).
    """
    for prefix, flags in _GIT_SUBCOMMAND_FLAGS.items():
        if args[: len(prefix)] == prefix:
            args = (*prefix, *flags, *args[len(prefix) :])
            break
    bare = ("-c", "safe.bareRepository=explicit") if _pins_bare(repo, env) else ()
    return [git, *_GIT_CONFIG_ARGS, *bare, "-C", str(repo), *args]


def names_as_given(argv: list[str]) -> list[str]:
    """``argv``, a git command, made to take the names on it as given.

    git on macOS composes the names on its command line to NFC, so a name in
    another Unicode form would name another file, or none.
    """
    return [argv[0], "-c", "core.precomposeunicode=false", *argv[1:]]


def _pins_bare(repo: Path, env: Mapping[str, str] | None = None) -> bool:
    """Whether git run in ``repo`` gets safe.bareRepository=explicit.

    Not in a repository in no working tree, nor in a bare repository a
    checkout holds but doesn't track, which are repositories the user named,
    and where the user's own setting stays in force; nor in a checkout's .git
    directory, which only git 2.44 and later exempt from the setting. Worked
    out once per directory while git_config_cache() is active.
    """
    key = ("pins-bare", str(repo))
    if _run_cache is not None and key in _run_cache:
        return _run_cache[key]
    pins = _pins_bare_uncached(repo, env)
    if _run_cache is not None:
        _run_cache[key] = pins
    return pins


def _pins_bare_uncached(repo: Path, env: Mapping[str, str] | None) -> bool:
    checkout = checkout_root(repo)
    if checkout is None:
        return False
    if _in_git_dir(repo):
        return False
    try:
        resolved = resolve_links(repo)
    except OSError:
        return True
    if resolved == checkout or not _is_git_dir(resolved):
        return True
    # Tracked files can only lay a bare repository out; one that git doesn't
    # track came from the user's own tools. git in the checkout itself finds
    # its .git first, so this never asks about a bare repository again. A
    # filesystem that folds case, or composes accents, finds the directory
    # under a spelling git's own matching may not fold: git is asked about
    # its name as the directories list it, in either composition and any
    # case, and matching too much only adds the pin.
    rel = _listed_name(resolved, checkout)
    if rel is None:
        return True
    spellings = {unicodedata.normalize(form, rel) for form in ("NFC", "NFD")}
    try:
        argv, git_env = git_command(
            checkout,
            "ls-files",
            "-z",
            "--",
            *(f":(literal,icase){name}" for name in sorted(spellings)),
            env=env,
        )
        tracked = _run_command(
            names_as_given(argv), cwd=checkout, env=git_env, max_stdout_bytes=1
        )
    except ChecksError:
        return True  # More than one byte, or an error: treated as tracked.
    return bool(tracked)


def _listed_name(path: Path, root: Path) -> str | None:
    """``path`` relative to ``root``, each part named as its directory lists it.

    Each part is found by file identity, so any spelling the filesystem takes
    for it gives the same name. None when a part can't be found.
    """
    names = []
    parent = root
    try:
        for part in path.relative_to(root).parts:
            want = os.lstat(parent / part)
            with os.scandir(parent) as entries:
                name = next(
                    (
                        entry.name
                        for entry in entries
                        if entry.inode() == want.st_ino
                        and entry.stat(follow_symlinks=False).st_dev == want.st_dev
                    ),
                    None,
                )
            if name is None:
                return None
            names.append(name)
            parent = parent / name
    except OSError, ValueError:
        return None
    return "/".join(names)


def _is_git_dir(path: Path) -> bool:
    """Whether ``path`` is laid out as a git directory, as git checks it."""
    return (
        os.path.isfile(path / "HEAD")
        and os.path.isdir(path / "objects")
        and os.path.isdir(path / "refs")
    )


def _is_lfs_command_key(section: str, sub: str, var: str) -> bool:
    """git-lfs settings that name a program: extensions and custom transfers."""
    return section == "lfs" and (
        sub.startswith(("extension.", "customtransfer."))
        or var == "standalonetransferagent"
    )


def _scan_git_config(
    repo: Path, env: dict[str, str], git: str | None = None
) -> _GitConfigScan:
    """Read the effective config once and work out what cancels the repo's commands.

    Values from the user's config stay in force. A value from the repository's
    config (local or worktree scope, includes too) is replaced by the user's
    value for that key, or by one that runs nothing. Hooks defined in config
    are all turned off, as hook files are. git-lfs, if the user installed it,
    is turned off for a repository whose config names an lfs extension or
    custom transfer program, since git-lfs would run those. Transport settings
    are replaced the same way, or listed when they can't be (see
    _GIT_HTTP_KEPT). ``git`` is the git to run (default: find_program's).
    """
    if _git_scan_cache is not None and str(repo) in _git_scan_cache:
        return _git_scan_cache[str(repo)]
    if git is None:
        git = find_program("git", repo, env)[0]
    # Single-valued keys that name a command, and the value that acts like
    # leaving them unset: askPass falls back to SSH_ASKPASS, sshCommand to
    # GIT_SSH, and without alternate refs a fetch just negotiates less.
    # gpg.program is read by git's netrc credential helper, which runs it to
    # decrypt a .gpg netrc file, and by nothing else vld8 runs.
    unset = {
        "core.askpass": env.get("SSH_ASKPASS", ""),
        "core.sshcommand": shlex.quote(env["GIT_SSH"]) if env.get("GIT_SSH") else "ssh",
        "core.alternaterefscommand": "true",
        "gpg.program": "gpg",
        **_GIT_TRANSPORT_DEFAULTS,
        **{f"credential.{var}": v for var, v in _GIT_CREDENTIAL_DEFAULTS.items()},
    }
    raw = _run_command(
        _git_argv(git, repo, "config", "--null", "--show-scope", "--list", env=env),
        cwd=repo,
        env=env,
    )
    hooks: dict[str, None] = {}
    filters: dict[str, dict[str, list[tuple[bool, str]]]] = {}
    helpers: list[tuple[bool, str, str]] = []
    singles: dict[str, list[tuple[bool, str]]] = {}
    steers: dict[str, None] = {}
    names_uploadpack = partial_clone = conditional_include = lfs_commands = False
    # Each entry is "<scope>\0<key>\n<value>\0", or "<scope>\0<key>\0" without
    # a value; the output's final "\0" leaves one token over. Decoded as
    # subprocess encodes the environment, so an override names the same bytes.
    tokens = os.fsdecode(raw).split("\0")
    for scope, entry in zip(tokens[0::2], tokens[1::2], strict=False):
        key, _, value = entry.partition("\n")
        repo_set = scope in _GIT_REPO_SCOPES
        section, _, rest = key.partition(".")
        sub, _, var = rest.rpartition(".")
        if section == "hook" and sub:
            hooks[sub] = None
        elif section == "filter" and sub and var in (*_GIT_FILTER_COMMANDS, "required"):
            filters.setdefault(sub, {}).setdefault(var, []).append((repo_set, value))
        elif section == "credential" and var == "helper":
            helpers.append((repo_set, key, value))
        elif section == "credential" and var in _GIT_CREDENTIAL_DEFAULTS:
            # The user's value for one URL is left to git; the repository's,
            # for any URL, is overridden by the user's general value.
            if repo_set or not sub:
                singles.setdefault(f"credential.{var}", []).append((repo_set, value))
        elif key in unset:
            singles.setdefault(key, []).append((repo_set, value))
        elif section == "remote" and var == "uploadpack":
            names_uploadpack = names_uploadpack or repo_set
        elif key == "extensions.partialclone" or (
            section == "remote" and var == "partialclonefilter"
        ):
            # A promisor remote whatever the value: the extension names one.
            partial_clone = True
        elif section == "remote" and var == "promisor":
            # A key with no value is true; an empty value is false.
            partial_clone = partial_clone or (
                "\n" not in entry
                or value.lower() not in ("false", "no", "off", "0", "")
            )
        elif section == "includeif":
            conditional_include = conditional_include or repo_set
        elif _is_lfs_command_key(section, sub, var):
            lfs_commands = lfs_commands or repo_set
        elif repo_set and _steers_transport(section, sub, var):
            steers[_setting_name(section, sub, var)] = None

    overrides = [(f"hook.{name}.enabled", "false") for name in hooks]
    if lfs_commands:
        filters.setdefault("lfs", {})
    for driver, keys in filters.items():
        lfs_off = lfs_commands and driver == "lfs"
        repo_vars = {var for var, entries in keys.items() if any(r for r, _ in entries)}
        if not lfs_off and not repo_vars:
            continue
        # Only the commands the repo set: git ignores clean and smudge once
        # process is set at all, so a blank process would cancel the user's.
        for var in _GIT_FILTER_COMMANDS:
            if not lfs_off and var not in repo_vars:
                continue
            kept = [value for repo_set, value in keys.get(var, []) if not repo_set]
            value = kept[-1] if kept and not lfs_off else ""
            overrides.append((f"filter.{driver}.{var}", value))
        overrides.append((f"filter.{driver}.required", "false"))
    if any(repo_set for repo_set, _, _ in helpers):
        # An empty helper empties the list; then the user's helpers, in order.
        overrides.append(("credential.helper", ""))
        overrides.extend(
            (key, value) for repo_set, key, value in helpers if not repo_set
        )
    for key, entries in singles.items():
        if entries[-1][0]:
            kept = [value for repo_set, value in entries if not repo_set]
            overrides.append((key, kept[-1] if kept else unset[key]))
    scan = _GitConfigScan(
        tuple(overrides),
        names_uploadpack,
        partial_clone,
        conditional_include,
        tuple(steers),
    )
    if _git_scan_cache is not None:
        _git_scan_cache[str(repo)] = scan
    return scan


def git_command(
    repo: Path,
    *args: str,
    env: Mapping[str, str] | None = None,
    index_file: Path | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Argv and environment for one git command against a reviewed repository.

    ``env`` is the environment to start from (default: vld8's own), and
    ``index_file`` points git at another index. Raises ChecksError when git
    isn't found (see :func:`find_program`), the repository's config can't be
    read, or it names something these overrides can't cancel for this command.
    A caller whose ``env`` sets GIT_NO_LAZY_FETCH gets a command that can't
    fetch, whatever git's version.

    Only the config of ``repo`` itself is read. A submodule's own config isn't,
    which is safe because vld8 never runs git inside an initialized submodule:
    diffs ignore submodule contents, and vld8 initializes no submodules. A
    caller that runs ``submodule update`` must do it in a new worktree, whose
    submodules are cloned fresh.
    """
    git_env = _scrubbed_git_env(env)
    git, git_env["PATH"] = find_program("git", repo, git_env)
    # refs/replace/* in the repo would otherwise swap the objects vld8 reads.
    git_env["GIT_NO_REPLACE_OBJECTS"] = "1"
    # Commands such as status would otherwise refresh the user's index and
    # write it back, under a lock a concurrent git command can trip over. A
    # porcelain diff writes it regardless: see index_copy_for_diff().
    git_env["GIT_OPTIONAL_LOCKS"] = "0"
    lazy_fetch_safe = _git_lazy_fetch_is_safe(git)
    allowed = (
        _GIT_PROTOCOLS
        if lazy_fetch_safe and args[0] != "submodule"
        else _GIT_REMOTE_PROTOCOLS
    ).split(":")
    if (caller_allowed := git_env.get("GIT_ALLOW_PROTOCOL")) is not None:
        # A caller's stricter list still holds.
        allowed = [name for name in allowed if name in caller_allowed.split(":")]
    git_env["GIT_ALLOW_PROTOCOL"] = ":".join(allowed)
    # A checkout by any caller leaves LFS files as pointers and downloads nothing.
    git_env["GIT_LFS_SKIP_SMUDGE"] = "1"
    # A credential prompt would wait out the command's timeout: fail at once.
    # An empty GIT_ASKPASS outranks core.askPass and SSH_ASKPASS, so git runs
    # no askpass program either and goes straight to the disabled terminal
    # prompt. GCM_INTERACTIVE does the same for Git Credential Manager's
    # dialogs. ssh's own prompts are ssh's.
    git_env["GIT_TERMINAL_PROMPT"] = "0"
    git_env["GIT_ASKPASS"] = ""
    git_env["GCM_INTERACTIVE"] = "never"
    # Git Credential Manager's own variables outrank its git config: no trace,
    # which could hold a secret, whatever the user's config says.
    for name in ("GCM_TRACE", "GCM_TRACE_SECRETS", "GCM_TRACE_MSAUTH"):
        git_env[name] = "0"
    # Every command, since any that reads an object may start a fetch for it.
    scan = _scan_git_config(repo, git_env, git)
    if scan.steers_transport and any(
        args[: len(prefix)] == prefix for prefix in _GIT_FETCH_COMMANDS
    ):
        shown = ", ".join(scan.steers_transport[:3])
        more = len(scan.steers_transport) - 3
        if more > 0:
            shown += f" and {more} more"
        raise ChecksError(
            f"the repository's own config sets {safe_error_text(shown)}, which "
            "would steer this fetch; vld8 fetches only with your own transport "
            "settings, so move that setting to your global config or remove it"
        )
    # The fetch a partial clone starts for a missing object takes no
    # --upload-pack, so it would run the repo's uploadpack, and it would go
    # where the repo's transport settings steer it: don't start it.
    no_lazy_fetch = (
        scan.names_uploadpack
        or bool(scan.steers_transport)
        or _git_env_true(git_env.get("GIT_NO_LAZY_FETCH"))
    )
    if scan.names_uploadpack and scan.partial_clone and not lazy_fetch_safe:
        raise ChecksError(
            "this partial clone's config names an uploadpack, which a git "
            "older than the May 2024 security releases would run; "
            "upgrade git to review it"
        )
    if no_lazy_fetch:
        git_env["GIT_NO_LAZY_FETCH"] = "1"
        if scan.partial_clone and not lazy_fetch_safe:
            # Such a git ignores GIT_NO_LAZY_FETCH. With no transport allowed,
            # a fetch for a missing object fails before it connects.
            git_env["GIT_ALLOW_PROTOCOL"] = ""
    if scan.conditional_include and args[:2] == ("worktree", "add"):
        # The checkout runs in the new worktree, where a gitdir: or onbranch:
        # condition can include config this scan of the main worktree missed.
        raise ChecksError(
            "the repository's config has conditional includes, which a new "
            "worktree can match differently; not checking it out"
        )
    if scan.overrides:
        # git reads GIT_CONFIG_COUNT entries, then GIT_CONFIG_PARAMETERS, then
        # -c, so appending here puts vld8's after all of the caller's.
        ours = " ".join(f"{_sq(key)}={_sq(value)}" for key, value in scan.overrides)
        caller = git_env.get("GIT_CONFIG_PARAMETERS")
        git_env["GIT_CONFIG_PARAMETERS"] = f"{caller} {ours}" if caller else ours
    if index_file is not None:
        git_env["GIT_INDEX_FILE"] = str(index_file)
        # Writing a split index can write a new shared index, which git puts
        # in the repository's git directory, not beside this index.
        split = f"{_sq('core.splitindex')}={_sq('false')}"
        caller = git_env.get("GIT_CONFIG_PARAMETERS")
        git_env["GIT_CONFIG_PARAMETERS"] = f"{caller} {split}" if caller else split
    return _git_argv(git, repo, *args, env=env), git_env


def _git_env_true(value: str | None) -> bool:
    """Whether git reads an environment variable's value as true.

    A value git can't read as a boolean counts as true: git refuses it anyway.
    """
    return value is not None and value.strip().lower() not in (
        "",
        "0",
        "false",
        "no",
        "off",
    )


# The largest index vld8 copies. A real index holds about a hundred bytes per
# tracked file, so this is far beyond any working tree; a repository's own
# .git can hold an index of any size, which a copy would write out in full.
MAX_INDEX_BYTES = 1 << 30
# An index this much larger than the disk it takes is sparse, and its copy
# wouldn't be. The margin allows for a filesystem that compresses files. A
# file that reports no blocks at all says nothing, as a file whose data lives
# elsewhere (a cloud-storage placeholder, some FUSE mounts) reports none. A
# file that is all hole reports none either, but every index starts with git's
# signature, which such a file reads as zeros in place of; where the system
# can tell that a file has no data at all, the refusal says it is sparse. The
# signature is read first, so a placeholder is read as git would read it.
_INDEX_SIGNATURE = b"DIRC"
_SPARSE_INDEX_RATIO = 16
_SPARSE_INDEX_FLOOR = 1 << 20


@contextmanager
def index_copy(
    repo: Path, env: Mapping[str, str] | None = None
) -> Iterator[tuple[Path, bool]]:
    """A private copy of ``repo``'s index, and whether it had one to copy.

    git writes the copy, never the user's index, when a command pointed at it
    (``index_file``) refreshes it; with no index, the copy's path holds no
    file. The copy keeps the index's mtime: git trusts an entry's stat data
    only if the file is older than the index, so a fresh mtime would hide an
    edit made in the second the index was written. The index is copied only
    as a regular file, never through a symlink, of at most MAX_INDEX_BYTES,
    not sparse, and starting with git's index signature. The copy is removed
    even when SIGTERM ends vld8.
    """
    argv, git_env = git_command(repo, "rev-parse", "--git-path", "index", env=env)
    raw = _run_command(argv, cwd=repo, env=git_env).removesuffix(b"\n")
    index = repo / os.fsdecode(raw)
    with _cleanup_on_sigterm():
        tmp = None
        try:
            with _sigterm_held():
                tmp = tempfile.mkdtemp(prefix="vld8-index-")
            copy = Path(tmp) / "index"
            try:
                copied = _copy_index(index, copy)
            except OSError as exc:
                reason = safe_error_text(exc.strerror or str(exc))
                raise ChecksError(f"cannot copy the git index: {reason}") from exc
            yield copy, copied
        finally:
            if tmp is not None:
                removed = tmp
                try:
                    _run_held(lambda: shutil.rmtree(removed, ignore_errors=True))
                except _Terminated, KeyboardInterrupt:
                    # Still there if the signal was taken at _run_held's own
                    # start, before its hold.
                    if os.path.lexists(removed):
                        shutil.rmtree(removed, ignore_errors=True)
                    raise


def _copy_index(index: Path, copy: Path) -> bool:
    """Copy ``index`` to ``copy`` with its mtime; False if there is no index.

    Raises OSError for an index vld8 won't copy (see :func:`index_copy`).
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(index, flags)
    except FileNotFoundError:
        return False  # A repository with no index yet: git reads none either.
    except OSError:
        if os.path.islink(index):
            raise OSError("the index is a symlink") from None
        raise
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(src.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise OSError("the index is not a regular file")
        if st.st_size > MAX_INDEX_BYTES:
            raise OSError(f"the index is larger than {MAX_INDEX_BYTES >> 20} MiB")
        blocks = getattr(st, "st_blocks", 0)
        if (
            blocks
            and st.st_size > _SPARSE_INDEX_FLOOR
            and blocks * 512 * _SPARSE_INDEX_RATIO < st.st_size
        ):
            raise OSError("the index is a sparse file")
        head = src.read(len(_INDEX_SIGNATURE))
        if head != _INDEX_SIGNATURE:
            if st.st_size and _has_no_data(src.fileno()):
                raise OSError("the index is a sparse file")
            raise OSError("the index is not a git index")
        left = st.st_size - len(head)
        with open(copy, "xb") as dst:
            dst.write(head)
            while left > 0:
                chunk = src.read(min(left, 1 << 20))
                if not chunk:
                    break
                dst.write(chunk)
                left -= len(chunk)
    os.utime(copy, ns=(st.st_atime_ns, st.st_mtime_ns))
    return True


def _has_no_data(fd: int) -> bool:
    """Whether the file ``fd`` is all hole, where the system can tell."""
    if not hasattr(os, "SEEK_DATA"):
        return False
    try:
        os.lseek(fd, 0, os.SEEK_DATA)
    except OSError as exc:
        return exc.errno == errno.ENXIO
    return False


class _Terminated(BaseException):
    """SIGTERM, raised so that cleanup runs before vld8 ends as it would have."""


@contextmanager
def _cleanup_on_sigterm() -> Iterator[None]:
    """While active, SIGTERM unwinds the stack before it ends vld8.

    Python's default handling of SIGTERM ends vld8 at once, skipping every
    ``finally`` and leaving temporary files behind. Here the first SIGTERM
    raises instead, and any later one is ignored, so it can't cut the cleanup
    short; once the stack has unwound, vld8 ends by SIGTERM as before. Only
    where SIGTERM has its default handling, in the main thread, where Python
    takes signals: a handler someone else set, or an ignored SIGTERM, is kept.
    Cleanup that must not be cut short by a first SIGTERM, or by Ctrl-C, runs
    under :func:`_sigterm_held`; where Ctrl-C has Python's default handling,
    it is held there too. Temporary refs (see :func:`register_temporary_ref`)
    that the run didn't delete itself are deleted as this ends.

    A raise Python can't pass on, as from a ``__del__`` method, which it only
    prints, isn't lost: the next command vld8 would start raises it instead
    (see :func:`_raise_if_terminated`).

    Python drops a SIGTERM that the system hands to a thread other than the
    main one, if it takes it only as the default handling is put back.
    vld8's own threads keep SIGTERM blocked (see :func:`_run_bounded`), so
    the system hands it to the main thread, where it is blocked while the
    default handling is put back and takes effect after. A thread something
    else started can still take one then, and it is lost.
    """
    global _sigterm_lost
    if (
        threading.current_thread() is not threading.main_thread()
        or signal.getsignal(signal.SIGTERM) is not signal.SIG_DFL
    ):
        yield
        return
    received = False
    # Set as the cleanup at the end begins: a signal then only records itself.
    ending = False
    interrupted_late = False
    hold_sigint = signal.getsignal(signal.SIGINT) is signal.default_int_handler
    prior_hook = sys.unraisablehook

    def terminate(signum: int, frame: object) -> None:
        global _sigterm_waiting
        nonlocal received
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        received = True
        if ending:
            return
        if _sigterm_holds:
            _sigterm_waiting = True
            return
        raise _Terminated

    def unraisable(info: Any) -> None:
        global _sigterm_lost
        if isinstance(info.exc_value, _Terminated):
            _sigterm_lost = True
        else:
            prior_hook(info)

    def interrupt(signum: int, frame: object) -> None:
        global _sigint_waiting
        nonlocal interrupted_late
        if ending:
            interrupted_late = True
            return
        if _sigterm_holds:
            _sigint_waiting = True
            return
        raise KeyboardInterrupt

    try:
        sys.unraisablehook = unraisable
        signal.signal(signal.SIGTERM, terminate)
        if hold_sigint:
            signal.signal(signal.SIGINT, interrupt)
        yield
    finally:
        # From here a SIGTERM or Ctrl-C only records itself, so nothing below
        # is cut short, and each is passed on at the end.
        ending = True
        _delete_temporary_refs(threading.get_ident())
        sys.unraisablehook = prior_hook
        _sigterm_lost = False
        with _sigterm_blocked():
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            if hold_sigint:
                signal.signal(signal.SIGINT, signal.default_int_handler)
        if received:
            os.kill(os.getpid(), signal.SIGTERM)
        if interrupted_late:
            raise KeyboardInterrupt


# While a _sigterm_held() block runs in the main thread, a SIGTERM that
# _cleanup_on_sigterm() takes is kept for the block's end, as is a Ctrl-C.
# SIGTERM isn't blocked there meanwhile: the system would hand it to another
# thread that doesn't block it, which Python can take too late (see
# _cleanup_on_sigterm).
_sigterm_holds = 0
_sigterm_waiting = False
_sigint_waiting = False
# Set when the raise a SIGTERM made was lost, as Python only prints one from
# a __del__ method; the next _raise_if_terminated() raises it again.
_sigterm_lost = False


@contextmanager
def _sigterm_held() -> Iterator[None]:
    """A SIGTERM or Ctrl-C that arrives while the block runs takes effect at its end.

    That holds only in the main thread, where Python runs signal handlers,
    and only under :func:`_cleanup_on_sigterm`. In another thread the block
    does nothing, and a SIGTERM takes effect in the main thread at once.
    """
    global _sigterm_holds, _sigterm_waiting, _sigint_waiting, _sigterm_lost
    main = threading.current_thread() is threading.main_thread()
    if main:
        _sigterm_holds += 1
    try:
        yield
    finally:
        if main:
            _sigterm_holds -= 1
            if not _sigterm_holds and (_sigterm_waiting or _sigterm_lost):
                _sigterm_waiting = False
                _sigint_waiting = False
                _sigterm_lost = False
                raise _Terminated
            if not _sigterm_holds and _sigint_waiting:
                _sigint_waiting = False
                raise KeyboardInterrupt


def _run_held(action: Callable[[], object]) -> None:
    """Run ``action`` under _sigterm_held to its end; then pass a signal on.

    A SIGTERM or Ctrl-C taken as the hold began stops ``action`` before it
    starts, so it runs again; one kept for the hold's end is raised once it
    has run. A SIGTERM wins over a Ctrl-C. ``action`` must be safe to run
    again after it has run.
    """
    done = False
    pending: BaseException | None = None
    while not done:
        try:
            with _sigterm_held():
                action()
                done = True
        except (_Terminated, KeyboardInterrupt) as exc:
            if pending is None or isinstance(exc, _Terminated):
                pending = exc
    if pending is not None:
        raise pending


def _raise_if_terminated() -> None:
    """Raise _Terminated again if its first raise was lost.

    A SIGTERM that arrives while Python runs a ``__del__`` method raises
    there, and Python only reports that (sys.unraisablehook, which
    _cleanup_on_sigterm notes it in). Checked before each command vld8 starts
    and as a run's output is written, the run ends there instead; at the end
    of a _sigterm_held block, if one was running.
    """
    global _sigterm_lost
    if (
        _sigterm_lost
        and not _sigterm_holds
        and threading.current_thread() is threading.main_thread()
    ):
        _sigterm_lost = False
        raise _Terminated


# Temporary refs a command may write, by name, with the repository and git
# environment each is in and the thread that made it (register_temporary_ref).
_temporary_refs: dict[str, tuple[Path, Mapping[str, str] | None, int]] = {}


def register_temporary_ref(
    repo: Path, name: str, *, env: Mapping[str, str] | None = None
) -> str:
    """Record ``name``, a ref a command is about to write, and return it.

    Recorded before the command starts, so a run that ends before deleting it
    with :func:`delete_temporary_ref`, at whatever moment a SIGTERM or Ctrl-C
    lands, still deletes it as :func:`_cleanup_on_sigterm` ends.
    """
    _temporary_refs[name] = (repo, env, threading.get_ident())
    return name


def delete_temporary_ref(name: str) -> None:
    """Delete a ref register_temporary_ref recorded, if it exists, and forget it.

    A SIGTERM or Ctrl-C can't cut it short (see :func:`_run_held`). If git
    doesn't delete it, as when a signal sent to vld8's whole process group
    ends git, it stays recorded, and :func:`_cleanup_on_sigterm` tries again
    as it ends; a ref that still isn't deleted is one a later ``--pr`` run
    sweeps.
    """

    def delete() -> None:
        entry = _temporary_refs.get(name)
        if entry is not None and _delete_ref_quietly(entry[0], name, entry[1]):
            _temporary_refs.pop(name, None)

    _run_held(delete)


def _delete_temporary_refs(thread: int) -> None:
    """Delete the temporary refs ``thread`` recorded and didn't delete."""
    for name, (repo, env, owner) in list(_temporary_refs.items()):
        if owner == thread:
            # Forgotten even if it fails: this is the last try.
            _delete_ref_quietly(repo, name, env)
            _temporary_refs.pop(name, None)


def _delete_ref_quietly(repo: Path, name: str, env: Mapping[str, str] | None) -> bool:
    """``git update-ref --no-deref -d name``; whether git deleted it, or found none.

    --no-deref: were the ref a symbolic one, the ref itself is deleted, never
    the branch it names. git runs in a process group of its own, so a Ctrl-C
    at the terminal, or a signal sent to vld8's group, doesn't end it.
    """
    try:
        argv, git_env = git_command(
            repo, "update-ref", "--no-deref", "-d", name, env=env
        )
        done = subprocess.run(
            argv,
            cwd=str(repo),
            env=git_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=MAX_COMMAND_TIMEOUT_S,
            process_group=0,
        )
    except OSError, subprocess.SubprocessError, ChecksError:
        return False
    return done.returncode == 0


@contextmanager
def _sigterm_blocked() -> Iterator[None]:
    """SIGTERM is blocked in this thread while the block runs, where it can be.

    The system keeps one that arrives meanwhile for when it's unblocked, or
    hands it to another thread that doesn't block it. Threads started in the
    block keep it blocked.
    """
    if not hasattr(signal, "pthread_sigmask"):
        yield
        return
    # Changing the mask runs a pending handler, which may raise: the mask is
    # read first, so that it's put back whenever SIGTERM has been blocked.
    old = signal.pthread_sigmask(signal.SIG_BLOCK, ())
    try:
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM})
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


@contextmanager
def index_copy_for_diff(
    repo: Path, diff_range: str, env: Mapping[str, str] | None = None
) -> Iterator[Path | None]:
    """A copy of the index, for a ``git diff`` of ``diff_range``, or None.

    A single ref diffs the working tree. A porcelain ``git diff`` of the
    working tree refreshes the index and writes it back when a file's stat
    data changed but its contents didn't, whatever GIT_OPTIONAL_LOCKS says,
    so it would rewrite the user's index under a lock that a concurrent git
    command can trip over. Pointed at this copy (see :func:`index_copy`), it
    writes the copy. A range reads no working tree, and gets None.
    """
    if ".." in diff_range:
        yield None
        return
    with index_copy(repo, env) as (copy, _):
        yield copy


def is_partial_clone(repo: Path, env: Mapping[str, str] | None = None) -> bool:
    """Whether the repo's config names a promisor remote, which lazily fetches."""
    return _scan_git_config(repo, _scrubbed_git_env(env)).partial_clone


def _read_fd_bounded(
    fd: int,
    *,
    max_bytes: int,
    raise_on_oversized: bool = False,
    label: str = "file",
) -> bytes | None:
    """Validate an open fd is a regular file within ``max_bytes`` and read it."""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > max_bytes:
            if raise_on_oversized:
                raise OversizedFileError(
                    f"{label} ({st.st_size} bytes) exceeds max {max_bytes} bytes"
                )
            return None
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(max_bytes + 1)
    except OSError:
        return None
    finally:
        if fd != -1:
            os.close(fd)
    if len(raw) > max_bytes:
        if raise_on_oversized:
            raise OversizedFileError(f"{label} exceeds max {max_bytes} bytes")
        return None
    return raw


def read_regular_file_nofollow(path: Path, *, max_bytes: int) -> bytes:
    """The bytes of ``path``, a regular file that is not a symlink.

    Raises OSError when it can't be opened, a symlink included, and ValueError
    with a one-line reason when it isn't a regular file or is over
    ``max_bytes``. O_NONBLOCK keeps a FIFO from hanging the open.
    """
    fd = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
    )
    try:
        raw = _read_fd_bounded(fd, max_bytes=max_bytes, raise_on_oversized=True)
    except OversizedFileError:
        raise ValueError(f"it is larger than {max_bytes} bytes") from None
    if raw is None:
        raise ValueError("it is not a regular file, or reading it failed")
    return raw


def atomic_write_bytes(out_path: Path, data: bytes) -> None:
    """Write ``data`` to ``out_path`` through a new sibling file and a rename.

    A symlink at ``out_path`` is refused rather than replaced, and so is a
    directory. The rename never writes through a link that appears after the
    check: it replaces the link. An existing file keeps its permission bits,
    never its setuid, setgid or sticky bit; a new one gets the umask's. A
    failed write leaves any old file whole, removes the temp file, and raises
    its own error. Raises ValueError for a path vld8 won't write, and OSError
    when the write fails.
    """
    raw = os.fspath(out_path)
    if (
        not raw.strip()
        or findings._has_control_char(raw)
        or findings._has_surrogate(raw)
    ):
        raise ValueError("invalid output file path")
    name = safe_error_text(out_path.name or raw)
    try:
        mode: int | None = os.lstat(out_path).st_mode
    except FileNotFoundError:
        mode = None
    except OSError as exc:
        raise ValueError(f"cannot inspect {name}: {safe_error_text(exc)}") from exc
    if mode is not None and stat.S_ISLNK(mode):
        raise ValueError(f"{name} must not be a symlink")
    if mode is not None and stat.S_ISDIR(mode):
        raise ValueError(f"{name} must not be a directory")
    tmp = out_path.with_name(f".vld8-tmp-{os.urandom(8).hex()}.tmp")
    fd = os.open(
        tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o666
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            if mode is not None:
                os.fchmod(handle.fileno(), stat.S_IMODE(mode) & 0o777)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, out_path)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass  # The write's own error is the one to report.
        raise


def repo_relative(path: Path, root: Path) -> Path | None:
    """The resolved ``path`` relative to ``root``, or None when it lies outside.

    The root is found among ``path`` and its parents by file identity, so a
    spelling of it in another case, as a case-insensitive filesystem allows,
    still counts as the root.
    """
    if path.is_relative_to(root):
        return path.relative_to(root)
    try:
        root_st = os.stat(root)
    except OSError:
        return None
    for parent in (path, *path.parents):
        try:
            st = os.stat(parent)
        except OSError:
            continue
        if (st.st_dev, st.st_ino) == (root_st.st_dev, root_st.st_ino):
            return path.relative_to(parent)
    return None


def _names_git(parent: Path, name: str) -> bool:
    """True if ``name`` in the directory ``parent`` is that directory's .git.

    By name, ignoring case, and by file identity, which is exact whatever a
    filesystem ignores in a name: HFS+ also ignores some code points, such as
    a zero-width joiner, so a spelling with one still reaches .git there.
    """
    if name.casefold() == ".git":
        return True
    try:
        # Most directories hold no .git, so that is looked up first.
        git = os.stat(parent / ".git")
        return os.path.samestat(os.stat(parent / name), git)
    except OSError:
        return False


def _laid_out_as_git_dir(path: Path | str, *, dir_fd: int | None = None) -> bool:
    """True if git would open the directory ``path`` as a git directory.

    As git's is_git_directory tells one: it holds a ``HEAD``, and ``objects``
    and ``refs``, or a ``commondir`` naming where those are. Each is asked for
    by name, as git asks for it, and counts whatever it is, a link included,
    since git follows links: this errs toward yes. Only a ``HEAD`` that is a
    directory doesn't count, since git reads HEAD as a file: on a filesystem
    that ignores case, a ``Head/`` beside ``Objects/`` and ``Refs/`` is found
    by those names, and is an ordinary directory. With ``dir_fd``, ``path``
    is relative to that open directory, as os.lstat takes it, so a walk that
    holds a directory open asks about it as ``"."``.
    """

    def there(name: str) -> os.stat_result | None:
        try:
            return os.lstat(os.path.join(path, name), dir_fd=dir_fd)
        except OSError, ValueError:
            return None

    head = there("HEAD")
    if head is None or stat.S_ISDIR(head.st_mode):
        return False
    return there("commondir") is not None or (
        there("objects") is not None and there("refs") is not None
    )


def in_repo_tree(path: Path, root: Path) -> bool:
    """True if the resolved ``path`` lies inside ``root`` but in no git directory.

    That is the repo's own .git/ and a nested repository's, however the path
    spells it (see :func:`_names_git`), and any other directory below ``root``
    on the way to ``path``, or ``path`` itself, that git would open as a git
    directory (see :func:`_laid_out_as_git_dir`): one kept elsewhere in the
    tree, as ``git init --separate-git-dir`` can put it, or the Android repo
    tool's ``.repo/projects/*.git``. Only the directories on the way are
    looked at, a few lookups each, so nothing is walked.
    """
    rel = repo_relative(path, root)
    if rel is None:
        return False
    parent = root
    for name in rel.parts:
        here = parent / name
        if _names_git(parent, name) or _laid_out_as_git_dir(here):
            return False
        parent = here
    return True


def resolve_links(path: Path) -> Path:
    """``path`` with every symlink resolved; OSError when one can't be.

    Path.resolve() stops at the first lstat error, such as a name longer than
    the system allows, and keeps the rest as plain text without following its
    links. A repo could build a chain of links that reads as inside the repo
    while the system follows it out. A missing part is still allowed: a
    dangling link resolves to the path it names.
    """
    return Path(os.path.realpath(path, strict=os.path.ALLOW_MISSING))


def _read_repo_regular_file(
    repo_root: Path,
    rel_path: str,
    *,
    max_bytes: int,
    raise_on_oversized: bool = False,
) -> bytes | None:
    """Safely read a regular non-symlink file inside ``repo_root``."""
    validate_repo_relative_path(rel_path)
    parts = rel_path.split("/")

    cur = repo_root
    for part in parts:
        cur = cur / part
        try:
            st = cur.lstat()
        except OSError:
            return None
        if stat.S_ISLNK(st.st_mode):
            return None

    try:
        resolved = cur.resolve()
    except OSError, RuntimeError:
        return None
    if not resolved.is_relative_to(repo_root):
        return None

    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    file_flags = (
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )

    cur_fd = -1
    try:
        cur_fd = os.open(str(repo_root), dir_flags)
        for part in parts[:-1]:
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        leaf_fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
    except OSError:
        return None
    finally:
        if cur_fd != -1:
            os.close(cur_fd)

    return _read_fd_bounded(
        leaf_fd,
        max_bytes=max_bytes,
        raise_on_oversized=raise_on_oversized,
        label=f"repo file {safe_error_text(rel_path)}",
    )


def _read_explicit_regular_file(
    file_path: Path,
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    """Safely read an explicit non-symlink regular file with bounded size."""
    safe_name = safe_error_text(file_path.name or str(file_path))
    try:
        st = file_path.lstat()
    except FileNotFoundError as exc:
        raise ChecksError(f"{label} not found: {safe_name}") from exc
    except (OSError, ValueError) as exc:
        # ValueError: a NUL byte in the path, which no file name holds.
        raise ChecksError(
            f"cannot access {label} {safe_name}: {safe_error_text(exc)}"
        ) from exc
    if stat.S_ISLNK(st.st_mode):
        raise ChecksError(f"{label} must not be a symlink: {safe_name}")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(file_path), flags)
    except OSError as exc:
        raise ChecksError(
            f"cannot open {label} {safe_name}: {safe_error_text(exc)}"
        ) from exc

    try:
        f_st = os.fstat(fd)
        if not stat.S_ISREG(f_st.st_mode):
            raise ChecksError(f"{label} is not a regular file: {safe_name}")
        if f_st.st_size > max_bytes:
            raise OversizedFileError(
                f"{label} {safe_name} ({f_st.st_size} bytes) "
                f"exceeds max {max_bytes} bytes"
            )
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(max_bytes + 1)
    except OSError as exc:
        raise ChecksError(
            f"cannot read {label} {safe_name}: {safe_error_text(exc)}"
        ) from exc
    finally:
        if fd != -1:
            os.close(fd)

    if len(raw) > max_bytes:
        raise OversizedFileError(f"{label} {safe_name} exceeds max {max_bytes} bytes")
    return raw


@functools.lru_cache(maxsize=1024)
def _glob_regex(pattern: str) -> re.Pattern[str]:
    """Compile a guidance glob where ``**/`` matches zero or more directories.

    Matches ``generate.py``'s recursive glob expansion with ``re.IGNORECASE``
    semantics so case variants such as ``Dockerfile*`` and ``**/*.ts`` route
    consistently across filesystems.
    """
    parts = pattern.split("**/")
    if len(parts) - 1 > MAX_GLOB_STARS:
        raise ChecksError(
            f"glob pattern has too many '**/': {safe_error_text(pattern)}"
        )
    candidates = {
        parts[0]
        + "".join(
            ("**/" if keep else "") + p
            for keep, p in zip(keeps, parts[1:], strict=True)
        )
        for keeps in itertools.product((True, False), repeat=len(parts) - 1)
    }
    return re.compile(
        "|".join(f"(?:{fnmatch.translate(c)})" for c in sorted(candidates)),
        re.IGNORECASE,
    )


def glob_match(rel_path: str, pattern: str) -> bool:
    """Match a repo-relative POSIX path against a guidance glob pattern."""
    return _glob_regex(pattern).match(rel_path) is not None


def _apply_previews(
    node: Any,
    enabled: frozenset[str] = frozenset(),
) -> Any:
    """Filter preview-gated entries from loaded guidance YAML."""

    def gate(value: dict[str, Any], key: str) -> str | None:
        if key not in value:
            return None
        milestone = value[key]
        if not (isinstance(milestone, str) and _MILESTONE_RE.match(milestone)):
            raise ChecksError(f"guidance gate `{key}` must be a milestone string")
        return milestone

    def visit(
        value: Any, req_on: frozenset[str], req_off: frozenset[str]
    ) -> tuple[bool, Any]:
        if isinstance(value, dict):
            on, off = gate(value, "preview"), gate(value, "replaced_in")
            next_on = req_on | ({on} if on is not None else frozenset())
            next_off = req_off | ({off} if off is not None else frozenset())
            conflict = next_on & next_off
            if conflict:
                m = sorted(conflict)[0]
                if on == m and off == m:
                    raise ChecksError(f"guidance entry has conflicting gates for {m!r}")
                raise ChecksError(
                    f"guidance entry has conflicting nested gates for {m!r}"
                )
            active = (on is None or on in enabled) and (
                off is None or off not in enabled
            )
            out: dict[str, Any] = {}
            for k, v in value.items():
                if k in ("preview", "replaced_in"):
                    continue
                child_kept, filtered = visit(v, next_on, next_off)
                if child_kept:
                    out[k] = filtered
            return active, out
        if isinstance(value, list):
            out_list: list[Any] = []
            for v in value:
                child_kept, filtered = visit(v, req_on, req_off)
                if child_kept:
                    out_list.append(filtered)
            return True, out_list
        return True, value

    kept, filtered = visit(node, frozenset(), frozenset())
    if not kept:
        return {} if isinstance(node, dict) else []
    return filtered


def _load_guidance(path: Path) -> dict[str, Any]:
    raw = _read_explicit_regular_file(
        path, max_bytes=MAX_GUIDANCE_BYTES, label="guidance file"
    )
    try:
        text = raw.decode("utf-8")
        loaded = yaml.safe_load(text)
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise ChecksError(
            f"cannot parse guidance YAML {safe_error_text(path.name)}: "
            f"{safe_error_text(exc)}"
        ) from exc
    if not isinstance(loaded, dict):
        raise ChecksError(
            f"guidance YAML {safe_error_text(path.name)} must be a mapping"
        )
    filtered = _apply_previews(loaded, frozenset())
    if not isinstance(filtered, dict):
        raise ChecksError("filtered guidance must be a mapping")
    return filtered


@dataclass(frozen=True)
class ResolvedCommit:
    """A commit id, and the ref it was reached from, named in full."""

    oid: str
    # Such as refs/heads/main, refs/heads/main~1 or HEAD; None for an object
    # id, or a form that names no single ref (main@{upstream}).
    ref_name: str | None


# Where git looks for a ref name after the name itself, in order (refs.c,
# ref_rev_parse_rules): a tag named like a branch wins over the branch.
_REF_LOOKUP_RULES = (
    "refs/{}",
    "refs/tags/{}",
    "refs/heads/{}",
    "refs/remotes/{}",
    "refs/remotes/{}/HEAD",
)
# Where a revision's ref name ends: ~N, ^N, ^{type} or @{...}.
_REV_SUFFIX_RE = re.compile(r"[~^]|@\{")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
# git describe output, <tag>-<n>-g<abbreviated id>: with no ref of that name,
# git reads the hex digits after the last "-g" as the start of a commit's id
# (object-name.c, get_describe_name).
_DESCRIBE_RE = re.compile(r".+-g([0-9a-fA-F]+)", re.DOTALL)
_OBJECT_ID_LENGTHS = {"sha1": 40, "sha256": 64}


def resolve_commit(
    repo_root: Path,
    ref: str,
    *,
    env: Mapping[str, str] | None = None,
    label: str | None = None,
) -> ResolvedCommit:
    """The commit ``ref`` names now, so later reads can't see it move.

    A name more than one ref answers to is refused, such as ``main`` when
    there is both a branch and a tag of that name, where git would take the
    tag with no more than a warning. So is a name that is also an abbreviated
    object id, or one in ``git describe`` form, and a name no ref has exactly
    for which git still finds one, as a case-insensitive file system lets it.
    A full ref name (``refs/heads/main``), ``HEAD`` and a full object id are
    never ambiguous, and a full ref name must exist as written. The ref found
    is then given to git in full, so a ref made meanwhile can't take its
    place. ``label`` says what ``ref`` is for in errors, such as ``baseRef``.
    """
    _validate_diff_range(ref)
    shown = safe_error_text(ref)
    what = f"{label} {shown}" if label else shown
    if ".." in ref:
        raise ChecksError(f"{what}: expected a single ref, not a range")
    if "@{-" in ref:
        raise ChecksError(
            f"{what}: @{{-N}} looks an earlier branch up by its short name; "
            "name the branch instead"
        )
    match = _REV_SUFFIX_RE.search(ref)
    name, suffix = (ref[: match.start()], ref[match.start() :]) if match else (ref, "")
    # @{upstream} and @{push} need the branch's short name, so a form with
    # @{...} is given to git as written, once its name is known to be unique.
    as_written = "@{" in suffix
    qualified, ref_name = ref, None
    # The object id git can read the name as, when no ref has it.
    abbrev = name if _HEX_RE.fullmatch(name) else None
    if abbrev is None and (described := _DESCRIBE_RE.fullmatch(name)):
        abbrev = described.group(1)
    # A full object id is as long as the repository's hash makes it.
    id_length = (
        _object_id_length(repo_root, env, what)
        if abbrev is not None and len(abbrev) >= 40
        else 40
    )
    if abbrev is not None and not 4 <= len(abbrev) <= id_length:
        abbrev = None
    check_unnamed = False
    if name in ("", "@", "HEAD"):
        # git reads HEAD from the git directory before any ref named HEAD.
        if name and not as_written:
            ref_name = f"HEAD{suffix}"
    elif abbrev == name and len(name) == id_length:
        # git reads a full object id as one, whatever refs share its name.
        pass
    elif name.startswith("refs/"):
        if not _existing_refs(repo_root, [name], env=env, what=what):
            # git would go on to look it up under refs/refs/, refs/tags/ and so on.
            raise ChecksError(
                f"cannot resolve {what} to a commit: no ref has that name"
            )
        ref_name = None if as_written else ref
    else:
        candidates = [rule.format(name) for rule in _REF_LOOKUP_RULES]
        found = _existing_refs(
            repo_root, candidates, env=env, what=what, ignore_case=True
        )
        exact = [(full, target) for full, target in found if full in candidates]
        if not exact and found:
            listed = _or_list([safe_error_text(full) for full, _ in found])
            raise ChecksError(
                f"{what} is ambiguous: no ref has exactly that name, but on a "
                f"case-insensitive file system git can take {listed} for it; "
                "name the ref you mean in full, as it is spelled, such as "
                "refs/heads/<branch>, refs/tags/<tag> or a full commit id"
            )
        names = [safe_error_text(full) for full, _ in exact]
        if len(exact) == 1:
            full, target = exact[0]
            if abbrev == name and _object_ids(repo_root, abbrev, env, what):
                names.append("an abbreviated object id")
            elif abbrev not in (None, name) and _commit_starts(
                repo_root, abbrev, env, what
            ):
                names.append("a commit id in git describe form")
            elif _symbolic_full_name(repo_root, name, env, what) != (target or full):
                # git's own lookup ends elsewhere: at a file of that name in
                # the git directory, or at a ref whose name differs only in
                # case, on a case-insensitive file system.
                names.append("another ref git finds for that name")
        if len(names) > 1:
            raise ChecksError(
                f"{what} is ambiguous: it can mean {_or_list(names)}; name the "
                "one you mean in full, such as refs/heads/<branch>, "
                "refs/tags/<tag> or a full commit id"
            )
        if exact and not as_written:
            qualified = ref_name = exact[0][0] + suffix
        # No ref has the name: git reads it as an object id, or finds a ref
        # by another spelling, which is checked once git has resolved it.
        check_unnamed = not exact
    out = _resolve_git(
        repo_root, ("rev-parse", "--verify", f"{qualified}^{{commit}}"), env, what
    )
    oid = out.strip()
    if not _GIT_OID_RE.match(oid):
        raise ChecksError(f"unexpected commit id for {what}")
    if check_unnamed:
        printed = _symbolic_full_name(repo_root, name, env, what)
        # git names a ref in the git directory, such as FETCH_HEAD, as given;
        # with no ref at all, it read an object id.
        if printed != name and (printed or abbrev is None):
            raise ChecksError(
                f"{what} is ambiguous: no ref has exactly that name, but git "
                "finds another ref for it; name the one you mean in full, such "
                "as refs/heads/<branch>, refs/tags/<tag> or a full commit id"
            )
    return ResolvedCommit(oid=oid, ref_name=ref_name)


def _or_list(names: list[str]) -> str:
    """``names`` joined as "a, b or c"."""
    return ", ".join(names[:-1]) + f" or {names[-1]}" if len(names) > 1 else names[0]


def _object_id_length(repo_root: Path, env: Mapping[str, str] | None, what: str) -> int:
    """How many hex digits a full object id has in this repository."""
    fmt = _resolve_git(repo_root, ("rev-parse", "--show-object-format"), env, what)
    length = _OBJECT_ID_LENGTHS.get(fmt.strip())
    if length is None:
        raise ChecksError(f"cannot resolve {what} to a commit: unknown object format")
    return length


def _object_ids(
    repo_root: Path, abbrev: str, env: Mapping[str, str] | None, what: str
) -> list[str]:
    """The ids of the objects whose ids start with ``abbrev``."""
    args = ("rev-parse", f"--disambiguate={abbrev.lower()}")
    return _resolve_git(repo_root, args, env, what).split()


def _commit_starts(
    repo_root: Path, abbrev: str, env: Mapping[str, str] | None, what: str
) -> bool:
    """Whether a commit's id starts with ``abbrev``.

    git reads describe output only as a commit's id, so other objects whose
    ids start the same don't count.
    """
    ids = _object_ids(repo_root, abbrev, env, what)
    if not ids:
        return False
    types = _resolve_git(
        repo_root,
        ("cat-file", "--batch-check=%(objecttype)"),
        env,
        what,
        stdin="".join(f"{oid}\n" for oid in ids).encode("ascii"),
    )
    return "commit" in types.split()


def _symbolic_full_name(
    repo_root: Path, name: str, env: Mapping[str, str] | None, what: str
) -> str:
    """The one ref git's own lookup finds for ``name``, in full.

    Empty when it finds none, as for an object id, or more than one.
    """
    args = ("rev-parse", "--verify", "--symbolic-full-name", name)
    return _resolve_git(repo_root, args, env, what).strip()


def _existing_refs(
    repo_root: Path,
    candidates: list[str],
    *,
    env: Mapping[str, str] | None,
    what: str,
    ignore_case: bool = False,
) -> list[tuple[str, str]]:
    """The refs ``candidates``, full ref names, name, in the candidates' order.

    Each comes with the ref it points to when it is a symbolic ref, else "".
    With ``ignore_case``, a ref whose name differs from a candidate only in
    ASCII case is listed too, after any of that exact name.
    """
    out = _resolve_git(
        repo_root,
        (
            "for-each-ref",
            *(["--ignore-case"] if ignore_case else []),
            "--format=%(refname)%00%(symref)",
            *candidates,
        ),
        env,
        what,
    )
    listed = dict(line.partition("\0")[::2] for line in out.split("\n") if line)
    by_case: dict[bytes, list[str]] = {}
    for full in listed if ignore_case else ():
        by_case.setdefault(_ascii_fold(full), []).append(full)
    found: dict[str, str] = {}
    for cand in candidates:
        if cand in listed:
            found.setdefault(cand, listed[cand])
        for full in by_case.get(_ascii_fold(cand), ()):
            found.setdefault(full, listed[full])
    return list(found.items())


def _ascii_fold(text: str) -> bytes:
    """``text`` with ASCII letters in lower case, as git's --ignore-case matches."""
    return text.encode("utf-8", "surrogateescape").lower()


def _resolve_git(
    repo_root: Path,
    args: tuple[str, ...],
    env: Mapping[str, str] | None,
    what: str,
    *,
    stdin: bytes | None = None,
) -> str:
    """One git command's output for resolve_commit; a failure names ``what``.

    The error carries the first line git printed, escaped, such as "not a
    git repository".
    """
    try:
        argv, git_env = git_command(repo_root, *args, env=env)
        out = _run_command(
            names_as_given(argv), cwd=repo_root, env=git_env, stdin=stdin
        )
    except CommandFailedError as exc:
        text = exc.stderr.decode("utf-8", "replace")
        line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
        detail = f": {safe_error_text(line)}" if line else ""
        raise ChecksError(f"cannot resolve {what} to a commit{detail}") from exc
    except ChecksError as exc:
        raise ChecksError(f"cannot resolve {what} to a commit: {exc}") from exc
    return out.decode("utf-8", "surrogateescape")


def _resolve_commit(
    repo_root: Path, ref: str, *, env: dict[str, str] | None = None
) -> str:
    """The commit id :func:`resolve_commit` finds for ``ref``."""
    return resolve_commit(repo_root, ref, env=env).oid


def _resolve_tree(
    repo_root: Path, ref: str, *, env: dict[str, str] | None = None
) -> str:
    """The tree id ``ref`` (a commit or a tree) names now, as _resolve_commit."""
    # prepare, the one caller outside tests, passes an object id, never a name.
    _validate_diff_range(ref)
    argv, git_env = git_command(
        repo_root, "rev-parse", "--verify", "--quiet", f"{ref}^{{tree}}", env=env
    )
    try:
        out = _run_command(argv, cwd=repo_root, env=git_env)
    except ChecksError as exc:
        raise ChecksError(f"cannot resolve {safe_error_text(ref)} to a tree") from exc
    oid = out.decode("ascii", "replace").strip()
    if not _GIT_OID_RE.match(oid):
        raise ChecksError(f"unexpected tree id for {safe_error_text(ref)}")
    return oid


def _pin_diff_range(
    repo_root: Path, diff_range: str, *, env: dict[str, str] | None = None
) -> tuple[str, str | None]:
    """``diff_range`` with each side resolved to a commit id, and its target.

    Every command for one diff then names the same commits, whatever a fetch
    does to the refs meanwhile. The target is the right-hand side, whose files
    a range diff reads; a single ref diffs the working tree, so it has none.
    """
    _validate_diff_range(diff_range)
    for sep in ("...", ".."):
        if sep in diff_range:
            lhs, rhs = diff_range.split(sep, 1)
            if ".." in lhs or ".." in rhs:
                raise ChecksError(
                    f"invalid git diff range: {safe_error_text(diff_range)}"
                )
            base = _resolve_commit(repo_root, lhs or "HEAD", env=env)
            target = _resolve_commit(repo_root, rhs or "HEAD", env=env)
            return f"{base}{sep}{target}", target
    return _resolve_commit(repo_root, diff_range, env=env), None


def _git_tree_entry(
    repo_root: Path,
    tree_ref: str,
    rel_path: str,
    *,
    env: dict[str, str] | None = None,
) -> list[str] | None:
    """``rel_path``'s entry at ``tree_ref``: its mode, type, object id and size.

    None when there is none, or it can't be parsed. ls-tree runs without -r,
    so a path that is a directory at ``tree_ref`` lists as one tree entry,
    not as its whole subtree.
    """
    validate_repo_relative_path(rel_path)
    argv, git_env = git_command(
        repo_root,
        "ls-tree",
        "--full-tree",
        "-z",
        "-l",
        tree_ref,
        "--",
        f":(literal){rel_path}",
        env=env,
    )
    ls_raw = _run_command(names_as_given(argv), cwd=repo_root, env=git_env)
    for rec in ls_raw.split(b"\x00"):
        if not rec:
            continue
        meta, sep, path_bytes = rec.partition(b"\t")
        if not sep:
            continue
        entry_path = path_bytes.decode("utf-8", "surrogateescape")
        if entry_path != rel_path:
            continue
        parts = meta.decode("ascii", "replace").split()
        return parts if len(parts) == 4 else None
    return None


def _read_git_tree_regular_file(
    repo_root: Path,
    tree_ref: str,
    rel_path: str,
    *,
    max_bytes: int,
    raise_on_oversized: bool = False,
    env: dict[str, str] | None = None,
) -> bytes | None:
    """Read a regular non-symlink blob from ``tree_ref`` bounded by ``max_bytes``.

    Its entry comes from :func:`_git_tree_entry`.
    """
    entry = _git_tree_entry(repo_root, tree_ref, rel_path, env=env)
    if entry is None:
        return None
    return _regular_blob(
        repo_root,
        entry,
        rel_path,
        max_bytes=max_bytes,
        raise_on_oversized=raise_on_oversized,
        env=env,
    )


def _regular_blob(
    repo_root: Path,
    entry: list[str],
    rel_path: str,
    *,
    max_bytes: int,
    raise_on_oversized: bool = False,
    env: dict[str, str] | None = None,
) -> bytes | None:
    """The blob ``rel_path``'s tree ``entry`` names (:func:`_git_tree_entry`).

    None unless it is a regular file of at most ``max_bytes``; with
    ``raise_on_oversized``, OversizedFileError for a larger one.
    """
    mode, obj_type, oid, size_str = entry
    if (
        mode not in ("100644", "100755")
        or obj_type != "blob"
        or not _GIT_OID_RE.match(oid)
        or not size_str.isdigit()
    ):
        return None
    if int(size_str) > max_bytes:
        if raise_on_oversized:
            raise OversizedFileError(
                f"git tree file {safe_error_text(rel_path)} "
                f"({size_str} bytes) exceeds max {max_bytes} bytes"
            )
        return None
    argv, git_env = git_command(repo_root, "cat-file", "blob", oid, env=env)
    return _run_command(argv, cwd=repo_root, max_stdout_bytes=max_bytes, env=git_env)


def _tree_blobs(
    repo_root: Path,
    tree_ref: str,
    rels: list[str],
    *,
    env: dict[str, str] | None = None,
) -> dict[str, str]:
    """The regular, non-symlink files among ``rels`` at ``tree_ref``.

    Maps each to its blob's id. As in _git_tree_entry, ls-tree runs without
    -r, so a path that is a directory at ``tree_ref`` lists as one tree
    entry; it runs once for each group of names that fits in
    MAX_PATHSPEC_CHARS. It reads trees only, without -l: in a partial clone,
    a blob's size would be fetched, one blob at a time.
    """
    wanted = set(rels)
    blobs: dict[str, str] = {}

    def list_group(specs: list[str]) -> None:
        argv, git_env = git_command(
            repo_root, "ls-tree", "--full-tree", "-z", tree_ref, "--", *specs, env=env
        )
        out = _run_command(names_as_given(argv), cwd=repo_root, env=git_env)
        for rec in out.split(b"\x00"):
            meta, sep, path_bytes = rec.partition(b"\t")
            entry_path = path_bytes.decode("utf-8", "surrogateescape")
            if not sep or entry_path not in wanted:
                continue
            parts = meta.decode("ascii", "replace").split()
            if (
                len(parts) == 3
                and parts[0] in ("100644", "100755")
                and parts[1] == "blob"
                and _GIT_OID_RE.match(parts[2])
            ):
                blobs[entry_path] = parts[2]

    group: list[str] = []
    group_chars = 0
    for rel in rels:
        validate_repo_relative_path(rel)
        spec = f":(literal){rel}"
        if group and group_chars + len(spec) > MAX_PATHSPEC_CHARS:
            list_group(group)
            group, group_chars = [], 0
        group.append(spec)
        group_chars += len(spec)
    if group:
        list_group(group)
    return blobs


class _BatchBlobs:
    """``git cat-file --batch`` output, parsed as it arrives.

    Hands each object to ``on_blob`` once it's whole, holding no more than
    one at a time; each must be one of ``oids``, in order. One larger than
    ``max_size`` goes to ``on_oversized`` instead, and its bytes are passed
    over unheld. An object git reports missing is an error, as a failed
    ``git cat-file blob`` is.
    """

    def __init__(
        self,
        oids: list[str],
        max_size: int,
        on_blob: Callable[[str, bytes], None],
        on_oversized: Callable[[str], None],
    ) -> None:
        self._oids = iter(oids)
        self._max_size = max_size
        self._on_blob = on_blob
        self._on_oversized = on_oversized
        self._buf = bytearray()
        self._object: tuple[str, int] | None = None
        self._skip = 0  # Bytes of an oversized object, and its newline, left.

    def feed(self, chunk: bytes) -> None:
        self._buf += chunk
        while True:
            if self._skip:
                passed = min(self._skip, len(self._buf))
                del self._buf[:passed]
                self._skip -= passed
                if self._skip:
                    return
            if self._object is None:
                end = self._buf.find(b"\n")
                if end < 0:
                    if len(self._buf) > 256:
                        raise ChecksError("unexpected git cat-file --batch output")
                    return
                header = bytes(self._buf[:end]).split(b" ")
                del self._buf[: end + 1]
                oid = next(self._oids, None)
                if oid is None or header[0] != oid.encode("ascii"):
                    raise ChecksError("unexpected git cat-file --batch output")
                if len(header) == 2 and header[1] == b"missing":
                    raise ChecksError("cannot read a changed file's contents from git")
                if len(header) != 3 or header[1] != b"blob" or not header[2].isdigit():
                    raise ChecksError("unexpected git cat-file --batch output")
                if int(header[2]) > self._max_size:
                    self._on_oversized(oid)
                    self._skip = int(header[2]) + 1
                    continue
                self._object = (oid, int(header[2]))
            oid, size = self._object
            if len(self._buf) < size + 1:
                return
            data = bytes(self._buf[:size])
            del self._buf[: size + 1]
            self._object = None
            self._on_blob(oid, data)

    def finish(self) -> None:
        if (
            self._object is not None
            or self._skip
            or self._buf
            or next(self._oids, None)
        ):
            raise ChecksError("truncated git cat-file --batch output")


class _ContentCapReached(Exception):
    """Raised by a reader of file contents once the content-read cap is met."""


def _read_tree_blobs(
    repo_root: Path,
    oids: list[str],
    on_blob: Callable[[str, bytes], None],
    on_oversized: Callable[[str], None],
    *,
    env: dict[str, str] | None = None,
) -> None:
    """Hand each blob in ``oids`` to ``on_blob``, read by one git process.

    A blob over MAX_CONTENT_FILE_BYTES goes to ``on_oversized`` instead, and
    the output is parsed as it arrives (see _BatchBlobs). In a partial clone
    git fetches each missing blob in turn, so the command gets
    MAX_COMMAND_TIMEOUT_S for each blob, as one command per file would.
    """
    if not oids:
        return
    batch = _BatchBlobs(oids, MAX_CONTENT_FILE_BYTES, on_blob, on_oversized)
    argv, git_env = git_command(repo_root, "cat-file", "--batch", env=env)
    _run_command(
        argv,
        cwd=repo_root,
        timeout=MAX_COMMAND_TIMEOUT_S * len(oids),
        env=git_env,
        stdin="".join(f"{oid}\n" for oid in oids).encode("ascii"),
        stdout_sink=batch.feed,
    )
    batch.finish()


@dataclass
class _BlockPlan:
    """One guidance block, matched against the changed paths in two steps.

    _plan_block matches its globs and names the files whose contents it
    needs; _scan_contents reads each such file once, for every block, and
    _finish_block decides the match.
    """

    lens: str
    category: str
    key: str
    data: dict[str, Any]
    globs: list[str]
    mode: str
    glob_matched: list[str]
    patterns: list[tuple[str, re.Pattern[str]]]
    candidates: list[str]
    content_matches: set[tuple[str, str]]


def _scan_contents(
    repo_root: Path,
    plans: list[_BlockPlan],
    *,
    tree_ref: str | None,
    env: dict[str, str] | None,
) -> tuple[set[str], list[str]]:
    """Match each block's detect_content patterns, reading each file once.

    Files are read from ``tree_ref`` when given, else from the working tree,
    in sorted order. Returns the files too large to scan (over
    MAX_CONTENT_FILE_BYTES) and those past the content-read cap: after
    MAX_CONTENT_READ_FILES files or MAX_CONTENT_READ_BYTES bytes, no more are
    read.
    """
    wanted: dict[str, list[_BlockPlan]] = {}
    for plan in plans:
        for rel in plan.candidates:
            wanted.setdefault(rel, []).append(plan)

    def scan(rel: str, raw: bytes) -> None:
        text = raw.decode("utf-8", errors="ignore")
        if not text:
            return
        for plan in wanted[rel]:
            for pat, regex in plan.patterns:
                if regex.search(text):
                    plan.content_matches.add((rel, pat))

    oversized: set[str] = set()
    capped: list[str] = []
    files_read = bytes_read = 0

    def under_cap() -> bool:
        return (
            files_read < MAX_CONTENT_READ_FILES and bytes_read < MAX_CONTENT_READ_BYTES
        )

    order = sorted(wanted)
    if tree_ref is None:
        for rel in order:
            if not under_cap():
                capped.append(rel)
                continue
            try:
                raw = _read_repo_regular_file(
                    repo_root,
                    rel,
                    max_bytes=MAX_CONTENT_FILE_BYTES,
                    raise_on_oversized=True,
                )
            except OversizedFileError:
                # Reported, not fatal: a large lock file is common in a diff.
                oversized.add(rel)
                continue
            if raw is not None:
                files_read += 1
                bytes_read += len(raw)
                scan(rel, raw)
        return oversized, capped

    blobs = _tree_blobs(repo_root, tree_ref, order, env=env)
    by_oid: dict[str, list[str]] = {}
    for rel in order:
        if rel in blobs:
            by_oid.setdefault(blobs[rel], []).append(rel)
    # Read in full before any is scanned, so the time scanning takes doesn't
    # count against git's timeout; the cap bounds what is held. Once it's
    # met, git is stopped: the rest isn't read.
    contents: dict[str, bytes] = {}
    too_large: set[str] = set()

    def take(oid: str, raw: bytes) -> None:
        nonlocal files_read, bytes_read
        if not under_cap():
            raise _ContentCapReached
        files_read += len(by_oid[oid])
        bytes_read += len(raw) * len(by_oid[oid])
        contents[oid] = raw

    try:
        _read_tree_blobs(repo_root, list(by_oid), take, too_large.add, env=env)
    except _ContentCapReached:
        pass
    for oid, rels in by_oid.items():
        if oid in too_large:
            oversized.update(rels)
        elif oid not in contents:
            capped.extend(rels)
        else:
            raw = contents.pop(oid)
            for rel in rels:
                scan(rel, raw)
    return oversized, sorted(capped)


def _normalize_code_checks(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        norm: dict[str, Any] = {
            "id": item.get("id", ""),
            "title": item.get("title", ""),
            "pattern": item.get("pattern", ""),
            "failureMode": item.get("failure_mode", ""),
            "fix": item.get("fix", ""),
            "lens": item.get("lens", ""),
            "severity": item.get("severity", ""),
        }
        for opt in ("kind", "tier"):
            if opt in item:
                norm[opt] = item[opt]
        out.append(norm)
    return out


def _normalize_focus_areas(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        norm: dict[str, Any] = {
            "area": item.get("area", ""),
            "description": item.get("description", ""),
            "lens": item.get("lens", ""),
        }
        if "why" in item:
            norm["why"] = item["why"]
        out.append(norm)
    return out


def _normalize_change_type_signals(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        patterns = item.get("patterns", [])
        out.append(
            {
                "type": item.get("type", ""),
                "patterns": list(patterns) if isinstance(patterns, list) else [],
            }
        )
    return out


def _normalize_security_checks(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        norm: dict[str, Any] = {
            "id": item.get("id", ""),
            "title": item.get("title", ""),
            "pattern": item.get("pattern", ""),
            "secureAlternative": item.get("secure_alternative", ""),
            "owasp": item.get("owasp", ""),
            "severityIfFound": item.get("severity_if_found", ""),
        }
        for opt in ("kind", "tier"):
            if opt in item:
                norm[opt] = item[opt]
        out.append(norm)
    return out


def _plan_block(
    *,
    lens: str,
    category: str,
    key: str,
    data: dict[str, Any],
    changed_paths: list[str],
) -> _BlockPlan:
    """Match one platform guidance block's globs, and name the files to scan.

    Follows ``generate.py``'s ``detect_mode`` semantics:
    - ``files`` (default): ``detect_files`` decides when non-empty;
      ``detect_content`` runs only when ``detect_files`` is empty.
    - ``all``: both ``detect_files`` and on-disk ``detect_content`` must match.
    - ``any``: either ``detect_files`` or on-disk ``detect_content`` matches.
    """
    globs = data.get("detect_files") or []
    contents = data.get("detect_content") or []
    mode = data.get("detect_mode", "files")
    raw_exts = data.get("detect_content_exts") or CONTENT_EXTS
    exts = frozenset(ext.lower() for ext in raw_exts)

    glob_matched = [
        rel for rel in changed_paths if any(glob_match(rel, g) for g in globs)
    ]

    if not contents:
        content_candidates: list[str] = []
    elif mode == "all":
        content_candidates = glob_matched
    elif mode == "any":
        content_candidates = changed_paths
    else:
        content_candidates = changed_paths if not globs else []

    candidates = [
        rel for rel in content_candidates if PurePosixPath(rel).suffix.lower() in exts
    ]
    patterns = (
        [(pat, re.compile(pat, re.MULTILINE)) for pat in contents]
        if content_candidates
        else []
    )
    return _BlockPlan(
        lens=lens,
        category=category,
        key=key,
        data=data,
        globs=globs,
        mode=mode,
        glob_matched=glob_matched,
        patterns=patterns,
        candidates=candidates,
        content_matches=set(),
    )


def _finish_block(plan: _BlockPlan) -> dict[str, Any] | None:
    """The block, once _scan_contents has matched its patterns, or None."""
    globs, mode = plan.globs, plan.mode
    glob_matched, content_matches = plan.glob_matched, plan.content_matches
    content_paths = {rel for rel, _ in content_matches}
    if mode == "all":
        hit = bool(globs) and bool(glob_matched) and bool(content_matches)
        matched_paths = sorted(content_paths)
    elif mode == "any":
        hit = bool(glob_matched) or bool(content_matches)
        matched_paths = sorted(set(glob_matched) | content_paths)
    elif globs:
        hit = bool(glob_matched)
        matched_paths = sorted(set(glob_matched))
    else:
        hit = bool(content_matches)
        matched_paths = sorted(content_paths)

    if not hit:
        return None

    data = plan.data
    matched_content = [
        {"path": rel, "pattern": pat} for rel, pat in sorted(content_matches)
    ]
    block: dict[str, Any] = {
        "lens": plan.lens,
        "category": plan.category,
        "key": plan.key,
        "name": data.get("name", plan.key),
        "matchedPaths": matched_paths,
        "matchedContent": matched_content,
    }
    if plan.lens == "code":
        block["checks"] = _normalize_code_checks(data.get("preflight_checks"))
        block["focusAreas"] = _normalize_focus_areas(data.get("focus_areas"))
        block["changeTypeSignals"] = _normalize_change_type_signals(
            data.get("change_type_signals")
        )
    else:
        block["checks"] = _normalize_security_checks(data.get("checklist"))
    return block


# A file name of more bytes than this has more than findings.MAX_PATH_LENGTH
# characters however it's encoded, so the path rule refuses it; a listing
# keeps only its start.
MAX_NAME_BYTES = 4 * findings.MAX_PATH_LENGTH
# Room for a --numstat record's counts and tabs before its name.
_MAX_RECORD_BYTES = MAX_NAME_BYTES + 64


class _NulRecords:
    """Split output that ends each record with NUL, as git's ``-z`` writes it.

    Fed a chunk at a time, it hands each record to ``on_record`` as it ends.
    A record is kept only up to ``_MAX_RECORD_BYTES + 1`` bytes, so one past
    that length reaches ``on_record`` cut short, and longer than the limit.
    """

    def __init__(self, on_record: Callable[[bytes], None]) -> None:
        self._on_record = on_record
        self._record = bytearray()

    def feed(self, chunk: bytes) -> None:
        *ended, rest = chunk.split(b"\x00")
        for part in ended:
            self._add(part)
            raw = bytes(self._record)
            self._record.clear()
            self._on_record(raw)
        self._add(rest)

    def finish(self) -> None:
        """Hand on a last record that no NUL ended."""
        if self._record:
            raw = bytes(self._record)
            self._record.clear()
            self._on_record(raw)

    def _add(self, part: bytes) -> None:
        room = _MAX_RECORD_BYTES + 1 - len(self._record)
        if room > 0:
            self._record += part[:room]


def _safe_listed_name(raw: bytes) -> str | None:
    """A listed file name, or None for one _is_safe_repo_path refuses."""
    if len(raw) > MAX_NAME_BYTES:
        return None
    rel = raw.decode("utf-8", "surrogateescape")
    return rel if _is_safe_repo_path(rel) else None


class _ChangedNames:
    """A diff's changed file names, from ``git diff --name-only -z``.

    Names _is_safe_repo_path accepts are counted in ``total`` and kept,
    sorted, in ``paths``: all of them, or with ``keep``, only the first
    ``keep``, so a diff of any size costs bounded memory. Refused names are
    only counted, in ``unsafe``. git lists a name once, in sorted order; one
    listed twice in a row counts once.
    """

    def __init__(self, keep: int | None = None) -> None:
        self.keep = keep
        self.paths: list[str] = []
        self.total = 0
        self.unsafe = 0
        self._last: bytes | None = None
        self._records = _NulRecords(self._add)

    def feed(self, chunk: bytes) -> None:
        self._records.feed(chunk)

    def finish(self) -> None:
        self._records.finish()
        self._trim()

    def _add(self, raw: bytes) -> None:
        if not raw or raw == self._last:
            return
        # A name cut short may match the one before it, and is another name.
        self._last = raw if len(raw) <= MAX_NAME_BYTES else None
        rel = _safe_listed_name(raw)
        if rel is None:
            self.unsafe += 1
            return
        self.total += 1
        self.paths.append(rel)
        if self.keep is not None and len(self.paths) >= 2 * max(self.keep, 1):
            self._trim()

    def _trim(self) -> None:
        self.paths = sorted(set(self.paths))[: self.keep]


class _DiffStats:
    """Per-file line counts, from ``git diff --numstat -z``.

    Files whose (new) names _is_safe_repo_path accepts are counted in
    ``total``, their lines in ``additions`` and ``deletions``, and listed in
    ``entries``: all of them, in git's order, or with ``keep``, only the
    first ``keep`` by name. A file with a refused name isn't listed; it is
    counted, with its lines, in ``unsafe``.
    """

    def __init__(self, keep: int | None = None) -> None:
        self.keep = keep
        self.entries: list[_FileStat] = []
        self.total = 0
        self.additions = 0
        self.deletions = 0
        self.unsafe = _UnsafeStats()
        # A rename or copy's counts, while its two names are read.
        self._rename: tuple[bytes, bytes] | None = None
        self._names: list[bytes] = []
        self._records = _NulRecords(self._add)

    def feed(self, chunk: bytes) -> None:
        self._records.feed(chunk)

    def finish(self) -> None:
        self._records.finish()
        if self._rename is not None:
            raise ChecksError("truncated rename record in git diff --numstat -z")
        self._trim()

    def _add(self, raw: bytes) -> None:
        if self._rename is not None:
            self._names.append(raw)
            if len(self._names) == 2:
                # The old name of a rename or copy is never shown.
                (add_tok, del_tok), new_name = self._rename, self._names[1]
                self._rename = None
                self._names = []
                self._entry(add_tok, del_tok, new_name)
            return
        parts = raw.split(b"\t", 2)
        if len(parts) != 3:
            raise ChecksError("malformed git diff --numstat -z record")
        add_tok, del_tok, name = parts
        if name == b"":
            self._rename = (add_tok, del_tok)
        else:
            self._entry(add_tok, del_tok, name)

    def _entry(self, add_tok: bytes, del_tok: bytes, name: bytes) -> None:
        rel = _safe_listed_name(name)
        hint = rel if rel is not None else "a path with an unsafe name"
        if add_tok == b"-" and del_tok == b"-":
            additions, deletions, binary = 0, 0, True
        else:
            additions = _parse_numstat_int(add_tok, path_hint=hint)
            deletions = _parse_numstat_int(del_tok, path_hint=hint)
            binary = False
        if rel is None:
            self.unsafe = _UnsafeStats(
                files=self.unsafe.files + 1,
                additions=self.unsafe.additions + additions,
                deletions=self.unsafe.deletions + deletions,
                binary=self.unsafe.binary + binary,
            )
            return
        self.total += 1
        self.additions += additions
        self.deletions += deletions
        self.entries.append(
            _FileStat(path=rel, additions=additions, deletions=deletions, binary=binary)
        )
        if self.keep is not None and len(self.entries) >= 2 * max(self.keep, 1):
            self._trim()

    def _trim(self) -> None:
        if self.keep is not None:
            by_path = {entry.path: entry for entry in self.entries}
            self.entries = [by_path[rel] for rel in sorted(by_path)[: self.keep]]


def _git_diff_listing(
    repo_root: Path,
    diff_range: str,
    option: str,
    sink: _ChangedNames | _DiffStats,
    *,
    env: dict[str, str] | None,
    snapshot: str | None,
) -> None:
    """Feed ``git diff <option> -z`` for ``diff_range`` to ``sink``.

    With ``keep``, the sink bounds what it holds, so git's output is read as
    it comes, of any size; without, it's read whole, and a listing past
    MAX_COMMAND_STDOUT_BYTES is refused, naming the command, as too large.
    ``snapshot``: see :func:`_snapshot_revs`.
    """
    revs = _snapshot_revs(diff_range, snapshot)
    with _index_for_diff(repo_root, revs, env) as index:
        argv, git_env = git_command(
            repo_root, "diff", option, "-z", *revs, "--", env=env, index_file=index
        )
        if sink.keep is not None:
            _run_command(argv, cwd=repo_root, env=git_env, stdout_sink=sink.feed)
        else:
            try:
                sink.feed(_run_command(argv, cwd=repo_root, env=git_env))
            except OutputTooLargeError as exc:
                raise ChecksError(
                    f"git diff {option} lists more changed files than vld8 reads "
                    f"({MAX_COMMAND_STDOUT_BYTES} bytes of names); narrow the range, "
                    "or review it with vld8 review prepare, which caps the files "
                    "it reviews"
                ) from exc
    sink.finish()


def _snapshot_revs(diff_range: str, snapshot: str | None) -> list[str]:
    """The revisions ``git diff`` compares: ``diff_range``, or it and a tree.

    ``snapshot`` is a tree that saved the working tree, for a single ref to be
    diffed against in place of the working tree itself; such a diff never
    reads the index or the working tree.
    """
    _validate_diff_range(diff_range)
    if snapshot is None:
        return [diff_range]
    if ".." in diff_range or not _GIT_OID_RE.match(snapshot):
        raise ChecksError("a snapshot is a tree id, diffed against a single ref")
    return [diff_range, snapshot]


def _index_for_diff(
    repo_root: Path, revs: list[str], env: Mapping[str, str] | None
) -> contextlib.AbstractContextManager[Path | None]:
    """index_copy_for_diff for a diff of ``revs``; none for a tree's diff."""
    if len(revs) > 1:
        return contextlib.nullcontext(None)
    return index_copy_for_diff(repo_root, revs[0], env)


def _git_changed_paths(
    repo_root: Path,
    diff_range: str,
    *,
    env: dict[str, str] | None = None,
    snapshot: str | None = None,
) -> tuple[list[str], int]:
    """The paths the diff changes, and how many it left out (_is_safe_repo_path).

    ``snapshot``: see :func:`_snapshot_revs`.
    """
    names = _git_changed_names(repo_root, diff_range, env=env, snapshot=snapshot)
    return names.paths, names.unsafe


def _git_changed_names(
    repo_root: Path,
    diff_range: str,
    *,
    keep: int | None = None,
    env: dict[str, str] | None = None,
    snapshot: str | None = None,
) -> _ChangedNames:
    """The files the diff changes, as _ChangedNames counts and keeps them."""
    names = _ChangedNames(keep)
    _git_diff_listing(
        repo_root, diff_range, "--name-only", names, env=env, snapshot=snapshot
    )
    return names


def select_checks(
    *,
    changed: list[str] | None = None,
    diff_range: str | None = None,
    lens: str = "both",
    repo: str | Path = ".",
    tree_ref: str | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Select applicable peer-review and/or security guidance blocks.

    ``changed`` files are read from ``tree_ref``, a commit or a tree, when
    given, else from the working tree.
    """
    if (changed is None) == (diff_range is None):
        raise ChecksError("exactly one of changed or diff_range must be provided")
    if lens not in VALID_LENSES:
        raise ChecksError(
            f"invalid lens {safe_error_text(lens)}; "
            f"expected one of: {', '.join(sorted(VALID_LENSES))}"
        )

    repo_root, repo_label = resolve_repo_root(
        repo, toplevel=diff_range is not None, env=env
    )
    unsafe_paths = 0
    if changed is not None:
        if not changed:
            raise ChecksError("changed must include at least one path")
        mode = "changed"
        changed_paths = sorted({validate_repo_relative_path(p) for p in changed})
        # Pinned once, so every file is read from the same tree.
        effective_tree_ref = (
            None if tree_ref is None else _resolve_tree(repo_root, tree_ref, env=env)
        )
    else:
        assert diff_range is not None
        if tree_ref is not None:
            raise ChecksError("tree_ref cannot be combined with diff_range")
        mode = "diff"
        pinned, effective_tree_ref = _pin_diff_range(repo_root, diff_range, env=env)
        changed_paths, unsafe_paths = _git_changed_paths(repo_root, pinned, env=env)

    guidance_sources: list[tuple[str, Path]] = []
    if lens in ("code", "both"):
        guidance_sources.append(("code", paths.PEER_GUIDANCE))
    if lens in ("security", "both"):
        guidance_sources.append(("security", paths.SECURITY_GUIDANCE))

    plans: list[_BlockPlan] = []
    for active_lens, guidance_path in guidance_sources:
        guidance = _load_guidance(guidance_path)
        for category, platforms in guidance.items():
            if category in _NON_PLATFORM_SECTIONS or not isinstance(platforms, dict):
                continue
            for key, pdata in platforms.items():
                if not isinstance(pdata, dict):
                    continue
                plans.append(
                    _plan_block(
                        lens=active_lens,
                        category=category,
                        key=key,
                        data=pdata,
                        changed_paths=changed_paths,
                    )
                )
    # Each file is read once, for every block that scans it.
    oversized, capped = _scan_contents(
        repo_root, plans, tree_ref=effective_tree_ref, env=env
    )
    blocks: list[dict[str, Any]] = []
    all_matched: set[str] = set()
    for plan in plans:
        block = _finish_block(plan)
        if block is not None:
            blocks.append(block)
            all_matched.update(block["matchedPaths"])

    blocks.sort(key=lambda b: (b["lens"], b["category"], b["key"]))
    unmatched_paths = sorted(p for p in changed_paths if p not in all_matched)

    return {
        "schemaVersion": SCHEMA_VERSION,
        "lens": lens,
        "mode": mode,
        "repo": repo_label,
        "changedPaths": changed_paths,
        "unmatchedPaths": unmatched_paths,
        # Changed paths left out because their names aren't safe to print.
        "unsafePathCount": unsafe_paths,
        # Changed files too large to scan for detect_content patterns.
        "oversizedPaths": sorted(oversized),
        # Changed files past the content-read cap, so not scanned either.
        "contentCapPaths": capped,
        "blocks": blocks,
    }


def _parse_numstat_int(token: bytes, *, path_hint: str) -> int:
    try:
        value = int(token.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ChecksError(
            f"unexpected git numstat count for {safe_error_text(path_hint)}"
        ) from exc
    if value < 0:
        raise ChecksError(
            f"negative git numstat count for {safe_error_text(path_hint)}"
        )
    return value


def _parse_git_numstat_z(raw: bytes) -> tuple[list[_FileStat], _UnsafeStats]:
    """Parse ``git diff --numstat -z`` output including rename/copy records.

    A file whose (new) name _is_safe_repo_path refuses isn't listed; it is
    counted, with its lines, in the second value.
    """
    stats = _DiffStats()
    stats.feed(raw)
    stats.finish()
    return stats.entries, stats.unsafe


def _git_diff_stats(
    repo_root: Path,
    diff_range: str,
    *,
    env: dict[str, str] | None = None,
    snapshot: str | None = None,
) -> tuple[list[_FileStat], int, _UnsafeStats]:
    """Per-file stats, the commit count, and the files left out as unsafe.

    ``snapshot``: see :func:`_snapshot_revs`.
    """
    stats, commits = _git_diff_counts(repo_root, diff_range, env=env, snapshot=snapshot)
    return stats.entries, commits, stats.unsafe


def _git_diff_counts(
    repo_root: Path,
    diff_range: str,
    *,
    keep: int | None = None,
    env: dict[str, str] | None = None,
    snapshot: str | None = None,
) -> tuple[_DiffStats, int]:
    """The diff's line counts, as _DiffStats keeps them, and its commit count.

    ``snapshot``: see :func:`_snapshot_revs`.
    """
    _snapshot_revs(diff_range, snapshot)
    single_ref = ".." not in diff_range
    # A single ref diffs the working tree; its commits are counted up to the
    # HEAD of this moment, which can't move between the two commands.
    head = _resolve_commit(repo_root, "HEAD", env=env) if single_ref else None
    stats = _DiffStats(keep)
    _git_diff_listing(
        repo_root, diff_range, "--numstat", stats, env=env, snapshot=snapshot
    )

    if "..." in diff_range:
        rev_args = ["--right-only", diff_range, "--"]
    elif not single_ref:
        rev_args = [diff_range, "--"]
    else:
        rev_args = [f"{diff_range}..{head}", "--"]
    argv, git_env = git_command(repo_root, "rev-list", "--count", *rev_args, env=env)
    count_raw = _run_command(argv, cwd=repo_root, env=git_env)
    count_str = count_raw.decode("utf-8", "replace").strip()
    try:
        commits = int(count_str)
    except ValueError as exc:
        raise ChecksError(
            f"unexpected git rev-list count: {safe_error_text(count_str)}"
        ) from exc
    if commits < 0:
        raise ChecksError("git rev-list returned negative commit count")
    return stats, commits


# Duplicate keys and NaN or Infinity are refused, as findings files refuse them.
_STRICT_JSON = json.JSONDecoder(
    object_pairs_hook=findings._reject_duplicate_keys,
    parse_constant=findings._reject_json_constant,
)


def _loads_strict(text: str) -> Any:
    """json.loads, refusing duplicate keys and NaN or Infinity."""
    return json.loads(
        text,
        object_pairs_hook=findings._reject_duplicate_keys,
        parse_constant=findings._reject_json_constant,
    )


def _parse_concatenated_json_arrays(raw: bytes) -> list[dict[str, Any]]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ChecksError(
            f"gh api output is not valid UTF-8: {safe_error_text(exc)}"
        ) from exc

    decoder = _STRICT_JSON
    idx = 0
    length = len(text)
    items: list[dict[str, Any]] = []
    while idx < length:
        while idx < length and text[idx].isspace():
            idx += 1
        if idx >= length:
            break
        try:
            page, next_idx = decoder.raw_decode(text, idx)
        except (ValueError, RecursionError) as exc:
            raise ChecksError(
                f"invalid JSON from gh api: {safe_error_text(exc)}"
            ) from exc
        idx = next_idx
        if not isinstance(page, list):
            raise ChecksError("gh api PR files page must be a JSON array")
        if len(items) + len(page) > MAX_PR_LISTED_FILES:
            raise ChecksError(
                f"gh api PR files count exceeds max {MAX_PR_LISTED_FILES}"
            )
        for item in page:
            if not isinstance(item, dict):
                raise ChecksError("gh api PR file entry must be a JSON object")
            items.append(item)
    return items


def _gh_pr_stats(
    repo_root: Path,
    pr_number: int,
) -> tuple[int, int, int, int, list[_FileStat], int, object]:
    """The PR's totals, its listed files, how many files were left out, and
    the base commit gh names (``baseRefOid``, unchecked; None without one).

    A file whose name _is_safe_repo_path refuses isn't listed but is counted.
    """
    validate_pr_number(pr_number)
    pr_str = str(pr_number)
    # gh runs git to find the repository, so the caller's GIT_DIR and the
    # like would point it at another one.
    gh_env = _scrubbed_git_env()

    view_raw = _run_command(
        [
            "gh",
            "pr",
            "view",
            pr_str,
            "--json",
            "changedFiles,additions,deletions,commits,baseRefOid",
        ],
        cwd=repo_root,
        env=gh_env,
    )
    try:
        view_data = _loads_strict(view_raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise ChecksError(
            f"invalid JSON from gh pr view: {safe_error_text(exc)}"
        ) from exc
    if not isinstance(view_data, dict):
        raise ChecksError("gh pr view output must be a JSON object")

    for req in ("changedFiles", "additions", "deletions", "commits"):
        if req not in view_data:
            raise ChecksError(f"gh pr view output missing {req}")

    total_files = view_data["changedFiles"]
    total_additions = view_data["additions"]
    total_deletions = view_data["deletions"]
    for field_name, val in (
        ("changedFiles", total_files),
        ("additions", total_additions),
        ("deletions", total_deletions),
    ):
        if not findings._is_strict_int(val) or val < 0:
            raise ChecksError(f"gh pr view {field_name} must be a non-negative integer")

    raw_commits = view_data["commits"]
    if isinstance(raw_commits, list):
        commits = len(raw_commits)
    elif findings._is_strict_int(raw_commits) and raw_commits >= 0:
        commits = int(raw_commits)
    else:
        raise ChecksError("gh pr view commits must be a list or integer")

    files_raw = _run_command(
        [
            "gh",
            "api",
            "--paginate",
            f"repos/{{owner}}/{{repo}}/pulls/{pr_str}/files?per_page=100",
        ],
        cwd=repo_root,
        max_stdout_bytes=MAX_PR_API_BYTES,
        env=gh_env,
    )
    page_items = _parse_concatenated_json_arrays(files_raw)
    entries: list[_FileStat] = []
    unsafe = 0
    for item in page_items:
        filename = item.get("filename")
        if not isinstance(filename, str):
            raise ChecksError("gh api PR file entry has no filename string")
        if not _is_safe_repo_path(filename):
            unsafe += 1
            continue
        add = item.get("additions", 0)
        delete = item.get("deletions", 0)
        if not findings._is_strict_int(add) or add < 0:
            raise ChecksError(
                f"invalid PR file additions for {safe_error_text(filename)}"
            )
        if not findings._is_strict_int(delete) or delete < 0:
            raise ChecksError(
                f"invalid PR file deletions for {safe_error_text(filename)}"
            )
        entries.append(_FileStat(path=filename, additions=add, deletions=delete))

    return (
        int(total_files),
        int(total_additions),
        int(total_deletions),
        commits,
        entries,
        unsafe,
        view_data.get("baseRefOid"),
    )


def _nests_deeper_than(value: object, max_depth: int) -> bool:
    """True if ``value`` nests objects and arrays more than ``max_depth`` deep.

    The top-level container is level 1. The walk keeps one iterator per open
    container, so it can't hit the recursion limit. A copy of `vld8 map
    validate`'s, which tests/test_servicemap.py holds equal.
    """
    if not isinstance(value, (dict, list)):
        return False
    stack = [iter(value.values() if isinstance(value, dict) else value)]
    while stack:
        if len(stack) > max_depth:
            return True
        for child in stack[-1]:
            if isinstance(child, (dict, list)):
                stack.append(iter(child.values() if isinstance(child, dict) else child))
                break
        else:
            stack.pop()
    return False


def _map_validator() -> Any:
    """vld8's bundled map validator, loaded as a module; ValueError if missing.

    Imported here, not at the top: evidence imports servicemap, which imports
    this module.
    """
    from . import evidence

    return evidence._map_validator()


def _follows_rules_below_1_2(data: dict[str, Any]) -> bool:
    """Whether the map declares a schema version below 1.2, as the validator reads it.

    The validator's own test, so a map is legacy here exactly when `vld8 map
    validate` reports 1.2's rules on it as warnings. A missing validator reads
    as no: the map is then held to 1.2's rules.
    """
    try:
        return bool(_map_validator().follows_rules_below_1_2(data))
    except ValueError:
        return False


def parse_service_map(raw: bytes, label: str, warnings: list[str]) -> dict[str, Any]:
    """The service map in ``raw``, read as every vld8 command reads a map.

    ChecksError, naming ``label``, for a map that can't be used: not UTF-8, not
    JSON, nested more than MAX_SERVICEMAP_DEPTH levels deep, not an object, or
    with a ``components`` that isn't an array. A missing ``components`` is no
    components. A duplicate key, or NaN or Infinity, is refused too, unless the
    map declares a schema version below 1.2: 2.0.1 read such a map as json.loads
    does, so it is read that way, the last value of a key winning, with a
    warning, as `vld8 map validate` warns.
    """
    # What strict JSON refuses: the first one found, and how 2.0.1 read it.
    # The key isn't named: it could be a credential, and the text goes into
    # prepare.json, the prompt and size's output. `vld8 map validate` names it.
    problems: list[tuple[str, str]] = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in items:
            if key in obj and not problems:
                problems.append(("duplicate JSON key", "the key's last value"))
            obj[key] = value
        return obj

    def constant(token: str) -> float:
        if not problems:
            problems.append(
                (f"non-standard JSON constant {token}", f"{token} as a number")
            )
        return float(token)

    too_deep = f"{label} nests more than {MAX_SERVICEMAP_DEPTH} levels deep"
    try:
        data = json.loads(
            raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant
        )
    except RecursionError:
        raise ChecksError(too_deep) from None
    except ValueError as exc:
        # UnicodeDecodeError and JSONDecodeError are ValueErrors.
        raise ChecksError(f"invalid JSON in {label}: {safe_error_text(exc)}") from exc
    if _nests_deeper_than(data, MAX_SERVICEMAP_DEPTH):
        raise ChecksError(too_deep)
    if not isinstance(data, dict):
        raise ChecksError(f"{label} root must be a JSON object")
    if not isinstance(data.get("components", []), list):
        raise ChecksError(f"{label} components must be a JSON array")
    if problems:
        problem, reading = problems[0]
        if not _follows_rules_below_1_2(data):
            raise ChecksError(f"invalid JSON in {label}: {problem}")
        warnings.append(
            f"{label} has a {problem}, which schema 1.2 refuses; as it declares an "
            f"older schema, it is read as 2.0.1 read it, with {reading}"
        )
    return data


def _component_label(comp: dict[str, Any]) -> str | None:
    """The label vld8 gives a component: its name, else its id; None for neither."""
    for key in ("name", "id"):
        value = comp.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def component_label_problem(label: str) -> str | None:
    """Why vld8 won't use ``label`` as a component's label, or None.

    It must hold no control character (a tab, U+2028 and U+2029 included) and
    no unpaired surrogate, and be at most findings.MAX_IDENTIFIER_LENGTH
    characters once stripped. `vld8 map validate` keeps a copy
    (_component_label_error), which tests/test_servicemap.py holds equal.
    """
    if findings._has_control_char(label):
        return "has a control character"
    if findings._has_surrogate(label):
        return "has an unpaired UTF-16 surrogate"
    if len(label.strip()) > findings.MAX_IDENTIFIER_LENGTH:
        return f"is longer than {findings.MAX_IDENTIFIER_LENGTH} characters"
    return None


def _component_paths(comp: dict[str, Any]) -> list[tuple[str, str]]:
    """``(key, path)`` for each string path a component names, as written."""
    found = [(key, comp[key]) for key in ("path", "root_path") if key in comp]
    multi = comp.get("paths")
    if isinstance(multi, list):
        found.extend((f"paths[{i}]", p) for i, p in enumerate(multi))
    return [(key, value) for key, value in found if isinstance(value, str)]


def _clean_component_path(raw: str) -> str:
    """A component path as vld8 reads it; "" for none, "." for the root."""
    return _LEADING_DOT_SLASH_RE.sub("", raw.strip().rstrip("/"))


def _component_path_problem(cleaned: str) -> str | None:
    """Why vld8 won't take a cleaned component path, or None."""
    if cleaned in ("", "."):
        return None
    errors: list[str] = []
    findings._validate_repo_relative_path(cleaned, "path", errors)
    return errors[0].removeprefix("path: ") if errors else None


def _map_repo_name(
    data: dict[str, Any], repo_root: Path
) -> tuple[list[str], str | None]:
    """The repositories a map declares, and which of them this checkout is.

    Only for a map of schema 1.1 or later that declares several: this
    checkout is named as `vld8 map hash` and `--check-evidence` name it, by
    the origin remote, then the directory's name, and is None when neither
    tells. ``([], None)`` for any other map, whose components are all used.
    """
    repos = data.get("repositories")
    if not isinstance(repos, list) or len(repos) < 2:
        return [], None
    try:
        validator = _map_validator()
    except ValueError:
        return [], None
    from . import evidence

    version = validator._rules_version(data.get("schema_version", ""))
    if version is None or version[:2] < (1, 1):
        return [], None
    declared = validator._declared_repos(data, True)
    current = validator.resolve_repo_name(
        data,
        True,
        repo_root,
        origin_lookup=functools.partial(evidence._origin_repo_name, validator),
    )
    return declared, current


def _name_left_out(left_out: dict[str, str], comp: dict[str, Any], why: str) -> None:
    for key in ("id", "name"):
        value = comp.get(key)
        if isinstance(value, str) and value.strip():
            left_out.setdefault(value.strip(), why)


def usable_service_map(
    data: dict[str, Any],
    *,
    label: str,
    repo_root: Path,
    warnings: list[str],
) -> tuple[dict[str, Any], dict[str, str]]:
    """The map as vld8 partitions and scopes by it, and why components were left out.

    What vld8 leaves out, each time with a warning, never silently:
    - a component of another repository in a map of several, by its
      ``source_repo`` (when the checkout can't be named among them, every
      component is used, with a warning);
    - a component whose label (component_label_problem) vld8 won't use;
    - a path vld8 won't take as repo-relative, from its component.
    Stubs and external components hold no code here and are used as before.
    The second value maps each left-out component's id and name to why, and
    a component's whose every path vld8 left out to the first one's reason.
    """
    components = data.get("components", [])
    declared, current = _map_repo_name(data, repo_root)
    left_out: dict[str, str] = {}
    named: list[str] = []
    unnamed = 0
    other_repo = 0
    kept: list[Any] = []

    def note(msg: str) -> None:
        nonlocal unnamed
        if len(named) < MAX_SERVICEMAP_NAMED:
            named.append(msg)
        else:
            unnamed += 1

    for idx, comp in enumerate(components):
        if not isinstance(comp, dict) or comp.get("stub"):
            kept.append(comp)
            continue
        if comp.get("type") == "external":
            kept.append(comp)
            continue
        source = comp.get("source_repo")
        if current is not None and isinstance(source, str) and source != current:
            other_repo += 1
            _name_left_out(
                left_out, comp, f"it belongs to {safe_error_text(source, max_len=64)}"
            )
            continue
        raw_label = _component_label(comp)
        problem = None if raw_label is None else component_label_problem(raw_label)
        if problem is not None:
            why = f"its {'name' if raw_label == comp.get('name') else 'id'} {problem}"
            _name_left_out(left_out, comp, why)
            note(f"{label}: ignored components[{idx}]: {why}")
            continue
        clean = dict(comp)
        dropped: list[str] = []
        for key, raw in _component_paths(comp):
            reason = _component_path_problem(_clean_component_path(raw))
            if reason is None:
                continue
            dropped.append(f"{key} {safe_error_text(raw, max_len=64)}: {reason}")
            note(f"{label}: ignored components[{idx}].{dropped[-1]}")
            if key.startswith("paths["):
                clean["paths"] = [
                    p for p in clean["paths"] if not (isinstance(p, str) and p == raw)
                ]
            else:
                del clean[key]
        if dropped and not any(
            _clean_component_path(p) for _, p in _component_paths(clean)
        ):
            _name_left_out(left_out, comp, f"vld8 ignored its {dropped[0]}")
        kept.append(clean if dropped else comp)

    if len(declared) > 1 and current is None:
        warnings.append(
            f"{label} names several repositories, and vld8 can't tell which one "
            "this checkout is from its origin remote or its directory's name, so "
            "the components of every repository are used"
        )
    if other_repo:
        warnings.append(
            f"{label}: ignored {other_repo} component(s) of other repositories "
            f"than this one ({safe_error_text(current or '', max_len=64)})"
        )
    warnings.extend(named)
    if unnamed:
        warnings.append(
            f"{label}: ignored {unnamed} more component(s) or component path(s)"
        )
    return {**data, "components": kept}, left_out


@dataclass
class ServiceMap:
    """A service map as vld8's review commands read it, and where it came from."""

    # The map, without what vld8 left out; None for no map, or one left out.
    data: dict[str, Any] | None
    # {"source", "ref", "path"}, as prepare.json's coverage.serviceMap.
    provenance: dict[str, Any]
    # Why the whole map was left out; None when it wasn't.
    left_out: str | None = None
    # Each left-out component's id and name, and why it was left out.
    left_out_components: dict[str, str] = field(default_factory=dict)


def read_service_map_at(
    repo_root: Path, ref: str, *, env: dict[str, str] | None = None
) -> tuple[bytes | None, str | None]:
    """``servicemap.json``'s bytes at commit ``ref``, as the base side of a review.

    ``(None, None)`` when there is none; ``(None, why)`` for one vld8 won't
    read: a symlink, which it reads nowhere, or anything but a regular file.
    ChecksError for one over MAX_SERVICEMAP_BYTES or a git failure.
    """
    rel = paths.SERVICEMAP_FILE
    entry = _git_tree_entry(repo_root, ref, rel, env=env)
    if entry is None:
        return None, None
    if entry[0] == "120000":
        return None, "is a symlink, and vld8 reads no service map through one"
    raw = _regular_blob(
        repo_root,
        entry,
        rel,
        max_bytes=MAX_SERVICEMAP_BYTES,
        raise_on_oversized=True,
        env=env,
    )
    if raw is None:
        return None, "is not a regular file"
    return raw, None


def service_map_at_ref(
    repo_root: Path,
    ref: str,
    *,
    warnings: list[str],
    env: dict[str, str] | None = None,
) -> ServiceMap:
    """The repo's own ``servicemap.json`` at commit ``ref``, by the one map policy.

    A map that can't be used is left out with a warning, so the review goes on
    without it: parse_service_map's rules, the symlink rule of
    read_service_map_at, and the size cap. Its components are then held to
    usable_service_map's rules.
    """
    rel = paths.SERVICEMAP_FILE
    none = {"source": "none", "ref": ref, "path": None}
    try:
        raw, why = read_service_map_at(repo_root, ref, env=env)
        if why is not None:
            raise ChecksError(f"{rel} {why}")
        if raw is None:
            return ServiceMap(None, none)
        data = parse_service_map(raw, rel, warnings)
    except ChecksError as exc:
        reason = f"ignored base-ref service map: {exc}"
        warnings.append(reason)
        return ServiceMap(None, none, left_out=reason)
    data, left_out = usable_service_map(
        data, label=rel, repo_root=repo_root, warnings=warnings
    )
    return ServiceMap(
        data, {"source": "base-ref", "ref": ref, "path": rel}, None, left_out
    )


def _load_named_service_map(
    repo_root: Path, service_map: str | Path, *, warnings: list[str]
) -> ServiceMap:
    """The map at ``service_map``, a path the user names: an error if unusable.

    A regular file, not a symlink, read by parse_service_map's rules, its
    components by usable_service_map's.
    """
    sm_path = Path(service_map)
    raw = _read_explicit_regular_file(
        sm_path, max_bytes=MAX_SERVICEMAP_BYTES, label="service map"
    )
    label = safe_error_text(sm_path.name or str(sm_path), max_len=128)
    data = parse_service_map(raw, label, warnings)
    data, left_out = usable_service_map(
        data, label=label, repo_root=repo_root, warnings=warnings
    )
    # Named as prepare names a --service-map: in the repository, or not.
    from . import trust

    source = "repo" if trust._path_reaches_repo(sm_path, repo_root) else "external"
    return ServiceMap(
        data, {"source": source, "ref": None, "path": label}, None, left_out
    )


def _pr_base_commit(repo_root: Path, oid: object, *, warnings: list[str]) -> str | None:
    """The commit a PR's base branch is at, if this clone has it; else a warning.

    ``oid`` is the ``baseRefOid`` gh named (_gh_pr_stats). `review prepare
    --pr` fetches the base branch and reads the service map there. `review
    size` fetches nothing, so it reads the map at that commit, when the clone
    already has it.
    """
    if not isinstance(oid, str) or not _GIT_OID_RE.match(oid):
        warnings.append(
            "gh named no base commit for the PR, so no service map was read from "
            "it; pass --service-map to use one"
        )
        return None
    try:
        return _resolve_commit(repo_root, oid)
    except ChecksError:
        warnings.append(
            f"the PR's base commit {oid[:12]} isn't in this clone, so no service "
            "map was read from it; fetch the PR's base branch, or pass "
            "--service-map"
        )
        return None


# A leading "./" (or "././") names the same path, as the crawls of 2.0.1 wrote
# it: it is dropped from a component path, though not from "./" alone, nor
# from ".//x", whose empty segment is still refused. `vld8 map validate` keeps
# a copy (LEADING_DOT_SLASH_RE), and tests/test_servicemap.py checks that the
# two agree.
_LEADING_DOT_SLASH_RE = re.compile(r"\A(?:\./)+(?=[^/])")


def _extract_component_prefixes(
    service_map_data: dict[str, Any] | None,
) -> list[tuple[str, str]]:
    """``(prefix, label)`` for each path of each component that holds code.

    For a map usable_service_map has passed. ChecksError for a label or a
    path that its rules leave out, which no such map holds.
    """
    if not service_map_data:
        return []
    components = service_map_data.get("components", [])
    prefixes: list[tuple[str, str]] = []
    for comp in components:
        if not isinstance(comp, dict):
            continue
        if comp.get("stub") or comp.get("type") == "external":
            continue
        raw_label = _component_label(comp)
        if raw_label is None:
            continue
        problem = component_label_problem(raw_label)
        if problem is not None:
            raise ChecksError(f"service map component label {problem}")
        label = raw_label.strip()

        for _, raw_prefix in _component_paths(comp):
            cleaned = _clean_component_path(raw_prefix)
            if not cleaned:
                continue
            if cleaned == ".":
                # A component at the repository root: "" holds every path.
                prefixes.append(("", label))
                continue
            validate_repo_relative_path(cleaned)
            prefixes.append((cleaned, label))
    return prefixes


def in_component(rel_path: str, prefix: str) -> bool:
    """Whether ``rel_path`` lies under a component prefix; "" is the root."""
    return not prefix or rel_path == prefix or rel_path.startswith(prefix + "/")


def _match_component(
    rel_path: str,
    prefixes: list[tuple[str, str]],
) -> str | None:
    """The label of the longest prefix holding ``rel_path``; None outside all.

    A path only a root component ("") holds is partitioned by directory, as
    if no component held it, so a map of one root component still splits a
    large diff: its label isn't returned for that path.
    """
    best_len = -1
    best_label: str | None = None
    for prefix, label in prefixes:
        if in_component(rel_path, prefix):
            plen = len(prefix)
            if plen > best_len or (
                plen == best_len and (best_label is None or label < best_label)
            ):
                best_len = plen
                best_label = label
    return best_label if best_len > 0 else None


def _default_partition_key(rel_path: str) -> str:
    parts = rel_path.split("/")
    return f"{parts[0]}/{parts[1]}" if len(parts) >= 2 else parts[0]


def _build_partitions(
    entries: list[_FileStat],
    service_map_data: dict[str, Any] | None,
    *,
    include_paths: bool = False,
) -> list[dict[str, Any]]:
    if not entries:
        return []
    prefixes = _extract_component_prefixes(service_map_data)
    matched_components = (
        [_match_component(e.path, prefixes) for e in entries] if prefixes else []
    )
    use_service_map = any(m is not None for m in matched_components)
    has_root = any(not prefix for prefix, _ in prefixes)
    matched_names = {m for m in matched_components if m is not None}
    fallback_name = "other"
    if fallback_name in matched_names:
        fallback_name = "unmapped"
        suffix = 2
        while fallback_name in matched_names:
            fallback_name = f"unmapped-{suffix}"
            suffix += 1

    buckets: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(entries):
        if use_service_map and matched_components[idx] is not None:
            name = matched_components[idx]
        elif use_service_map and not has_root:
            name = fallback_name
        else:
            # Outside every component's prefix but under the root component,
            # or no component matched at all: split by directory.
            name = _default_partition_key(entry.path)
        bucket = buckets.get(name)
        if bucket is None:
            bucket = {"name": name, "files": 0, "additions": 0, "deletions": 0}
            if include_paths:
                bucket["paths"] = []
            buckets[name] = bucket
        if include_paths:
            bucket["paths"].append(entry.path)
        bucket["files"] += 1
        bucket["additions"] += entry.additions
        bucket["deletions"] += entry.deletions

    return sorted(
        buckets.values(),
        key=lambda p: (-p["additions"], -p["files"], p["name"]),
    )


def _classify_size(files: int, commits: int) -> tuple[str, str, bool, list[str]]:
    if files > LARGE_FILES_THRESHOLD or commits > LARGE_COMMITS_THRESHOLD:
        reasons: list[str] = []
        if files > LARGE_FILES_THRESHOLD:
            reasons.append(f"files > {LARGE_FILES_THRESHOLD}")
        if commits > LARGE_COMMITS_THRESHOLD:
            reasons.append(f"commits > {LARGE_COMMITS_THRESHOLD}")
        return "large", "partition", True, reasons
    if files >= MEDIUM_FILES_THRESHOLD:
        return (
            "medium",
            "single-unit-sorted",
            False,
            [f"files >= {MEDIUM_FILES_THRESHOLD}"],
        )
    return "small", "single-unit", False, []


def size_review(
    *,
    diff_range: str | None = None,
    pr_number: int | None = None,
    repo: str | Path = ".",
    service_map: str | Path | None = None,
) -> dict[str, Any]:
    """Measure a diff or PR and recommend a review strategy and partitions."""
    if (diff_range is None) == (pr_number is None):
        raise ChecksError("exactly one of diff_range or pr_number must be provided")

    repo_root, _ = resolve_repo_root(repo, toplevel=True)
    warnings: list[str] = []
    sm = (
        _load_named_service_map(repo_root, service_map, warnings=warnings)
        if service_map is not None
        else None
    )

    if diff_range is not None:
        mode = "diff"
        target = diff_range
        pinned, _ = _pin_diff_range(repo_root, diff_range)
        # The left side, where `review prepare` reads the map: a range's
        # first commit, or a single ref's.
        base_ref: str | None = pinned.split("..", 1)[0]
        entries, commits, unsafe = _git_diff_stats(repo_root, pinned)
        unsafe_paths = unsafe.files
        listed_files = len(entries)
        files = listed_files + unsafe_paths
        files_truncated = False
        binary_files = sum(1 for e in entries if e.binary) + unsafe.binary
        additions = sum(e.additions for e in entries) + unsafe.additions
        deletions = sum(e.deletions for e in entries) + unsafe.deletions
    else:
        assert pr_number is not None
        mode = "pr"
        validate_pr_number(pr_number)
        target = str(pr_number)
        files, additions, deletions, commits, entries, unsafe_paths, base_oid = (
            _gh_pr_stats(repo_root, pr_number)
        )
        listed_files = len(entries)
        files_truncated = files > listed_files + unsafe_paths
        binary_files = 0
        base_ref = (
            None
            if sm is not None
            else _pr_base_commit(repo_root, base_oid, warnings=warnings)
        )

    if sm is None:
        sm = (
            service_map_at_ref(repo_root, base_ref, warnings=warnings)
            if base_ref is not None
            else ServiceMap(None, {"source": "none", "ref": None, "path": None})
        )
    tier, strategy, partition_recommended, reasons = _classify_size(files, commits)
    partitions = _build_partitions(entries, sm.data)

    return {
        "schemaVersion": SCHEMA_VERSION,
        "mode": mode,
        "target": target,
        "files": files,
        "listedFiles": listed_files,
        "filesTruncated": files_truncated,
        # Files counted but not listed: their names aren't safe to print.
        "unsafePathCount": unsafe_paths,
        "binaryFiles": binary_files,
        "additions": additions,
        "deletions": deletions,
        "commits": commits,
        "tier": tier,
        "strategy": strategy,
        "partitionRecommended": partition_recommended,
        "reasons": reasons,
        "partitions": partitions,
        # Where the map came from, and what vld8 left out of it, if anything.
        "serviceMap": sm.provenance,
        "warnings": warnings,
    }
