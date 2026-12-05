"""Obtain a ``servicemap.json`` for a target repo.

The service map is the one input the deterministic installer cannot produce on
its own: building it is an agentic crawl that only Claude can run. This module
resolves a map by the best method available to the caller:

* ``reuse``    — an existing ``servicemap.json`` at the target root is used as-is.
* ``crawl``    — run the crawl headlessly with ``claude -p``, handing it the
                 text of vld8's own servicemap skill rather than a slash
                 command, with the target's project settings, skills and
                 commands turned off, and the repo's build tools denied
                 unless --run-build-tools is passed. Requires the ``claude``
                 CLI on PATH.
* ``disabled`` — ``--no-service-map`` was passed; ignore any existing map and
                 run the generators with ``--no-service-map``.
* ``skip``     — no map found and crawl not requested; generators run with
                 ``--no-service-map``.

The ``/vld8-setup`` skill never calls ``crawl`` here — Claude is already
running, so it does the crawl itself and then hands the resulting path to the
installer via ``service_map=``.
"""

import functools
import importlib.util
import json
import os
import re
import shlex
import shutil
import site
import stat
import subprocess
import sys
import sysconfig
from dataclasses import dataclass
from pathlib import Path

from . import checks, paths
from .paths import SERVICEMAP_FILE


@dataclass
class ServiceMapResult:
    path: Path | None  # resolved servicemap.json, or None if there is no map
    method: str  # "reuse" | "crawl" | "disabled" | "skip"
    note: str  # human-readable explanation for the install summary


def _search_path() -> str:
    """PATH without its empty or relative entries.

    Such an entry names a directory relative to wherever a lookup runs. The
    crawl runs in the target, so through one, a ``claude``, ``go`` or other
    tool the repo ships would run in place of the real one.
    """
    return os.pathsep.join(d for d in os.get_exec_path() if os.path.isabs(d))


def _claude_path() -> str | None:
    """The ``claude`` CLI's absolute path, from PATH's absolute entries."""
    return shutil.which("claude", path=_search_path())


def claude_available() -> bool:
    """True if the ``claude`` CLI is on PATH (needed for a headless crawl)."""
    return _claude_path() is not None


def _existing_map(target: Path) -> Path | None:
    """The map at the target root, resolved, or None when there is none.

    The map comes with a repo that may not be trusted, so a symlink there is
    followed only to a file inside the repo, outside ``.git/``. One that leads
    elsewhere is refused with ValueError, even when it names nothing, since a
    crawl would write through it. A map the user names with ``--service-map``
    is the user's choice and isn't held to this.
    """
    candidate = target / SERVICEMAP_FILE
    if not os.path.lexists(candidate):
        return None
    root = target.resolve()
    label = f"{SERVICEMAP_FILE} in {root}"
    # A missing file resolves without raising; a loop or a chain that can't be
    # followed raises.
    try:
        resolved = checks.resolve_links(candidate)
    except OSError:
        raise ValueError(
            f"{label} is a symlink that can't be resolved; pass --service-map with "
            "the map's path to use one, or --no-service-map to go without a map"
        ) from None
    if not checks.in_repo_tree(resolved, root):
        where = (
            "into .git/"
            if checks.repo_relative(resolved, root) is not None
            else "outside the repository"
        )
        # The link's text comes from the repo, so it is escaped for the terminal.
        raise ValueError(
            f"{label} is a symlink that leads {where}, to "
            f"{checks.safe_error_text(str(resolved))}; pass --service-map with that "
            "path to use it, or --no-service-map to go without a map"
        )
    if not resolved.exists():
        return None
    if not resolved.is_file():
        raise ValueError(
            f"{label} is not a regular file; pass --no-service-map to go without a map"
        )
    return resolved


def acquire(
    target: Path,
    *,
    crawl: bool,
    service_map: Path | None = None,
    no_service_map: bool = False,
    run_build_tools: bool = False,
    log=print,
) -> ServiceMapResult:
    """Resolve a service map for ``target``.

    ``service_map`` — an explicit path overrides discovery (used by the skill,
    which crawls first and passes the result straight through).
    ``no_service_map`` — ignore any existing map and generate map-less skills.
    ``crawl`` — when True and no map exists, run the headless ``claude -p`` crawl.
    ``run_build_tools`` — let that crawl run the repo's build tools (see
    :data:`BUILD_TOOL_COMMANDS`); only with ``crawl``.
    """
    if no_service_map and (service_map is not None or crawl):
        raise ValueError(
            "--no-service-map cannot be combined with --service-map or --crawl"
        )
    if run_build_tools and not crawl:
        raise ValueError(f"{RUN_BUILD_TOOLS_ARG} only applies with --crawl")
    if no_service_map:
        return ServiceMapResult(
            None,
            "disabled",
            "service map disabled (--no-service-map) — generating map-less skills",
        )

    # Caller supplied a map explicitly (e.g. the /vld8-setup skill).
    if service_map is not None:
        resolved = service_map if service_map.is_absolute() else (target / service_map)
        if not resolved.is_file():
            raise FileNotFoundError(
                f"--service-map points at a missing file: {resolved}"
            )
        return ServiceMapResult(
            resolved, "reuse", f"using supplied service map ({resolved})"
        )

    # An existing map at the repo root is reused before considering a crawl.
    existing = _existing_map(target)
    if existing is not None:
        return ServiceMapResult(
            existing, "reuse", f"reusing existing {SERVICEMAP_FILE}"
        )

    if not crawl:
        return ServiceMapResult(
            None,
            "skip",
            "no service map — generating map-less skills "
            "(run /vld8-map then re-run to add cross-service awareness)",
        )

    # --crawl was requested but there is no map: run the headless crawl. The
    # crawl writes servicemap.json, so a symlink there that names nothing would
    # send the map wherever it points, even onto another file in the repo.
    candidate = target / SERVICEMAP_FILE
    if os.path.islink(candidate):
        raise ValueError(
            f"{SERVICEMAP_FILE} in {target.resolve()} is a symlink to "
            f"{checks.safe_error_text(str(candidate.resolve()))}, which doesn't "
            "exist, and --crawl would write the map there; remove the link, or "
            "pass --no-service-map instead of --crawl"
        )
    if not claude_available():
        raise RuntimeError(
            "--crawl needs the `claude` CLI on PATH, which was not found. "
            "Install Claude Code, omit --crawl to skip the map, or pass --service-map."
        )

    produced = _crawl(target, run_build_tools=run_build_tools, log=log)
    return ServiceMapResult(
        produced, "crawl", f"crawled service map via `claude -p` -> {produced}"
    )


# How the crawl runs claude. A slash command would run whatever the target
# repo holds under that name, as a command or as a project skill, which takes
# precedence; and project settings can add hooks and grant tool permissions.
# So the skill's text goes in on stdin, project and local settings aren't
# loaded, no skill or command can be invoked, and only MCP servers named on
# the command line (none) start. Tool permissions come from user settings,
# and the rules :func:`_crawl_argv` adds.
CRAWL_OPTIONS = (
    "-p",
    "--setting-sources",
    "user",
    "--disable-slash-commands",
    "--strict-mcp-config",
)

# The commands the map skill's Phase 1a names as running the repository's
# code, and other names for them. The crawl runs with them denied, so the
# skill's rule doesn't rest on the model alone. It is a backstop for the
# commands the skill names, not a sandbox: the skill's rule covers every build
# tool. `go list` stays allowed: the skill runs it in a form that runs none of
# the repository's code.
#
# The table's tools, which --run-build-tools lets the crawl run:
# `swift package dump-package` builds and runs Package.swift, `xcodebuild
# -list` resolves a project's Swift packages by running their manifests, and
# npm, pnpm and cargo read configuration in the repository that can name
# programs to run. Other names for them: `swift-build` and its siblings are
# swift's subcommands as programs; `xcrun` reaches swift and xcodebuild;
# `npx`, `pnpx`, `yarn` and `corepack` reach the npm ecosystem, and yarn runs a
# repository's `yarnPath`; `rustup run` reaches cargo.
BUILD_TOOL_COMMANDS = (
    "swift",
    "swift-build",
    "swift-package",
    "swift-run",
    "swift-test",
    "xcodebuild",
    "xcrun",
    "npm",
    "npx",
    "pnpm",
    "pnpx",
    "yarn",
    "corepack",
    "cargo",
    "rustup",
)
# What the skill never runs, flag or not: the go subcommands that run the
# repository's code (and `go -C` in each spelling go takes, which reaches them
# from another directory), and the other build tools it names, with the
# wrappers a repository ships. A rule for a program also matches a path that
# ends in it, so `gradlew` covers a wrapper in a subdirectory, such as
# `android/gradlew`. `bazelisk` is bazel, and `dotnet` runs MSBuild.
NEVER_RUN_COMMANDS = (
    "go run",
    "go test",
    "go generate",
    "go tool",
    "go -C",
    "go --C",
    "go -C=",
    "go --C=",
    "make",
    "gradle",
    "gradlew",
    "./gradlew",
    "mvn",
    "mvnw",
    "./mvnw",
    "bazel",
    "bazelisk",
    "msbuild",
    "dotnet",
)
RUN_BUILD_TOOLS_ARG = "--run-build-tools"

# A deep crawl of a large repo can take an hour or more. One still running
# after this long has stalled, and is stopped.
CRAWL_TIMEOUT_HOURS = 2


def _deny_rule(cmd: str) -> str:
    """The rule that denies the crawl ``cmd``, with or without arguments.

    ``:*`` matches whole words, so ``go -C:*`` misses ``go -C=dir``: a
    command ending in ``=`` takes a plain wildcard instead.
    """
    return f"Bash({cmd}*)" if cmd.endswith("=") else f"Bash({cmd}:*)"


def _crawl_argv(claude: str, run_build_tools: bool) -> list[str]:
    """The command line for a crawl, with ``claude`` the CLI's path.

    The skill's ``vld8 map`` commands are allowed, so the crawl needs no user
    rule naming this vld8's path for them. The rule goes in as JSON settings:
    on the command line, ``--allowedTools`` ends a rule at its first ``)``,
    which a path can hold.
    """
    denied = NEVER_RUN_COMMANDS
    if not run_build_tools:
        denied = BUILD_TOOL_COMMANDS + NEVER_RUN_COMMANDS
    allow = {"permissions": {"allow": [f"Bash({_vld8_command()} map:*)"]}}
    return [
        claude,
        *CRAWL_OPTIONS,
        "--settings",
        json.dumps(allow),
        "--disallowedTools",
        *(_deny_rule(cmd) for cmd in denied),
    ]


def _crawl_args(run_build_tools: bool) -> str:
    """The arguments the crawl hands vld8's map skill."""
    args = f"--path {SERVICEMAP_FILE}"
    return f"{args} {RUN_BUILD_TOOLS_ARG}" if run_build_tools else args


def _names_root(typed: Path, root: Path) -> bool:
    """True if ``typed``, or a directory above it as typed, is the directory ``root``.

    Compared by file identity, so any spelling of the root counts: one through
    a symlinked parent directory, or in another case.
    """
    for candidate in (typed, *typed.parents):
        try:
            if os.path.samefile(candidate, root):
                return True
        except OSError:
            continue
    return False


def _resolve_repo(repo: Path) -> Path:
    """``repo`` with its symlinks resolved; ValueError unless it is a directory."""
    try:
        root = checks.resolve_links(Path(repo))
    except OSError as exc:
        raise ValueError(
            f"cannot resolve the repository {checks.safe_error_text(str(repo))}: "
            f"{checks.safe_error_text(exc.strerror or exc)}"
        ) from None
    if not root.is_dir():
        raise ValueError(
            f"the repository {checks.safe_error_text(str(repo))} is not a directory"
        )
    return root


def check_map_path(raw: str, repo: Path) -> tuple[Path, bool]:
    """Where a map at ``raw`` would be read and written; ValueError to refuse it.

    The rule `vld8 install` holds the repo's own servicemap.json to, for a
    path /vld8-map is about to use. ``raw`` may not be a symlink, dangling or
    not, nor anything but a regular file. A relative path, and an absolute one
    inside ``repo``, must resolve inside ``repo`` and outside its .git/. An
    absolute path outside ``repo`` is the user's choice.

    Returns the resolved location, and whether it is an outside path that a
    symlink sends somewhere other than what was typed, which the skill then
    confirms with the user.
    """
    shown = checks.safe_error_text(raw)
    root = _resolve_repo(repo)
    path = Path(raw)
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError, NotADirectoryError:
        mode = None
    except OSError as exc:
        raise ValueError(
            f"cannot check {shown}: {checks.safe_error_text(exc.strerror or exc)}"
        ) from None
    if mode is not None and stat.S_ISLNK(mode):
        raise ValueError(
            f"{shown} is a symlink, and vld8 does not read or write through one; "
            "replace it with a regular file or pass another path"
        )
    if mode is not None and not stat.S_ISREG(mode):
        raise ValueError(f"{shown} is not a regular file")
    try:
        resolved = checks.resolve_links(path)
    except OSError as exc:
        raise ValueError(
            f"{shown} can't be resolved: {checks.safe_error_text(exc.strerror or exc)}"
        ) from None
    typed = Path(os.path.abspath(path))
    inside = not path.is_absolute() or _names_root(typed, root)
    if inside and not checks.in_repo_tree(resolved, root):
        where = (
            "into .git/"
            if checks.repo_relative(resolved, root) is not None
            else "outside the repository"
        )
        raise ValueError(
            f"{shown} leads {where}, to {checks.safe_error_text(str(resolved))}"
        )
    return resolved, not inside and resolved != typed


def _same_file(a: str | Path, b: str | Path) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _site_dirs() -> list[str]:
    """The directories this Python installs packages into."""
    dirs = [sysconfig.get_path("purelib"), sysconfig.get_path("platlib")]
    dirs += site.getsitepackages()
    dirs.append(site.getusersitepackages())
    return [d for d in dirs if d]


def _vld8_command() -> str:
    """This vld8, as a command a crawl can run.

    It names this Python by its path, never a bare ``vld8``: the crawl's shell
    looks a bare name up on its own PATH, in the target's directory, where it
    can find another installation or a file the repo ships. From a clone, the
    clone goes on PYTHONPATH, since nothing else puts it on the path, and in
    place of any the user has. An installed vld8 is already on its Python's
    path; ``-E`` keeps the user's PYTHONPATH, whose empty or relative entry
    would lead into the target, from coming first. ``-I`` would also drop the
    user site, where vld8 may be installed.
    """
    root = Path(__file__).resolve().parent.parent
    python = shlex.quote(sys.executable)
    if any(_same_file(root, d) for d in _site_dirs()):
        return f"{python} -E -P -m vld8"
    return f"PYTHONPATH={shlex.quote(str(root))} {python} -P -m vld8"


def _crawl_prompt(run_build_tools: bool = False) -> str:
    """vld8's own ``/vld8-map`` skill as one prompt, with the crawl's arguments.

    The frontmatter goes, and the arguments are filled in as Claude Code fills
    them for a skill: in place of ``$ARGUMENTS``, or after the text when it has
    no such placeholder. Each `vld8 map …` command names the vld8 running the
    crawl (see :func:`_vld8_command`).
    """
    text = paths.SERVICEMAP_SKILL.read_text(encoding="utf-8")
    if text.startswith("---\n"):
        end = text.find("\n---\n", 4)
        if end != -1:
            text = text[end + len("\n---\n") :]
    text = text.replace("`vld8 map ", f"`{_vld8_command()} map ")
    args = _crawl_args(run_build_tools)
    if "$ARGUMENTS" in text:
        return text.replace("$ARGUMENTS", args)
    return f"{text.rstrip()}\n\nARGUMENTS: {args}\n"


# How long a stopped crawl has to end the tool shells it started before it is
# killed. Claude Code puts each in its own process group, so they outlive a
# kill, and nothing outside it can reach them.
CRAWL_STOP_GRACE_SECONDS = 30


def _crawl_env() -> dict[str, str]:
    """The crawl's environment: PATH without relative entries, and no PYTHONPATH.

    A shell profile can add PYTHONPATH back, so the vld8 commands don't rest on
    this: an installed vld8 runs with ``-E``, and a clone sets its own.
    """
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PATH"] = _search_path()
    return env


def _run_crawl(argv: list[str], *, input: bytes, cwd: str, env, timeout) -> int:
    """Run the crawl's ``claude`` and return its exit status.

    When it runs past ``timeout``, or the user interrupts, it gets SIGTERM, so
    it ends the tool shells it started, and a kill only after
    :data:`CRAWL_STOP_GRACE_SECONDS`. The exception is raised again once it
    has exited.
    """
    with subprocess.Popen(argv, stdin=subprocess.PIPE, cwd=cwd, env=env) as proc:
        try:
            proc.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired, KeyboardInterrupt:
            proc.terminate()
            try:
                proc.wait(timeout=CRAWL_STOP_GRACE_SECONDS)
            except subprocess.TimeoutExpired, KeyboardInterrupt:
                proc.kill()
                proc.wait()
            raise
        return proc.returncode


def _drop_left_map(out: Path) -> str:
    """Remove what a stopped crawl left at ``out``; say what happened.

    Nothing was there before the crawl, so whatever is there now is the
    crawl's. Unlinking removes a symlink itself, never the file it names.
    """
    if not os.path.lexists(out):
        return ""
    try:
        os.unlink(out)
    except OSError as exc:
        return (
            f"; it left {out}, which couldn't be removed "
            f"({checks.safe_error_text(exc.strerror or exc)}): delete it before you "
            "re-run, since vld8 install would reuse it"
        )
    return f"; the {SERVICEMAP_FILE} it left was removed"


def _crawl(target: Path, *, run_build_tools: bool = False, log=print) -> Path:
    """Run vld8's servicemap skill headlessly with ``claude -p`` in ``target``.

    No slash command is used, and the target's project settings, skills and
    commands aren't loaded (see :data:`CRAWL_OPTIONS`). :data:`NEVER_RUN_COMMANDS`
    are denied, and so are :data:`BUILD_TOOL_COMMANDS` unless ``run_build_tools``
    is set. ``claude`` and the tools the crawl runs are looked up in PATH's
    absolute entries only, and PYTHONPATH is dropped. A crawl still running
    after :data:`CRAWL_TIMEOUT_HOURS`, or one the user interrupts, is stopped
    (see :func:`_run_crawl`), and any map it left is removed, not used. The
    map a finished crawl leaves is held to :func:`_existing_map`'s rule.
    """
    out = target / SERVICEMAP_FILE
    claude = _claude_path()
    if claude is None:
        raise RuntimeError(
            "--crawl needs the `claude` CLI on PATH, which was not found."
        )
    argv = _crawl_argv(claude, run_build_tools)
    log(
        f"  running headless crawl: {shlex.join(argv)} with vld8's map skill "
        f"({_crawl_args(run_build_tools)}), whose vld8 commands run as "
        f"{_vld8_command()} (this can take a while, and stops after "
        f"{CRAWL_TIMEOUT_HOURS} hours)…"
    )
    try:
        status = _run_crawl(
            argv,
            input=_crawl_prompt(run_build_tools).encode("utf-8"),
            cwd=str(target),
            env=_crawl_env(),
            timeout=CRAWL_TIMEOUT_HOURS * 3600,
        )
    except KeyboardInterrupt:
        _drop_left_map(out)
        raise
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"`claude -p` crawl was stopped after {CRAWL_TIMEOUT_HOURS} hours "
            f"without finishing, and no map was used{_drop_left_map(out)}."
        ) from None
    if status != 0:
        raise RuntimeError(f"`claude -p` crawl failed (exit {status}).")

    produced = _existing_map(target)
    if produced is None:
        raise RuntimeError(
            f"crawl finished but {out} was not produced. Run `vld8 install` "
            "without --crawl to install /vld8-map, run /vld8-map in Claude Code, "
            "then re-run with --service-map servicemap.json --force."
        )
    return produced


# `vld8 map hash` takes at most this many citations a run. That bounds its
# reads at this many times the validator's per-file cap, and keeps its output
# short enough for the crawl to see whole.
MAX_HASH_CITATIONS = 100
# A citation's line range: two line numbers from 1, in ASCII digits. Nine
# digits is far more lines than a file within the read cap can hold.
_CITED_RANGE_RE = re.compile(r"([1-9][0-9]{0,8})-([1-9][0-9]{0,8})", re.ASCII)
_VALIDATOR_MODULE = "_vld8_map_validator"


@functools.cache
def _map_validator():
    """vld8's bundled map validator, loaded as a module.

    `vld8 map hash` reads and hashes cited lines with the validator's own
    functions, so the hash it prints is the one `vld8 map validate
    --check-evidence` recomputes. ValueError if the validator is missing.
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


def _parse_citation(citation: str) -> tuple[str, int, int]:
    """The file and line range of a ``<file>:<start>-<end>`` citation.

    ValueError unless the range is two line numbers from 1, in order, and the
    file is a repo-relative path that :func:`checks.validate_repo_relative_path`
    accepts, outside any ``.git`` directory, and printable as it is.
    """
    shown = checks.safe_error_text(citation)
    rel, colon, span = citation.rpartition(":")
    match = _CITED_RANGE_RE.fullmatch(span)
    if not colon or match is None:
        raise ValueError(
            f"{shown}: expected <file>:<start>-<end>, with line numbers from 1"
        )
    start, end = int(match[1]), int(match[2])
    if end < start:
        raise ValueError(f"{shown}: the range ends before it starts")
    try:
        checks.validate_repo_relative_path(rel)
    except checks.ChecksError as exc:
        raise ValueError(f"{shown}: {exc}") from None
    if any(part.casefold() == ".git" for part in rel.split("/")):
        raise ValueError(f"{shown}: the file is in a .git directory")
    # The citation is printed back as it is, so a name that would have to be
    # escaped to print safely, such as one with a bidi control, is refused.
    if checks.safe_error_text(rel, max_len=1 << 16) != rel:
        raise ValueError(
            f"{shown}: the file name has a character that can't be printed as it is"
        )
    return rel, start, end


def _cited_lines(validator, root: Path, rel: str, shown: str) -> list[str]:
    """The lines of ``rel`` in ``root``, as the validator reads them for evidence.

    ValueError when the file, with its symlinks resolved, lies outside ``root``
    or in a ``.git`` directory, or the validator's reader refuses it: missing,
    not a regular file, over its size cap, or unreadable.
    """
    try:
        resolved = checks.resolve_links(root / rel)
    except OSError as exc:
        raise ValueError(
            f"{shown}: the file can't be resolved: "
            f"{checks.safe_error_text(exc.strerror or exc)}"
        ) from None
    if not checks.in_repo_tree(resolved, root) or any(
        part.casefold() == ".git" for part in resolved.relative_to(root).parts
    ):
        where = (
            "into a .git directory"
            if resolved.is_relative_to(root)
            else "outside the repository"
        )
        raise ValueError(f"{shown}: the file leads {where}")
    status, lines = validator._safe_read_evidence_lines(root, rel, {})
    if status == "ok" and lines is not None:
        return lines
    reasons = {
        "missing": "no such file in the repository",
        "escape": "the file leads outside the repository",
        "nonregular": "the file is not a regular file",
        "oversized": "the file is larger than "
        f"{validator.MAX_EVIDENCE_FILE_BYTES} bytes, the most "
        "`vld8 map validate --check-evidence` reads",
    }
    raise ValueError(f"{shown}: {reasons.get(status, 'the file cannot be read')}")


def hash_citations(repo: Path, citations: list[str]) -> list[str]:
    """``<sha256>  <citation>`` for each ``<file>:<start>-<end>`` citation, in order.

    Each file is relative to ``repo``, and the range is 1-based and inclusive.
    The lines are read and hashed by the validator's own code (see
    :func:`_map_validator`), so `vld8 map validate --check-evidence` finds
    each hash verified while the lines are unchanged. A symlink is followed
    only within ``repo``, outside any ``.git`` directory, and a file is read
    only up to the validator's size cap.

    ValueError, with one line whose untrusted parts are escaped, for more than
    :data:`MAX_HASH_CITATIONS` citations or the first one refused; nothing is
    returned then.
    """
    if len(citations) > MAX_HASH_CITATIONS:
        raise ValueError(
            f"{len(citations)} citations is more than the {MAX_HASH_CITATIONS} a "
            "run takes; split them across runs"
        )
    root = _resolve_repo(repo)
    validator = _map_validator()
    hashed: list[str] = []
    # Citations of one file usually come together, so the last file read is
    # kept, and only that one: memory stays at one file's lines.
    held: tuple[str, list[str]] | None = None
    for citation in citations:
        rel, start, end = _parse_citation(citation)
        shown = checks.safe_error_text(citation)
        if held is None or held[0] != rel:
            held = (rel, _cited_lines(validator, root, rel, shown))
        lines = held[1]
        if end > len(lines):
            raise ValueError(
                f"{shown}: the range runs past the end of the file, which has "
                f"{len(lines)} lines"
            )
        hashed.append(f"{validator.hash_lines(lines[start - 1 : end])}  {citation}")
    return hashed
