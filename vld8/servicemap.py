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

import contextlib
import heapq
import json
import os
import shlex
import shutil
import signal
import site
import stat
import subprocess
import sys
import sysconfig
import threading
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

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
# The go flags that name a program for go to run, which the repository can
# ship: `-toolexec` (on build, `list -export`, vet, fix and the rest),
# `-vettool`, `-fixtool`, and the linker's `-extld`, `-extldflags` and
# `-extar`, which go in `-ldflags`. Each is denied anywhere in a command, so
# with one dash or two, joined with `=` or not, in GOFLAGS, and after `env`.
NEVER_RUN_FLAGS = ("-toolexec", "-vettool", "-fixtool", "-extld", "-extar")
RUN_BUILD_TOOLS_ARG = "--run-build-tools"

# A deep crawl of a large repo can take an hour or more. One still running
# after this long has stalled, and is stopped.
CRAWL_TIMEOUT_HOURS = 2


def _deny_rule(cmd: str) -> str:
    """The rule that denies the crawl ``cmd``, with or without arguments.

    ``:*`` matches whole words, so ``go -C:*`` misses ``go -C=dir``: a
    command ending in ``=`` takes a plain wildcard instead. A flag, starting
    with ``-``, is denied wherever it appears in a command.
    """
    if cmd.startswith("-"):
        return f"Bash(*{cmd}*)"
    return f"Bash({cmd}*)" if cmd.endswith("=") else f"Bash({cmd}:*)"


def _crawl_argv(claude: str, run_build_tools: bool) -> list[str]:
    """The command line for a crawl, with ``claude`` the CLI's path.

    The skill's ``vld8 map`` commands are allowed, so the crawl needs no user
    rule naming this vld8's path for them. The rule goes in as JSON settings:
    on the command line, ``--allowedTools`` ends a rule at its first ``)``,
    which a path can hold.
    """
    denied = NEVER_RUN_COMMANDS + NEVER_RUN_FLAGS
    if not run_build_tools:
        denied = BUILD_TOOL_COMMANDS + denied
    allow = {"permissions": {"allow": [f"Bash({_vld8_command()} map:*)"]}}
    return [
        claude,
        *CRAWL_OPTIONS,
        "--settings",
        json.dumps(allow),
        "--disallowedTools",
        *(_deny_rule(cmd) for cmd in denied),
    ]


def _crawl_args(run_build_tools: bool, target: Path | None = None) -> str:
    """The arguments the crawl hands vld8's map skill.

    ``target`` goes in as ``--repo``: the root the skill keeps its reads, and
    the map, inside, so it never takes one from git.
    """
    args = f"--path {SERVICEMAP_FILE}"
    if target is not None:
        args += f" --repo {shlex.quote(str(target))}"
    return f"{args} {RUN_BUILD_TOOLS_ARG}" if run_build_tools else args


# `vld8 map links` output beyond this many characters wouldn't all reach the
# crawl: Claude Code shows about 30,000 characters of a command's output and
# previews the rest.
MAX_LISTED_CHARS = 20_000
# How many paths `vld8 map links` gathers before it gives up and says the list
# is incomplete, which bounds its memory and time on a tree full of links.
MAX_GATHERED_LINKS = 100_000
# Directories listed whole and not walked: a package manager fills them with
# links (pnpm spreads them over thousands of directories, a few in each), and a
# map of the repository needs nothing beneath them.
COLLAPSED_DIRECTORIES = frozenset({"node_modules"})


class Links(NamedTuple):
    """What :func:`list_links` found.

    ``lines`` are the paths to print, ``complete`` whether they are all of
    them. ``collapsed`` counts the directories listed whole so the lines fit,
    and ``unlisted`` the ones that couldn't be read. ``reason`` says why a
    list isn't complete: "budget" or "limit".
    """

    lines: list[str]
    complete: bool
    collapsed: int = 0
    unlisted: int = 0
    reason: str = ""


def _shown_name(text: str) -> str:
    """``text`` for an error message, with every hidden character escaped."""
    out = []
    for ch in text:
        code = ord(ch)
        if not checks.is_hidden_char(ch):
            out.append(ch)
        elif code <= 0xFF:
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return checks.safe_error_text("".join(out), escape_backslash=False)


def _hidden_name(name: str) -> bool:
    """True if ``name`` can't be printed as plain text: it would read as another."""
    if any(checks.is_hidden_char(ch) for ch in name):
        return True
    plain = checks.safe_error_text(name, max_len=1 << 16, escape_backslash=False)
    return plain != name


def _collapse(found: dict[tuple[str, ...], bool], budget: int) -> tuple[set, bool]:
    """Directories to list whole so the lines fit in ``budget``; whether they do.

    ``found`` maps each path to whether it is a directory, listed whole. Only
    a directory every line beneath which is a direct child can be collapsed,
    so a directory goes before any that holds it, and of those, the one that
    saves the most characters goes first. The root is never collapsed.
    """

    def width(parts, is_dir) -> int:
        return len("/".join(parts)) + (2 if is_dir else 1)

    total = sum(width(parts, is_dir) for parts, is_dir in found.items())
    # A directory's direct lines' width, and its subdirectories not collapsed.
    direct: defaultdict[tuple[str, ...], int] = defaultdict(int)
    waiting: defaultdict[tuple[str, ...], int] = defaultdict(int)
    for parts, is_dir in found.items():
        direct[parts[:-1]] += width(parts, is_dir)
        for depth in range(1, len(parts) - 1):
            direct[parts[:depth]] += 0
    for d in list(direct):
        if d:
            waiting[d[:-1]] += 1
    heap = [
        (-(direct[d] - width(d, True)), d) for d in direct if d and not waiting.get(d)
    ]
    heapq.heapify(heap)
    collapsed: set[tuple[str, ...]] = set()
    # Every collapse saves at least a character: a line's last name is longer
    # than the "/" that replaces it.
    while total > budget and heap:
        negative_saving, d = heapq.heappop(heap)
        collapsed.add(d)
        total += negative_saving
        parent = d[:-1]
        direct[parent] += width(d, True)
        waiting[parent] -= 1
        if parent and not waiting[parent]:
            heapq.heappush(heap, (-(direct[parent] - width(parent, True)), parent))
    return collapsed, total <= budget


def list_links(
    repo: Path, *, budget: int = MAX_LISTED_CHARS, limit: int = MAX_GATHERED_LINKS
) -> Links:
    """The symlinks under ``repo``, as lines that fit in ``budget``.

    The tree is walked in sorted order, so the result doesn't depend on the
    file system's. Each line is a path relative to ``repo``: a symlink, which
    isn't followed, or a directory ending in ``/``, which stands for everything
    beneath it. Such a directory is one named in :data:`COLLAPSED_DIRECTORIES`,
    one below the root that can't be listed, or one listed whole so the lines,
    each with its newline, fit in ``budget`` characters (see :func:`_collapse`).
    Nothing else is skipped but ``repo``'s own ``.git``. When the lines can't
    be made to fit, or more than ``limit`` paths are gathered, the result
    holds no lines and isn't complete.

    ValueError when ``repo`` isn't a directory or can't be listed, or a path
    to print has a name that :func:`_hidden_name` refuses: the lines are
    printed as they are, and such a name could pass for another path or hide
    text from the reader.
    """
    shown = checks.safe_error_text(str(repo))
    try:
        root = checks.resolve_links(Path(repo))
    except OSError as exc:
        raise ValueError(
            f"cannot resolve the repository {shown}: "
            f"{checks.safe_error_text(exc.strerror or exc)}"
        ) from None
    if not root.is_dir():
        raise ValueError(f"the repository {shown} is not a directory")
    found: dict[tuple[str, ...], bool] = {}  # path -> a directory listed whole
    unlisted = 0
    plain: set[str] = set()

    def add(parts: tuple[str, ...], is_dir: bool) -> None:
        for name in parts:
            if name in plain:
                continue
            if _hidden_name(name):
                raise ValueError(
                    f"{_shown_name('/'.join(parts))} in {shown} has a "
                    "name with a hidden, control or formatting character, or bytes "
                    "that aren't text, so it can't be listed as plain text; rename "
                    "it, or install without a map (`vld8 install` without --crawl)"
                )
            plain.add(name)
        found[parts] = is_dir

    pending = [root]
    while pending:
        here = pending.pop()
        try:
            with os.scandir(here) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
            kinds = [
                (entry, entry.is_symlink(), entry.is_dir(follow_symlinks=False))
                for entry in entries
                if not (here == root and entry.name == ".git")
            ]
        except OSError as exc:
            if here == root:
                raise ValueError(
                    f"cannot list the repository {shown}: "
                    f"{checks.safe_error_text(exc.strerror or exc)}"
                ) from None
            add(here.relative_to(root).parts, True)
            unlisted += 1
            continue
        subdirs = []
        for entry, is_link, is_dir in kinds:
            if is_link:
                add(Path(entry.path).relative_to(root).parts, False)
            elif is_dir and entry.name in COLLAPSED_DIRECTORIES:
                add(Path(entry.path).relative_to(root).parts, True)
            elif is_dir:
                subdirs.append(Path(entry.path))
            if len(found) > limit:
                return Links([], False, reason="limit")
        pending.extend(reversed(subdirs))
    collapsed, fits = _collapse(found, budget)
    if not fits:
        return Links([], False, reason="budget")
    lines = set()
    for parts, is_dir in found.items():
        top = next(
            (
                parts[:depth]
                for depth in range(1, len(parts))
                if parts[:depth] in collapsed
            ),
            None,
        )
        if top is not None:
            lines.add("/".join(top) + "/")
        else:
            lines.add("/".join(parts) + ("/" if is_dir else ""))
    shown_collapsed = sum(
        1
        for d in collapsed
        if not any(d[:depth] in collapsed for depth in range(1, len(d)))
    )
    return Links(sorted(lines), True, shown_collapsed, unlisted)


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


def resolve_repo(repo: str | Path) -> Path:
    """``repo`` with its symlinks resolved; ValueError unless it is a directory.

    An empty or blank name is refused rather than taken as the current
    directory, as ``Path("")`` would be.
    """
    if isinstance(repo, str) and not repo.strip():
        raise ValueError("the repository path is empty")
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


def check_map_path(raw: str, repo: str | Path) -> tuple[Path, bool]:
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
    root = resolve_repo(repo)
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


# The skill's paragraph on how to run vld8 when it isn't on PATH. The crawl
# replaces it, so the crawl isn't offered a `python3` or `vld8` to look up.
RUN_VLD8_START = "<!-- vld8-command: start -->\n"
RUN_VLD8_END = "<!-- vld8-command: end -->\n"


def _crawl_prompt(run_build_tools: bool = False, target: Path | None = None) -> str:
    """vld8's own ``/vld8-map`` skill as one prompt, with the crawl's arguments.

    The frontmatter goes, and the arguments are filled in as Claude Code fills
    them for a skill: in place of ``$ARGUMENTS``, or after the text when it has
    no such placeholder. Each `vld8 map …` command names the vld8 running the
    crawl (see :func:`_vld8_command`), and the skill's other ways to run vld8
    give way to a line saying so. RuntimeError if the skill has lost the
    markers around them.
    """
    text = paths.SERVICEMAP_SKILL.read_text(encoding="utf-8")
    if text.startswith("---\n"):
        frontmatter_end = text.find("\n---\n", 4)
        if frontmatter_end != -1:
            text = text[frontmatter_end + len("\n---\n") :]
    command = _vld8_command()
    before, start, rest = text.partition(RUN_VLD8_START)
    _block, close, after = rest.partition(RUN_VLD8_END)
    if not (start and close):
        raise RuntimeError(
            f"vld8's map skill {paths.SERVICEMAP_SKILL} has lost its "
            f"{RUN_VLD8_START.strip()} and {RUN_VLD8_END.strip()} markers"
        )
    text = (
        f"{before}**Running vld8.** This crawl's vld8 commands are written as "
        f"`{command} …`, which names the vld8 running it. Run each exactly as "
        "written, never a `vld8` or `python3` found on PATH in its place.\n"
        f"{after}"
    )
    text = text.replace("`vld8 map ", f"`{command} map ")
    args = _crawl_args(run_build_tools, target)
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


class CrawlTerminated(BaseException):
    """vld8 got SIGTERM during a crawl, which was stopped.

    Like KeyboardInterrupt, it isn't an Exception, so a handler for those
    doesn't swallow it.
    """


def _raise_terminated(_signum, _frame):
    raise CrawlTerminated


@contextlib.contextmanager
def _sigterm_raises():
    """While active, SIGTERM raises :class:`CrawlTerminated`.

    Python's default handling of SIGTERM ends vld8 at once, which would leave
    ``claude`` running with no time limit. Python takes signals only in the
    main thread, so elsewhere this changes nothing, and nor does it when
    SIGTERM is ignored.
    """
    # An ignored SIGTERM, inherited from whatever started vld8, stays
    # ignored, as Python leaves an ignored SIGINT.
    if (
        threading.current_thread() is not threading.main_thread()
        or signal.getsignal(signal.SIGTERM) is signal.SIG_IGN
    ):
        yield
        return
    previous = signal.signal(signal.SIGTERM, _raise_terminated)
    try:
        yield
    finally:
        # None: a handler set outside Python, which can't be put back.
        signal.signal(signal.SIGTERM, signal.SIG_DFL if previous is None else previous)


def _run_crawl(argv: list[str], *, input: bytes, cwd: str, env, timeout) -> int:
    """Run the crawl's ``claude`` and return its exit status.

    When it runs past ``timeout``, or the user interrupts, or vld8 gets
    SIGTERM, it gets SIGTERM, so it ends the tool shells it started, and a
    kill only after :data:`CRAWL_STOP_GRACE_SECONDS`. The exception is raised
    again once it has exited.
    """
    stops = (subprocess.TimeoutExpired, KeyboardInterrupt, CrawlTerminated)
    with (
        _sigterm_raises(),
        subprocess.Popen(argv, stdin=subprocess.PIPE, cwd=cwd, env=env) as proc,
    ):
        try:
            proc.communicate(input, timeout=timeout)
        except stops:
            proc.terminate()
            try:
                proc.wait(timeout=CRAWL_STOP_GRACE_SECONDS)
            except stops:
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
    and :data:`NEVER_RUN_FLAGS` are denied, and so are :data:`BUILD_TOOL_COMMANDS`
    unless ``run_build_tools`` is set. ``claude`` and the tools the crawl runs
    are looked up in PATH's absolute entries only, and PYTHONPATH is dropped. A
    crawl still running after :data:`CRAWL_TIMEOUT_HOURS`, one the user
    interrupts, or one whose vld8 gets SIGTERM, is stopped (see
    :func:`_run_crawl`), and any map it left is removed, not used; SIGTERM
    raises :class:`CrawlTerminated`. The map a finished crawl leaves is held
    to :func:`_existing_map`'s rule.
    """
    out = target / SERVICEMAP_FILE
    claude = _claude_path()
    if claude is None:
        raise RuntimeError(
            "--crawl needs the `claude` CLI on PATH, which was not found."
        )
    # A flag's rule matches it anywhere in a command, and each of the skill's
    # vld8 commands names vld8 and the target, so a path holding one would
    # have them all denied.
    for what, text in (
        ("the repository's path", str(target)),
        ("vld8's command", _vld8_command()),
    ):
        flag = next((flag for flag in NEVER_RUN_FLAGS if flag in text), None)
        if flag is not None:
            raise RuntimeError(
                f"{what}, {checks.safe_error_text(text)}, holds `{flag}`, which the "
                "headless crawl denies anywhere in a command, so it would deny the "
                "crawl's own vld8 commands; map the repo with /vld8-setup in Claude "
                "Code instead"
            )
    argv = _crawl_argv(claude, run_build_tools)
    log(
        f"  running headless crawl: {shlex.join(argv)} with vld8's map skill "
        f"({_crawl_args(run_build_tools, target)}), whose vld8 commands run as "
        f"{_vld8_command()} (this can take a while, and stops after "
        f"{CRAWL_TIMEOUT_HOURS} hours)…"
    )
    try:
        status = _run_crawl(
            argv,
            input=_crawl_prompt(run_build_tools, target).encode("utf-8"),
            cwd=str(target),
            env=_crawl_env(),
            timeout=CRAWL_TIMEOUT_HOURS * 3600,
        )
    except KeyboardInterrupt:
        _drop_left_map(out)
        raise
    except CrawlTerminated:
        raise CrawlTerminated(
            "`claude -p` crawl was stopped because vld8 got SIGTERM, and no map "
            f"was used{_drop_left_map(out)}."
        ) from None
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
