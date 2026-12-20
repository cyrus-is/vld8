"""The shared, deterministic install core.

Given a target repo, this:

1. obtains a service map (see :mod:`vld8.servicemap`), first, so that a map
   it refuses stops the install before anything is written,
2. copies the static skills (servicemap, mcp, setup) into ``.claude/commands/``
   with their correct ``vld8-*`` names,
3. runs the peer-review and security-review generators against the repo,
   wiring in the service map when one is available,
4. moves the ``scrutineer-*`` command files that releases before the rename
   installed into a backup folder, once their ``vld8-*`` replacements are in
   place, and renames the MCP reviewer's suppressions file to its vld8 name.

Both front doors — the ``vld8`` CLI and the ``/vld8-setup`` skill —
call :func:`install`. The skill passes ``service_map=`` after doing its own
agentic crawl; the CLI lets :mod:`vld8.servicemap` resolve one.
"""

import itertools
import os
import re
import stat
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import checks, paths, servicemap


def _exc_text(exc: BaseException) -> str:
    """An exception's message for a log line. Its str is already escaped text
    (an OSError repr()s its file name), so backslashes aren't doubled again."""
    return checks.safe_error_text(str(exc), escape_backslash=False)


def _shown(path: Path) -> str:
    """A path for an error message, escaped for the terminal: a repo's name
    can hold a control character."""
    return checks.safe_error_text(str(path))


def _default_log(msg: str = "") -> None:
    # Flush so our logs stay interleaved in order with subprocess (generator) output.
    print(msg, flush=True)


@dataclass
class InstallResult:
    """What :func:`install` did.

    The class is part of the package's API, so fields are added at the end and
    never reordered: those after ``skipped_crawl`` came after 2.0.1.
    """

    target: Path
    installed: list[str] = field(default_factory=list)  # command files written
    # scrutineer-era files moved to the backup folder
    retired: list[str] = field(default_factory=list)
    # renamed the MCP suppressions file
    moved_suppressions: bool = False
    # preview milestones the generators got
    previews: list[str] = field(default_factory=list)
    # review skills that lack the requested preview
    preview_missing: list[str] = field(default_factory=list)
    # not regenerated; still hold an earlier preview
    preview_kept: list[str] = field(default_factory=list)
    # regenerated without the preview they held
    preview_dropped: list[str] = field(default_factory=list)
    service_map_note: str = ""
    skipped_crawl: bool = False
    # review skills whose generator exited non-zero or whose file was refused
    failed: list[str] = field(default_factory=list)
    # per-file explanation for preview_missing entries
    preview_missing_reasons: dict[str, str] = field(default_factory=dict)
    # per-file note explaining why preview_kept entries still hold a preview
    preview_kept_reasons: dict[str, str] = field(default_factory=dict)
    # static skills that could not be copied (the log says why)
    copy_failed: list[str] = field(default_factory=list)


def _commands_dir(target: Path) -> Path:
    return target / ".claude" / "commands"


# A skill file, vld8's or scrutineer's, is under 100 KB. The cap bounds what the
# installer reads from a target repo it doesn't trust.
MAX_SKILL_FILE_BYTES = checks.MAX_CONTENT_FILE_BYTES


def _lstat_mode(path: Path) -> int | None:
    """The mode of ``path`` itself, not of a file a symlink there names.

    None when nothing is there or it can't be inspected, as ``is_file()`` treats
    those cases.
    """
    try:
        return os.lstat(path).st_mode
    except OSError:
        return None


def _claude_dir_problem(root: Path, *, follow_link: bool) -> str | None:
    """Why install must not write under ``root/.claude/commands``, or None.

    ``git clone`` recreates a tracked symlink, and an archive carries any it
    likes, so a symlinked ``.claude/`` or ``.claude/commands/`` may come with
    the repo, and nothing in the repo can show who made it. Each hop is
    checked. One that stays inside the repo, outside ``.git/``, is followed.
    One that leads out of the repo is followed only when the user passes
    ``--follow-claude-link`` (``follow_link``). One into ``.git/`` never is.
    """
    parent = root
    # Each hop is named as the user knows it, since after a followed hop the
    # path no longer lies under root.
    for name, shown in ((".claude", ".claude"), ("commands", ".claude/commands")):
        path = parent / name
        mode = _lstat_mode(path)
        if mode is None or not stat.S_ISLNK(mode):
            parent = path
            continue
        try:
            dest = checks.resolve_links(path)
        except OSError:
            return f"{shown} is a symlink that can't be resolved"
        if not checks.in_repo_tree(dest, root):
            link = f"{shown} is a symlink to {checks.safe_error_text(str(dest))}"
            if checks.repo_relative(dest, root) is not None:
                return f"{link}, inside .git/"
            if not follow_link:
                return (
                    f"{link}, outside the repository; if you made that link "
                    "yourself, re-run with --follow-claude-link"
                )
        parent = dest
    return None


def _refuse_claude_dirs(target: Path, follow_link: bool) -> None:
    """Raise ValueError when :func:`_claude_dir_problem` finds a problem."""
    problem = _claude_dir_problem(target, follow_link=follow_link)
    if problem is not None:
        raise ValueError(f"not installing into {_shown(target)}: {problem}")


def _claude_dir_dests(target: Path) -> tuple[Path, Path] | None:
    """Where ``.claude`` and ``.claude/commands`` lead.

    None when either can't be resolved.
    """
    claude = target / ".claude"
    try:
        return checks.resolve_links(claude), checks.resolve_links(claude / "commands")
    except OSError:
        return None


# How many entries the check around a crawl records in each directory under
# .claude it lists (see _claude_listing).
MAX_LISTED_ENTRIES = 10_000
# What a later Claude Code session loads from .claude besides commands/, so
# what a crawl must not change there either: the settings, which hold hooks,
# permission rules and environment variables; the hooks/ directory settings
# conventionally run hooks from; skills, which take precedence over a command
# of the same name; subagents; memory rules; output styles; and the memory
# file. A script the settings name elsewhere under .claude, such as a
# statusLine command's, or a hook command's in .claude/scripts, isn't
# listed: the settings aren't read to follow the paths they name.
WATCHED_CLAUDE_ENTRIES = (
    "settings.json",
    "settings.local.json",
    "CLAUDE.md",
    "hooks",
    "skills",
    "agents",
    "rules",
    "output-styles",
)
# The watched files Claude Code reads through a link, so each is also recorded
# by what a link there leads to: one bounded stat each. A directory's link
# isn't followed, as _commands_listing follows none.
FOLLOWED_CLAUDE_FILES = frozenset({"settings.json", "settings.local.json", "CLAUDE.md"})


class _Unlisted(Exception):
    """A directory the check around a crawl can't list, so can't compare.

    ``where`` names it, relative to the directory listed, or as the user
    knows it once :func:`_claude_listing` has named it; "" is the directory
    listed itself. ``reason`` is why, escaped for a message.
    """

    def __init__(self, where: str, reason: str) -> None:
        super().__init__(where, reason)
        self.where = where
        self.reason = reason

    def under(self, name: str) -> _Unlisted:
        """This one, named below ``name``."""
        return _Unlisted(f"{name}/{self.where}" if self.where else name, self.reason)


def _commands_listing(commands: Path) -> dict[str, tuple] | None:
    """What the directory ``commands`` holds, to tell whether a crawl changed it.

    Each entry under it, by its path relative to it, maps to its type, size,
    modification time and inode, as ``lstat`` gives them: links aren't
    followed. Empty when there is no such directory; None when there are more
    than :data:`MAX_LISTED_ENTRIES`, read no further than one past that.
    :class:`_Unlisted` when it, or a directory in it, can't be read, as one
    with search but no read permission can't: what a crawl wrote there by
    name wouldn't show. A directory in it that is gone by the time it is
    read is listed by its entry alone.
    """
    listing: dict[str, tuple] = {}
    pending = [""]
    while pending:
        rel = pending.pop()
        try:
            with os.scandir(commands / rel if rel else commands) as scan:
                # No more than takes the listing past the cap, however many
                # entries the directory holds.
                entries = list(
                    itertools.islice(scan, MAX_LISTED_ENTRIES + 1 - len(listing))
                )
        except FileNotFoundError, NotADirectoryError:
            if not rel:
                return {}  # No such directory, so nothing is in it.
            # Gone since its parent was read, whose entry for it is kept; the
            # listing after the crawl tells whether that changed.
            continue
        except OSError as exc:
            raise _Unlisted(rel, checks.safe_error_text(exc.strerror or exc)) from None
        for entry in entries:
            name = f"{rel}/{entry.name}" if rel else entry.name
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                listing[name] = ("gone",)
                continue
            listing[name] = (
                stat.S_IFMT(st.st_mode),
                st.st_size,
                st.st_mtime_ns,
                st.st_ino,
            )
            if stat.S_ISDIR(st.st_mode):
                pending.append(name)
        # Each kind of entry counts, so the next read always has room.
        if len(listing) > MAX_LISTED_ENTRIES:
            return None
    return listing


def _claude_listing(
    claude: Path, commands: Path
) -> tuple[dict[str, tuple] | None, str]:
    """What a crawl could change under ``.claude`` for a later session to load.

    ``commands``, the resolved ``.claude/commands``, is listed by
    :func:`_commands_listing`, its entries keyed ``commands/<path>``. Each of
    :data:`WATCHED_CLAUDE_ENTRIES` in ``claude``, the resolved ``.claude``, is
    recorded by its name and its own ``lstat``, a link not followed, and a
    directory's entries as ``commands``' are, keyed below its name; a missing
    one is left out. Each of :data:`FOLLOWED_CLAUDE_FILES` is also recorded by
    the ``stat`` of what a link there leads to, its device, inode, size and
    modification time, or as "unreadable" when that can't be had. Returns the
    listing and "", or None and the directory, as the user knows it, that
    holds more than :data:`MAX_LISTED_ENTRIES`. :class:`_Unlisted`, naming
    the directory as the user knows it, when one listed can't be read.
    """
    listing: dict[str, tuple] = {}
    for name in WATCHED_CLAUDE_ENTRIES:
        path = claude / name
        try:
            st = os.lstat(path)
        except FileNotFoundError, NotADirectoryError:
            continue
        except OSError:
            listing[name] = ("unreadable",)
            continue
        listing[name] = (
            stat.S_IFMT(st.st_mode),
            st.st_size,
            st.st_mtime_ns,
            st.st_ino,
        )
        if name in FOLLOWED_CLAUDE_FILES:
            try:
                led = os.stat(path)
            except OSError:
                followed: tuple = ("unreadable",)
            else:
                followed = (led.st_dev, led.st_ino, led.st_size, led.st_mtime_ns)
            listing[name] += (followed,)
        if stat.S_ISDIR(st.st_mode):
            try:
                below = _commands_listing(path)
            except _Unlisted as exc:
                raise exc.under(f".claude/{name}") from None
            if below is None:
                return None, f".claude/{name}"
            listing.update((f"{name}/{rel}", entry) for rel, entry in below.items())
    try:
        below = _commands_listing(commands)
    except _Unlisted as exc:
        raise exc.under(".claude/commands") from None
    if below is None:
        return None, ".claude/commands"
    listing.update((f"commands/{rel}", entry) for rel, entry in below.items())
    return listing, ""


def _listing_changes(before: dict[str, tuple], after: dict[str, tuple]) -> list[str]:
    """The entries added, removed or changed between two listings, sorted."""
    return sorted(
        name
        for name in before.keys() | after.keys()
        if before.get(name) != after.get(name)
    )


def _command_file_mode(dest: Path) -> int | None:
    """The mode of the command file at ``dest``, None if there is none.

    ``.claude/`` comes with the repo, so a symlink or anything but a regular
    file there is refused with ValueError. The directories on the way have
    passed :func:`_claude_dir_problem` by the time this runs.
    """
    mode = _lstat_mode(dest)
    if mode is None:
        return None
    if stat.S_ISLNK(mode):
        raise ValueError("it is a symlink, and vld8 does not write through one")
    if not stat.S_ISREG(mode):
        raise ValueError("it is not a regular file")
    return mode


def _replace_file(dest: Path, data: bytes, mode: int | None) -> None:
    """Write ``data`` to a new file beside ``dest`` and rename it over ``dest``.

    The rename replaces a symlink that appears at ``dest`` after the check
    instead of writing through it, a failure leaves any old file whole, and
    the temp file is removed on every failure. An old file's permissions carry
    over.
    """
    tmp = dest.with_name(f".{dest.name}.{os.urandom(8).hex()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o666)
    try:
        with open(fd, "wb") as f:
            if mode is not None:
                os.fchmod(f.fileno(), stat.S_IMODE(mode))
            f.write(data)
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _copy_skill(src: Path, dest: Path, *, force: bool, log) -> str:
    """Copy a static skill to ``dest``: "installed", "skipped" or "failed"."""
    try:
        mode = _command_file_mode(dest)
        if mode is not None and not force:
            log(f"  skip {dest.name} (exists; pass --force to overwrite)")
            return "skipped"
        data = src.read_bytes()
        dest.parent.mkdir(parents=True, exist_ok=True)
        _replace_file(dest, data, mode)
    except (OSError, ValueError) as exc:
        log(f"  ✗ cannot write {dest.name}: {_exc_text(exc)}")
        return "failed"
    log(f"  ✓ copied {dest.name}")
    return "installed"


def _backup_path(backup_dir: Path, name: str) -> Path:
    """Return a backup path in ``backup_dir`` for ``name`` that nothing holds yet.

    A dangling symlink counts as taken, so a move never lands on one.
    """
    dest = backup_dir / name
    n = 1
    while os.path.lexists(dest):
        dest = backup_dir / f"{Path(name).stem}.{n}{Path(name).suffix}"
        n += 1
    return dest


def _move_to_backup(path: Path, backup_dir: Path) -> Path:
    """Move ``path`` into ``backup_dir`` under a free name and return where it went.

    The backup folder must be a real directory, not a symlink, so the move
    can't be sent to another folder. The name is one nothing holds, and rename
    doesn't follow a symlink there, so it replaces no file.
    """
    mode = _lstat_mode(backup_dir)
    if mode is None:
        backup_dir.mkdir()
    elif stat.S_ISLNK(mode):
        raise ValueError(f"{paths.LEGACY_BACKUP_DIR} is a symlink")
    elif not stat.S_ISDIR(mode):
        raise ValueError(f"{paths.LEGACY_BACKUP_DIR} is not a directory")
    dest = _backup_path(backup_dir, path.name)
    path.rename(dest)
    return dest


def _retire_legacy(target: Path, cmd_dir: Path, log) -> list[str]:
    """Move scrutineer-era command files that a vld8 file now replaces out of the way.

    A file moves only when its replacement exists and it carries the marker of
    the skill scrutineer wrote under that name; anything else is kept and named.
    Files go to a backup folder outside ``.claude/commands/`` rather than being
    deleted, because the user may have edited them and ``.claude/`` is often
    gitignored.
    """
    retired = []
    backup_dir = target / paths.LEGACY_BACKUP_DIR
    for old, (new, marker) in paths.LEGACY_COMMANDS.items():
        old_path = cmd_dir / old
        new_mode = _lstat_mode(cmd_dir / new)
        if new_mode is None or not stat.S_ISREG(new_mode):
            continue
        mode = _lstat_mode(old_path)
        if mode is None:
            continue
        if stat.S_ISLNK(mode):
            log(f"  kept {old} (it is a symlink; delete it by hand if it is stale)")
            continue
        if not stat.S_ISREG(mode):
            continue
        try:
            raw = checks.read_regular_file_nofollow(
                old_path, max_bytes=MAX_SKILL_FILE_BYTES
            )
        except (OSError, ValueError) as exc:
            log(f"  kept {old} (could not read it: {_exc_text(exc)})")
            continue
        if marker not in raw.decode("utf-8", errors="replace"):
            log(
                f"  kept {old} (scrutineer did not write it; delete it by hand "
                "if it is stale)"
            )
            continue
        try:
            dest = _move_to_backup(old_path, backup_dir)
        except (OSError, ValueError) as exc:
            log(f"  kept {old} (could not move it: {_exc_text(exc)})")
            continue
        log(f"  ✓ moved {old} → {dest.relative_to(target)} (replaced by {new})")
        retired.append(old)
    return retired


def _migrate_suppressions(target: Path, log) -> bool:
    """Rename scrutineer's MCP suppressions file to vld8's name; True if moved."""
    old = target / paths.LEGACY_SUPPRESSIONS_FILE
    new = target / paths.SUPPRESSIONS_FILE
    mode = _lstat_mode(old)
    if mode is None:
        return False
    if stat.S_ISLNK(mode):
        log(
            f"  kept {paths.LEGACY_SUPPRESSIONS_FILE} (it is a symlink; rename "
            f"or copy it to {paths.SUPPRESSIONS_FILE} by hand)"
        )
        return False
    if not stat.S_ISREG(mode):
        return False
    # lexists: a symlink at the new name, even one naming nothing, is kept too.
    if os.path.lexists(new):
        log(
            f"  kept {paths.LEGACY_SUPPRESSIONS_FILE}: {paths.SUPPRESSIONS_FILE} "
            "already exists; merge any entries you still need by hand"
        )
        return False
    # Both names sit in one directory, and rename doesn't follow a symlink at
    # either, so the move can't touch a file elsewhere.
    try:
        old.rename(new)
    except OSError as exc:
        log(
            f"  kept {paths.LEGACY_SUPPRESSIONS_FILE} (could not rename it: "
            f"{_exc_text(exc)})"
        )
        return False
    log(f"  ✓ moved {paths.LEGACY_SUPPRESSIONS_FILE} → {paths.SUPPRESSIONS_FILE}")
    return True


def _run_generator(
    generator: Path,
    target: Path,
    output_rel: str,
    sm: servicemap.ServiceMapResult,
    *,
    force: bool,
    previews: list[str],
    follow_link: bool,
    log,
) -> str:
    # Refuse or skip an existing skill the way _copy_skill does, rather than
    # letting the generator prompt. Its "Overwrite? [y/N]" exits 0 on N, which
    # made a declined file look regenerated.
    name = Path(output_rel).name
    try:
        exists = _command_file_mode(target / output_rel) is not None
    except ValueError as exc:
        log(f"  ✗ cannot write {name}: {exc}")
        return "failed"
    if exists and not force:
        log(f"  skip {name} (exists; pass --force to regenerate)")
        return "skipped"
    # A relative --output makes the generator check the links on the way
    # itself. With --follow-claude-link, _claude_dir_problem has already
    # accepted a link out of the repo, so the generator gets the absolute
    # path, which it takes as the user's choice.
    output = str(target / output_rel) if follow_link else output_rel
    # -E keeps the user's PYTHONPATH out: an empty or relative entry would put
    # the current directory, often the target, ahead of the standard library.
    cmd = [sys.executable, "-E", str(generator), str(target), "--output", output]
    for milestone in previews:
        cmd += ["--preview", milestone]
    if sm.path is None:
        cmd += ["--no-service-map"]
    elif not sm.discovered:
        cmd += ["--service-map", str(sm.path)]
    # Otherwise the map is the target's own servicemap.json, which the
    # generator finds itself and holds to the rule _existing_map applies. It
    # names that map by its place in the repo, never by where a link there
    # leads, which is the repo's choice and may hold terminal escapes; handed
    # on as --service-map, that path would be printed as the user's own.
    if force:
        cmd += ["--force"]
    log(f"  running {generator.parent.name} → {output_rel}")
    result = subprocess.run(cmd)
    if result.returncode != 0:
        log(f"  ✗ {generator.parent.name} failed (exit {result.returncode})")
        return "failed"
    return "installed"


_PREVIEW_LINE_RE = re.compile(
    r"^<!-- vld8 preview output: generated "
    r"(?:by vld8 (?P<version>[^\s`]+) )?with `(?P<flags>[^`]+)`\..*-->$"
)
_PREVIEW_FLAGS_RE = re.compile(
    r"^--preview \d+\.\d+(?: --preview \d+\.\d+)*\Z", re.ASCII
)


# How much of a review skill's end is read for its preview marker, the last
# line a generator writes: far more than the marker and the blank lines around
# it. A skill has no size cap, since a large map makes a large one.
PREVIEW_TAIL_BYTES = 64 * 1024


def _read_tail_nofollow(path: Path, max_bytes: int) -> str:
    """The last whole lines in the final ``max_bytes`` of ``path``, as text.

    ``path`` must be a regular file, not a symlink: OSError when it can't be
    opened, a symlink included, and ValueError when it isn't a regular file.
    O_NONBLOCK keeps a FIFO from hanging the open. A line the read starts
    inside is dropped.
    """
    fd = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
    )
    # Checked on the descriptor, before a file object takes it: open() refuses
    # a directory without closing the descriptor it was handed.
    try:
        size = os.fstat(fd)
        if not stat.S_ISREG(size.st_mode):
            raise ValueError("it is not a regular file")
        handle = open(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with handle:
        start = max(0, size.st_size - max_bytes)
        handle.seek(start)
        text = handle.read(max_bytes).decode("utf-8", errors="replace")
    return text.partition("\n")[2] if start else text


def _preview_marker_line(path: Path, root: Path) -> str | None:
    """Return the trailing preview marker line if present on disk, else None.

    ``path`` may not climb out of ``root`` with ``..``. Symlinked directories
    on the way are followed: by now :func:`_claude_dir_problem` has accepted
    them, a link out of the repo only with ``--follow-claude-link`` (a
    ``.claude/`` kept in a dotfiles repo). The file itself must be a regular
    file, not a symlink, and only its last :data:`PREVIEW_TAIL_BYTES` are
    read. Anything else reads as no marker.
    """
    normalized = Path(os.path.abspath(path))
    if not normalized.is_relative_to(os.path.abspath(root)):
        return None
    try:
        text = _read_tail_nofollow(normalized, PREVIEW_TAIL_BYTES)
    except OSError, ValueError:
        return None
    last = next((ln for ln in reversed(text.splitlines()) if ln.strip()), "")
    return last if last.startswith(paths.PREVIEW_MARKER) else None


def _has_preview(path: Path, root: Path) -> bool:
    return _preview_marker_line(path, root) is not None


def _preview_info(path: Path, root: Path) -> tuple[str | None, set[str]]:
    """Return (version_or_None, milestones) parsed from the trailing preview marker."""
    line = _preview_marker_line(path, root)
    if line is None:
        return None, set()
    match = _PREVIEW_LINE_RE.match(line)
    if not match:
        return None, set()
    flags = match.group("flags")
    if not _PREVIEW_FLAGS_RE.match(flags):
        return None, set()
    milestones = set(re.findall(r"--preview (\d+\.\d+)", flags, re.ASCII))
    return match.group("version"), milestones


def _current_version() -> str:
    pkg = sys.modules.get(__package__ or "vld8")
    return getattr(pkg, "__version__", "0.0.0+unknown")


def install(
    target: Path | str,
    *,
    crawl: bool = False,
    service_map: Path | str | None = None,
    no_service_map: bool = False,
    force: bool = False,
    previews: list[str] | tuple[str, ...] = (),
    follow_claude_link: bool = False,
    run_build_tools: bool = False,
    log=_default_log,
) -> InstallResult:
    """Install the full vld8 skill set into ``target``.

    Parameters
    ----------
    target
        Repo to install the review skills into.
    crawl
        If no service map exists, run a headless ``claude -p`` crawl to make one.
    service_map
        Explicit path to an existing service map (overrides discovery/crawl).
        The ``/vld8-setup`` skill passes the map it just crawled here.
    no_service_map
        Ignore any existing ``servicemap.json`` and generate map-less skills.
    force
        Overwrite existing command files / service map.
    previews
        Preview milestones (keys of ``paths.PREVIEW_MILESTONES``) whose output the
        generated review skills include. Empty means the default output only.
    follow_claude_link
        Follow a ``.claude`` or ``.claude/commands`` symlink that leads outside
        the repo, such as into the user's dotfiles. Without it such a link is
        refused, since a cloned repo can bring one. A link into ``.git/`` is
        refused either way, and so is a ``crawl`` during which where either
        leads changes, or what ``.claude/commands`` holds, or any of
        :data:`WATCHED_CLAUDE_ENTRIES` in ``.claude``, whatever changed it.
    run_build_tools
        Let the ``crawl`` run the repo's build tools, which run code from the
        repo, to read its module graph. Only with ``crawl``; without it the
        crawl reads the build manifests as text and those tools are denied.
    """
    target = Path(target).resolve()
    if not target.is_dir():
        raise NotADirectoryError(f"target repo is not a directory: {_shown(target)}")

    missing = paths.missing_assets()
    if missing:
        listed = "\n  ".join(str(p) for p in missing)
        raise FileNotFoundError(
            "vld8 toolkit assets are missing — is the package intact?\n  " + listed
        )

    unknown = sorted(set(previews) - set(paths.PREVIEW_MILESTONES))
    if unknown:
        raise ValueError(
            f"no preview for milestone {', '.join(unknown)}; "
            f"available: {', '.join(sorted(paths.PREVIEW_MILESTONES)) or 'none'}"
        )

    # Every write below goes under .claude/, so its directories are checked
    # before anything is written.
    _refuse_claude_dirs(target, follow_claude_link)
    claude_dests = _claude_dir_dests(target)
    # A crawl may write under .claude, which can lead to the user's own
    # directory. Its file tools are denied there, but a shell command isn't,
    # so what a later session would load from there is recorded, to compare
    # after. Only once a crawl is to run: a repo with a map needs no listing.
    claude_dir, commands_dir = claude_dests or (
        target / ".claude",
        _commands_dir(target),
    )
    claude_before: dict[str, tuple] = {}
    recorded = False

    def record_claude() -> None:
        nonlocal recorded
        try:
            listing, crowded = _claude_listing(claude_dir, commands_dir)
        except _Unlisted as exc:
            raise ValueError(
                f"not installing into {_shown(target)}: "
                f"{checks.safe_error_text(exc.where)} can't be read ({exc.reason}), "
                "so what a crawl changes there couldn't be checked; make it "
                "readable, or install without --crawl"
            ) from None
        if listing is None:
            raise ValueError(
                f"not installing into {_shown(target)}: {crowded} holds more "
                f"than {MAX_LISTED_ENTRIES} entries, too many to check after a "
                "crawl; remove any dependencies installed there, such as a "
                "node_modules or .venv, or install without --crawl"
            )
        claude_before.update(listing)
        recorded = True

    def claude_change() -> tuple[str, str]:
        """What changed under .claude while the crawl ran, and what to do.

        ("", "") when nothing did. A change can come from the crawl or from
        anything else that writes there while it runs, such as another
        session, and nothing tells them apart.
        """
        if _claude_dir_dests(target) != claude_dests:
            # The crawl ran in the repo and could have changed .claude/ since
            # the check above. Any change is refused, --follow-claude-link or
            # not: the user approved the link they made, not one the crawl
            # made.
            return (
                ".claude or .claude/commands changed during the crawl",
                "check what changed there, then re-run",
            )
        try:
            claude_after, crowded = _claude_listing(claude_dir, commands_dir)
        except _Unlisted as exc:
            # Every directory listed could be read before the crawl.
            what = (
                f"{checks.safe_error_text(exc.where)} can't be read since the crawl "
                f"ran ({exc.reason}), so it couldn't be compared"
            )
        else:
            if claude_after is None:
                what = (
                    f"{crowded} grew past {MAX_LISTED_ENTRIES} entries while the "
                    "crawl ran, too many to compare"
                )
            else:
                changed = _listing_changes(claude_before, claude_after)
                if not changed:
                    return "", ""
                shown = ", ".join(checks.safe_error_text(name) for name in changed[:5])
                more = f" and {len(changed) - 5} more" if len(changed) > 5 else ""
                what = f"{shown}{more} in .claude changed while the crawl ran"
        return what, (
            "check what changed there, whether by the crawl or by something else, "
            "and re-run with nothing else writing there"
        )

    result = InstallResult(target=target, previews=sorted(set(previews)))
    cmd_dir = _commands_dir(target)

    # 1. Resolve a service map (existing / crawl / disabled / skip) before any
    #    write, so a map it refuses leaves the repo untouched. The crawl runs
    #    vld8's bundled map skill, not the copy step 2 installs.
    log("Resolving service map…")
    try:
        sm = servicemap.acquire(
            target,
            crawl=crawl,
            service_map=Path(service_map) if service_map is not None else None,
            no_service_map=no_service_map,
            run_build_tools=run_build_tools,
            before_crawl=record_claude,
            log=log,
        )
    except RuntimeError as exc:
        # A crawl that failed, timed out or left no map it could use had as
        # long to change .claude as one that finished, so what changed goes
        # with the failure. It has already removed any map it left. An
        # interrupt or SIGTERM isn't a RuntimeError, and goes on unchecked.
        what, advice = claude_change() if recorded else ("", "")
        if not what:
            raise
        failed = str(exc)
        stop = " " if failed.endswith(".") else ". "
        raise RuntimeError(f"{failed}{stop}Also, {what}; {advice}.") from None
    result.service_map_note = sm.note
    result.skipped_crawl = sm.method == "skip"
    # The note's paths are escaped already; this catches anything else.
    log(f"  {checks.safe_error_text(sm.note, max_len=1 << 16, escape_backslash=False)}")
    if sm.method == "crawl":
        # A refused crawl's map goes too: one left in place is what the
        # re-run would use, with no crawl and so no comparison.
        what, advice = claude_change()
        if what:
            crawled_map = target / paths.SERVICEMAP_FILE
            raise ValueError(
                f"not installing into {_shown(target)}: {what}, so its map wasn't "
                f"used{servicemap.drop_left_map(crawled_map)}; {advice}"
            )

    # 2. Copy the static skills.
    log("Copying static skills…")
    # The setup skill too, so a pip-only install can later re-crawl the map and
    # regenerate the review skills with /vld8-setup.
    for src, cmd_name in (
        (paths.SERVICEMAP_SKILL, paths.SERVICEMAP_COMMAND),
        (paths.MCP_SKILL, paths.MCP_COMMAND),
        (paths.SETUP_SKILL, paths.SETUP_COMMAND),
    ):
        outcome = _copy_skill(src, cmd_dir / cmd_name, force=force, log=log)
        if outcome == "installed":
            result.installed.append(cmd_name)
        elif outcome == "failed":
            result.copy_failed.append(cmd_name)

    # 3. Run the two generators against the repo, wiring in the map when present.
    review = [paths.PEER_COMMAND, paths.SECURITY_COMMAND]
    had_preview = {f for f in review if _has_preview(cmd_dir / f, target)}
    log("Generating review skills…")
    for generator, cmd_name in (
        (paths.PEER_GENERATOR, paths.PEER_COMMAND),
        (paths.SECURITY_GENERATOR, paths.SECURITY_COMMAND),
    ):
        outcome = _run_generator(
            generator,
            target,
            f".claude/commands/{cmd_name}",
            sm,
            force=force,
            previews=result.previews,
            follow_link=follow_claude_link,
            log=log,
        )
        if outcome == "installed":
            result.installed.append(cmd_name)
        elif outcome == "failed":
            result.failed.append(cmd_name)

    # A preview took effect when this run regenerated the skill with every
    # requested milestone, or when an untouched file already carries the exact
    # requested milestone set from the same vld8 version (when known).
    if result.previews:
        wanted = set(result.previews)
        current_version = _current_version()
        for f in review:
            if f in result.failed:
                result.preview_missing.append(f)
                result.preview_missing_reasons[f] = "generation failed (see above)"
                continue
            marker_ver, marker_milestones = _preview_info(cmd_dir / f, target)
            if f in result.installed:
                if marker_ver is None or marker_milestones != wanted:
                    result.preview_missing.append(f)
                    result.preview_missing_reasons[f] = (
                        "generated file is missing the expected preview marker"
                    )
                continue
            same_version = (
                current_version != "0.0.0+unknown" and marker_ver == current_version
            )
            if not (same_version and marker_milestones == wanted):
                result.preview_missing.append(f)
                result.preview_missing_reasons[f] = (
                    "not regenerated (re-run with --force)"
                )
    else:
        for f in review:
            if f not in had_preview:
                continue
            if _has_preview(cmd_dir / f, target):
                result.preview_kept.append(f)
                result.preview_kept_reasons[f] = (
                    "Regeneration failed (see above)."
                    if f in result.failed
                    else "Re-run with --force to go back to the default."
                )
            elif f in result.installed:
                result.preview_dropped.append(f)

    # 4. Retire the scrutineer-* files this install replaces, so the old and new
    #    commands don't both appear in Claude Code.
    if any(os.path.lexists(cmd_dir / old) for old in paths.LEGACY_COMMANDS):
        log("Retiring scrutineer-era commands…")
        result.retired = _retire_legacy(target, cmd_dir, log)
    result.moved_suppressions = _migrate_suppressions(target, log)

    return result
