"""The shared, deterministic install core.

Given a target repo, this:

1. copies the static skills (servicemap, mcp, setup) into ``.claude/commands/``
   with their correct ``vld8-*`` names,
2. obtains a service map (see :mod:`vld8.servicemap`),
3. runs the peer-review and security-review generators against the repo,
   wiring in the service map when one is available,
4. moves the ``scrutineer-*`` command files that releases before the rename
   installed into a backup folder, once their ``vld8-*`` replacements are in
   place, and renames the MCP reviewer's suppressions file to its vld8 name.

Both front doors — the ``vld8`` CLI and the ``/vld8-setup`` skill —
call :func:`install`. The skill passes ``service_map=`` after doing its own
agentic crawl; the CLI lets :mod:`vld8.servicemap` resolve one.
"""

import os
import re
import stat
import subprocess
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from . import checks, paths, servicemap


def _default_log(msg: str = "") -> None:
    # Flush so our logs stay interleaved in order with subprocess (generator) output.
    print(msg, flush=True)


@dataclass
class InstallResult:
    """What :func:`install` did.

    The class is part of the package's API, so fields are added at the end and
    never reordered: ``copy_failed`` came after the others.
    """

    target: Path
    installed: list[str] = field(default_factory=list)  # command files written
    # review skills whose generator exited non-zero or whose file was refused
    failed: list[str] = field(default_factory=list)
    # scrutineer-era files moved to the backup folder
    retired: list[str] = field(default_factory=list)
    # renamed the MCP suppressions file
    moved_suppressions: bool = False
    # preview milestones the generators got
    previews: list[str] = field(default_factory=list)
    # review skills that lack the requested preview
    preview_missing: list[str] = field(default_factory=list)
    # per-file explanation for preview_missing entries
    preview_missing_reasons: dict[str, str] = field(default_factory=dict)
    # not regenerated; still hold an earlier preview
    preview_kept: list[str] = field(default_factory=list)
    # per-file note explaining why preview_kept entries still hold a preview
    preview_kept_reasons: dict[str, str] = field(default_factory=dict)
    # regenerated without the preview they held
    preview_dropped: list[str] = field(default_factory=list)
    service_map_note: str = ""
    skipped_crawl: bool = False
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


# Every git call on the target starts so, as the generators' do: a repo's own
# .git/config can name a core.fsmonitor command that ls-files would run.
# --literal-pathspecs keeps a path from the repo from being read as pathspec magic.
_GIT_ARGV = ("git", "--literal-pathspecs", "-c", "core.fsmonitor=false")

# The variables the generators drop: what `git rev-parse --local-env-vars`
# lists, which would aim git at another repository, and the pathspec switches.
_GIT_DROPPED_ENV = frozenset(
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
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_OBJECT_DIRECTORY",
        "GIT_PREFIX",
        "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE",
        "GIT_WORK_TREE",
        "GIT_GLOB_PATHSPECS",
        "GIT_ICASE_PATHSPECS",
        "GIT_LITERAL_PATHSPECS",
        "GIT_NOGLOB_PATHSPECS",
    }
)


def _name_key(name: str) -> str:
    return unicodedata.normalize("NFC", name).casefold()


def _stored_rel(root: Path, path: Path) -> str | None:
    """``path`` relative to ``root``, each name spelled as its directory stores it.

    A case-insensitive filesystem finds an entry stored as ``.Claude`` under the
    name ``.claude``, but git compares names exactly, so it has to be asked
    about the stored spelling. None when an entry can't be matched.
    """
    cur = root
    names = []
    try:
        for part in path.relative_to(root).parts:
            want = os.lstat(cur / part)
            key = _name_key(part)
            stored = next(
                (
                    entry
                    for entry in os.listdir(cur)
                    if _name_key(entry) == key
                    and os.path.samestat(os.lstat(cur / entry), want)
                ),
                None,
            )
            if stored is None:
                return None
            names.append(stored)
            cur = cur / stored
    except OSError:
        return None
    return "/".join(names)


def _git_lists_untracked(root: Path, rel: str) -> bool | None:
    """Whether git lists ``rel`` under ``root`` as an untracked file of this repo.

    This is positive evidence that the repository didn't bring the entry: a
    tracked one, a case variant of one, or one inside a submodule is never
    listed. Ignored entries count as untracked, because a dotfiles link the
    user made is often gitignored. None when git can't answer: the directory
    isn't a git work tree, or git isn't installed.
    """
    env = {k: v for k, v in os.environ.items() if k not in _GIT_DROPPED_ENV}
    argv = [*_GIT_ARGV, "-C", str(root), "ls-files", "-o", "-z", "--", rel]
    try:
        out = checks._run_command(argv, cwd=root, env=env)
    except checks.ChecksError:
        return None
    return out == os.fsencode(rel) + b"\0"


def _claude_dir_problem(root: Path) -> str | None:
    """Why install must not write under ``root/.claude/commands``, or None.

    ``git clone`` recreates a tracked symlink, so a symlinked ``.claude/`` or
    ``.claude/commands/`` may come with the repo. Each hop is checked. One that
    resolves inside the repo, outside ``.git/``, is followed. One that leads
    out of the repo is followed only when git lists it, under the name its
    directory stores, as an untracked file of this repository: a link the user
    made, such as into a dotfiles repo, below which everything is the user's
    own.
    """
    parent = root
    for name in (".claude", "commands"):
        path = parent / name
        mode = _lstat_mode(path)
        if mode is None or not stat.S_ISLNK(mode):
            parent = path
            continue
        dest = path.resolve()
        if checks.in_repo_tree(dest, root):
            parent = dest
            continue
        rel = path.relative_to(root)
        link = (
            f"{checks.safe_error_text(rel.as_posix())} is a symlink to "
            f"{checks.safe_error_text(str(dest))}"
        )
        if dest.is_relative_to(root):
            return f"{link}, inside .git/"
        stored = _stored_rel(root, path)
        untracked = False if stored is None else _git_lists_untracked(root, stored)
        if untracked is None:
            return (
                f"{link}, outside the repository, and git can't say who made it "
                "(not a git work tree, or no git)"
            )
        if not untracked:
            return (
                f"{link}, outside the repository, and git doesn't show it as an "
                "untracked file of this repository, so it may have come with it"
            )
        return None
    return None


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
        log(f"  ✗ cannot write {dest.name}: {checks.safe_error_text(str(exc))}")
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
            log(f"  kept {old} (could not read it: {checks.safe_error_text(str(exc))})")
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
            log(f"  kept {old} (could not move it: {checks.safe_error_text(str(exc))})")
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
            f"{checks.safe_error_text(str(exc))})"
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
    cmd = [sys.executable, str(generator), str(target), "--output", output_rel]
    for milestone in previews:
        cmd += ["--preview", milestone]
    if sm.path is not None:
        cmd += ["--service-map", str(sm.path)]
    else:
        cmd += ["--no-service-map"]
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


def _preview_marker_line(path: Path, root: Path) -> str | None:
    """Return the trailing preview marker line if present on disk, else None.

    The file is read by the rule the generators write it by: ``path`` may not
    climb out of ``root`` with ``..``, symlinked directories on the way are
    followed (a ``.claude/`` kept in a dotfiles repo), and the file itself must
    be a regular file, not a symlink, of at most ``MAX_SKILL_FILE_BYTES``.
    Anything else reads as no marker.
    """
    normalized = Path(os.path.abspath(path))
    if not normalized.is_relative_to(os.path.abspath(root)):
        return None
    try:
        raw = checks.read_regular_file_nofollow(
            normalized, max_bytes=MAX_SKILL_FILE_BYTES
        )
    except OSError, ValueError:
        return None
    text = raw.decode("utf-8", errors="replace")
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
    """
    target = Path(target).resolve()
    if not target.is_dir():
        raise NotADirectoryError(f"target repo is not a directory: {target}")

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
    problem = _claude_dir_problem(target)
    if problem is not None:
        raise ValueError(f"not installing into {target}: {problem}")

    result = InstallResult(target=target, previews=sorted(set(previews)))
    cmd_dir = _commands_dir(target)

    # 1. Copy the static skills first — the servicemap skill must be present
    #    before a headless crawl can invoke /vld8-map.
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

    # 2. Resolve a service map (existing / crawl / disabled / skip).
    log("Resolving service map…")
    sm = servicemap.acquire(
        target,
        crawl=crawl,
        service_map=Path(service_map) if service_map is not None else None,
        no_service_map=no_service_map,
        log=log,
    )
    result.service_map_note = sm.note
    result.skipped_crawl = sm.method == "skip"
    log(f"  {sm.note}")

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
