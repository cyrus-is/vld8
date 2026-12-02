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
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from . import checks, paths, servicemap


def _default_log(msg: str = "") -> None:
    # Flush so our logs stay interleaved in order with subprocess (generator) output.
    print(msg, flush=True)


@dataclass
class InstallResult:
    target: Path
    installed: list[str] = field(default_factory=list)  # command files written
    # review skills whose generator ran and exited non-zero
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


def _commands_dir(target: Path) -> Path:
    return target / ".claude" / "commands"


def _copy_skill(src: Path, dest: Path, *, force: bool, log) -> bool:
    if dest.exists() and not force:
        log(f"  skip {dest.name} (exists; pass --force to overwrite)")
        return False
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    log(f"  ✓ copied {dest.name}")
    return True


def _backup_path(backup_dir: Path, name: str) -> Path:
    """Return a non-colliding backup path in ``backup_dir`` for ``name``."""
    dest = backup_dir / name
    n = 1
    while dest.exists():
        dest = backup_dir / f"{Path(name).stem}.{n}{Path(name).suffix}"
        n += 1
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
        if not old_path.is_file() or not (cmd_dir / new).is_file():
            continue
        try:
            text = old_path.read_text(errors="replace")
        except OSError as exc:
            log(f"  kept {old} (could not read it: {exc})")
            continue
        if marker not in text:
            log(
                f"  kept {old} (scrutineer did not write it; delete it by hand "
                "if it is stale)"
            )
            continue
        backup_dir.mkdir(parents=True, exist_ok=True)
        dest = _backup_path(backup_dir, old)
        old_path.rename(dest)
        log(f"  ✓ moved {old} → {dest.relative_to(target)} (replaced by {new})")
        retired.append(old)
    return retired


def _migrate_suppressions(target: Path, log) -> bool:
    """Rename scrutineer's MCP suppressions file to vld8's name; True if moved."""
    old = target / paths.LEGACY_SUPPRESSIONS_FILE
    new = target / paths.SUPPRESSIONS_FILE
    if not old.is_file():
        return False
    if new.exists():
        log(
            f"  kept {paths.LEGACY_SUPPRESSIONS_FILE}: {paths.SUPPRESSIONS_FILE} "
            "already exists; merge any entries you still need by hand"
        )
        return False
    old.rename(new)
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
    # Skip an existing skill the way _copy_skill does, rather than letting the
    # generator prompt. Its "Overwrite? [y/N]" exits 0 on N, which made a
    # declined file look regenerated.
    if (target / output_rel).exists() and not force:
        log(f"  skip {Path(output_rel).name} (exists; pass --force to regenerate)")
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


# A generated review skill is under 100 KB. The cap bounds what the installer
# reads from a target repo it doesn't trust.
MAX_SKILL_FILE_BYTES = checks.MAX_CONTENT_FILE_BYTES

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
    normalized = os.path.abspath(path)
    if not Path(normalized).is_relative_to(os.path.abspath(root)):
        return None
    try:
        fd = os.open(
            normalized,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
    except OSError:
        return None
    raw = checks._read_fd_bounded(fd, max_bytes=MAX_SKILL_FILE_BYTES)
    if raw is None:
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

    result = InstallResult(target=target, previews=sorted(set(previews)))
    cmd_dir = _commands_dir(target)

    # 1. Copy the static skills first — the servicemap skill must be present
    #    before a headless crawl can invoke /vld8-map.
    log("Copying static skills…")
    if _copy_skill(
        paths.SERVICEMAP_SKILL,
        cmd_dir / paths.SERVICEMAP_COMMAND,
        force=force,
        log=log,
    ):
        result.installed.append(paths.SERVICEMAP_COMMAND)
    if _copy_skill(paths.MCP_SKILL, cmd_dir / paths.MCP_COMMAND, force=force, log=log):
        result.installed.append(paths.MCP_COMMAND)
    # The setup skill too, so a pip-only install can later re-crawl the map and
    # regenerate the review skills with /vld8-setup.
    if _copy_skill(
        paths.SETUP_SKILL,
        cmd_dir / paths.SETUP_COMMAND,
        force=force,
        log=log,
    ):
        result.installed.append(paths.SETUP_COMMAND)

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
    if any((cmd_dir / old).exists() for old in paths.LEGACY_COMMANDS):
        log("Retiring scrutineer-era commands…")
        result.retired = _retire_legacy(target, cmd_dir, log)
    result.moved_suppressions = _migrate_suppressions(target, log)

    return result
