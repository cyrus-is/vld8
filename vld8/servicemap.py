"""Obtain a ``servicemap.json`` for a target repo.

The service map is the one input the deterministic installer cannot produce on
its own: building it is an agentic crawl that only Claude can run. This module
resolves a map by the best method available to the caller:

* ``reuse``    — an existing ``servicemap.json`` at the target root is used as-is.
* ``crawl``    — run the crawl headlessly with ``claude -p``, handing it the
                 text of vld8's own servicemap skill rather than a slash
                 command, with the target's project settings, skills and
                 commands turned off. Requires the ``claude`` CLI on PATH.
* ``disabled`` — ``--no-service-map`` was passed; ignore any existing map and
                 run the generators with ``--no-service-map``.
* ``skip``     — no map found and crawl not requested; generators run with
                 ``--no-service-map``.

The ``/vld8-setup`` skill never calls ``crawl`` here — Claude is already
running, so it does the crawl itself and then hands the resulting path to the
installer via ``service_map=``.
"""

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from . import checks, paths
from .paths import SERVICEMAP_FILE


@dataclass
class ServiceMapResult:
    path: Path | None  # resolved servicemap.json, or None if there is no map
    method: str  # "reuse" | "crawl" | "disabled" | "skip"
    note: str  # human-readable explanation for the install summary


def claude_available() -> bool:
    """True if the ``claude`` CLI is on PATH (needed for a headless crawl)."""
    return shutil.which("claude") is not None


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
            "into .git/" if resolved.is_relative_to(root) else "outside the repository"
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
    log=print,
) -> ServiceMapResult:
    """Resolve a service map for ``target``.

    ``service_map`` — an explicit path overrides discovery (used by the skill,
    which crawls first and passes the result straight through).
    ``no_service_map`` — ignore any existing map and generate map-less skills.
    ``crawl`` — when True and no map exists, run the headless ``claude -p`` crawl.
    """
    if no_service_map and (service_map is not None or crawl):
        raise ValueError(
            "--no-service-map cannot be combined with --service-map or --crawl"
        )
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

    produced = _crawl(target, log=log)
    return ServiceMapResult(
        produced, "crawl", f"crawled service map via `claude -p` -> {produced}"
    )


# How the crawl runs claude. A slash command would run whatever the target
# repo holds under that name, as a command or as a project skill, which takes
# precedence; and project settings can add hooks and grant tool permissions.
# So the skill's text goes in on stdin, project and local settings aren't
# loaded, no skill or command can be invoked, and only MCP servers named on
# the command line (none) start. Tool permissions come from user settings.
CRAWL_ARGV = (
    "claude",
    "-p",
    "--setting-sources",
    "user",
    "--disable-slash-commands",
    "--strict-mcp-config",
)


def _crawl_prompt() -> str:
    """vld8's own ``/vld8-map`` skill as one prompt, with the crawl's arguments.

    The frontmatter goes, and the arguments are filled in as Claude Code fills
    them for a skill: in place of ``$ARGUMENTS``, or after the text when it has
    no such placeholder.
    """
    text = paths.SERVICEMAP_SKILL.read_text(encoding="utf-8")
    if text.startswith("---\n"):
        end = text.find("\n---\n", 4)
        if end != -1:
            text = text[end + len("\n---\n") :]
    args = f"--path {SERVICEMAP_FILE}"
    if "$ARGUMENTS" in text:
        return text.replace("$ARGUMENTS", args)
    return f"{text.rstrip()}\n\nARGUMENTS: {args}\n"


def _crawl(target: Path, *, log=print) -> Path:
    """Run vld8's servicemap skill headlessly with ``claude -p`` in ``target``.

    No slash command is used, and the target's project settings, skills and
    commands aren't loaded (see :data:`CRAWL_ARGV`). The map the crawl leaves
    is held to :func:`_existing_map`'s rule.
    """
    out = target / SERVICEMAP_FILE
    log(
        f"  running headless crawl: {' '.join(CRAWL_ARGV)} with vld8's map skill "
        f"(--path {SERVICEMAP_FILE}; this can take a while)…"
    )
    try:
        subprocess.run(
            list(CRAWL_ARGV),
            input=_crawl_prompt().encode("utf-8"),
            cwd=str(target),
            check=True,
        )
    except subprocess.CalledProcessError as exc:  # pragma: no cover - depends on CLI
        raise RuntimeError(
            f"`claude -p` crawl failed (exit {exc.returncode})."
        ) from exc

    produced = _existing_map(target)
    if produced is None:
        raise RuntimeError(
            f"crawl finished but {out} was not produced. Run `vld8 install` "
            "without --crawl to install /vld8-map, run /vld8-map in Claude Code, "
            "then re-run with --service-map servicemap.json --force."
        )
    return produced
