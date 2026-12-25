"""Command-line front door.

``vld8 install [target]`` installs the skill set. ``vld8 mcp …``,
``vld8 map …``, ``vld8 checks …``, and ``vld8 review …`` run the toolkit's
bundled commands, which is how the installed skills reach them from any repo.

Reachable two ways, both running the same shared core:
    python -m vld8 install /path/to/repo        # from a clone
    pip install vld8 && vld8 install .    # from PyPI
"""

import argparse
import io
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Any

from . import (
    __version__,
    checks,
    evidence,
    installer,
    paths,
    prepare,
    report,
    servicemap,
)


def _run_script(script: Path, args: list[str]) -> int:
    """Run a bundled script with this interpreter, passing its arguments through.

    ``-E`` keeps the user's PYTHONPATH out: an empty or relative entry would
    put the current directory, often the repo being reviewed, ahead of the
    standard library. The scripts need nothing from the environment's Python
    settings.
    """
    if not script.exists():
        print(f"ERROR: bundled script is missing: {script}", file=sys.stderr)
        return 1
    if any("\0" in arg for arg in args):
        print("ERROR: script arguments must not contain NUL bytes", file=sys.stderr)
        return 1
    try:
        return subprocess.run([sys.executable, "-E", str(script), *args]).returncode
    except OSError as exc:
        print(
            f"ERROR: cannot run {script.name}: "
            f"{checks.safe_error_text(str(exc), escape_backslash=False)}",
            file=sys.stderr,
        )
        return 1


def _add_mcp_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "mcp",
        help="Run an MCP-review script (used by /vld8-mcp).",
        description=(
            "Run one of the bundled MCP-review scripts. Everything after the script "
            "name is passed to it unchanged; `vld8 mcp analyze --help` shows its "
            "options."
        ),
    )
    p.add_argument(
        "script", choices=sorted(paths.MCP_SCRIPTS), help="Which script to run."
    )
    p.add_argument("args", nargs=argparse.REMAINDER, help="Arguments for the script.")
    p.set_defaults(func=lambda a: _run_script(paths.MCP_SCRIPTS[a.script], a.args))


def _add_map_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "map",
        help="Service-map helpers (used by /vld8-map and /vld8-setup).",
        description=(
            "`validate PATH` checks a service map; `schema` prints the schema's path; "
            "`hash --repo DIR --map PATH` prints hashes for this repo's evidence with "
            "no valid sha256, outside stale components; "
            "`skill` prints the path of vld8's own /vld8-map skill; `check-path PATH` "
            "checks where a map path leads; `links --repo DIR` lists the symlinks "
            "in a repository."
        ),
    )
    actions = p.add_subparsers(dest="action", required=True)
    v = actions.add_parser("validate", help="Validate a servicemap.json.")
    v.add_argument(
        "args", nargs=argparse.REMAINDER, help="Arguments for the validator."
    )
    v.set_defaults(func=lambda a: _run_script(paths.SERVICEMAP_VALIDATOR, a.args))
    h = actions.add_parser(
        "hash",
        help="Print the sha256 of each evidence[] citation a map makes in this "
        "repository that has no valid sha256 yet, outside stale components, as "
        "`validate --check-evidence` recomputes it (used by /vld8-map).",
        description=(
            "For each evidence[] entry of the map at --map that belongs to this "
            "repository and has no valid sha256 yet (64 lowercase hex digits), "
            "print its sha256, its position (such as components[2].evidence[0]) "
            "and its FILE:START-END, separated by two spaces. Entries with a valid "
            "sha256, and all of a stale component's, are left alone, and the map "
            "isn't written. Files are relative to --repo, and a symlink is "
            "followed only within it, outside .git. It refuses the first malformed "
            "entry still to hash, else the one that takes the hashed lines past "
            "the budget, else the first whose file or range is refused, with one "
            "ERROR line naming it, and exits 1."
        ),
    )
    h.add_argument(
        "--repo", required=True, help="The root of the repository the map cites."
    )
    h.add_argument(
        "--map",
        required=True,
        metavar="PATH",
        help="The service map, held to the rule `check-path` applies.",
    )
    h.add_argument(
        "--repo-name",
        metavar="NAME",
        default=None,
        help="This repository's name in the map, when it can't be told from the "
        "checkout (as for `validate --check-evidence`).",
    )
    h.set_defaults(func=_cmd_map_hash)
    s = actions.add_parser("schema", help="Print the path of the service-map schema.")
    s.set_defaults(func=lambda a: _print_asset("schema", paths.SERVICEMAP_SCHEMA))
    k = actions.add_parser(
        "skill", help="Print the path of vld8's own /vld8-map skill."
    )
    k.set_defaults(func=lambda a: _print_asset("map skill", paths.SERVICEMAP_SKILL))
    c = actions.add_parser(
        "check-path",
        help="Check a service map's --path, as /vld8-map does before reading or "
        "writing it, and print where it leads.",
    )
    c.add_argument("path", help="The map path, relative to the current directory.")
    c.add_argument(
        "--repo",
        default=".",
        help="The repository being mapped (default: the current directory).",
    )
    c.set_defaults(func=_cmd_check_path)
    links = actions.add_parser(
        "links",
        help="List every symlink in a repository, as /vld8-map does before it "
        "reads anything, so the crawl can leave them all unread. Each is on a line "
        "of its own after 'path: '. A directory ending in / stands for everything "
        "beneath it: every node_modules, any directory that can't be read, and "
        "directories listed whole so the list fits. A listed name with a control, "
        "bidi or tag character, or a list that won't fit, exits 1.",
    )
    links.add_argument("--repo", required=True, help="The repository being mapped.")
    links.set_defaults(func=_cmd_links)


def _cmd_links(args: argparse.Namespace) -> int:
    try:
        found = servicemap.list_links(
            Path(args.repo),
            budget=servicemap.MAX_LISTED_CHARS,
            limit=servicemap.MAX_GATHERED_LINKS,
            max_dirs=servicemap.MAX_WALKED_DIRECTORIES,
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if found.reason == "limit":
        print(
            "INCOMPLETE: the repository holds more than "
            f"{servicemap.MAX_GATHERED_LINKS} symlinks and directories to list, so "
            "none are listed"
        )
        return 1
    if found.reason == "directories":
        print(
            "INCOMPLETE: the repository holds more than "
            f"{servicemap.MAX_WALKED_DIRECTORIES} directories to walk, so none are "
            "listed"
        )
        return 1
    if not found.complete:
        print(
            "INCOMPLETE: the repository's symlinks don't fit in "
            f"{servicemap.MAX_LISTED_CHARS} characters, even with directories listed "
            "whole, so none are listed"
        )
        return 1
    # The paths go out as they are, and must reach the reader that way:
    # list_links refuses a name no printed path may hold, and prints a hidden
    # character a name may hold as it is. A name this stdout can't encode is
    # refused here rather than escaped, which could make it read as another
    # path. Each goes after a prefix the lines that aren't paths don't start
    # with, so no name can pass for one of them. list_links has refused a name
    # no printed path may hold, so only the encoding can fail here, and the
    # error names the path as list_links' errors do, lookalikes escaped.
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    for link in found.lines:
        shown = servicemap.unprintable_path(link, encoding)
        if shown is not None:
            print(
                f"ERROR: {shown} can't be written in this output's encoding, "
                f"{encoding}, so the links can't be listed as plain text; run with "
                "a UTF-8 locale",
                file=sys.stderr,
            )
            return 1
    prefix = servicemap.LINKS_PATH_PREFIX
    sys.stdout.write("".join(f"{prefix}{line}\n" for line in found.lines))
    print(
        f"listed whole: {found.collapsed} "
        f"{'directory' if found.collapsed == 1 else 'directories'} to fit, "
        f"{found.unlisted} that couldn't be read"
    )
    print(f"complete: {len(found.lines)} paths")
    return 0


def _cmd_check_path(args: argparse.Namespace) -> int:
    try:
        where, redirected = servicemap.check_map_path(args.path, args.repo)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    # A path to read and write, printed exactly: an escaped or cut path
    # would name a different file, so one that can't be printed as it is is
    # refused.
    text = str(where)
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    shown = servicemap.unprintable_path(text, encoding)
    if shown is not None:
        print(
            f"ERROR: the map's location, {shown}, has a control, bidi or tag "
            "character, or one this output's encoding can't carry, so it can't be "
            "printed exactly; pass a --path whose location has none",
            file=sys.stderr,
        )
        return 1
    print(text)
    if redirected:
        print(
            "note: this path is outside the repository, and a symlink sends it here "
            "rather than where it was given; confirm it with the user"
        )
    return 0


def _cmd_map_hash(args: argparse.Namespace) -> int:
    try:
        hashed = evidence.hash_map_evidence(args.repo, args.map, args.repo_name)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    for line in hashed:
        print(line)
    return 0


def _print_asset(label: str, path: Path) -> int:
    """Print the path of a bundled file a skill reads, or fail if it is missing."""
    if not path.exists():
        print(f"ERROR: {label} is missing: {path}", file=sys.stderr)
        return 1
    print(path)
    return 0


def _add_install_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "install",
        help="Install the full vld8 skill set into a repo.",
        description=(
            "Copy the map, mcp and setup skills and generate the peer-review and "
            "security-review skills into TARGET/.claude/commands/, all named vld8-*."
        ),
    )
    p.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Repo to install into (default: current directory).",
    )
    sm = p.add_mutually_exclusive_group()
    sm.add_argument(
        "--crawl",
        action="store_true",
        help=(
            "If no servicemap.json exists, create one with a headless `claude -p` "
            "crawl that runs vld8's own map skill in Claude Code's --restricted "
            "mode. It loads no settings files, the repo's or yours, so the repo's "
            "project settings, skills and commands, and your own allow rules, "
            "hooks, plugins and memory, are off, and only vld8's own rules and "
            "managed settings allow a tool. Auth comes from a Claude Code login "
            "or the shell's environment (ANTHROPIC_API_KEY), not from your "
            "settings. Needs Claude Code "
            f"{'.'.join(map(str, servicemap.CLAUDE_MIN_VERSION))} or later. "
            f"A crawl still running after {servicemap.CRAWL_TIMEOUT_HOURS} hours, "
            "or one under a vld8 that gets SIGTERM, is stopped, and no map is used."
        ),
    )
    sm.add_argument(
        "--service-map",
        "-s",
        metavar="PATH",
        default=None,
        help=(
            "Use an existing service map at PATH instead of discovering/crawling. "
            "A relative PATH is taken from TARGET."
        ),
    )
    sm.add_argument(
        "--no-service-map",
        action="store_true",
        help=(
            "Generate map-less review skills even if servicemap.json already "
            "exists in the target repo."
        ),
    )
    p.add_argument(
        "--force",
        "-f",
        action="store_true",
        help="Overwrite existing command files.",
    )
    p.add_argument(
        "--run-build-tools",
        action="store_true",
        help=(
            "With --crawl, let the crawl run these build-tool commands, and only "
            "these, to read the repo's module graph exactly: "
            f"{', '.join(servicemap.RUN_BUILD_TOOL_RULES[:-1])} and "
            f"{servicemap.RUN_BUILD_TOOL_RULES[-1]}. They run code from the repo, "
            "so pass it only for a repo you trust. Without it the crawl reads the "
            "build manifests as text and runs none of them. No other build "
            "command runs, with the flag or without it, unless managed settings "
            "allow it: the crawl doesn't load your user settings, so only vld8's "
            "own rules and managed settings allow a command. As a second layer, "
            "vld8 also denies the commands the map skill never runs, such as "
            "make, Gradle and the programs that run a command or code handed to "
            "them (vld8/servicemap.py lists them)."
        ),
    )
    p.add_argument(
        "--follow-claude-link",
        action="store_true",
        help=(
            "Follow a .claude or .claude/commands symlink that leads outside the "
            "repo, such as into your dotfiles. Pass it only for a link you made "
            "yourself: a cloned repo can bring one that sends the skills "
            "anywhere. A link into .git/ is refused either way."
        ),
    )
    p.add_argument(
        "--preview",
        action="append",
        default=[],
        metavar="MILESTONE",
        choices=sorted(paths.PREVIEW_MILESTONES),
        help=(
            "Include review output that is still behind a milestone's preview flag "
            "(available: "
            + ", ".join(
                f"{m}, {desc}" for m, desc in sorted(paths.PREVIEW_MILESTONES.items())
            )
            + "). Repeatable. Add --force if the review skills already exist "
            "without this version's preview. Reinstalling with --force and "
            "without --preview goes back to the default output."
        ),
    )
    p.set_defaults(func=_cmd_install)


def _error_text(exc: BaseException) -> str:
    """An install error for the terminal, line by line.

    vld8 escapes the paths it puts in a message, so a backslash there is
    already an escape and isn't doubled. This catches a control character
    anything else let through, without cutting a long message short.
    """
    return "\n".join(
        checks.safe_error_text(line, max_len=1 << 16, escape_backslash=False)
        for line in str(exc).split("\n")
    )


def _cmd_install(args: argparse.Namespace) -> int:
    try:
        result = installer.install(
            args.target,
            crawl=args.crawl,
            service_map=args.service_map,
            no_service_map=args.no_service_map,
            force=args.force,
            previews=args.preview,
            follow_claude_link=args.follow_claude_link,
            run_build_tools=args.run_build_tools,
        )
    except (FileNotFoundError, NotADirectoryError, RuntimeError, ValueError) as exc:
        print(f"\nERROR: {_error_text(exc)}", file=sys.stderr)
        return 1
    except servicemap.CrawlTerminated as exc:
        print(f"\nERROR: {_error_text(exc)}", file=sys.stderr)
        # The status a shell reports for a process SIGTERM ended.
        return 128 + signal.SIGTERM

    print("\n" + "─" * 60)
    if result.installed:
        print(f"✓ Installed into {result.target}/.claude/commands/:")
        for name in result.installed:
            print(f"    /{name[:-3]}")  # strip .md → slash command name
    elif not result.failed and not result.copy_failed:
        print("Nothing was written (all targets existed; re-run with --force).")
    status = 0
    if result.copy_failed:
        print(
            f"✗ Could not copy {_commands(result.copy_failed)} (see above).",
            file=sys.stderr,
        )
        status = 1
    if result.failed:
        print(
            f"✗ Generation failed for {_commands(result.failed)} (see above).",
            file=sys.stderr,
        )
        status = 1
    if result.previews:
        listed = ", ".join(
            f"{m} ({paths.PREVIEW_MILESTONES[m]})" for m in result.previews
        )
        if not result.preview_missing:
            print(f"✓ Review skills include preview output: {listed}")
            print(
                "  Reinstall with --force and without --preview to go back to "
                "the default."
            )
        else:
            for reason, group in _group_by_reason(
                result.preview_missing,
                result.preview_missing_reasons,
                "not regenerated (re-run with --force)",
            ):
                print(
                    f"✗ Preview {listed} NOT applied to {_commands(group)}: {reason}.",
                    file=sys.stderr,
                )
            status = 1
    if result.preview_kept:
        for reason, group in _group_by_reason(
            result.preview_kept,
            result.preview_kept_reasons,
            "Re-run with --force to go back to the default.",
        ):
            verb = "holds" if len(group) == 1 else "hold"
            print(
                f"Note: {_commands(group)} still {verb} preview output "
                f"from an earlier install. {reason}"
            )
    if result.preview_dropped:
        verb = "is" if len(result.preview_dropped) == 1 else "are"
        print(
            f"Note: {_commands(result.preview_dropped)} held preview output and "
            f"{verb} now back to the default. Pass --preview again to keep it."
        )
    if result.moved_suppressions:
        print(f"✓ Moved the MCP suppressions file to {paths.SUPPRESSIONS_FILE}")
    if result.retired:
        print(
            "✓ Moved the scrutineer-era commands they replace to "
            f"{paths.LEGACY_BACKUP_DIR}/:"
        )
        for name in result.retired:
            print(f"    /{name[:-3]}")
        print(
            "  Delete that folder once you've copied over any edits you made to them."
        )
    if result.skipped_crawl:
        print(
            "\nNote: skills were generated without a service map. For cross-service\n"
            "      awareness, run /vld8-map in Claude Code, then re-run\n"
            "      `vld8 install --force` (or pass --crawl)."
        )
    return status


def _commands(files: list[str]) -> str:
    return ", ".join(f"/{name[:-3]}" for name in files)


def _group_by_reason(
    files: list[str], reasons: dict[str, str], default: str
) -> list[tuple[str, list[str]]]:
    """Group filenames by their recorded reason, preserving first-seen order."""
    grouped: dict[str, list[str]] = {}
    for name in files:
        reason = reasons.get(name, default)
        grouped.setdefault(reason, []).append(name)
    return list(grouped.items())


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"expected positive integer, got {value!r}"
        ) from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError(f"expected integer >= 1, got {parsed}")
    return parsed


def _add_checks_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "checks",
        help="Select guidance checks for changed files or a git diff.",
        description=(
            "Return the peer-review and/or security-review guidance blocks "
            "matching changed paths."
        ),
    )
    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument(
        "--changed",
        nargs="+",
        metavar="PATH",
        help="Repo-relative POSIX path(s) to match against guidance blocks.",
    )
    target.add_argument(
        "--diff",
        metavar="RANGE",
        help="Git diff range (e.g. main...HEAD) to inspect for changed files.",
    )
    p.add_argument(
        "--lens",
        choices=sorted(checks.VALID_LENSES),
        default="both",
        help="Which review guidance lens to select (default: both).",
    )
    p.add_argument(
        "--repo",
        default=".",
        metavar="PATH",
        help=(
            "Repository directory (default: current directory). With --diff, "
            "any directory in the working tree; its top level is used and "
            "named. --changed paths are relative to PATH as given."
        ),
    )
    p.set_defaults(func=_cmd_checks)


def _print_json(payload: dict[str, Any]) -> int:
    """Print ``payload`` as JSON: 0, or 1 when stdout can't take it.

    Its names and map labels come from the repo. As \\u escapes, a hidden
    character in one reads as what it is, and any stdout encoding can carry
    the output.
    """
    try:
        report.write_output(
            sys.stdout,
            json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        )
    except OSError as exc:
        # Python flushes stdout again at exit; don't let that fail too.
        report.silence_stream(sys.stdout)
        report.print_error(
            sys.stderr,
            "ERROR: cannot write the output: "
            f"{checks.safe_error_text(exc.strerror or str(exc))}",
        )
        return 1
    return 0


def _cmd_checks(args: argparse.Namespace) -> int:
    try:
        payload = checks.select_checks(
            changed=args.changed,
            diff_range=args.diff,
            lens=args.lens,
            repo=args.repo,
        )
    except checks.ChecksError as exc:
        # The message's parts are already escaped; don't double their escapes.
        msg = checks.safe_error_text(str(exc), escape_backslash=False)
        report.print_error(sys.stderr, f"ERROR: {msg}")
        return 1
    return _print_json(payload)


def _add_review_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "review",
        help="Code-first review helpers (prepare, size, report).",
        description="Deterministic review preparation and reporting helpers.",
    )
    actions = p.add_subparsers(dest="review_action", required=True)
    prep = actions.add_parser(
        "prepare",
        help="Prepare bounded review context (prepare.json and prompt.md).",
        description=(
            "Resolve review scope, select applicable checks, assemble a budgeted "
            "context packet, and write prepare.json (plus prompt.md in deep tier) "
            "under the state directory."
        ),
    )
    prep_target = prep.add_mutually_exclusive_group(required=True)
    prep_target.add_argument(
        "--diff",
        metavar="RANGE",
        help=(
            "Git diff range (e.g. main...HEAD); a single ref compares it with "
            "the working tree."
        ),
    )
    prep_target.add_argument(
        "--pr",
        type=_positive_int,
        metavar="NUMBER",
        help="GitHub pull request number (>= 1).",
    )
    prep_target.add_argument(
        "--component",
        metavar="NAME",
        help="Component name from servicemap.json or repo-relative directory prefix.",
    )
    prep_target.add_argument(
        "--deep",
        action="store_true",
        help="Prepare a repository-wide review across tracked files.",
    )
    prep.add_argument(
        "--lens",
        choices=sorted(prepare.VALID_LENSES),
        default="code",
        help="Review lens: code or security (default: code).",
    )
    prep.add_argument(
        "--tier",
        choices=sorted(prepare.VALID_TIERS),
        default="deep",
        help="Execution tier: fast (code findings only) or deep (default: deep).",
    )
    prep.add_argument(
        "--repo",
        default=".",
        metavar="PATH",
        help=(
            "Any directory in the working tree (default: current directory); its "
            "top level is used."
        ),
    )
    prep.add_argument(
        "--state-dir",
        default=None,
        metavar="PATH",
        help=(
            "State directory, outside the working tree or in its git common dir "
            "(default: <git-common-dir>/vld8)."
        ),
    )
    prep.add_argument(
        "--run-id",
        default=None,
        metavar="ID",
        help=(
            "Optional single-segment run identifier under runs/<treeId>/; "
            "must not exist yet."
        ),
    )
    prep.add_argument(
        "--base-ref",
        default=None,
        metavar="REF",
        help=("Trusted git ref for loading rules and config; doesn't change the diff."),
    )
    prep.add_argument(
        "--config",
        default=None,
        metavar="PATH",
        help="Optional external .vld8.toml path (overrides base-ref config).",
    )
    prep.add_argument(
        "--service-map",
        "-s",
        default=None,
        metavar="PATH",
        help=(
            "Service map to read instead of the repo's own (must be external if "
            "untrusted). A relative PATH is taken from the current directory."
        ),
    )
    prep.add_argument(
        "--spec",
        default=None,
        metavar="PATH",
        help="Optional specification document path (must be external if untrusted).",
    )
    prep.add_argument(
        "--evidence",
        action="append",
        default=[],
        metavar="PATH",
        help="Evidence JSON or SARIF file matching the reviewed treeId (repeatable).",
    )
    prep.add_argument(
        "--fetch-issues",
        action="store_true",
        help=(
            "With --pr and --tier deep, fetch GitHub issues the PR body references "
            "(gh issue view)."
        ),
    )
    prep.add_argument(
        "--budget",
        type=_positive_int,
        default=None,
        metavar="CHARS",
        help="Context packet character budget (1024..512000).",
    )
    prep.add_argument(
        "--untrusted",
        action="store_true",
        help="Force untrusted posture (no repo tools or working-tree config).",
    )
    prep.set_defaults(func=_cmd_review_prepare)

    size_p = actions.add_parser(
        "size",
        help="Measure a diff or PR and suggest review partitions.",
        description=(
            "Compute file/line/commit counts, sizing tier, and partition "
            "suggestions for a git range or GitHub PR."
        ),
    )
    target = size_p.add_mutually_exclusive_group(required=True)
    target.add_argument(
        "--diff",
        metavar="RANGE",
        help="Git diff range (e.g. main...HEAD).",
    )
    target.add_argument(
        "--pr",
        type=_positive_int,
        metavar="NUMBER",
        help="GitHub pull request number (>= 1).",
    )
    size_p.add_argument(
        "--repo",
        default=".",
        metavar="PATH",
        help=(
            "Any directory in the repository's working tree; its top level is "
            "used (default: current directory)."
        ),
    )
    size_p.add_argument(
        "--service-map",
        "-s",
        default=None,
        metavar="PATH",
        help=(
            "Path to servicemap.json (default: the repo's own, read at the "
            "review's base, as review prepare reads it). A relative PATH is taken "
            "from the current directory."
        ),
    )
    size_p.set_defaults(func=_cmd_review_size)

    rep = actions.add_parser(
        "report",
        help="Verify, merge, and render a review report.",
        description=(
            "Check candidate accounting, verify citations against the reviewed "
            "tree in --repo, enforce rubric form, merge code and model findings, "
            "and render md, json, or sarif."
        ),
    )
    rep.add_argument(
        "--findings",
        metavar="PATH",
        required=True,
        help="Model findings JSON file (Findings Contract v1); not a symlink.",
    )
    rep.add_argument(
        "--prepare",
        metavar="PATH",
        default=None,
        help="Optional prepare.json file from `vld8 review prepare`; not a symlink.",
    )
    rep.add_argument(
        "--prior",
        metavar="PATH",
        default=None,
        help=(
            "Optional previous round's findings JSON file, or its `vld8 review "
            "report --format json` output, for re-review dispositions; not a "
            "symlink."
        ),
    )
    rep.add_argument(
        "--repo",
        metavar="PATH",
        default=".",
        help=(
            "Repository for citation checks (default: current directory). With "
            "--prepare, cited files are read from its git objects at the reviewed "
            "tree; without it, or if the repository lacks that tree, from disk."
        ),
    )
    rep.add_argument(
        "--format",
        choices=sorted(report.VALID_FORMATS),
        default="md",
        help="Output format: md, json, or sarif (default: md).",
    )
    rep.add_argument(
        "--out",
        metavar="FILE",
        default=None,
        help=(
            "Write rendered report atomically to FILE instead of stdout. FILE "
            "must not be a symlink or a directory, or contain control "
            "characters; an existing FILE keeps its permission bits, never a "
            "setuid, setgid or sticky bit."
        ),
    )
    rep.set_defaults(func=_cmd_review_report)


def _cmd_review_prepare(args: argparse.Namespace) -> int:
    return prepare.run_prepare(
        repo=args.repo,
        diff_range=args.diff,
        pr_number=args.pr,
        component=args.component,
        deep=args.deep,
        lens=args.lens,
        tier=args.tier,
        state_dir=args.state_dir,
        run_id=args.run_id,
        base_ref=args.base_ref,
        config_path=args.config,
        service_map_path=args.service_map,
        spec_path=args.spec,
        evidence_paths=args.evidence,
        fetch_linked_issues=args.fetch_issues,
        budget_chars=args.budget,
        untrusted=args.untrusted,
    )


def _cmd_review_size(args: argparse.Namespace) -> int:
    try:
        payload = checks.size_review(
            diff_range=args.diff,
            pr_number=args.pr,
            repo=args.repo,
            service_map=args.service_map,
        )
    except checks.ChecksError as exc:
        # The message's parts are already escaped; don't double their escapes.
        msg = checks.safe_error_text(str(exc), escape_backslash=False)
        report.print_error(sys.stderr, f"ERROR: {msg}")
        return 1
    # What was left out of the service map, also in the output's "warnings".
    for warning in payload["warnings"]:
        msg = checks.safe_error_text(warning, max_len=1024, escape_backslash=False)
        report.print_error(sys.stderr, f"WARNING: {msg}")
    return _print_json(payload)


def _cmd_review_report(args: argparse.Namespace) -> int:
    return report.run_report(
        findings_path=args.findings,
        prepare_path=args.prepare,
        prior_path=args.prior,
        repo_path=args.repo,
        fmt=args.format,
        out_path=args.out,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vld8",
        description=(
            "Dev tooling for Claude Code: service map, code and security review, "
            "MCP review."
        ),
    )
    parser.add_argument("--version", action="version", version=f"vld8 {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    _add_install_parser(sub)
    _add_mcp_parser(sub)
    _add_map_parser(sub)
    _add_checks_parser(sub)
    _add_review_parser(sub)
    return parser


def _passthrough(argv: list[str]) -> int | None:
    """Run a bundled script directly when argv names one; None otherwise.

    argparse can't hand a script its own options: with a REMAINDER positional,
    a leading `-x` is parsed as an option of the wrapper, so
    `vld8 map validate --help` printed the wrapper's help. The
    parsers above still exist for `vld8 --help` and for bad script names.
    """
    if len(argv) >= 2 and argv[0] == "mcp" and argv[1] in paths.MCP_SCRIPTS:
        return _run_script(paths.MCP_SCRIPTS[argv[1]], argv[2:])
    if len(argv) >= 2 and argv[:2] == ["map", "validate"]:
        return _run_script(paths.SERVICEMAP_VALIDATOR, argv[2:])
    return None


def _open_stderr() -> Any:
    """A stderr for when Python gives None, as it does for a closed fd 2.

    print(file=None), as argparse's usage does, writes to stdout instead,
    which may be a program's input. An open fd 2 is written as it is. A
    closed one is pointed at the null device, for the scripts and commands
    run from here too. When even that can't be opened, errors go nowhere, and
    fd 2 stays closed for the scripts _run_script starts.
    """
    try:
        os.fstat(2)
    except OSError:
        try:
            null = os.open(os.devnull, os.O_WRONLY)
        except OSError:
            return io.StringIO()
        if null != 2:
            os.dup2(null, 2)
            os.close(null)
        os.set_inheritable(2, True)
    return open(2, "w", encoding="utf-8", errors="backslashreplace", closefd=False)


def main(argv: list[str] | None = None) -> int:
    if sys.stderr is None:
        sys.stderr = _open_stderr()
    argv = sys.argv[1:] if argv is None else argv
    code = _passthrough(argv)
    if code is not None:
        return code
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        # argparse has written usage or help; if a reader went away, keep its
        # exit status rather than a failed exit-time flush's 120.
        for stream in (sys.stdout, sys.stderr):
            try:
                if stream is not None:
                    stream.flush()
            except OSError:
                report.silence_stream(stream)
        raise
    # One command reads each repository's git config once.
    with checks.git_config_cache():
        return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
