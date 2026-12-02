#!/usr/bin/env python3
"""Regression suite for the CLI and installer.

Dependency-free (no pytest): run from the repo root with

    python tests/test_cli.py

Exits non-zero if any check fails. The defect this guards against: the installer
copied skills into a target repo that told Claude to run scripts by repo-relative
paths (``mcp-review/.venv/bin/python mcp-review/analyze_mcp.py``) that only exist in
a clone of this repo, so from a pip install they could never run. The checks install
into a throwaway repo and assert that every command an installed skill names is one
the CLI actually accepts.
"""

import contextlib
import io
import json
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import vld8  # noqa: E402
from vld8 import cli, installer, paths  # noqa: E402

_results: list[tuple[str, bool]] = []


def check(name: str, cond) -> None:
    _results.append((name, bool(cond)))


def run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "vld8", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


def run_cli_inproc(*args: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(list(args))
    return rc, out.getvalue(), err.getvalue()


def main() -> int:
    check("no required asset is missing", paths.missing_assets() == [])

    pyproject_version = tomllib.loads(
        (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )["project"]["version"]
    proc = run_cli("--version")
    check(
        "`vld8 --version` exits 0 and prints resolved pyproject version",
        proc.returncode == 0
        and vld8.__version__ == pyproject_version
        and proc.stdout.strip() == f"vld8 {pyproject_version}",
    )

    # The bundled-script subcommands reach their scripts.
    for name in sorted(paths.MCP_SCRIPTS):
        proc = run_cli("mcp", name, "--help")
        check(f"`vld8 mcp {name} --help` exits 0", proc.returncode == 0)
    proc = run_cli("map", "schema")
    check(
        "`vld8 map schema` prints an existing path",
        proc.returncode == 0 and Path(proc.stdout.strip()).is_file(),
    )
    proc = run_cli("map", "validate", "--help")
    check(
        "`vld8 map validate --help` reaches the validator, not the wrapper",
        proc.returncode == 0 and "path-to-servicemap.json" in proc.stdout,
    )
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "bad.json"
        bad.write_text("{}")
        proc = run_cli("map", "validate", str(bad))
        check("`vld8 map validate` fails an invalid map", proc.returncode != 0)
    check("unknown mcp script is rejected", run_cli("mcp", "bogus").returncode != 0)

    # #155: _run_script refuses NUL bytes and reports an interpreter it can't start
    # as one line and a failing exit, not a traceback.
    def run_script_inproc(args: list[str]) -> tuple[int | None, str]:
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            try:
                rc = cli._run_script(paths.SERVICEMAP_VALIDATOR, args)
            except ValueError, OSError:
                rc = None
        return rc, err.getvalue()

    nul_rc, nul_err = run_script_inproc(["a\0b"])
    check(
        "_run_script rejects an argument holding a NUL byte",
        nul_rc == 1
        and nul_err == "ERROR: script arguments must not contain NUL bytes\n",
    )
    with tempfile.TemporaryDirectory() as tmp:
        with mock.patch.object(sys, "executable", str(Path(tmp) / "no-python")):
            os_rc, os_err = run_script_inproc(["--help"])
    check(
        "_run_script turns an OSError into a one-line error and exit 1",
        os_rc == 1
        and os_err.startswith(
            "ERROR: cannot run validate_servicemap.py: [Errno 2] No such file or directory: "
        )
        and "FileNotFoundError(" not in os_err
        and os_err.count("\n") == 1,
    )

    # #155: `vld8 install` into a repo whose .claude/commands is a symlinked
    # directory (a dotfiles setup) writes every skill through it, preview included.
    with tempfile.TemporaryDirectory(prefix="vld8-cli-linked-") as tmp:
        dotfiles = Path(tmp) / "dotfiles" / "commands"
        dotfiles.mkdir(parents=True)
        linked = Path(tmp) / "repo"
        (linked / ".claude").mkdir(parents=True)
        (linked / "index.ts").write_text("export const x = 1;\n")
        (linked / ".claude" / "commands").symlink_to(dotfiles)
        commands = {
            paths.SERVICEMAP_COMMAND,
            paths.MCP_COMMAND,
            paths.SETUP_COMMAND,
            paths.PEER_COMMAND,
            paths.SECURITY_COMMAND,
        }
        result = installer.install(linked, previews=["2.1"], log=lambda *_: None)
        check(
            "install writes every skill, with its preview, through a symlinked .claude/commands",
            not result.failed
            and not result.preview_missing
            and set(result.installed) == commands
            and all((dotfiles / name).is_file() for name in commands),
        )

    # Install into a throwaway repo, then check what the installed skills ask for.
    with tempfile.TemporaryDirectory(prefix="vld8-cli-test-") as tmp:
        target = Path(tmp) / "repo"
        target.mkdir()
        (target / "index.ts").write_text("export const x = 1;\n")
        subprocess.run(["git", "init", "-q"], cwd=target, check=True)
        result = installer.install(target, log=lambda *_: None)
        cmd_dir = target / ".claude" / "commands"
        expected = {
            paths.SERVICEMAP_COMMAND,
            paths.MCP_COMMAND,
            paths.SETUP_COMMAND,
            paths.PEER_COMMAND,
            paths.SECURITY_COMMAND,
        }
        check(
            "installer writes all five command files",
            expected == set(result.installed)
            and all((cmd_dir / f).is_file() for f in expected),
        )

        mcp_actions = set(paths.MCP_SCRIPTS)
        servicemap_actions = {"validate", "schema"}
        for f in sorted(expected):
            text = (cmd_dir / f).read_text()
            check(f"{f}: no clone-only venv path", ".venv/bin/python" not in text)
            used_mcp = set(re.findall(r"vld8 mcp (\w+)", text))
            check(
                f"{f}: every `vld8 mcp X` is a real subcommand {sorted(used_mcp - mcp_actions)}",
                used_mcp <= mcp_actions,
            )
            used_sm = set(re.findall(r"vld8 map (\w+)", text))
            check(
                f"{f}: every `vld8 map X` is a real subcommand {sorted(used_sm - servicemap_actions)}",
                used_sm <= servicemap_actions,
            )
        mcp_text = (cmd_dir / paths.MCP_COMMAND).read_text()
        check(
            "a default install has no preview marker",
            all(
                "vld8 preview output" not in (cmd_dir / f).read_text()
                for f in (paths.PEER_COMMAND, paths.SECURITY_COMMAND)
            ),
        )

        # #81: --preview reaches both generators, and a plain reinstall undoes it.
        result = installer.install(
            target, force=True, previews=["2.1"], log=lambda *_: None
        )
        review = [paths.PEER_COMMAND, paths.SECURITY_COMMAND]
        check(
            "install --preview 2.1 marks both review skills",
            result.previews == ["2.1"]
            and result.preview_missing == []
            and all(paths.PREVIEW_MARKER in (cmd_dir / f).read_text() for f in review),
        )
        result = installer.install(target, log=lambda *_: None)
        check(
            "a reinstall without --force reports the skills still hold the preview",
            result.preview_kept == review and result.preview_dropped == [],
        )
        result = installer.install(target, force=True, log=lambda *_: None)
        check(
            "reinstalling with --force and without --preview goes back to the default, and says so",
            result.preview_dropped == review
            and all(
                paths.PREVIEW_MARKER not in (cmd_dir / f).read_text() for f in review
            ),
        )
        # Existing skills and no --force: the preview can't apply, and the CLI must not claim it did.
        result = installer.install(target, previews=["2.1"], log=lambda *_: None)
        check(
            "install --preview without --force over existing skills reports them as missing it",
            result.preview_missing == review
            and all(
                paths.PREVIEW_MARKER not in (cmd_dir / f).read_text() for f in review
            ),
        )
        proc = run_cli("install", str(target), "--preview", "2.1")
        check(
            "vld8 install --preview without --force over existing skills fails and says why",
            proc.returncode != 0
            and "NOT applied" in proc.stderr
            and "include preview output" not in proc.stdout,
        )
        (cmd_dir / paths.SECURITY_COMMAND).unlink()
        proc = run_cli("install", str(target), "--preview", "2.1")
        check(
            "a preview applied to only one review skill is reported as not applied to the other",
            proc.returncode != 0
            and "/vld8-review" in proc.stderr
            and "/vld8-security" not in proc.stderr,
        )
        proc = run_cli("install", str(target), "--force", "--preview", "2.1")
        check(
            "vld8 install --force --preview 2.1 succeeds and says so",
            proc.returncode == 0 and "include preview output: 2.1" in proc.stdout,
        )
        # #112 point 3: re-running --preview without --force accepts a matching-version
        # marker for the exact milestone set, while rejecting older, legacy, extra, or
        # unknown versions without --force.
        result = installer.install(target, previews=["2.1"], log=lambda *_: None)
        check(
            "re-running --preview 2.1 without --force succeeds for the same vld8 version",
            result.preview_missing == []
            and all(paths.PREVIEW_MARKER in (cmd_dir / f).read_text() for f in review),
        )
        proc = run_cli("install", str(target), "--preview", "2.1")
        check(
            "vld8 install --preview 2.1 without --force exits 0 when same version matches",
            proc.returncode == 0 and "include preview output: 2.1" in proc.stdout,
        )

        for f in review:
            p = cmd_dir / f
            p.write_text(
                p.read_text().replace(f"by vld8 {vld8.__version__}", "by vld8 2.0.0")
            )
        result = installer.install(target, previews=["2.1"], log=lambda *_: None)
        check(
            "an earlier release's preview marker without --force reports preview_missing",
            result.preview_missing == review
            and result.preview_missing_reasons
            == {f: "not regenerated (re-run with --force)" for f in review},
        )
        proc = run_cli("install", str(target), "--preview", "2.1")
        check(
            "vld8 install --preview 2.1 without --force fails over an earlier version's marker",
            proc.returncode != 0
            and "NOT applied" in proc.stderr
            and "include preview output" not in proc.stdout,
        )

        for f in review:
            p = cmd_dir / f
            p.write_text(
                p.read_text().replace("generated by vld8 2.0.0 with", "generated with")
            )
        result = installer.install(target, log=lambda *_: None)
        check(
            "legacy unversioned marker still counts as holding preview on plain reinstall",
            result.preview_kept == review,
        )
        result = installer.install(target, previews=["2.1"], log=lambda *_: None)
        check(
            "legacy unversioned marker is rejected on --preview without --force",
            result.preview_missing == review,
        )

        for f in review:
            p = cmd_dir / f
            p.write_text(
                p.read_text().replace(
                    "generated with `--preview 2.1`",
                    f"generated by vld8 {vld8.__version__} with `--preview 2.1 --preview 2.2`",
                )
            )
        result = installer.install(target, previews=["2.1"], log=lambda *_: None)
        check(
            "extra milestone in marker without --force is not accepted as matching",
            result.preview_missing == review,
        )

        for f in review:
            p = cmd_dir / f
            p.write_text(
                p.read_text().replace(
                    f"generated by vld8 {vld8.__version__} with `--preview 2.1 --preview 2.2`",
                    "generated by vld8 0.0.0+unknown with `--preview 2.1`",
                )
            )
        with mock.patch.object(vld8, "__version__", "0.0.0+unknown"):
            result = installer.install(target, previews=["2.1"], log=lambda *_: None)
        check(
            "unknown vld8 version fails closed on skipped --preview rerun",
            result.preview_missing == review,
        )

        # #112 nit 4: _has_preview and _preview_info both inspect only the trailing line,
        # and malformed trailing markers fail closed in _preview_info.
        mid_file = cmd_dir / "mid-marker.md"
        mid_file.write_text(
            f"# Skill\n{paths.PREVIEW_MARKER} generated with `--preview 2.1`.\nLast line.\n"
        )
        check(
            "mid-file preview marker does not satisfy _has_preview or _preview_info",
            not installer._has_preview(mid_file, target)
            and installer._preview_info(mid_file, target) == (None, set()),
        )

        bad_marker = cmd_dir / "bad-marker.md"
        bad_marker.write_text(f"# Skill\n{paths.PREVIEW_MARKER} malformed line\n")
        check(
            "malformed trailing preview marker fails _preview_info line match",
            installer._has_preview(bad_marker, target)
            and installer._preview_info(bad_marker, target) == (None, set()),
        )

        bad_flags = cmd_dir / "bad-flags.md"
        bad_flags.write_text(
            f"# Skill\n{paths.PREVIEW_MARKER} generated by vld8 {vld8.__version__} "
            "with `--preview 2.1 --bogus`. Tail. -->\n"
        )
        check(
            "trailing preview marker with invalid flags fails _PREVIEW_FLAGS_RE",
            installer._has_preview(bad_flags, target)
            and installer._preview_info(bad_flags, target) == (None, set()),
        )

        unclosed_marker = cmd_dir / "unclosed-marker.md"
        unclosed_marker.write_text(
            f"# Skill\n{paths.PREVIEW_MARKER} generated by vld8 {vld8.__version__} "
            "with `--preview 2.1`. Tail without close\n"
        )
        check(
            "unclosed trailing preview marker fails _preview_info",
            installer._preview_info(unclosed_marker, target) == (None, set()),
        )

        # #155: the marker is read only from a regular file that isn't a symlink, is
        # at most MAX_SKILL_FILE_BYTES long, and lies under the target without `..`
        # climbing out; symlinked directories on the way are followed.
        good_line = (
            f"{paths.PREVIEW_MARKER} generated by vld8 {vld8.__version__} "
            "with `--preview 2.1`. Tail. -->"
        )
        with tempfile.TemporaryDirectory(prefix="vld8-marker-out-") as out_tmp:
            outside_skill = Path(out_tmp) / "skill.md"
            outside_skill.write_text(f"# Skill\n{good_line}\n", encoding="utf-8")
            in_target = cmd_dir / "in-target.md"
            in_target.write_text(f"# Skill\n{good_line}\n", encoding="utf-8")
            out_link = cmd_dir / "out-link.md"
            out_link.symlink_to(outside_skill)
            in_link = cmd_dir / "in-link.md"
            in_link.symlink_to(in_target.name)
            big = cmd_dir / "big.md"
            big.write_text(
                "x" * installer.MAX_SKILL_FILE_BYTES + f"\n{good_line}\n",
                encoding="utf-8",
            )
            linked_dir = cmd_dir / "linked-dir"
            linked_dir.symlink_to(out_tmp)
            beside = target.parent / "beside-target.md"
            beside.write_text(f"# Skill\n{good_line}\n", encoding="utf-8")
            check(
                "_preview_marker_line reads a capped, non-symlink file under the target",
                installer._preview_marker_line(in_target, target) == good_line
                and installer._preview_marker_line(linked_dir / "skill.md", target)
                == good_line
                and installer._preview_marker_line(out_link, target) is None
                and installer._preview_marker_line(in_link, target) is None
                and installer._preview_marker_line(big, target) is None
                and installer._preview_marker_line(outside_skill, target) is None
                and installer._preview_marker_line(target / ".." / beside.name, target)
                is None,
            )
            for extra in (in_target, out_link, in_link, big, linked_dir, beside):
                extra.unlink()

        for p_file in review:
            (cmd_dir / p_file).write_text(
                f"# Skill\n{paths.PREVIEW_MARKER} generated by vld8 {vld8.__version__} "
                "with `--preview 2.1 --bogus`. Tail. -->\n"
            )
        proc = run_cli("install", str(target), "--preview", "2.1")
        check(
            "invalid trailing preview flags rejected on --preview rerun without --force",
            proc.returncode != 0 and "NOT applied" in proc.stderr,
        )

        try:
            installer.install(target, force=True, previews=["9.9"], log=lambda *_: None)
            rejected = False
        except ValueError:
            rejected = True
        check("the installer rejects a milestone with no preview", rejected)
        proc = run_cli("install", str(target), "--preview", "9.9")
        check(
            "vld8 install --preview 9.9 fails with the available milestones",
            proc.returncode != 0 and "2.1" in proc.stderr,
        )
        check(
            "mcp skill runs the analyzer through the CLI",
            "vld8 mcp analyze" in mcp_text,
        )
        for f in sorted(expected):
            check(
                f"{f}: no leftover scrutineer name",
                "scrutineer" not in (cmd_dir / f).read_text().lower(),
            )

    # #103: --no-service-map ignores an existing servicemap.json and skips the crawl nag.
    with tempfile.TemporaryDirectory(prefix="vld8-cli-sm-") as tmp:
        target = Path(tmp) / "repo"
        (target / "services" / "billing").mkdir(parents=True)
        (target / "services" / "billing" / "app.py").write_text("print('ok')\n")
        (target / "servicemap.json").write_text(
            json.dumps(
                {
                    "schema_version": "1.2",
                    "components": [
                        {
                            "id": "svc-billing",
                            "name": "billing-api",
                            "type": "service",
                            "path": "services/billing",
                            "primary_language": "python",
                        }
                    ],
                }
            )
        )
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=target, check=True)
        cmd_dir = target / ".claude" / "commands"

        installer.install(target, force=True, log=lambda *_: None)
        check(
            "default install reuses existing servicemap.json",
            "billing-api" in (cmd_dir / paths.PEER_COMMAND).read_text()
            and "billing-api" in (cmd_dir / paths.SECURITY_COMMAND).read_text(),
        )

        res_no_sm = installer.install(
            target, force=True, no_service_map=True, log=lambda *_: None
        )
        check(
            "installer with no_service_map=True ignores existing servicemap.json",
            not res_no_sm.skipped_crawl
            and "--no-service-map" in res_no_sm.service_map_note
            and "billing-api" not in (cmd_dir / paths.PEER_COMMAND).read_text()
            and "billing-api" not in (cmd_dir / paths.SECURITY_COMMAND).read_text(),
        )

        proc = run_cli("install", str(target), "--force", "--no-service-map")
        check(
            "vld8 install --no-service-map ignores servicemap.json and omits crawl note",
            proc.returncode == 0
            and "without a service map" not in proc.stdout
            and "billing-api" not in (cmd_dir / paths.PEER_COMMAND).read_text()
            and "billing-api" not in (cmd_dir / paths.SECURITY_COMMAND).read_text(),
        )

        check(
            "CLI rejects --no-service-map combined with --crawl or --service-map",
            run_cli("install", str(target), "--no-service-map", "--crawl").returncode
            != 0
            and run_cli(
                "install",
                str(target),
                "--no-service-map",
                "--service-map",
                "servicemap.json",
            ).returncode
            != 0,
        )
        for bad_kw in ({"crawl": True}, {"service_map": "servicemap.json"}):
            try:
                installer.install(
                    target, no_service_map=True, log=lambda *_: None, **bad_kw
                )
                sm_conflict = False
            except ValueError:
                sm_conflict = True
            check(
                f"installer rejects no_service_map combined with {bad_kw}", sm_conflict
            )

        setup_text = (cmd_dir / paths.SETUP_COMMAND).read_text()
        check(
            "vld8-setup skill passes --no-service-map when --no-servicemap is set",
            "--no-service-map" in setup_text
            and "omit `--service-map`" not in setup_text,
        )

    # #102 & #112 points 1, 4 & nits 1, 2: generator failures, reasons, and singular/plural notes.
    with tempfile.TemporaryDirectory(prefix="vld8-cli-fail-") as tmp:
        base = Path(tmp)
        fail_dir = base / "fail-gen"
        fail_dir.mkdir()
        fail_gen = fail_dir / "generate.py"
        fail_gen.write_text("import sys\nsys.exit(1)\n")

        # 1. Plain fresh install when peer generator fails exits non-zero and names failing skill.
        repo1 = base / "repo1"
        repo1.mkdir()
        (repo1 / "index.ts").write_text("export const a = 1;\n")
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo1, check=True)
        with mock.patch.object(paths, "PEER_GENERATOR", fail_gen):
            rc, out, err = run_cli_inproc("install", str(repo1))
        check(
            "#102: plain vld8 install exits non-zero when a generator fails",
            rc != 0
            and "Generation failed for /vld8-review (see above)." in err
            and not (repo1 / ".claude" / "commands" / paths.PEER_COMMAND).exists()
            and "    /vld8-review\n" not in out,
        )

        # 2. Both generators fail with static skills already present -> no "all targets existed" lie.
        repo1b = base / "repo1b"
        cmd1b = repo1b / ".claude" / "commands"
        cmd1b.mkdir(parents=True)
        (repo1b / "index.ts").write_text("export const a = 1;\n")
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo1b, check=True)
        for static_cmd in (
            paths.SERVICEMAP_COMMAND,
            paths.MCP_COMMAND,
            paths.SETUP_COMMAND,
        ):
            (cmd1b / static_cmd).write_text("existing\n")
        with (
            mock.patch.object(paths, "PEER_GENERATOR", fail_gen),
            mock.patch.object(paths, "SECURITY_GENERATOR", fail_gen),
        ):
            rc_both, out_both, err_both = run_cli_inproc("install", str(repo1b))
        check(
            "#102: generator failure without new writes does not say all targets existed",
            rc_both != 0
            and "all targets existed" not in out_both
            and "Generation failed for /vld8-review, /vld8-security (see above)."
            in err_both,
        )

        # 3. Fresh install with --preview 2.1 (no --force) and failing peer generator (#112 point 1).
        repo2 = base / "repo2"
        repo2.mkdir()
        (repo2 / "index.ts").write_text("export const b = 2;\n")
        subprocess.run(["git", "init", "-q", "-b", "main"], cwd=repo2, check=True)
        with mock.patch.object(paths, "PEER_GENERATOR", fail_gen):
            res_fail = installer.install(repo2, previews=["2.1"], log=lambda *_: None)
            rc2, _out2, err2 = run_cli_inproc("install", str(repo2), "--preview", "2.1")
        check(
            "#112 point 1: failed generator on fresh --preview gets generation-failed reason, not --force advice",
            res_fail.failed == [paths.PEER_COMMAND]
            and res_fail.preview_missing == [paths.PEER_COMMAND]
            and res_fail.preview_missing_reasons
            == {paths.PEER_COMMAND: "generation failed (see above)"}
            and rc2 != 0
            and "NOT applied to /vld8-review: generation failed (see above)." in err2
            and "re-run with --force" not in err2,
        )

        # 4. Mixed reasons without --force: peer exists without preview (skipped),
        # security absent and its generator fails.
        installer.install(repo2, force=True, log=lambda *_: None)
        (repo2 / ".claude" / "commands" / paths.SECURITY_COMMAND).unlink()
        with mock.patch.object(paths, "SECURITY_GENERATOR", fail_gen):
            rc_mix, _out_mix, err_mix = run_cli_inproc(
                "install", str(repo2), "--preview", "2.1"
            )
        check(
            "#112 point 1: mixed skip and fail report each skill's own reason",
            rc_mix != 0
            and "NOT applied to /vld8-review: not regenerated (re-run with --force)."
            in err_mix
            and "NOT applied to /vld8-security: generation failed (see above)."
            in err_mix,
        )

        # 4b. Generator exits 0 yet writes output without the expected preview marker.
        nomarker_dir = base / "nomarker-gen"
        nomarker_dir.mkdir()
        nomarker_gen = nomarker_dir / "generate.py"
        nomarker_gen.write_text(
            "import sys\nfrom pathlib import Path\n"
            "out = Path(sys.argv[1]) / sys.argv[sys.argv.index('--output') + 1]\n"
            "out.parent.mkdir(parents=True, exist_ok=True)\n"
            "out.write_text('# Stub\\n')\n"
        )
        with mock.patch.object(paths, "PEER_GENERATOR", nomarker_gen):
            rc_nm, _out_nm, err_nm = run_cli_inproc(
                "install", str(repo2), "--force", "--preview", "2.1"
            )
        check(
            "generator exiting 0 without preview marker reports missing marker reason",
            rc_nm != 0
            and "NOT applied to /vld8-review: generated file is missing the expected preview marker."
            in err_nm,
        )

        # 5. --force --preview 2.1 when peer generator fails (#112 point 4).
        with mock.patch.object(paths, "PEER_GENERATOR", fail_gen):
            rc_fp, _out_fp, err_fp = run_cli_inproc(
                "install", str(repo2), "--force", "--preview", "2.1"
            )
        check(
            "#112 point 4: --force --preview failure reports generation failed on stderr",
            rc_fp != 0
            and "Generation failed for /vld8-review (see above)." in err_fp
            and "NOT applied to /vld8-review: generation failed (see above)." in err_fp,
        )

        # 6. --force without --preview to revert: peer fails (kept singular), security succeeds (dropped singular).
        installer.install(repo2, force=True, previews=["2.1"], log=lambda *_: None)
        with mock.patch.object(paths, "PEER_GENERATOR", fail_gen):
            rc_rev, out_rev, err_rev = run_cli_inproc("install", str(repo2), "--force")
        check(
            "#112 point 4 & nits 1-2: --force revert failure exits non-zero with singular grammar & failure reason",
            rc_rev != 0
            and "Generation failed for /vld8-review (see above)." in err_rev
            and "/vld8-review still holds preview output from an earlier install. Regeneration failed (see above)."
            in out_rev
            and "/vld8-security held preview output and is now back to the default."
            in out_rev,
        )

        # 7. Plural grammar for preview_kept (no --force) and preview_dropped (both reverted with --force).
        installer.install(repo2, force=True, previews=["2.1"], log=lambda *_: None)
        rc_kept, out_kept, _err_kept = run_cli_inproc("install", str(repo2))
        rc_drop, out_drop, _err_drop = run_cli_inproc("install", str(repo2), "--force")
        check(
            "#112 nit 1: plural grammar holds for two kept or two dropped skills",
            rc_kept == 0
            and "/vld8-review, /vld8-security still hold preview output" in out_kept
            and rc_drop == 0
            and "/vld8-review, /vld8-security held preview output and are now back to the default."
            in out_drop,
        )

    # Upgrading a repo that scrutineer set up: its own files go, anything else stays.
    with tempfile.TemporaryDirectory(prefix="vld8-cli-test-") as tmp:
        target = Path(tmp) / "repo"
        cmd_dir = target / ".claude" / "commands"
        cmd_dir.mkdir(parents=True)
        (target / "index.ts").write_text("export const x = 1;\n")
        subprocess.run(["git", "init", "-q"], cwd=target, check=True)
        (cmd_dir / "scrutineer-mcp.md").write_text(
            "---\nname: scrutineer-mcp\n---\nold\n"
        )
        (cmd_dir / "scrutineer-code.md").write_text(
            "You are a TL/Principal SDE performing a peer code review. Old.\n"
        )
        (cmd_dir / "scrutineer-security.md").write_text(
            "A hand-written command that shares the name.\n"
        )
        (cmd_dir / "scrutineer-notes.md").write_text("Not one of ours.\n")
        (target / ".claude" / "scrutineer-mcp-suppressions.json").write_text(
            '{"suppressions": []}\n'
        )
        result = installer.install(target, log=lambda *_: None)
        backup = target / paths.LEGACY_BACKUP_DIR
        check(
            "upgrade moves the scrutineer files it replaced out of .claude/commands",
            sorted(result.retired) == ["scrutineer-code.md", "scrutineer-mcp.md"]
            and not (cmd_dir / "scrutineer-mcp.md").exists()
            and not (cmd_dir / "scrutineer-code.md").exists(),
        )
        check(
            "upgrade keeps the retired files, edits included, in the backup folder",
            "Old." in (backup / "scrutineer-code.md").read_text()
            and (backup / "scrutineer-mcp.md").is_file()
            and not backup.is_relative_to(cmd_dir),
        )
        # A second upgrade (say the user restored an old file) must not clobber the first backup.
        (cmd_dir / "scrutineer-code.md").write_text(
            "You are a TL/Principal SDE performing a peer code review. Second.\n"
        )
        installer.install(target, log=lambda *_: None)
        check(
            "a later upgrade doesn't overwrite an earlier backup",
            "Old." in (backup / "scrutineer-code.md").read_text()
            and "Second." in (backup / "scrutineer-code.1.md").read_text(),
        )
        check(
            "upgrade keeps a same-named file scrutineer did not write",
            (cmd_dir / "scrutineer-security.md").exists(),
        )
        check(
            "upgrade leaves unrelated command files alone",
            (cmd_dir / "scrutineer-notes.md").exists(),
        )
        check(
            "upgrade moves the MCP suppressions file to its vld8 name",
            result.moved_suppressions
            and (target / paths.SUPPRESSIONS_FILE).is_file()
            and not (target / paths.LEGACY_SUPPRESSIONS_FILE).exists(),
        )
        check(
            "the mcp skill names the suppressions file the installer moves to",
            paths.SUPPRESSIONS_FILE in (cmd_dir / paths.MCP_COMMAND).read_text(),
        )

    # The parser accepts what the skills use, so the regex above checks real choices.
    parser = cli.build_parser()
    ns = parser.parse_args(["mcp", "analyze", "--config", "x.json"])
    check("mcp parser accepts script options", ns.args == ["--config", "x.json"])
    check(
        "`vld8 review prepare --help` exits 0",
        run_cli("review", "prepare", "--help").returncode == 0,
    )

    for n, ok in _results:
        print(("PASS " if ok else "FAIL ") + n)
    fails = [n for n, ok in _results if not ok]
    if fails:
        print(f"\nFAILURES: {len(fails)}")
        return 1
    print(f"\nAll {len(_results)} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
