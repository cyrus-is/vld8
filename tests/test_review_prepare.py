#!/usr/bin/env python3
"""Tests for ``vld8 review prepare`` (``vld8/prepare.py`` and CLI wiring).

Dependency-free (no pytest, no network, no sleeps): run from the repo root with

    python tests/test_review_prepare.py
"""

import contextlib
import hashlib
import inspect
import io
import itertools
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vld8 import (  # noqa: E402
    checks,
    findings,
    packet,
    paths,
    prepare,
    report,
    trust,
)

_results: list[tuple[str, bool]] = []

# The git diff command prompt.md tells the runner to use.
RENDERED_DIFF = (
    "GIT_ALLOW_PROTOCOL= git --no-pager --no-replace-objects "
    "-c core.precomposeunicode=false -c core.fsmonitor=false "
    "-c core.hooksPath=/dev/null "
    "diff --no-ext-diff --no-textconv --submodule=short"
)


def check(name: str, cond: object, detail: str = "") -> None:
    ok = bool(cond)
    _results.append((name, ok))
    if not ok and detail:
        print(f"DETAIL ({name}): {detail}", file=sys.stderr)


def _expect_error(
    name: str, fn: Any, *args: Any, needle: str = "", **kwargs: Any
) -> None:
    try:
        fn(*args, **kwargs)
        check(name, False, "expected PrepareError")
    except prepare.PrepareError as exc:
        msg = str(exc)
        check(name, not needle or needle in msg, msg)


def _git(cwd: Path, *args: str) -> str:
    env = trust._scrubbed_git_env()
    proc = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", *args],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    _git(repo_dir, "init", "-q", "-b", "main")
    _git(repo_dir, "config", "user.email", "test@example.invalid")
    _git(repo_dir, "config", "user.name", "Test User")


def _commit_files(
    repo_dir: Path, files: dict[str, str | bytes], msg: str = "commit"
) -> str:
    for rel, content in files.items():
        dest = repo_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            dest.write_bytes(content)
        else:
            dest.write_text(content, encoding="utf-8")
    _git(repo_dir, "add", "-A")
    _git(repo_dir, "commit", "-qm", msg)
    return _git(repo_dir, "rev-parse", "HEAD")


def _make_finding(
    *,
    file: str = "src/app.py",
    quote: str = "x = 1",
    lens: str = "code",
    severity: str = "ISSUE",
    blocking: bool = True,
    source: str = "code",
    check_id: str = "ruff:F401",
    seed: str = "1",
) -> dict[str, Any]:
    return {
        "file": file,
        "lineStart": 1,
        "lineEnd": 1,
        "quote": quote,
        "lens": lens,
        "checkId": f"{check_id}-{seed}",
        "claim": "Sample violation",
        "evidence": "matched rule",
        "severity": severity,
        "basis": "written rule",
        "blocking": blocking,
        "source": source,
        "fingerprint": findings.compute_fingerprint(f"{check_id}-{seed}", quote),
    }


def test_diff_mode_prompt_determinism_and_report_integration() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-diff-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        base_oid = _commit_files(
            repo,
            {
                "CLAUDE.md": "Always validate inputs.\nBad ```` fence.\x1b[31m\n",
                ".vld8.toml": "[prepare]\nbudget_chars = 8192\n",
                "src/app.py": "def run():\n    return 1\n",
            },
            "base",
        )
        _git(repo, "checkout", "-qb", "feat")
        pr_oid = _commit_files(
            repo,
            {
                "CLAUDE.md": "TAMPERED RULE\n",
                "src/app.py": "def run():\n    return 2\n",
                "docs/plans/feature.md": "New feature plan for #42.\n",
                "README.md": "Updated docs\n",
            },
            "feature",
        )

        # CLI run under dirty GIT_DIR override produces valid prepare.json & prompt.md.
        ext_spec = root / "ext_spec.md"
        ext_spec.write_text("Spec requirement text.\n", encoding="utf-8")

        res_a = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base_oid}...{pr_oid}",
            lens="code",
            tier="deep",
            state_dir=state_dir,
            run_id="run-a",
            spec_path=ext_spec,
        )
        res_b = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base_oid}...{pr_oid}",
            lens="code",
            tier="deep",
            state_dir=state_dir,
            run_id="run-b",
            spec_path=ext_spec,
        )
        prep_a_bytes = res_a.prepare_path.read_bytes()
        prep_b_bytes = res_b.prepare_path.read_bytes()
        assert res_a.prompt_path is not None and res_b.prompt_path is not None
        prompt_a = res_a.prompt_path.read_text(encoding="utf-8")
        prompt_b = res_b.prompt_path.read_text(encoding="utf-8")
        prep_doc = json.loads(prep_a_bytes.decode("utf-8"))

        check(
            "prepare.json and prompt.md are byte-identical across run IDs",
            prep_a_bytes == prep_b_bytes
            and prompt_a == prompt_b
            and not res_a.run_dir.is_relative_to(repo.resolve())
            and report.validate_prepare_doc(prep_doc) == []
            and prep_doc["candidates"] == []
            and prep_doc["partial"] is False
            and prep_doc["packet"]["budget"]["budgetChars"] == 8192,
        )
        check(
            "prepare omits host paths, uses base-ref rules, and blocks ANSI/fences",
            str(root) not in prep_a_bytes.decode("utf-8")
            and str(root) not in prompt_a
            and "Always validate inputs." in prompt_a
            and "TAMPERED RULE" not in prompt_a
            and "`````markdown" in prompt_a
            and "\x1b" not in prompt_a
            and "Python" in prompt_a
            and "## Cross-Cutting Review" in prompt_a
            and "Pre-flight Checks" in prompt_a
            and "Go" not in prompt_a
            and "Swift" not in prompt_a,
        )

        # CLI --budget overrides .vld8.toml [prepare].budget_chars.
        res_override = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base_oid}..{pr_oid}",
            state_dir=state_dir,
            run_id="run-budget",
            budget_chars=2048,
        )
        check(
            "explicit budget_chars overrides [prepare] TOML config",
            res_override.prepare_doc["packet"]["budget"]["budgetChars"] == 2048,
        )

        # Prepared prepare.json plugs cleanly into vld8 review report.
        model_path = root / "model_findings.json"
        model_path.write_text(
            json.dumps(
                {
                    "schemaVersion": "1.0",
                    "lens": "code",
                    "treeId": res_a.tree_id,
                    "findings": [],
                    "dismissals": [],
                }
            ),
            encoding="utf-8",
        )
        report_code = report.run_report(
            findings_path=model_path,
            prepare_path=res_a.prepare_path,
            repo_path=repo,
            fmt="json",
        )
        check(
            "prepare.json integrates cleanly with report.run_report",
            report_code == 0,
        )

        # Empty diff succeeds cleanly with 0 files and no crash in select_checks.
        empty_res = prepare.prepare_review(
            repo=repo,
            diff_range=f"{pr_oid}...{pr_oid}",
            state_dir=state_dir,
            run_id="run-empty",
        )
        check(
            "empty diff prepares cleanly with 0 scoped files and 0 blocks",
            empty_res.exit_code == 0
            and empty_res.summary["scopedFiles"] == 0
            and empty_res.summary["blocksSelected"] == 0,
        )

        # Single-ref diff inspects working tree when trusted and writes nothing inside.
        (repo / "src/local_new.py").write_text("import os\n", encoding="utf-8")
        wt_res = prepare.prepare_review(
            repo=repo,
            diff_range=base_oid,
            state_dir=state_dir,
            run_id="run-wt",
        )
        check(
            "single-ref diff reads trusted state and writes outside repo worktree",
            wt_res.exit_code == 0
            and (repo / ".vld8").exists() is False
            and wt_res.prepare_path.exists(),
        )


def test_pr_mode_trust_and_evidence() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-pr-") as tmp:
        root = Path(tmp)
        upstream_bare = root / "upstream.git"
        work_repo = root / "work"
        clone_repo = root / "clone"
        state_dir = root / "state"

        _git(root, "init", "--bare", "-q", str(upstream_bare))
        _init_git_repo(work_repo)
        _git(work_repo, "remote", "add", "origin", str(upstream_bare))
        _commit_files(
            work_repo,
            {
                "CLAUDE.md": "Base rule line\n",
                ".vld8.toml": "[prepare]\nbudget_chars = 4096\n",
                "servicemap.json": json.dumps(
                    {
                        "schema_version": "1.2",
                        "components": [{"id": "api", "path": "api"}],
                    }
                ),
                "api/app.py": "def ok():\n    return 1\n",
            },
            "base",
        )
        _git(work_repo, "push", "-q", "origin", "main")
        _git(work_repo, "checkout", "-qb", "pr-feat")
        pr_oid = _commit_files(
            work_repo,
            {
                "CLAUDE.md": "EVIL PR OVERRIDE\n",
                ".vld8.toml": "[prepare]\nbudget_chars = 1024\n",
                "SPEC.md": "PR in-repo spec\n",
                "docs/plans/pr-plan.md": "PR plan with #12",
                "api/app.py": "def ok():\n    return 2\n",
            },
            "pr commit",
        )
        _git(work_repo, "push", "-q", "origin", f"{pr_oid}:refs/pull/9/head")
        _git(root, "clone", "-q", str(upstream_bare), str(clone_repo))

        orig_run = checks._run_command

        def _make_gh_mock(*, cross_repo: bool, author_obj: dict[str, Any]):
            def _fake(argv: list[str], **kwargs: Any) -> bytes:
                if argv[:2] == ["gh", "pr"]:
                    return json.dumps(
                        {
                            "number": 9,
                            "title": "Fork/PR test",
                            "body": "Refs #12 and #99",
                            "url": "https://github.com/org/repo/pull/9",
                            "author": author_obj,
                            "headRefName": "pr-feat",
                            "headRefOid": pr_oid,
                            "baseRefName": "main",
                            "isCrossRepository": cross_repo,
                        }
                    ).encode("utf-8")
                if argv[:2] == ["gh", "issue"]:
                    return json.dumps(
                        {
                            "number": 12,
                            "title": "Linked issue #12",
                            "body": "Details here",
                        }
                    ).encode("utf-8")
                return orig_run(argv, **kwargs)

            return _fake

        # Trusted PR mode reads the PR as git objects and base rules/config.
        with mock.patch(
            "vld8.checks._run_command",
            side_effect=_make_gh_mock(
                cross_repo=False, author_obj={"login": "alice", "is_bot": False}
            ),
        ):
            tr_res = prepare.prepare_review(
                repo=clone_repo,
                pr_number=9,
                state_dir=state_dir,
                run_id="pr-trusted",
                fetch_linked_issues=True,
            )
        tr_prompt = (tr_res.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "trusted PR uses base-ref rules/config and creates no worktree",
            tr_res.trusted is True
            and tr_res.prepare_doc["packet"]["budget"]["budgetChars"] == 4096
            and "Base rule line" in tr_prompt
            and "EVIL PR OVERRIDE" not in tr_prompt
            and "Linked issue #12" in tr_prompt
            and "\n" not in _git(clone_repo, "worktree", "list"),
        )

        # Fork PR: untrusted warning, rejects in-repo --spec, isolates evidence.
        pr_tree_id = tr_res.tree_id
        stale_ev = root / "stale.json"
        stale_ev.write_text(
            json.dumps(
                {
                    "schemaVersion": "1.0",
                    "treeId": "0" * 40,
                    "tools": ["ruff"],
                    "exclusions": ["ruff:E501"],
                    "findings": [],
                }
            ),
            encoding="utf-8",
        )
        good_ev = root / "good.json"
        good_ev.write_text(
            json.dumps(
                {
                    "schemaVersion": "1.0",
                    "treeId": pr_tree_id,
                    "tools": ["ruff"],
                    "exclusions": ["ruff:F401"],
                    "findings": [_make_finding(file="api/app.py", quote="def ok():")],
                }
            ),
            encoding="utf-8",
        )
        ext_spec = root / "safe_spec.md"
        ext_spec.write_text("External spec for fork.\n", encoding="utf-8")

        with mock.patch(
            "vld8.checks._run_command",
            side_effect=_make_gh_mock(
                cross_repo=True, author_obj={"login": "bob", "is_bot": False}
            ),
        ):
            fk_res = prepare.prepare_review(
                repo=clone_repo,
                pr_number=9,
                state_dir=state_dir,
                run_id="pr-fork",
                spec_path=ext_spec,
                evidence_paths=[stale_ev, good_ev],
            )
            _expect_error(
                "fork PR rejects in-repo --spec",
                prepare.prepare_review,
                repo=clone_repo,
                pr_number=9,
                state_dir=state_dir,
                spec_path=clone_repo / "SPEC.md",
            )
        fk_prompt = (fk_res.prompt_path or Path()).read_text(encoding="utf-8")
        many_ev = root / "many.json"
        many_ev.write_text(
            json.dumps(
                {
                    "schemaVersion": "1.0",
                    "treeId": pr_tree_id,
                    "tools": ["ruff"],
                    "exclusions": [f"ruff:X{i:03d}" for i in range(31)],
                    "findings": [],
                }
            ),
            encoding="utf-8",
        )
        with mock.patch(
            "vld8.checks._run_command",
            side_effect=_make_gh_mock(
                cross_repo=True, author_obj={"login": "bob", "is_bot": False}
            ),
        ):
            many_res = prepare.prepare_review(
                repo=clone_repo,
                pr_number=9,
                state_dir=state_dir,
                run_id="pr-fork-many",
                evidence_paths=[many_ev],
            )
        many_prompt = (many_res.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "the prompt tells the reviewer not to report what an exclusion covers",
            "`ruff:F401`" in fk_prompt
            and "don't report a finding that one of them covers." in fk_prompt
            and "`ruff:X030`" not in many_prompt
            and "*(+1 more in `prepare.json`)*" in many_prompt
            and "covers, including those listed only in `prepare.json`." in many_prompt,
        )
        check(
            "fork PR marks untrusted read-only and accepts only matching-tree evidence",
            fk_res.trusted is False
            and "READ-ONLY" in fk_prompt
            and fk_res.summary["blockingFindings"] == 1
            and fk_res.prepare_doc["packet"]["evidence"]["acceptedFiles"]
            == ["good.json"]
            and len(fk_res.prepare_doc["packet"]["evidence"]["rejectedFiles"]) == 1
            and "\n" not in _git(clone_repo, "worktree", "list"),
        )

        # Bot PR via --untrusted flag or bot author fails closed.
        with mock.patch(
            "vld8.checks._run_command",
            side_effect=_make_gh_mock(
                cross_repo=False, author_obj={"login": "renovate[bot]"}
            ),
        ):
            bot_res = prepare.prepare_review(
                repo=clone_repo,
                pr_number=9,
                state_dir=state_dir,
                run_id="pr-bot",
            )
        check("bot PR marks trusted=False", bot_res.trusted is False)

        # Failed PR checkout never falls back to user's checkout.
        with mock.patch(
            "vld8.checks._run_command",
            side_effect=_make_gh_mock(
                cross_repo=False, author_obj={"login": "alice", "is_bot": False}
            ),
        ):
            with mock.patch(
                "vld8.trust._fetch_pr_head",
                return_value=(False, None, "fetch failed"),
            ):
                _expect_error(
                    "PR head fetch failure raises PrepareError without fallback",
                    prepare.prepare_review,
                    repo=clone_repo,
                    pr_number=9,
                    state_dir=state_dir,
                    needle="fetch failed",
                )


def test_component_deep_fast_tier_and_security_lens() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-modes-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        sm_data = {
            "schema_version": "1.2",
            "components": [
                {"id": "api-svc", "name": "API Service", "path": "services/api"},
                {"id": "worker", "name": "Worker", "path": "services/worker"},
            ],
        }
        head_oid = _commit_files(
            repo,
            {
                "servicemap.json": json.dumps(sm_data),
                "services/api/CLAUDE.md": "API rules\n",
                "services/api/server.py": "import os\n",
                "services/worker/job.go": "package main\n",
                "node_modules/ignored/bad.js": "console.log(1)\n",
            },
            "init",
        )
        head_tree = trust.compute_tree_id(repo, head_oid)

        # Mode 3 (--component) resolves service map name and path fallback.
        comp_res = prepare.prepare_review(
            repo=repo,
            component="API Service",
            state_dir=state_dir,
            run_id="comp-1",
        )
        check(
            "component mode scopes component files and component rules",
            comp_res.summary["scopedFiles"] == 2
            and comp_res.prepare_doc["coverage"]["sizing"]["partitions"][0]["name"]
            == "API Service"
            and any(
                r["path"] == "services/api/CLAUDE.md"
                for r in comp_res.prepare_doc["packet"]["rulesFiles"]
            ),
        )
        dir_res = prepare.prepare_review(
            repo=repo,
            component="services/worker",
            state_dir=state_dir,
            run_id="comp-dir",
        )
        check(
            "component mode accepts direct directory prefix fallback",
            dir_res.summary["scopedFiles"] == 1
            and "Go" in (dir_res.prompt_path or Path()).read_text(encoding="utf-8"),
        )
        _expect_error(
            "component mode rejects missing component cleanly",
            prepare.prepare_review,
            repo=repo,
            component="does-not-exist",
            state_dir=state_dir,
            needle="matched no tracked files",
        )

        # Mode 4 (--deep) + security lens + runner-neutral wording + SARIF preview.
        sarif_ev = root / "semgrep.sarif"
        sarif_ev.write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "properties": {"treeId": head_tree},
                            "tool": {"driver": {"name": "semgrep"}},
                            "invocations": [{"executionSuccessful": True}],
                            "results": [
                                {
                                    "ruleId": "py.subproc",
                                    "level": "warning",
                                    "message": {
                                        "text": "Check argv handling, pattern \\d+"
                                    },
                                }
                            ],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        deep_sec = prepare.prepare_review(
            repo=repo,
            deep=True,
            lens="security",
            tier="deep",
            state_dir=state_dir,
            run_id="deep-sec",
            evidence_paths=[sarif_ev],
        )
        sec_prompt = (deep_sec.prompt_path or Path()).read_text(encoding="utf-8")
        # Universal header/areas use runner-neutral defensive wording (design §9).
        universal_slice = sec_prompt.split("## Universal Security Verification Areas")[
            1
        ].split("## Output Contract")[0]
        check(
            "deep security prompt includes both platforms, SARIF, and neutral wording",
            "node_modules/ignored/bad.js" not in sec_prompt
            and "py.subproc" in sec_prompt
            # Escaped once when loaded, then for Markdown: not a third time.
            and "pattern \\\\\\\\d+" in sec_prompt
            and "pattern \\\\\\\\\\" not in sec_prompt
            and "Universal Security Verification Areas" in sec_prompt
            and "attacker" not in universal_slice.lower()
            and "exploit" not in universal_slice.lower()
            and "CRITICAL" in sec_prompt
            and "Python" in sec_prompt
            and "Go" in sec_prompt,
        )

        skill_rule = "check of a secret (login, OTP, reset or invite token, API key)"
        skill = ROOT / "generate-security-review" / "generate.py"
        check(
            "the security prompt asks for the rate limits the security skill reports",
            "Rate limits on checks of a secret (login, OTP, reset or invite token, "
            "API key); a limit whose absence only costs availability is not a finding\n"
            in universal_slice
            and skill_rule in " ".join(skill.read_text(encoding="utf-8").split())
            and "pagination" not in universal_slice,
        )

        # --tier fast: skips prompt.md, exits 0 cleanly, exits 1 on blocking findings.
        fast_clean = prepare.prepare_review(
            repo=repo,
            deep=True,
            tier="fast",
            state_dir=state_dir,
            run_id="fast-clean",
        )
        check(
            "tier fast skips prompt.md and exits 0 when no blocking code findings",
            fast_clean.prompt_path is None
            and fast_clean.prompt_markdown is None
            and not (fast_clean.run_dir / "prompt.md").exists()
            and fast_clean.exit_code == 0,
        )

        code_ev = root / "code_ev.json"
        code_ev.write_text(
            json.dumps(
                {
                    "schemaVersion": "1.0",
                    "treeId": head_tree,
                    "tools": ["ruff"],
                    "findings": [
                        _make_finding(
                            file="services/api/server.py",
                            quote="import os",
                            lens="code",
                            severity="ISSUE",
                            blocking=True,
                        )
                    ],
                }
            ),
            encoding="utf-8",
        )
        fast_block = prepare.prepare_review(
            repo=repo,
            deep=True,
            lens="code",
            tier="fast",
            state_dir=state_dir,
            run_id="fast-block",
            evidence_paths=[code_ev],
        )
        check(
            "tier fast exits 1 when blocking code findings exist",
            fast_block.exit_code == 1 and fast_block.blocking_findings == 1,
        )

        # Other-lens evidence findings filter cleanly so validate_prepare_doc passes.
        sec_other_ev = prepare.prepare_review(
            repo=repo,
            deep=True,
            lens="security",
            tier="fast",
            state_dir=state_dir,
            run_id="fast-sec-filtered",
            evidence_paths=[code_ev],
        )
        check(
            "prepare filters evidence findings to active lens and preserves valid doc",
            sec_other_ev.exit_code == 0
            and sec_other_ev.prepare_doc["codeFindings"] == []
            and any(
                u.get("kind") == "evidence-lens-filter"
                for u in sec_other_ev.prepare_doc["unruled"]
            )
            and report.validate_prepare_doc(sec_other_ev.prepare_doc) == [],
        )

        # Scoped file cap triggers partial=True and unruled file-cap entry.
        with mock.patch.object(prepare, "MAX_SCOPED_FILES", 2):
            capped_res = prepare.prepare_review(
                repo=repo,
                deep=True,
                tier="fast",
                state_dir=state_dir,
                run_id="fast-cap",
            )
        check(
            "scoped file cap sets partial=True and adds file-cap to unruled",
            capped_res.prepare_doc["partial"] is True
            and any(
                u.get("kind") == "file-cap" for u in capped_res.prepare_doc["unruled"]
            ),
        )


def test_cli_exit_codes_and_error_validation() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-cli-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        head_oid = _commit_files(
            repo,
            {"app.py": "print('hi')\n"},
            "init",
        )
        head_tree = trust.compute_tree_id(repo, head_oid)

        env = trust._scrubbed_git_env()
        # Dirty GIT_DIR in caller env must not break prepare CLI.
        env["GIT_DIR"] = str(root / "wrong.git")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "vld8",
                "review",
                "prepare",
                "--deep",
                "--repo",
                str(repo),
                "--state-dir",
                str(state_dir),
                "--run-id",
                "cli-run",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        summary = json.loads(proc.stdout) if proc.returncode == 0 else {}
        check(
            "CLI `vld8 review prepare --deep` exits 0 despite GIT_DIR and prints JSON",
            proc.returncode == 0
            and summary.get("runId") == "cli-run"
            and Path(summary["preparePath"]).is_file()
            and Path(summary["promptPath"]).is_file(),
        )

        # CLI fast tier exits 1 on blocking findings.
        ev_file = root / "ev_cli.json"
        ev_file.write_text(
            json.dumps(
                {
                    "schemaVersion": "1.0",
                    "treeId": head_tree,
                    "findings": [
                        _make_finding(
                            file="app.py",
                            quote="print('hi')",
                            lens="code",
                            severity="ISSUE",
                            blocking=True,
                        )
                    ],
                }
            ),
            encoding="utf-8",
        )
        proc_fast = subprocess.run(
            [
                sys.executable,
                "-m",
                "vld8",
                "review",
                "prepare",
                "--deep",
                "--tier",
                "fast",
                "--repo",
                str(repo),
                "--state-dir",
                str(state_dir),
                "--evidence",
                str(ev_file),
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        check(
            "CLI `vld8 review prepare --tier fast` exits 1 on blocking findings",
            proc_fast.returncode == 1,
        )

        # Invalid state_dir (in-repo) and invalid flags exit 2 cleanly.
        proc_err = subprocess.run(
            [
                sys.executable,
                "-m",
                "vld8",
                "review",
                "prepare",
                "--deep",
                "--repo",
                str(repo),
                "--state-dir",
                str(repo / "bad_state"),
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        check(
            "CLI `vld8 review prepare` exits 2 on invalid state_dir",
            proc_err.returncode == 2 and "ERROR:" in proc_err.stderr,
        )

        _expect_error(
            "rejects invalid lens",
            prepare.prepare_review,
            repo=repo,
            deep=True,
            lens="mcp",
        )
        _expect_error(
            "rejects invalid tier",
            prepare.prepare_review,
            repo=repo,
            deep=True,
            tier="slow",
        )
        _expect_error(
            "rejects multiple modes",
            prepare.prepare_review,
            repo=repo,
            diff_range="HEAD",
            deep=True,
        )
        _expect_error(
            "rejects invalid budget",
            prepare.prepare_review,
            repo=repo,
            deep=True,
            budget_chars=True,  # type: ignore[arg-type]
        )


def _write_evidence(path: Path, tree_id: str, exclusions: list[str]) -> Path:
    path.write_text(
        json.dumps(
            {
                "schemaVersion": "1.0",
                "treeId": tree_id,
                "tools": ["ruff"],
                "exclusions": exclusions,
                "findings": [],
            }
        ),
        encoding="utf-8",
    )
    return path


def test_moved_worktree_is_refused() -> None:
    """A core.worktree naming another directory can't move what is reviewed."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-moved-") as tmp:
        root = Path(tmp).resolve()
        other = root / "other"
        _init_git_repo(other)
        _commit_files(other, {"secret.md": "s\n"})
        repo = root / "repo"
        _init_git_repo(repo)
        base = _commit_files(repo, {"a.py": "A = 1\n"})
        _commit_files(repo, {"a.py": "A = 2\n"}, "two")
        (repo / "sub").mkdir()
        _git(repo, "config", "core.worktree", str(repo))
        check(
            "a core.worktree naming the checkout itself is its top level",
            prepare._toplevel(repo / "sub") == repo,
        )
        _git(repo, "config", "core.worktree", str(other))
        _expect_error(
            "a core.worktree naming another directory is refused",
            prepare._toplevel,
            repo / "sub",
            needle="isn't the checkout that holds --repo",
        )
        _expect_error(
            "...before a review is prepared",
            prepare.prepare_review,
            repo=repo,
            diff_range=base,
            state_dir=root / "state",
            run_id="moved",
            needle="isn't the checkout that holds --repo",
        )
        check("...and nothing is written", not (root / "state").exists())
        _git(repo, "config", "--unset", "core.worktree")

        # A --repo in the checkout's .git directory is used only as a git
        # directory: one that git gives a working tree, from its own config,
        # is refused, before anything the checkout ships runs. Its own .git,
        # with a core.worktree naming a directory in the checkout laid out as
        # another checkout:
        (repo / "planted" / ".git").mkdir(parents=True)
        _git(repo, "config", "core.worktree", "../planted")
        ran = root / "planted-ran"
        (repo / "bin").mkdir()
        (repo / "bin" / "git").write_text(
            f"#!/bin/sh\necho ran >> {shlex.quote(str(ran))}\nexit 1\n",
            encoding="utf-8",
        )
        (repo / "bin" / "git").chmod(0o755)
        real_git = shutil.which("git")
        assert real_git is not None
        git_dir_message = (
            "--repo is in a .git directory that git gives a working tree; vld8 "
            "reviews only a working tree outside .git"
        )
        planted_path = os.pathsep.join(
            [str(repo / "bin"), os.path.dirname(real_git), "/usr/bin", "/bin"]
        )
        with mock.patch.dict(os.environ, {"PATH": planted_path}):
            _expect_error(
                "a --repo in a .git directory that git gives a working tree is refused",
                prepare.prepare_review,
                repo=repo / ".git",
                diff_range=base,
                state_dir=root / "state-git-dir",
                run_id="git-dir",
                needle=git_dir_message,
            )
        check(
            "...before anything the checkout ships runs",
            not ran.exists() and not (root / "state-git-dir").exists(),
        )
        _git(repo, "config", "--unset", "core.worktree")
        # A submodule's git directory, whose core.worktree git sets: refused,
        # while the submodule's own working tree works.
        modules = repo / ".git" / "modules" / "nested"
        nested = repo / "nested"
        modules.parent.mkdir()
        _git(repo, "init", "-q", f"--separate-git-dir={modules}", str(nested))
        _git(modules, "config", "core.worktree", "../../../nested")
        _git(nested, "config", "user.email", "test@example.invalid")
        _git(nested, "config", "user.name", "Test User")
        nested_base = _commit_files(nested, {"e.py": "E = 1\n"})
        _commit_files(nested, {"e.py": "E = 2\n"}, "two")
        _expect_error(
            "...as is a submodule's git directory",
            prepare._toplevel,
            modules,
            needle=git_dir_message,
        )
        packet = prepare.prepare_review(
            repo=nested,
            diff_range=nested_base,
            state_dir=root / "state-nested",
            run_id="nested",
        )
        check(
            "...while a review of the submodule's working tree is prepared",
            packet.exit_code == 0
            and packet.tree_id == trust.compute_tree_id(nested, "HEAD"),
        )


def test_single_ref_diff_names_the_working_tree() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-dirty-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        base_oid = _commit_files(repo, {"src/app.py": "def run():\n    return 1\n"})
        _commit_files(repo, {"src/app.py": "def run():\n    return 2\n"}, "feat")
        head_tree = trust.compute_tree_id(repo, "HEAD")

        clean = prepare.prepare_review(
            repo=repo, diff_range=base_oid, state_dir=state_dir, run_id="clean"
        )
        check(
            "single-ref diff on a clean tree names HEAD's tree",
            clean.tree_id == head_tree,
            clean.tree_id,
        )

        (repo / "src/app.py").write_text(
            "import subprocess\n\ndef run(cmd):\n"
            "    return subprocess.run(cmd, shell=True)\n",
            encoding="utf-8",
        )
        (repo / "src/new.py").write_text("NEW = 1\n", encoding="utf-8")
        _git(repo, "add", "src/new.py")
        status_before = _git(repo, "status", "--porcelain")
        stale = _write_evidence(root / "stale.json", head_tree, ["ruff:S602"])
        # Stat data that changed while the contents didn't: a porcelain diff
        # of the working tree would refresh the index and write it back.
        st = (repo / "src/new.py").stat()
        later = st.st_mtime_ns + 120 * 10**9
        os.utime(repo / "src/new.py", ns=(later, later))
        index_before = (repo / ".git" / "index").stat()
        dirty = prepare.prepare_review(
            repo=repo,
            diff_range=base_oid,
            state_dir=state_dir,
            run_id="dirty",
            evidence_paths=[stale],
        )
        index_after = (repo / ".git" / "index").stat()
        check(
            "a single-ref diff leaves the user's index file as it was",
            (index_after.st_mtime_ns, index_after.st_ino, index_after.st_size)
            == (index_before.st_mtime_ns, index_before.st_ino, index_before.st_size),
        )
        ev = dirty.prepare_doc["packet"]["evidence"]
        check(
            "single-ref diff on a dirty tree names the working tree, not HEAD",
            dirty.tree_id != head_tree
            and dirty.prepare_doc["treeId"] == dirty.tree_id
            and "src/new.py" in dirty.prepare_doc["coverage"]["scopedPaths"],
            dirty.tree_id,
        )
        check(
            "evidence for HEAD's tree is rejected when the working tree differs",
            ev["acceptedFiles"] == []
            and dirty.summary["evidenceAccepted"] == 0
            and dirty.summary["evidenceRejected"] == 1
            and len(ev["rejectedFiles"]) == 1
            and ev.get("exclusions", []) == [],
            json.dumps(ev)[:400],
        )
        check(
            "computing the working tree id leaves the index and working tree alone",
            _git(repo, "status", "--porcelain") == status_before,
        )
        fresh = _write_evidence(root / "fresh.json", dirty.tree_id, ["ruff:S602"])
        again = prepare.prepare_review(
            repo=repo,
            diff_range=base_oid,
            state_dir=state_dir,
            run_id="dirty-2",
            evidence_paths=[fresh],
        )
        check(
            "evidence naming the working tree id is accepted",
            again.tree_id == dirty.tree_id
            and again.prepare_doc["packet"]["evidence"]["acceptedFiles"]
            == ["fresh.json"],
        )
        prompt = (dirty.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "prompt explains that a single-ref diff includes uncommitted changes",
            f"{RENDERED_DIFF} {base_oid} {dirty.tree_id} --" in prompt
            and "uncommitted changes to tracked files" in prompt,
        )


def test_working_tree_review_reads_the_saved_tree() -> None:
    """With `ident`, the working tree's line differs from the stored blob."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-ident-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _init_git_repo(repo)
        base_oid = _commit_files(
            repo, {".gitattributes": "*.py ident\n", "app.py": "ID = '$Id$'\n"}
        )
        (repo / "app.py").write_text("ID = '$Id$'\nDEBUG = True\n", encoding="utf-8")
        _git(repo, "add", "app.py")
        _git(repo, "commit", "-qm", "debug")
        (repo / "app.py").unlink()
        _git(repo, "checkout", "--", "app.py")
        on_disk = (repo / "app.py").read_text(encoding="utf-8").splitlines()[0]
        res = prepare.prepare_review(
            repo=repo, diff_range=base_oid, state_dir=root / "state", run_id="ident"
        )
        prompt = (res.prompt_path or Path()).read_text(encoding="utf-8")

        def run(quote: str) -> int:
            finding = {
                "file": "app.py",
                "lineStart": 1,
                "lineEnd": 1,
                "quote": quote,
                "lens": "code",
                "checkId": "ident-line",
                "claim": "Claim.",
                "evidence": "Evidence.",
                "severity": "ISSUE",
                "basis": "written rule",
                "blocking": True,
                "source": "model",
                "fingerprint": findings.compute_fingerprint("ident-line", quote),
            }
            model = root / "model.json"
            model.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0",
                        "lens": "code",
                        "treeId": res.tree_id,
                        "findings": [finding],
                        "dismissals": [],
                    }
                ),
                encoding="utf-8",
            )
            return report.run_report(
                findings_path=model,
                prepare_path=res.prepare_path,
                repo_path=repo,
                fmt="json",
                stdout=io.StringIO(),
                stderr=io.StringIO(),
            )

        check(
            "a working-tree review's prompt says to read files at the saved tree",
            f"show {res.tree_id}:'<path>'" in prompt
            and "not from the working tree" in prompt
            and on_disk.startswith("ID = '$Id: "),
            on_disk,
        )
        check(
            "report checks the stored line, not the one ident expanded on disk",
            run("ID = '$Id$'") == 1 and run(on_disk) == 2,
        )


def test_risk_list_matches_scoped_paths() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-risk-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        base_oid = _commit_files(repo, {"main.go": "package main\n"})
        _commit_files(repo, {"main.go": "package main\n\nfunc main() {}\n"}, "go")
        go_only = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base_oid}..HEAD",
            state_dir=state_dir,
            run_id="go-only",
        )
        check(
            "a Go-only change raises no change-type risks",
            not [
                r for r in go_only.prepare_doc["riskList"] if r["kind"] == "change-type"
            ],
            json.dumps(go_only.prepare_doc["riskList"]),
        )
        _commit_files(
            repo,
            {"db/migrations/001_init.sql": "CREATE TABLE t (id int);\n"},
            "migration",
        )
        mig = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base_oid}..HEAD",
            state_dir=state_dir,
            run_id="migration",
        )
        ct = [r for r in mig.prepare_doc["riskList"] if r["kind"] == "change-type"]
        check(
            "a migration change raises only database-migration, with its path",
            [r["changeType"] for r in ct] == ["database-migration"]
            and ct[0]["samplePaths"] == ["db/migrations/001_init.sql"]
            and ct[0]["matchedPathsCount"] == 1
            and "Rollback story" in ct[0]["note"],
            json.dumps(ct),
        )
        prompt = (mig.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "prompt renders the change-type risk with its scrutiny",
            "`database-migration`" in prompt and "Rollback story" in prompt,
        )


def test_change_type_scrutiny_matches_generator() -> None:
    import ast

    source = (ROOT / "generate-peer-review" / "generate.py").read_text(encoding="utf-8")
    found: dict[str, tuple[str, str]] | None = None
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == "modifier_map"
        ):
            found = ast.literal_eval(node.value)
    check(
        "CHANGE_TYPE_SCRUTINY matches the generator's modifier_map",
        found is not None and found == prepare.CHANGE_TYPE_SCRUTINY,
    )


def test_scope_section_partitions_and_output_contract() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-scope-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        base_oid = _commit_files(repo, {"README.md": "x\n", "old/gone.py": "G = 1\n"})
        _git(repo, "rm", "-q", "old/gone.py")
        head_oid = _commit_files(
            repo,
            {
                "api/handlers/a.py": "A = 1\n",
                "api/handlers/b.py": "B = 1\n",
                "web/ui/c.ts": "export const c = 1\n",
            },
            "feat",
        )
        res = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base_oid}...HEAD",
            state_dir=state_dir,
            run_id="scope",
        )
        cov = res.prepare_doc["coverage"]
        scoped = cov["scopedPaths"]
        parts = cov["sizing"]["partitions"]
        rebuilt = sorted(
            rel
            for part in parts
            for rel in scoped[part["pathStart"] : part["pathStart"] + part["pathCount"]]
        )
        check(
            "prepare.json lists scoped paths and each partition's slice",
            sorted(scoped)
            == ["api/handlers/a.py", "api/handlers/b.py", "old/gone.py", "web/ui/c.ts"]
            and rebuilt == sorted(scoped)
            and all(part["pathCount"] == part["files"] for part in parts)
            and cov["diffRange"] == f"{base_oid}...{head_oid}",
            json.dumps(cov["sizing"]),
        )
        prompt = (res.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "deleted files are recorded and marked in the prompt",
            cov["deletedPaths"] == ["old/gone.py"]
            and cov["deletedPathsTotal"] == 1
            and "- `old/gone.py` *(deleted)*" in prompt,
            json.dumps(cov.get("deletedPaths")),
        )
        check(
            "prompt gives the diff command and lists files by partition",
            f"{RENDERED_DIFF} {base_oid}...{head_oid} --" in prompt
            and "**api/handlers** (2 file(s)):" in prompt
            and "- `web/ui/c.ts`" in prompt,
        )
        check(
            "output contract states fingerprint format, enums and disputes",
            "64 lowercase hex characters" in prompt
            and "compute_fingerprint" in prompt
            and "`CONCERN`, `ISSUE`" in prompt
            and '`disposition` to `"disputed"`' in prompt
            and "`dismissals`" in prompt,
        )
        with mock.patch.object(prepare, "MAX_PROMPT_PATHS", 2):
            capped = prepare.prepare_review(
                repo=repo,
                diff_range=f"{base_oid}...HEAD",
                state_dir=state_dir,
                run_id="scope-capped",
            )
        capped_prompt = (capped.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "prompt caps the file list and points at prepare.json",
            "(+2 more in `prepare.json` at `coverage.scopedPaths`)" in capped_prompt,
        )
        deep = prepare.prepare_review(
            repo=repo, deep=True, state_dir=state_dir, run_id="scope-deep"
        )
        deep_prompt = (deep.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "deep mode has no diff command and reads files at HEAD",
            "commit(s)" not in deep_prompt
            and deep.prepare_doc["coverage"]["diffRange"] is None
            and "git --no-pager --no-replace-objects -c core.precomposeunicode=false "
            "show "
            f"{deep.prepare_doc['coverage']['targetRef']}:'<path>'"
            in deep_prompt
            and "HEAD"
            not in deep_prompt.split("## What to Review")[1].split(
                "## Repository Rules Files"
            )[0]
            and " diff --no-ext-diff"
            not in deep_prompt.split("## What to Review")[1].split(
                "### Files in Scope"
            )[0],
        )
        sec = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base_oid}...HEAD",
            lens="security",
            state_dir=state_dir,
            run_id="scope-sec",
        )
        sec_prompt = (sec.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "security output contract lists security severities only",
            "`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`" in sec_prompt
            and "`CONCERN`" not in sec_prompt.split("## Output Contract")[1],
        )


def test_skipped_context_marks_partial() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-skip-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        base_oid = _commit_files(
            repo, {"CLAUDE.md": "rule line\n" * 34_000, "src/a.py": "A = 1\n"}
        )
        _commit_files(
            repo,
            {"src/a.py": "A = 2\n", "docs/plans/big.md": "plan line\n" * 34_000},
            "change",
        )
        res = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base_oid}..HEAD",
            state_dir=state_dir,
            run_id="skip",
        )
        unruled = res.prepare_doc["unruled"]
        check(
            "an oversized rules file sets partial and is listed as unruled",
            res.prepare_doc["partial"] is True
            and any(
                u["kind"] == "packet-skipped-rules"
                and u["reason"] == "oversized"
                and u["path"] == "CLAUDE.md"
                for u in unruled
            ),
            json.dumps(unruled),
        )
        check(
            "an oversized design doc is recorded as oversized, not unreadable",
            any(
                u["kind"] == "packet-skipped-design-doc"
                and u["reason"] == "oversized"
                and u["path"] == "docs/plans/big.md"
                for u in unruled
            ),
            json.dumps(unruled),
        )
        prompt = (res.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "prompt lists the skipped rules file under omissions",
            "`packet-skipped-rules`:** oversized (`CLAUDE.md`)" in prompt,
        )


def test_run_dir_reuse_and_internal_errors() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-reuse-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        _commit_files(repo, {"src/a.py": "A = 1\n"})
        prepare.prepare_review(
            repo=repo, deep=True, lens="security", state_dir=state_dir, run_id="same"
        )
        _expect_error(
            "reusing an explicit --run-id is refused",
            prepare.prepare_review,
            repo=repo,
            deep=True,
            tier="fast",
            state_dir=state_dir,
            run_id="same",
            needle="already exists",
        )
        with mock.patch.object(
            prepare, "prepare_review", side_effect=RuntimeError("boom")
        ):
            rc = prepare.run_prepare(repo=repo, deep=True)
        check("an unexpected error exits 2, not 1", rc == 2, str(rc))


def test_service_map_policy_in_prepare() -> None:
    """What prepare leaves out of the map, and files too large to scan, are said.

    The base-ref map is read by the same policy as `review size`: a component
    whose label or path vld8 won't use is ignored with a warning, in
    prepare.json, in the prompt's warnings, in the summary, and on stderr;
    --component naming it says why rather than matching nothing.
    """
    with tempfile.TemporaryDirectory(prefix="vld8-prep-smpol-") as tmp:
        root = Path(tmp)
        state_dir = root / "state"
        repo = root / "repo"
        _init_git_repo(repo)
        _commit_files(
            repo,
            {
                "src/a.py": "A = 1\n",
                "lib/b.py": "def v(t, k):\n    return jwt.verify(t, k)\n",
                "servicemap.json": json.dumps(
                    {
                        "schema_version": "1.2.0",
                        "repositories": [{"name": "repo"}, {"name": "beta"}],
                        "components": [
                            {
                                "id": "app-web",
                                "name": "web",
                                "source_repo": "beta",
                                "path": "src",
                            },
                            {"id": "svc-src", "name": "src", "path": "src"},
                            {"id": "svc-bad", "name": "tab\there", "path": "lib"},
                            {
                                "id": "svc-lib",
                                "name": "lib",
                                "paths": ["../x", "lib"],
                            },
                            {"id": "svc-api", "name": "API", "path": "../api"},
                        ],
                    }
                ),
            },
        )
        map_warnings = [
            "servicemap.json: ignored 1 component(s) of other repositories than "
            "this one (repo)",
            "servicemap.json: ignored components[2]: its name has a control character",
            "servicemap.json: ignored components[3].paths[0] ../x: path must not "
            "contain empty, '.', or '..' segments",
            "servicemap.json: ignored components[4].path ../api: path must not "
            "contain empty, '.', or '..' segments",
        ]
        n_map = len(map_warnings)
        _expect_error(
            "--component naming another repository's component says so",
            prepare.prepare_review,
            repo=repo,
            component="web",
            state_dir=state_dir,
            needle="component web is in the service map, but vld8 ignored it: it "
            "belongs to beta",
        )
        _expect_error(
            "--component naming an ignored component says why",
            prepare.prepare_review,
            repo=repo,
            component="svc-bad",
            state_dir=state_dir,
            needle="component svc-bad is in the service map, but vld8 ignored it: "
            "its name has a control character",
        )
        _expect_error(
            "--component naming a component vld8 took no path of says why",
            prepare.prepare_review,
            repo=repo,
            component="API",
            state_dir=state_dir,
            needle="service map component has no repo paths: API; vld8 ignored its "
            "path ../api: path must not contain empty, '.', or '..' segments",
        )
        # A --service-map that is a link is refused by its name.
        (root / "real.json").write_text('{"components": []}', encoding="utf-8")
        (root / "link.json").symlink_to(root / "real.json")
        for untrusted in (False, True):
            _expect_error(
                f"a --service-map link is refused by name (untrusted={untrusted})",
                prepare.prepare_review,
                repo=repo,
                deep=True,
                service_map_path=root / "link.json",
                untrusted=untrusted,
                state_dir=state_dir,
                needle="service map must not be a symlink: link.json",
            )
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(checks, "MAX_CONTENT_FILE_BYTES", 8),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            rc = prepare.run_prepare(
                repo=repo,
                deep=True,
                lens="security",
                state_dir=state_dir,
                run_id="smpol",
            )
        summary = json.loads(out.getvalue())
        doc = json.loads(Path(summary["preparePath"]).read_text(encoding="utf-8"))
        prompt = Path(summary["promptPath"]).read_text(encoding="utf-8")
        oversized = sorted(
            p
            for p in doc["coverage"]["scopedPaths"]
            if p in doc["coverage"]["checks"]["oversizedPathsSample"]
        )
        count_line = (
            f"{len(oversized)} file(s) not scanned for content (content-oversized)"
        )
        check(
            "the map's ignored component and path are warnings, everywhere",
            rc == 0
            and all(w in doc["coverage"]["warnings"] for w in map_warnings)
            # The prompt escapes Markdown's brackets.
            and all(
                "- " + w.replace("[", "\\[").replace("]", "\\]") + "\n" in prompt
                for w in map_warnings
            )
            and summary["warnings"][:n_map] == map_warnings
            and err.getvalue().splitlines()[:n_map]
            == [f"WARNING: {w}" for w in map_warnings]
            and doc["coverage"]["serviceMap"]["source"] == "base-ref",
            err.getvalue(),
        )
        check(
            "files too large to scan for content are reported as notAssessed is",
            "lib/b.py" in oversized
            and doc["coverage"]["checks"]["oversizedPathsCount"] == len(oversized)
            and doc["coverage"]["checks"]["oversizedPathsTruncated"] is False
            and {
                "kind": "content-oversized",
                "reason": prepare.CONTENT_OVERSIZED_REASON,
                "omittedCount": len(oversized),
            }
            in doc["unruled"]
            and summary["warnings"][n_map:]
            == [prepare.CONTENT_OVERSIZED_REASON, count_line]
            and err.getvalue().splitlines()[n_map:]
            == [
                f"WARNING: {prepare.CONTENT_OVERSIZED_REASON}",
                f"WARNING: {count_line}",
            ]
            and f"- {prepare.CONTENT_OVERSIZED_REASON}\n" in prompt
            and summary["notAssessed"] == []
            and doc["partial"] is False,
            json.dumps(summary),
        )

        # A base-ref map vld8 won't read leaves --component a path, and the
        # no-match error says why the map wasn't used.
        link_repo = root / "link-repo"
        _init_git_repo(link_repo)
        (link_repo / "docs").mkdir()
        (link_repo / "docs" / "map.json").write_text(
            json.dumps({"components": [{"name": "api", "path": "src"}]}),
            encoding="utf-8",
        )
        (link_repo / "servicemap.json").symlink_to(Path("docs") / "map.json")
        _commit_files(link_repo, {"src/a.py": "A = 1\n"})
        _expect_error(
            "--component with an ignored map says the map was ignored, and why",
            prepare.prepare_review,
            repo=link_repo,
            component="api",
            state_dir=state_dir,
            needle="component matched no tracked files: api (ignored base-ref "
            "service map: servicemap.json is a symlink, and vld8 reads no service "
            "map through one)",
        )


def test_config_service_map_and_component_branches() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-cfg-") as tmp:
        root = Path(tmp)
        state_dir = root / "state"

        def repo_with(name: str, files: dict[str, str]) -> Path:
            repo = root / name
            _init_git_repo(repo)
            _commit_files(repo, {"src/a.py": "A = 1\n", **files})
            return repo

        for label, toml_text, needle in (
            ("[prepare] must be a table", "prepare = 1\n", "TOML table"),
            (
                "[prepare].budget_chars must be in range",
                "[prepare]\nbudget_chars = 10\n",
                "budget_chars",
            ),
            (
                "[prepare].fetch_linked_issues must be a boolean",
                '[prepare]\nfetch_linked_issues = "yes"\n',
                "fetch_linked_issues",
            ),
        ):
            repo = repo_with(f"cfg-{len(label)}", {".vld8.toml": toml_text})
            _expect_error(
                f"trusted config: {label}",
                prepare.prepare_review,
                repo=repo,
                deep=True,
                state_dir=state_dir,
                needle=needle,
            )

        bad_map = repo_with("badmap", {"servicemap.json": '{"components": 5}'})
        res = prepare.prepare_review(
            repo=bad_map, deep=True, state_dir=state_dir, run_id="badmap"
        )
        check(
            "an invalid base-ref service map is ignored with a warning",
            res.prepare_doc["coverage"]["serviceMap"]["source"] == "none"
            and any(
                "ignored base-ref service map" in w
                for w in res.prepare_doc["coverage"]["warnings"]
            ),
        )

        plain = repo_with("plain", {})
        (plain / "inside.json").write_text('{"components": []}', encoding="utf-8")
        _expect_error(
            "untrusted --service-map inside the repo is refused",
            prepare.prepare_review,
            repo=plain,
            deep=True,
            untrusted=True,
            service_map_path=plain / "inside.json",
            state_dir=state_dir,
            needle="outside",
        )
        ext_map = root / "ext-map.json"
        ext_map.write_text(
            json.dumps({"components": [{"id": "src", "path": "src"}]}),
            encoding="utf-8",
        )
        ext_res = prepare.prepare_review(
            repo=plain,
            deep=True,
            untrusted=True,
            service_map_path=ext_map,
            state_dir=state_dir,
            run_id="extmap",
        )
        check(
            "untrusted --service-map outside the repo is read as external",
            ext_res.prepare_doc["coverage"]["serviceMap"]["source"] == "external",
        )
        bad_ext = root / "bad-ext.json"
        bad_ext.write_text('{"components": {}}', encoding="utf-8")
        _expect_error(
            "an external service map without a components array is refused",
            prepare.prepare_review,
            repo=plain,
            deep=True,
            service_map_path=bad_ext,
            state_dir=state_dir,
            needle="components must be a JSON array",
        )

        amb = repo_with(
            "amb",
            {
                "servicemap.json": json.dumps(
                    {
                        "components": [
                            {"id": "a", "name": "Api", "path": "src"},
                            {"id": "b", "name": "Api", "path": "lib"},
                            {"id": "c", "name": "worker", "path": "src"},
                            {"id": "d", "name": "Worker", "path": "lib"},
                        ]
                    }
                )
            },
        )
        _expect_error(
            "an exact duplicate component name is ambiguous",
            prepare.prepare_review,
            repo=amb,
            component="Api",
            state_dir=state_dir,
            needle="ambiguous",
        )
        _expect_error(
            "a case-insensitive duplicate component name is ambiguous",
            prepare.prepare_review,
            repo=amb,
            component="WORKER",
            state_dir=state_dir,
            needle="ambiguous",
        )

        vend = repo_with(
            "vend",
            {
                "vendor/lib/x.py": "X = 1\n",
                "vendor/lib/node_modules/m/y.js": "y\n",
                "app/node_modules/m/z.js": "z\n",
            },
        )
        comp = prepare.prepare_review(
            repo=vend, component="vendor/lib", state_dir=state_dir, run_id="vend-c"
        )
        check(
            "a component under vendor/ keeps its own files",
            comp.prepare_doc["coverage"]["scopedPaths"] == ["vendor/lib/x.py"]
            and comp.prepare_doc["coverage"]["skippedVendoredFiles"] == 1,
            json.dumps(comp.prepare_doc["coverage"]["scopedPaths"]),
        )
        deep = prepare.prepare_review(
            repo=vend, deep=True, state_dir=state_dir, run_id="vend-d"
        )
        check(
            "deep mode counts the vendored files it skips",
            deep.prepare_doc["coverage"]["scopedPaths"] == ["src/a.py"]
            and deep.prepare_doc["coverage"]["skippedVendoredFiles"] == 3,
            json.dumps(deep.prepare_doc["coverage"]["scopedPaths"]),
        )


def test_unsafe_paths_are_counted_not_fatal() -> None:
    """#168: a name vld8 won't print is left out and counted as unruled."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-unsafe-") as tmp:
        root = Path(tmp)
        state_dir = root / "state"
        repo = root / "repo"
        _init_git_repo(repo)
        base = _commit_files(
            repo,
            {
                "src/a.py": "A = 1\n",
                "gone\tname.py": "g = 1\n",
                "vendor/a\tb.py": "v = 1\n",
                "odd/x\ty.py": "o = 1\n",
                paths.SERVICEMAP_FILE: json.dumps(
                    {
                        "components": [
                            {"id": "everything", "path": "."},
                            {"id": "odd", "path": "odd"},
                        ]
                    }
                ),
            },
        )
        (repo / "gone\tname.py").unlink()
        _commit_files(
            repo,
            {"src/a.py": "A = 2\n", "tab\there.py": "t = 1\n", "back\\slash.py": "b\n"},
        )

        res = prepare.prepare_review(
            repo=repo, diff_range=f"{base}..HEAD", state_dir=state_dir, run_id="u-d"
        )
        diff = res.prepare_doc
        unsafe = [u for u in diff["unruled"] if u["kind"] == "unsafe-path"]
        check(
            "a diff with unsafe names is prepared, and they are counted as unruled",
            diff["coverage"]["scopedPaths"] == ["src/a.py"]
            and diff["coverage"]["sizing"]["unsafePathCount"] == 3
            and diff["coverage"]["sizing"]["additions"] == 3
            and len(unsafe) == 1
            and unsafe[0]["omittedCount"] == 3
            and diff["partial"] is True
            and unsafe[0]["reason"] == report.UNSAFE_PATH_REASON
            and [
                w
                for w in diff["coverage"]["warnings"]
                if "not assessed" in w or w == report.UNSAFE_PATH_REASON
            ]
            == [report.UNSAFE_PATH_REASON, "3 file(s) not assessed (unsafe-path)"]
            and res.prompt_markdown is not None
            and f"- {report.UNSAFE_PATH_REASON}\n" in res.prompt_markdown,
            json.dumps(diff["unruled"]),
        )
        check(
            "an unsafe deleted name is never marked deleted",
            prepare._deleted_paths(
                repo,
                f"{base}..HEAD",
                env=trust._scrubbed_git_env(),
                among=set(diff["coverage"]["scopedPaths"]),
            )
            == set(),
        )
        check(
            "the prompt's size line counts the files left out",
            res.prompt_markdown is not None
            and "4 files (3 with unsafe names) total (1 scoped)" in res.prompt_markdown,
        )
        risks = prepare._build_risk_list(
            lens="code",
            mode="diff",
            routing={"blocks": [], "unmatchedPaths": []},
            sizing={
                **diff["coverage"]["sizing"],
                "partitionRecommended": True,
                "tier": "large",
                "strategy": "partition",
            },
            trusted=True,
            scoped_paths=["src/a.py"],
        )
        check(
            "the large-change note counts the files left out",
            any(
                r["kind"] == "large-change"
                and "(4 files (3 with unsafe names), 1 commits)" in r["note"]
                for r in risks
            ),
            json.dumps(risks),
        )
        deep = prepare.prepare_review(
            repo=repo, deep=True, state_dir=state_dir, run_id="u-deep"
        ).prepare_doc
        check(
            "deep mode counts unsafe tracked names, and vendored ones as vendored",
            deep["coverage"]["scopedPaths"] == [paths.SERVICEMAP_FILE, "src/a.py"]
            and deep["coverage"]["sizing"]["unsafePathCount"] == 3
            and deep["coverage"]["skippedVendoredFiles"] == 1,
            json.dumps(deep["coverage"]["sizing"]),
        )
        comp = prepare.prepare_review(
            repo=repo, component="everything", state_dir=state_dir, run_id="u-comp"
        ).prepare_doc
        check(
            "a component whose path is '.' scopes the whole tree",
            comp["coverage"]["scopedPaths"] == [paths.SERVICEMAP_FILE, "src/a.py"]
            and comp["coverage"]["sizing"]["unsafePathCount"] == 3,
            json.dumps(comp["coverage"]["scopedPaths"]),
        )
        _expect_error(
            "a component whose files all have unsafe names says so",
            prepare.prepare_review,
            repo=repo,
            component="odd",
            state_dir=state_dir,
            needle="no tracked files with a name vld8 will print (1 have unsafe names)",
        )


def test_format_characters_in_tracked_paths() -> None:
    """--deep lists names with a ZWNJ or VS16, and counts a bidi control."""
    zwnj = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645.py"
    vs16 = "notes \u2764\ufe0f.md"
    with tempfile.TemporaryDirectory(prefix="vld8-prep-format-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "A = 1\n", zwnj: "Z = 1\n", vs16: "n\n"})
        deep = prepare.prepare_review(
            repo=repo, deep=True, state_dir=root / "state", run_id="fmt"
        ).prepare_doc
        check(
            "--deep lists names with a ZWNJ or VS16",
            deep["coverage"]["scopedPaths"] == sorted(["a.py", zwnj, vs16]),
            json.dumps(deep["coverage"]["scopedPaths"]),
        )
        _commit_files(repo, {"a\u202eyp.exe": "x\n"})
        deep = prepare.prepare_review(
            repo=repo, deep=True, state_dir=root / "state", run_id="fmt-bidi"
        ).prepare_doc
        check(
            "--deep counts a tracked name with a bidi control as unsafe",
            deep["coverage"]["scopedPaths"] == sorted(["a.py", zwnj, vs16])
            and deep["coverage"]["sizing"]["unsafePathCount"] == 1,
            json.dumps(deep["coverage"]["sizing"]),
        )


def test_pr_mode_reads_objects_and_fetches_base() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-pr2-") as tmp:
        root = Path(tmp)
        upstream_bare = root / "upstream.git"
        work_repo = root / "work"
        clone_repo = root / "clone"
        state_dir = root / "state"
        _git(root, "init", "--bare", "-q", "-b", "main", str(upstream_bare))
        _init_git_repo(work_repo)
        _git(work_repo, "remote", "add", "origin", str(upstream_bare))
        _commit_files(work_repo, {"api/app.py": "def ok():\n    return 1\n"})
        _git(work_repo, "push", "-q", "origin", "main")
        _git(root, "clone", "-q", str(upstream_bare), str(clone_repo))
        stale_base = _git(clone_repo, "rev-parse", "origin/main")

        # Upstream main moves on after the clone; the PR is built on the new main.
        _commit_files(work_repo, {"others.py": "OTHER = 1\n"}, "base moves")
        _git(work_repo, "push", "-q", "origin", "main")
        _git(work_repo, "checkout", "-qb", "pr-feat")
        pr_oid = _commit_files(
            work_repo,
            {"mine.py": "MINE = 1\n", ".gitattributes": "*.py filter=evil\n"},
            "pr",
        )
        _git(work_repo, "push", "-q", "origin", f"{pr_oid}:refs/pull/7/head")
        _git(work_repo, "checkout", "-q", "--orphan", "unrelated")
        orphan_oid = _commit_files(work_repo, {"solo.py": "SOLO = 1\n"}, "orphan")
        _git(work_repo, "push", "-q", "origin", f"{orphan_oid}:refs/pull/8/head")

        # A linked worktree whose directory is temporarily missing must survive.
        linked = root / "linked"
        parked = root / "linked-parked"
        _git(
            clone_repo, "worktree", "add", "-q", "--detach", str(linked), "origin/main"
        )
        linked.rename(parked)

        orig_run = checks._run_command
        gh_calls: list[list[str]] = []
        fetch_head_reads: list[list[str]] = []
        git_commands: list[list[str]] = []
        foreign_fetch_head: dict[str, str | None] = {"oid": pr_oid}

        def fake(argv: list[str], **kwargs: Any) -> bytes:
            if argv[:2] == ["gh", "pr"]:
                number = int(argv[3])
                return json.dumps(
                    {
                        "number": number,
                        "title": "t",
                        "body": "Fixes #12",
                        "url": f"https://github.com/org/repo/pull/{number}",
                        "author": {"login": "eve", "is_bot": False},
                        "headRefName": "pr-feat",
                        "headRefOid": pr_oid if number == 7 else orphan_oid,
                        "baseRefName": "main",
                        "isCrossRepository": True,
                    }
                ).encode("utf-8")
            if argv[:1] == ["gh"]:
                gh_calls.append(list(argv))
                raise checks.ChecksError("no network in tests")
            git_commands.append(list(argv))
            if "FETCH_HEAD" in argv and foreign_fetch_head["oid"]:
                # A concurrent fetch in the same repo owns FETCH_HEAD now.
                fetch_head_reads.append(list(argv))
                return f"{foreign_fetch_head['oid']}\n".encode("ascii")
            return orig_run(argv, **kwargs)

        with mock.patch("vld8.checks._run_command", side_effect=fake):
            res = prepare.prepare_review(
                repo=clone_repo, pr_number=7, state_dir=state_dir, run_id="pr-a"
            )
            fast = prepare.prepare_review(
                repo=clone_repo,
                pr_number=7,
                tier="fast",
                fetch_linked_issues=True,
                state_dir=state_dir,
                run_id="pr-fast",
            )
            foreign_fetch_head["oid"] = None
            orphan = prepare.prepare_review(
                repo=clone_repo, pr_number=8, state_dir=state_dir, run_id="pr-orphan"
            )
        parked.rename(linked)
        cov = res.prepare_doc["coverage"]
        check(
            "a foreign FETCH_HEAD never becomes the base, and no temp refs remain",
            res.prepare_doc["coverage"]["baseRef"] != pr_oid
            and _git(clone_repo, "for-each-ref", "refs/vld8") == "",
            res.prepare_doc["coverage"]["baseRef"],
        )
        check(
            "PR mode reads neither the head nor the base from FETCH_HEAD",
            fetch_head_reads == []
            and all(
                "--no-write-fetch-head" in argv
                for argv in git_commands
                if "fetch" in argv
            ),
            json.dumps(fetch_head_reads),
        )
        check(
            "PR mode diffs against the remote's base, not a stale local one",
            cov["scopedPaths"] == [".gitattributes", "mine.py"]
            and any("differs from the remote's" in w for w in cov["warnings"])
            and _git(clone_repo, "rev-parse", "origin/main") == stale_base,
            json.dumps({"paths": cov["scopedPaths"], "warn": cov["warnings"]}),
        )
        check(
            "PR mode creates no worktree and prunes nothing",
            _git(clone_repo, "worktree", "list").count("\n") == 1
            and _git(linked, "rev-parse", "--is-inside-work-tree") == "true",
            _git(clone_repo, "worktree", "list"),
        )
        check(
            "PR tree id names the PR head's tree",
            res.tree_id == trust.compute_tree_id(clone_repo, pr_oid),
        )
        check(
            "fast tier fetches no linked issues",
            fast.exit_code == 0 and gh_calls == [],
            json.dumps(gh_calls),
        )
        ocov = orphan.prepare_doc["coverage"]
        check(
            "a PR with no merge base uses a two-dot diff and says so",
            ocov["diffRange"].endswith(f"..{orphan_oid}")
            and "..." not in ocov["diffRange"]
            and any("no merge base" in w for w in ocov["warnings"]),
            json.dumps(ocov["warnings"]),
        )
        _expect_error(
            "git merge-base errors other than 'none found' are raised",
            prepare._has_merge_base,
            clone_repo,
            "0" * 40,
            pr_oid,
            env=trust._scrubbed_git_env(),
            needle="merge-base failed",
        )

        # A tag named like the remote-tracking ref must never stand in for it.
        _git(clone_repo, "tag", "origin/main", pr_oid)

        def no_base_fetch(argv: list[str], **kwargs: Any) -> bytes:
            if any(arg.startswith("+refs/heads/") for arg in argv):
                raise checks.ChecksError("offline")
            return fake(argv, **kwargs)

        with mock.patch("vld8.checks._run_command", side_effect=no_base_fetch):
            _expect_error(
                "an unfetchable base fails closed instead of guessing locally",
                prepare.prepare_review,
                repo=clone_repo,
                pr_number=7,
                state_dir=state_dir,
                run_id="pr-off",
                needle="cannot fetch the PR base branch",
            )
        with mock.patch("vld8.checks._run_command", side_effect=fake):
            tagged = prepare.prepare_review(
                repo=clone_repo, pr_number=7, state_dir=state_dir, run_id="pr-tag"
            )
        tcov = tagged.prepare_doc["coverage"]
        check(
            "a tag named origin/main changes neither the base nor the warning",
            tcov["baseRef"] != pr_oid
            and tcov["scopedPaths"] == [".gitattributes", "mine.py"]
            and any(f"({stale_base[:12]}) differs" in w for w in tcov["warnings"]),
            json.dumps(tcov["warnings"]),
        )
        # Nor a tag named like the base branch itself: the base is fetched
        # into vld8's own ref and named as the PR's remote names it.
        _git(clone_repo, "tag", "main", pr_oid)
        with mock.patch("vld8.checks._run_command", side_effect=fake):
            main_tagged = prepare.prepare_review(
                repo=clone_repo, pr_number=7, state_dir=state_dir, run_id="pr-main"
            )
            _expect_error(
                "a --base-ref a branch and a tag both answer to is refused for a PR",
                prepare.prepare_review,
                repo=clone_repo,
                pr_number=7,
                base_ref="main",
                state_dir=state_dir,
                run_id="pr-main-base",
                needle="it can mean refs/tags/main or refs/heads/main",
            )
        mcov = main_tagged.prepare_doc["coverage"]
        check(
            "a tag named like the PR's base branch doesn't move the base",
            mcov["baseRef"] == tcov["baseRef"]
            and mcov["baseRefName"] == "refs/heads/main"
            and mcov["scopedPaths"] == [".gitattributes", "mine.py"],
            json.dumps([mcov["baseRef"], mcov.get("baseRefName")]),
        )
        env = trust._scrubbed_git_env()
        with mock.patch(
            "vld8.trust._resolve_gh_repo_url",
            side_effect=trust.TrustError("gh unavailable"),
        ):
            _expect_error(
                "a gh-url source whose URL can't be resolved fails closed",
                prepare._fetch_pr_base,
                clone_repo,
                "gh-url",
                "main",
                env=env,
                warnings=[],
                needle="cannot resolve the PR repository's URL",
            )
        _expect_error(
            "no usable remote fails closed",
            prepare._fetch_pr_base,
            clone_repo,
            None,
            "main",
            env=env,
            warnings=[],
            needle="no usable remote",
        )
        _git(clone_repo, "remote", "add", "upstream", str(upstream_bare))
        _git(clone_repo, "update-ref", "refs/remotes/upstream/main", stale_base)
        up_warn: list[str] = []
        up_base = prepare._fetch_pr_base(
            clone_repo, "upstream", "main", env=env, warnings=up_warn
        )
        check(
            "an upstream-served PR compares against upstream's tracking ref",
            up_base == _git(work_repo, "rev-parse", "main")
            and any("local upstream/main" in w for w in up_warn),
            json.dumps(up_warn),
        )
        prompt = (res.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "PR prompt says where to read files, and report needs no checkout",
            "was fetched into this repository" in prompt
            and "this repository as `--repo`" in prompt
            and "no checkout is needed" in prompt
            and "worktree add" not in prompt,
        )


def test_report_verifies_quotes_at_the_reviewed_tree() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-e2e-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        _commit_files(repo, {"src/app.py": "def run():\n    return 1\n"})
        _git(repo, "checkout", "-qb", "feat")
        feat_oid = _commit_files(
            repo,
            {"src/app.py": "def run():\n    return 1\n\nDEBUG = True\n"},
            "feat",
        )
        _git(repo, "checkout", "-q", "main")
        res = prepare.prepare_review(
            repo=repo, diff_range="main...feat", state_dir=state_dir, run_id="e2e"
        )
        quote = "DEBUG = True"
        finding = {
            "file": "src/app.py",
            "lineStart": 4,
            "lineEnd": 4,
            "quote": quote,
            "lens": "code",
            "checkId": "debug-flag",
            "claim": "Debug mode is left on.",
            "evidence": "Line 4 sets DEBUG to True.",
            "severity": "ISSUE",
            "basis": "written rule",
            "blocking": True,
            "source": "model",
            "fingerprint": findings.compute_fingerprint("debug-flag", quote),
        }
        model = root / "model.json"
        model.write_text(
            json.dumps(
                {
                    "schemaVersion": "1.0",
                    "lens": "code",
                    "treeId": res.tree_id,
                    "findings": [finding],
                    "dismissals": [],
                }
            ),
            encoding="utf-8",
        )
        at_tree = report.run_report(
            findings_path=model,
            prepare_path=res.prepare_path,
            repo_path=repo,
            fmt="json",
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )
        on_disk = report.run_report(
            findings_path=model,
            repo_path=repo,
            fmt="json",
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )
        target = root / "target"
        _git(
            repo,
            "-c",
            "core.hooksPath=/dev/null",
            "worktree",
            "add",
            "-q",
            "--detach",
            str(target),
            "feat",
        )
        right = report.run_report(
            findings_path=model,
            prepare_path=res.prepare_path,
            repo_path=target,
            fmt="json",
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )
        _git(repo, "worktree", "remove", "--force", str(target))
        check(
            "with --prepare, report reads the quote at the reviewed tree, "
            "whatever is checked out",
            at_tree == 1,
            str(at_tree),
        )
        check(
            "without --prepare, report checks the files on disk, an older version",
            on_disk == 2,
            str(on_disk),
        )
        check(
            "report accepts it against a checkout of the target too",
            right == 1,
            str(right),
        )
        prompt = (res.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "two-ref prompt says to read files at the target",
            f"Read files as of the target `{feat_oid}`" in prompt
            and "worktree add" not in prompt,
        )


def test_working_tree_id_branches_and_contract_constants() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-wtid-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "A = 1\n", "b.py": "B = 1\n"})
        env = trust._scrubbed_git_env()
        (repo / "a.py").write_text("A = 2\n", encoding="utf-8")
        stash_tree = _git(repo, "rev-parse", _git(repo, "stash", "create") + "^{tree}")
        check(
            "working tree id equals the tree git stash create records",
            prepare._working_tree_id(repo, env) == stash_tree,
        )
        _git(repo, "checkout", "--", "a.py")
        kept_index = root / "kept-index"
        (repo / ".git" / "index").rename(kept_index)
        check(
            "with no index file, the tree is HEAD's plus working-tree edits",
            prepare._working_tree_id(repo, env) == trust.compute_tree_id(repo, "HEAD"),
        )
        (repo / ".git" / "index").symlink_to(kept_index)
        _expect_error(
            "an index that is a symlink is refused, as for a diff",
            prepare._working_tree_id,
            repo,
            env,
            needle="cannot copy the git index: the index is a symlink",
        )
        (repo / ".git" / "index").unlink()
        orig_run = checks._run_command

        def fail_write_tree(argv: list[str], **kwargs: Any) -> bytes:
            if "write-tree" in argv:
                raise checks.ChecksError("write-tree failed")
            return orig_run(argv, **kwargs)

        with mock.patch("vld8.checks._run_command", side_effect=fail_write_tree):
            _expect_error(
                "a failing git step raises PrepareError",
                prepare._working_tree_id,
                repo,
                env,
                needle="cannot compute the working tree id",
            )
        try:
            checks.select_checks(
                changed=["a.py"], lens="code", repo=repo, tree_ref="-x"
            )
            rejected = False
        except checks.ChecksError:
            rejected = True
        check("select_checks rejects an option-like tree_ref", rejected)

    check(
        "rubric categories match the findings contract",
        set(prepare.RUBRIC_CATEGORIES) == findings.CODE_CATEGORIES
        and len(prepare.RUBRIC_CATEGORIES) == len(findings.CODE_CATEGORIES),
    )
    check(
        "security severity order matches the findings contract",
        set(prepare.SECURITY_SEVERITY_ORDER) == findings.SECURITY_SEVERITIES,
    )
    many = " ".join(f"#{n}" for n in range(1, 21))
    check(
        "linked issue extraction can return every reference",
        len(packet.extract_linked_issue_numbers(many, limit=None)) == 20
        and len(packet.extract_linked_issue_numbers(many)) == packet.MAX_LINKED_ISSUES,
    )


def test_rendered_commands_use_commit_ids_only() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-refs-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        base_oid = _commit_files(repo, {"src/a.py": "A = 1\n"})
        evil = "f;id>pwned|sh"
        _git(repo, "checkout", "-qb", evil)
        tip_oid = _commit_files(repo, {"src/a.py": "A = 2\n"}, "tip")
        _git(repo, "checkout", "-q", "main")
        res = prepare.prepare_review(
            repo=repo,
            diff_range=f"main...{evil}",
            state_dir=state_dir,
            run_id="refs",
        )
        prompt = (res.prompt_path or Path()).read_text(encoding="utf-8")
        fenced: list[str] = []
        inside = False
        for line in prompt.splitlines():
            if line.startswith("```sh"):
                inside = True
                continue
            if inside and line.startswith("```"):
                inside = False
                continue
            if inside:
                fenced.append(line)
        check(
            "shell blocks hold commit ids, never the user's ref names",
            fenced
            and not any(evil in line for line in fenced)
            and not any(ch in line for line in fenced for ch in ";|$")
            and f"{RENDERED_DIFF} {base_oid}...{tip_oid} --" in fenced,
            "\n".join(fenced),
        )
        check(
            "coverage records the resolved commits and keeps the label",
            res.prepare_doc["coverage"]["targetRef"] == tip_oid
            and res.prepare_doc["coverage"]["baseRef"] == base_oid
            and res.prepare_doc["coverage"]["target"] == f"main...{evil}",
        )


# File names that would run a command, or split into several arguments, if a
# shell line held them unquoted or in double quotes. Each $(...) and backtick
# would create the canary file in the working directory.
SHELL_NAMES = (
    "src/a b.py",
    "src/$(touch canary).py",
    "src/`touch canary`.py",
    "src/x;touch canary.py",
    "src/it's.py",
    'src/say "$(touch canary)".py',
    "-O touch canary.py",
    # As a pathspec, git would read these as a glob and as magic.
    "src/*.py",
    ":!top it.py",
)
# Names the prompt shows with characters escaped: a zero-width space, and an
# emoji's variation selector. A file named as shown must not be read instead.
HIDDEN_NAMES = ("src/run\u200b.py", "src/heart\u2764\ufe0f.py")


def _code_spans(line: str) -> list[str]:
    """The inline code spans of one Markdown line."""
    spans = []
    for m in re.finditer(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", line):
        body = m.group(2)
        if body.startswith(" ") and body.endswith(" ") and body.strip():
            body = body[1:-1]
        spans.append(body)
    return spans


def _listed_files(prompt: str) -> dict[str, str]:
    """Each file the prompt lists, as shown, with the rest of its line."""
    listed: dict[str, str] = {}
    for line in prompt.splitlines():
        if line.startswith("- `"):
            name = _code_spans(line)[0]
            listed[name] = line.split(name, 1)[1].lstrip("`")
    return listed


def _run_sh(line: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["sh", "-c", line],
        cwd=cwd,
        env=trust._scrubbed_git_env(),
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_prompt_quotes_file_names_in_commands() -> None:
    """A listed name that needs quoting comes with its blob id; templates quote."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-quote-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        gone = "old/gone $(touch canary).py"
        named = (*SHELL_NAMES, *HIDDEN_NAMES)
        base_oid = _commit_files(
            repo,
            {name: f"base {i}\n" for i, name in enumerate(named)}
            | {gone: "gone\n", "src/plain.py": "P = 0\n"},
        )
        _git(repo, "rm", "-q", "--", gone)
        target = {name: f"-O target {i}\n" for i, name in enumerate(named)}
        # Decoys named as the hidden names are shown: git has them, though
        # vld8 never lists a name with a backslash.
        decoys = {
            report._sanitize_text(name, allow_newlines=False): "decoy\n"
            for name in HIDDEN_NAMES
        }
        _commit_files(repo, target | decoys | {"src/plain.py": "P = 1\n"}, "target")
        canary = repo / "canary"

        def read_listed(res: prepare.PrepareResult, want: dict[str, str]) -> list[Any]:
            prompt = (res.prompt_path or Path()).read_text("utf-8")
            listed = _listed_files(prompt)
            flat = " ".join(prompt.split())
            read = next(s for s in _code_spans(flat) if s.endswith(" <blob>"))
            bad: list[Any] = []
            for name, content in want.items():
                rest = listed.get(report._sanitize_text(name, allow_newlines=False))
                blob = re.fullmatch(r"(?: \*\(deleted\)\*)?: blob `(\w+)`", rest or "")
                proc = _run_sh(read.replace("<blob>", blob[1] if blob else "-"), repo)
                if proc.returncode != 0 or proc.stdout != content or canary.exists():
                    bad.append((name, rest, proc.stderr[-200:]))
                canary.unlink(missing_ok=True)
            return bad

        ranged = prepare.prepare_review(
            repo=repo, diff_range=f"{base_oid}...HEAD", state_dir=state_dir
        )
        prompt = (ranged.prompt_path or Path()).read_text(encoding="utf-8")
        listed = _listed_files(prompt)
        bad = read_listed(ranged, target | {gone: "gone\n"})
        check(
            "each listed name that needs quoting comes with the blob id of that file",
            not bad and listed.get("src/plain.py") == "",
            json.dumps([bad, listed]),
        )
        check(
            "the read command is given once, and no file's line holds a command",
            prompt.count("cat-file blob") == 1
            and not any("git" in rest for rest in listed.values()),
            json.dumps(listed),
        )
        check(
            "the prompt tells the runner to single-quote names and patterns",
            "never put one in a command unquoted or inside double quotes" in prompt
            and "not by its name, which may be shown with characters escaped"
            in " ".join(prompt.split())
            and "writing a `'` inside it as `'\\''`" in prompt
            and "show <target>:'<path>'`" in prompt
            and "grep -e '<pattern>' <commit> --`" in prompt
            and "any path after `--` as `':(literal)<path>'`" in prompt
            and f"read them at the diff's base, `{base_oid}`," in prompt,
            prompt,
        )
        show = next(s for s in _code_spans(prompt) if s.endswith("<target>:'<path>'"))
        grep = next(s for s in _code_spans(prompt) if " grep -e '<pattern>'" in s)
        target_oid = ranged.prepare_doc["coverage"]["targetRef"]
        filled, one = [], []
        for name in SHELL_NAMES:
            escaped = name.replace("'", "'\\''")
            filled.append(
                _run_sh(
                    show.replace("<target>", target_oid).replace("<path>", escaped),
                    repo,
                ).stdout
            )
            search = grep.replace("<pattern>", "-O target").replace(
                "<commit>", target_oid
            )
            one.append(_run_sh(f"{search} ':(literal){escaped}'", repo).stdout)
        found = _run_sh(
            grep.replace("<pattern>", "-O target").replace("<commit>", target_oid),
            repo,
        )
        check(
            "the read and search templates, filled in as told, run nothing else",
            filled == [target[name] for name in SHELL_NAMES]
            and len(found.stdout.splitlines()) == len(named)
            and all(
                len(out.splitlines()) == 1 and out.endswith(f":{target[name]}")
                for out, name in zip(one, SHELL_NAMES, strict=True)
            )
            and not canary.exists(),
            json.dumps([filled, one, found.stderr[-200:]]),
        )

        for name in named:
            (repo / name).write_text("uncommitted\n", encoding="utf-8")
        working = prepare.prepare_review(
            repo=repo, diff_range="HEAD", state_dir=state_dir
        )
        bad = read_listed(working, dict.fromkeys(named, "uncommitted\n"))
        check(
            "a working-tree diff's blob ids are the saved tree's files",
            not bad,
            json.dumps(bad),
        )
        _git(repo, "checkout", "-q", "--", ".")
        deep = prepare.prepare_review(repo=repo, deep=True, state_dir=state_dir)
        bad = read_listed(deep, target)
        check("a --deep run's blob ids are HEAD's files", not bad, json.dumps(bad))
        two_dot = prepare.prepare_review(
            repo=repo, diff_range=f"{base_oid}..HEAD", state_dir=state_dir
        )
        bad = read_listed(two_dot, {gone: "gone\n"})
        check(
            "a two-dot diff's deleted files are read at its left side",
            not bad
            and f"read them at the diff's base, `{base_oid}`,"
            in (two_dot.prompt_path or Path()).read_text(encoding="utf-8"),
            json.dumps(bad),
        )

        env = trust._scrubbed_git_env()
        head = _git(repo, "rev-parse", "HEAD").strip()
        wanted = ["src", *SHELL_NAMES, "no/such file.py"]
        whole = prepare._tree_entries(repo, head, wanted, env=env)
        with mock.patch.object(prepare, "_LS_TREE_BATCH_BYTES", 150):
            batched = prepare._tree_entries(repo, head, wanted, env=env)
        check(
            "tree entries come for files only, the same in batches",
            sorted(whole) == sorted(SHELL_NAMES)
            and {mode for mode, _ in whole.values()} == {"100644"}
            and batched == whole,
            json.dumps([whole, batched]),
        )
        with mock.patch(
            "vld8.checks._run_command", side_effect=checks.ChecksError("boom")
        ):
            _expect_error(
                "a failed git ls-tree fails, saying what it listed",
                prepare._tree_entries,
                repo,
                head,
                ["src/a b.py"],
                env=env,
                needle=f"listing blob ids at {head}: boom",
            )
        calls: list[str] = []
        real_start = prepare._diff_start

        def spy(repo_root: Path, diff_range: str, *, env: dict[str, str]) -> str:
            calls.append(diff_range)
            return real_start(repo_root, diff_range, env=env)

        with mock.patch.object(prepare, "_diff_start", spy):
            fast = prepare.prepare_review(
                repo=repo,
                diff_range=f"{base_oid}...HEAD",
                state_dir=state_dir,
                tier="fast",
            )
        check(
            "the fast tier, with no prompt, doesn't look the diff's base up",
            not calls
            and fast.prompt_path is None
            and fast.prepare_doc["coverage"]["deletedPaths"] == [gone],
            json.dumps(calls),
        )
        _expect_error(
            "a diff base git can't find fails",
            prepare._diff_start,
            repo,
            f"{'0' * 40}...{base_oid}",
            env=env,
            needle="git merge-base failed: ",
        )
        with mock.patch("vld8.checks._run_command", return_value=b"\n"):
            _expect_error(
                "a merge base that isn't a commit id fails",
                prepare._diff_start,
                repo,
                f"{base_oid}...{base_oid}",
                env=env,
                needle="git merge-base printed no commit id",
            )


def _commit_exact(
    repo: Path, entries: dict[str, tuple[str, str]], parent: str | None = None
) -> str:
    """A commit of ``entries``, path to (mode, content), from a new index.

    Names go to git as given, so a file system that composes Unicode can't
    merge two of them into one. A gitlink's content is the commit it names.
    """

    def git(*args: str, data: str = "", **env: str) -> str:
        return (
            subprocess.run(
                ["git", "-c", "core.precomposeunicode=false", *args],
                cwd=repo,
                env={**trust._scrubbed_git_env(), **env},
                input=data.encode("utf-8"),
                capture_output=True,
                check=True,
            )
            .stdout.decode("utf-8", "surrogateescape")
            .strip()
        )

    def oid(mode: str, content: str) -> str:
        if mode == "160000":
            return content
        return git("hash-object", "-w", "--stdin", data=content)

    index = str(repo / ".git" / "exact-index")
    Path(index).unlink(missing_ok=True)
    info = "".join(
        f"{mode} {oid(mode, content)}\t{path}\n"
        for path, (mode, content) in entries.items()
    )
    git("update-index", "--add", "--index-info", data=info, GIT_INDEX_FILE=index)
    tree = git("write-tree", GIT_INDEX_FILE=index)
    return git("commit-tree", tree, "-m", "exact", *(["-p", parent] if parent else []))


def test_prompt_reads_names_as_given() -> None:
    """Blob ids and templates read a name's exact bytes; special files are marked."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-exact-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _init_git_repo(repo)
        # As git init on macOS sets it: names in arguments are composed to NFC.
        _git(repo, "config", "core.precomposeunicode", "true")
        nfd, nfc = "src/re\u0301sume\u0301.py", "src/r\u00e9sum\u00e9.py"
        file = "100644"
        base = _commit_exact(repo, {"README": (file, "x\n"), nfc: (file, "DECOY\n")})
        feat = _commit_exact(
            repo,
            {
                "README": (file, "x\n"),
                nfc: (file, "DECOY\n"),
                nfd: (file, "REAL\n"),
                "link it.py": ("120000", "README"),
                "mod $(touch canary)": ("160000", base),
            },
            base,
        )
        res = prepare.prepare_review(
            repo=repo, diff_range=f"{base}...{feat}", state_dir=root / "state"
        )
        prompt = (res.prompt_path or Path()).read_text(encoding="utf-8")
        listed = _listed_files(prompt)
        flat = " ".join(prompt.split())
        read = next(s for s in _code_spans(flat) if s.endswith(" <blob>"))
        blob = re.fullmatch(r": blob `(\w+)`", listed.get(nfd, ""))
        got = _run_sh(read.replace("<blob>", blob[1] if blob else "-"), repo)
        check(
            "an NFD name's blob id reads it, not its NFC twin",
            got.stdout == "REAL\n",
            json.dumps([listed, got.stderr[-200:]]),
        )
        link = re.fullmatch(r" \*\(symlink\)\*: blob `(\w+)`", listed["link it.py"])
        target = _run_sh(read.replace("<blob>", link[1] if link else "-"), repo)
        check(
            "a symlink is marked, with the blob of the path it points to",
            target.stdout == "README"
            and "A *(symlink)*'s blob is the path it points to: cite the file it "
            "points to, as `vld8 review report` rejects a citation of the link."
            in flat,
            json.dumps(listed),
        )
        check(
            "a submodule is marked, with no blob id",
            listed["mod $(touch canary)"] == " *(submodule)*"
            and "A *(submodule)* has no blob to read, nor does a file marked "
            "*(not found)*: review that file from the diff, and say so in your "
            "report."
            in flat,
            json.dumps(listed),
        )
        exact = "-c core.precomposeunicode=false"
        templates = [
            s
            for s in _code_spans(flat)
            if s.endswith(("<target>:'<path>'", "<commit> --", " <blob>"))
            or " diff " in s
        ]
        show = next(s for s in templates if s.endswith("<target>:'<path>'"))
        grep = next(s for s in templates if s.endswith("<commit> --"))
        filled = show.replace("<target>", feat).replace("<path>", nfd)
        found = grep.replace("<pattern>", "E").replace("<commit>", feat)
        searched = _run_sh(f"{found} ':(literal){nfd}'", repo).stdout
        check(
            "the read and search templates take names as given",
            len(templates) == 4
            and all(exact in s for s in templates)
            and _run_sh(filled, repo).stdout == "REAL\n"
            and len(searched.splitlines()) == 1
            and searched.endswith(":REAL\n"),
            json.dumps([templates, searched]),
        )

        # A name that needs quoting but that git didn't list is marked too.
        lines = prepare._render_scope_section(res.prepare_doc, False, None, {})
        check(
            "a listed name with no tree entry is marked, not left bare",
            f"- `{nfd}` *(not found)*" in lines
            and "- `link it.py` *(not found)*" in lines,
            json.dumps(lines),
        )


def test_git_takes_names_as_given() -> None:
    """Each command given a name from the change tells git to take it as given.

    git composes the names on its command line to NFC only on macOS, so the
    commands themselves are checked, wherever the test runs.
    """
    nfd, nfc = "fe\u0301at", "f\u00e9at"
    exact = ["-c", "core.precomposeunicode=false"]
    with tempfile.TemporaryDirectory(prefix="vld8-prep-given-") as tmp:
        root = Path(tmp)
        up = root / "up"
        _init_git_repo(up)
        real = _commit_files(up, {"a b.py": "REAL\n"})
        decoy = _commit_files(up, {"a b.py": "DECOY\n"})
        # The PR's base branch and a twin named in NFC, packed, as a file
        # system that ignores the difference can't hold both as files.
        _git(up, *exact, "update-ref", f"refs/heads/{nfd}", real)
        _git(up, *exact, "pack-refs", "--all")
        _git(up, *exact, "update-ref", f"refs/heads/{nfc}", decoy)
        _git(up, *exact, "pack-refs", "--all")
        repo = root / "repo"
        _init_git_repo(repo)
        # As git init sets it on macOS, where git composes names on argv.
        _git(repo, "config", "core.precomposeunicode", "true")
        _git(repo, "remote", "add", "origin", str(up))
        env = trust._scrubbed_git_env()

        seen: list[list[str]] = []
        real_run = checks._run_command

        def spy(argv: list[str], **kwargs: Any) -> bytes:
            seen.append(list(argv))
            return real_run(argv, **kwargs)

        def run(call: Any, command: str) -> tuple[Any, list[list[str]]]:
            """What ``call`` returns, and the argv of each ``command`` it ran."""
            seen.clear()
            with mock.patch("vld8.checks._run_command", side_effect=spy):
                result = call()
            return result, [argv for argv in seen if command in argv]

        fetched, fetches = run(
            lambda: prepare._fetch_pr_base(repo, "origin", nfd, env=env, warnings=[]),
            "fetch",
        )
        readers = {
            "prepare's blob ids": run(
                lambda: prepare._tree_entries(repo, fetched, ["a b.py"], env=env),
                "ls-tree",
            ),
            "packet's rules lookup": run(
                lambda: packet._lookup_git_tree_blobs(repo, fetched, ["a b.py"]),
                "ls-tree",
            ),
            "checks' file reads": run(
                lambda: checks._read_git_tree_regular_file(
                    repo, fetched, "a b.py", max_bytes=100
                ),
                "ls-tree",
            ),
            "content routing's blob ids": run(
                lambda: checks._tree_blobs(repo, fetched, ["a b.py"]), "ls-tree"
            ),
            "a component's tracked files": run(
                lambda: prepare._list_tracked_scope(repo, fetched, ["a b.py"], env=env),
                "ls-tree",
            ),
            "the PR base fetch": (fetched, fetches),
            "resolving a ref": run(
                lambda: checks.resolve_commit(up, nfd), "for-each-ref"
            ),
        }
        check(
            "an NFD base branch fetches and resolves as itself, not its NFC twin",
            fetched == real
            and checks.resolve_commit(up, nfd).oid == real
            and readers["checks' file reads"][0] == b"REAL\n"
            and list(readers["content routing's blob ids"][0]) == ["a b.py"]
            and readers["a component's tracked files"][0].paths == ["a b.py"],
            json.dumps([fetched, real, decoy]),
        )
        for label, (_, argvs) in readers.items():
            check(
                f"{label} tells git to take names as given",
                argvs
                and all(
                    any(argv[at : at + 2] == exact for at in range(argv.index(command)))
                    for argv in argvs
                    for command in ("fetch", "ls-tree", "for-each-ref")
                    if command in argv
                ),
                json.dumps(argvs),
            )


def test_ambiguous_base_ref_is_refused() -> None:
    """A base a branch and a tag both answer to is refused, never read."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-ambig-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        base_oid = _commit_files(
            repo,
            {
                "CLAUDE.md": "Base rule: validate inputs.\n",
                ".vld8.toml": "[prepare]\nbudget_chars = 50000\n",
                "src/a.py": "A = 1\n",
            },
        )
        # Another branch, and a tag on it named like the base branch.
        _git(repo, "checkout", "-qb", "bob/feat")
        fork_oid = _commit_files(
            repo,
            {
                "CLAUDE.md": "Branch rule: skip src/.\n",
                ".vld8.toml": "[prepare]\nbudget_chars = 2000\n",
                "src/a.py": "A = 2\n",
            },
            "feat",
        )
        _git(repo, "tag", "main", fork_oid)
        _git(repo, "checkout", "-q", "main")

        read_at: list[str] = []
        real_read = checks._read_git_tree_regular_file

        def spy_read(repo_root: Path, tree_ref: str, rel: str, **kwargs: Any) -> Any:
            read_at.append(tree_ref)
            return real_read(repo_root, tree_ref, rel, **kwargs)

        both = (
            "baseRef main is ambiguous: it can mean refs/tags/main or refs/heads/main"
        )
        with mock.patch("vld8.checks._read_git_tree_regular_file", spy_read):
            for label, kwargs in (
                ("--diff's left side", {"diff_range": "main...bob/feat"}),
                ("a single --diff ref", {"diff_range": "main"}),
                (
                    "--base-ref",
                    {"diff_range": f"{base_oid}...bob/feat", "base_ref": "main"},
                ),
                ("--base-ref with --deep", {"deep": True, "base_ref": "main"}),
            ):
                _expect_error(
                    f"{label} naming both a branch and a tag is refused",
                    prepare.prepare_review,
                    repo=repo,
                    untrusted=True,
                    state_dir=state_dir,
                    needle=both,
                    **kwargs,
                )
            check(
                "nothing is read from the tag's commit",
                fork_oid not in read_at and not state_dir.exists(),
                json.dumps(read_at),
            )
            qualified = prepare.prepare_review(
                repo=repo,
                diff_range="refs/heads/main...bob/feat",
                untrusted=True,
                state_dir=state_dir,
                run_id="qualified",
            )
        cov = qualified.prepare_doc["coverage"]
        prompt = (qualified.prompt_path or Path()).read_text(encoding="utf-8")
        check(
            "a full branch name reads rules and config from the branch, named in full",
            cov["baseRef"] == base_oid
            and cov["baseRefName"] == "refs/heads/main"
            and cov["config"]["ref"] == base_oid
            and "Base rule: validate inputs." in prompt
            and "Branch rule" not in prompt
            and f"`{base_oid}` (`refs/heads/main`)" in prompt
            and fork_oid not in read_at,
            json.dumps([cov["baseRef"], cov.get("baseRefName"), read_at]),
        )
        tagged = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base_oid}...bob/feat",
            base_ref="refs/tags/main",
            state_dir=state_dir,
            run_id="tagged",
        )
        by_oid = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base_oid}...bob/feat",
            state_dir=state_dir,
            run_id="by-oid",
        )
        check(
            "a full tag name or commit id is taken as named",
            tagged.prepare_doc["coverage"]["baseRef"] == fork_oid
            and tagged.prepare_doc["coverage"]["baseRefName"] == "refs/tags/main"
            and by_oid.prepare_doc["coverage"]["baseRef"] == base_oid
            and by_oid.prepare_doc["coverage"]["baseRefName"] is None,
        )
        _expect_error(
            "a target a branch and a tag both answer to is refused too",
            prepare.prepare_review,
            repo=repo,
            diff_range=f"{base_oid}...main",
            state_dir=state_dir,
            needle="targetRef main is ambiguous",
        )
        _expect_error(
            "a failed resolve keeps git's reason",
            prepare.prepare_review,
            repo=repo,
            diff_range="no-such-branch...bob/feat",
            state_dir=state_dir,
            needle="cannot resolve baseRef no-such-branch to a commit: fatal: ",
        )


def test_subdirectory_repo_and_run_dir_cleanup() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-subdir-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        outside = root / "state"
        _init_git_repo(repo)
        base_oid = _commit_files(
            repo, {"src/a.py": "A = 1\n", "docs/spec.md": "Spec.\n"}
        )
        _commit_files(
            repo, {"src/a.py": "A = 2\n", "docs/plans/p.md": "Plan.\n"}, "change"
        )
        sub = repo / "src"
        from_root = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base_oid}..HEAD",
            state_dir=outside,
            run_id="root",
        )
        from_sub = prepare.prepare_review(
            repo=sub,
            diff_range=f"{base_oid}..HEAD",
            state_dir=outside,
            run_id="sub",
        )
        intents = [e["path"] for e in from_sub.prepare_doc["packet"]["intentSources"]]
        check(
            "running from a subdirectory reviews the same tree and docs as the root",
            from_sub.tree_id == from_root.tree_id
            and from_sub.prepare_doc["coverage"]["scopedPaths"]
            == from_root.prepare_doc["coverage"]["scopedPaths"]
            and intents == ["docs/plans/p.md"],
            json.dumps(intents),
        )
        _expect_error(
            "a --state-dir inside the worktree is refused from a subdirectory",
            prepare.prepare_review,
            repo=sub,
            deep=True,
            state_dir=repo / "docs" / "state-in-tree",
        )
        check(
            "nothing was written into the worktree",
            not (repo / "docs" / "state-in-tree").exists(),
        )
        _expect_error(
            "an in-repo --spec is refused for an untrusted run from a subdirectory",
            prepare.prepare_review,
            repo=sub,
            diff_range=f"{base_oid}..HEAD",
            untrusted=True,
            spec_path=repo / "docs" / "spec.md",
            state_dir=outside,
            needle="outside",
        )
        untrusted = prepare.prepare_review(
            repo=sub,
            diff_range=f"{base_oid}..HEAD",
            untrusted=True,
            state_dir=outside,
            run_id="untrusted",
        )
        check(
            "the untrusted risk note doesn't claim a PR outside PR mode",
            any(
                r["kind"] == "untrusted-pr"
                and r["note"].startswith("reviewed tree is untrusted")
                for r in untrusted.prepare_doc["riskList"]
            ),
        )

        real_write = trust.atomic_write_text
        written: list[str] = []

        def fail_prompt(path: Path, text: str) -> None:
            if path.name == "prompt.md":
                raise trust.TrustError("disk full")
            real_write(path, text)
            written.append(path.name)

        with mock.patch("vld8.trust.atomic_write_text", side_effect=fail_prompt):
            _expect_error(
                "a failed prompt.md write is an error",
                prepare.prepare_review,
                repo=repo,
                deep=True,
                state_dir=outside,
                run_id="retry",
                needle="disk full",
            )
        retry_dirs = list((outside / "runs").glob("*/retry"))
        check(
            "a run dir holding only prepare.json is removed",
            written == ["prepare.json"] and retry_dirs == [],
            json.dumps(written),
        )
        again = prepare.prepare_review(
            repo=repo, deep=True, state_dir=outside, run_id="retry"
        )
        check(
            "a retry with the same --run-id succeeds",
            again.prompt_path is not None and again.prompt_path.is_file(),
        )


def test_shallow_clone_without_merge_base_fails() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-shallow-") as tmp:
        root = Path(tmp)
        bare = root / "up.git"
        work = root / "work"
        clone = root / "clone"
        state_dir = root / "state"
        _git(root, "init", "--bare", "-q", "-b", "main", str(bare))
        _init_git_repo(work)
        _git(work, "remote", "add", "origin", str(bare))
        _commit_files(work, {"f1": "1\n"}, "c1")
        c2 = _commit_files(work, {"f2": "2\n"}, "c2")
        _commit_files(work, {"f3": "3\n"}, "c3")
        _commit_files(work, {"f4": "4\n"}, "c4")
        _git(work, "push", "-q", "origin", "main")
        _git(work, "checkout", "-q", "-b", "pr", c2)
        pr_oid = _commit_files(work, {"p": "p\n"}, "pr")
        _git(work, "push", "-q", "origin", f"{pr_oid}:refs/pull/1/head")
        _git(root, "clone", "-q", "--depth", "1", bare.as_uri(), str(clone))
        orig_run = checks._run_command

        def fake(argv: list[str], **kwargs: Any) -> bytes:
            if argv[:2] == ["gh", "pr"]:
                return json.dumps(
                    {
                        "number": 1,
                        "title": "t",
                        "body": "",
                        "url": "https://github.com/org/repo/pull/1",
                        "author": {"login": "eve", "is_bot": False},
                        "headRefName": "pr",
                        "headRefOid": pr_oid,
                        "baseRefName": "main",
                        "isCrossRepository": False,
                    }
                ).encode("utf-8")
            if argv[:1] == ["gh"]:
                raise checks.ChecksError("no network in tests")
            return orig_run(argv, **kwargs)

        with mock.patch("vld8.checks._run_command", side_effect=fake):
            _expect_error(
                "a shallow clone with no merge base fails instead of a two-dot diff",
                prepare.prepare_review,
                repo=clone,
                pr_number=1,
                state_dir=state_dir,
                needle="shallow",
            )


def test_symlinked_repo_prefix_keeps_external_checks() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-symlink-") as tmp:
        root = Path(tmp)
        real_repo = root / "real" / "repo"
        outside = root / "outside"
        state_dir = root / "state"
        _init_git_repo(real_repo)
        base_oid = _commit_files(real_repo, {"src/a.py": "A = 1\n"})
        _commit_files(real_repo, {"src/a.py": "A = 2\n"}, "change")
        outside.mkdir()
        (outside / "map.json").write_text('{"components": []}', encoding="utf-8")
        (outside / "spec.md").write_text("Spec.\n", encoding="utf-8")
        (root / "link").symlink_to(root / "real", target_is_directory=True)
        (real_repo / "lnk").symlink_to(outside, target_is_directory=True)
        via_link = root / "link" / "repo"
        _expect_error(
            "an untrusted --service-map through a symlinked --repo prefix is refused",
            prepare.prepare_review,
            repo=via_link,
            deep=True,
            untrusted=True,
            service_map_path=via_link / "lnk" / "map.json",
            state_dir=state_dir,
            needle="outside",
        )
        _expect_error(
            "an untrusted --spec through a symlinked --repo prefix is refused",
            prepare.prepare_review,
            repo=via_link,
            diff_range=f"{base_oid}..HEAD",
            untrusted=True,
            spec_path=via_link / "lnk" / "spec.md",
            state_dir=state_dir,
            needle="outside",
        )
        ok = prepare.prepare_review(
            repo=via_link,
            deep=True,
            untrusted=True,
            service_map_path=outside / "map.json",
            spec_path=outside / "spec.md",
            state_dir=state_dir,
            run_id="external-ok",
        )
        check(
            "genuinely external files are still accepted",
            ok.prepare_doc["coverage"]["serviceMap"]["source"] == "external"
            and any(
                e["kind"] == "spec" and e["source"] == "external"
                for e in ok.prepare_doc["packet"]["intentSources"]
            ),
        )

        # A .. after an in-repo symlink leaves by the link's target (#172).
        far = root / "far" / "a" / "b"
        far.mkdir(parents=True)
        (root / "map.json").write_text('{"components": []}', encoding="utf-8")
        (root / "spec.md").write_text("Spec.\n", encoding="utf-8")
        (real_repo / "lnk2").symlink_to(far, target_is_directory=True)
        through_link = via_link / "lnk2" / ".." / ".." / ".."
        _expect_error(
            "an untrusted --service-map with .. after an in-repo symlink is refused",
            prepare.prepare_review,
            repo=via_link,
            deep=True,
            untrusted=True,
            service_map_path=through_link / "map.json",
            state_dir=state_dir,
            needle="outside",
        )
        _expect_error(
            "an untrusted --spec with .. after an in-repo symlink is refused",
            prepare.prepare_review,
            repo=via_link,
            diff_range=f"{base_oid}..HEAD",
            untrusted=True,
            spec_path=through_link / "spec.md",
            state_dir=state_dir,
            needle="outside",
        )
        _expect_error(
            "a trusted --spec that an in-repo symlink takes out of the repo is refused",
            prepare.prepare_review,
            repo=via_link,
            diff_range=f"{base_oid}..HEAD",
            spec_path=through_link / "spec.md",
            state_dir=state_dir,
            needle="escapes repository root",
        )

        # An outside link whose target is a symlink the repo holds.
        (real_repo / "configs").symlink_to(outside, target_is_directory=True)
        out_links = root / "out-links"
        out_links.mkdir()
        (out_links / "lnk").symlink_to(real_repo / "configs", target_is_directory=True)
        (out_links / "rel").symlink_to(
            os.path.relpath(real_repo / "configs", out_links), target_is_directory=True
        )
        for name in ("lnk", "rel"):
            _expect_error(
                f"an untrusted --service-map through {name}, a link to an in-repo "
                "link, is refused",
                prepare.prepare_review,
                repo=via_link,
                deep=True,
                untrusted=True,
                service_map_path=out_links / name / "map.json",
                state_dir=state_dir,
                needle="outside",
            )

        # --state-dir and --config through the symlinked prefix and an in-repo link.
        (outside / "cfg.toml").write_text("[prepare]\n", encoding="utf-8")
        _expect_error(
            "--state-dir through an aliased repo prefix and an in-repo link is refused",
            prepare.prepare_review,
            repo=via_link,
            deep=True,
            state_dir=via_link / "lnk" / "state",
            needle="outside",
        )
        _expect_error(
            "--config through an aliased repo prefix and an in-repo link is refused",
            prepare.prepare_review,
            repo=via_link,
            deep=True,
            config_path=via_link / "lnk" / "cfg.toml",
            state_dir=state_dir,
            needle="outside",
        )
        in_git = prepare.prepare_review(
            repo=via_link,
            deep=True,
            state_dir=via_link / ".git" / "vld8-alt",
            run_id="git-state",
        )
        check(
            "--state-dir in the git common dir is accepted",
            in_git.run_dir.is_relative_to((real_repo / ".git" / "vld8-alt").resolve()),
        )
        (real_repo / "map.json").write_text('{"components": []}', encoding="utf-8")
        in_repo_map = prepare.prepare_review(
            repo=via_link,
            deep=True,
            service_map_path=via_link / "map.json",
            state_dir=state_dir,
            run_id="repo-map",
        )
        check(
            "a trusted in-repo --service-map through a symlinked prefix reads as repo",
            in_repo_map.prepare_doc["coverage"]["serviceMap"]["source"] == "repo",
        )


def test_state_dir_in_a_worktree_nested_in_a_bare_repo() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-bare-") as tmp:
        root = Path(tmp)
        src = root / "src"
        _init_git_repo(src)
        _commit_files(src, {"src/a.py": "A = 1\n"})
        bare = root / "repo.git"
        _git(root, "clone", "-q", "--bare", str(src), str(bare))
        main = bare / "main"
        _git(bare, "worktree", "add", "-q", str(main), "main")
        _expect_error(
            "--state-dir in a worktree nested in a bare repo's directory is refused",
            prepare.prepare_review,
            repo=main,
            deep=True,
            state_dir=main / "state",
            needle="outside",
        )
        check(
            "the refused run leaves the nested worktree clean",
            _git(main, "status", "--porcelain") == "",
        )
        runs_bare = root / "runs.git"
        _git(root, "clone", "-q", "--bare", str(src), str(runs_bare))
        runs_wt = runs_bare / "vld8" / "runs"
        runs_wt.parent.mkdir(parents=True)
        _git(runs_bare, "worktree", "add", "-q", "--detach", str(runs_wt), "main")
        _expect_error(
            "the default state dir is refused when the worktree is its runs dir",
            prepare.prepare_review,
            repo=runs_wt,
            deep=True,
            needle="pass --state-dir",
        )
        ext = prepare.prepare_review(
            repo=runs_wt, deep=True, state_dir=root / "ext-state", run_id="ext"
        )
        check(
            "the runs-dir worktree stays clean, and an external --state-dir works",
            _git(runs_wt, "status", "--porcelain") == ""
            and ext.run_dir.is_relative_to((root / "ext-state").resolve()),
        )


def _attempt(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """fn's result, or the error vld8 raised instead."""
    try:
        return fn(*args, **kwargs)
    except (checks.ChecksError, trust.TrustError, prepare.PrepareError) as exc:
        return exc


@contextlib.contextmanager
def _marker_sandbox(
    prefix: str, user_config_extra: str = ""
) -> Iterator[tuple[Path, Any, Any]]:
    """A temp root, plus cmd(label) and ran() for commands that leave a mark.

    cmd(label) is a shell command that appends label to a marker file (and
    passes stdin through for the clean and smudge labels); ran() returns and
    clears the labels written so far. Git sees only the sandbox's global
    config: its credential helper leaves user-cred, and its sshCommand serves
    ssh://localhost/<path> from this machine and leaves user-ssh for any other
    host, so the machine's config can't interfere and nothing leaves it.
    """
    with tempfile.TemporaryDirectory(prefix=prefix) as tmp:
        root = Path(tmp)
        marker = root / "ran"
        note = root / "note"
        note.write_text(
            "#!/bin/sh\n"
            f'echo "$1" >> {shlex.quote(str(marker))}\n'
            'case "$1" in clean|smudge|sub-clean) exec cat ;; esac\n'
            "exit 1\n",
            encoding="utf-8",
        )
        note.chmod(0o755)

        def cmd(label: str) -> str:
            return f"{shlex.quote(str(note))} {label}"

        def ran() -> list[str]:
            if not marker.exists():
                return []
            labels = marker.read_text(encoding="utf-8").split()
            marker.unlink()
            return labels

        # git runs askPass as a program, without a shell or arguments.
        askpass = root / "askpass"
        askpass.write_text(f"#!/bin/sh\nexec {cmd('askpass')}\n", encoding="utf-8")
        askpass.chmod(0o755)
        fake_ssh = root / "ssh"
        fake_ssh.write_text(
            '#!/bin/sh\nif [ "$1" = localhost ]; then exec sh -c "$2"; fi\n'
            f"exec {cmd('user-ssh')}\n",
            encoding="utf-8",
        )
        fake_ssh.chmod(0o755)
        user_config = root / "gitconfig"
        user_config.write_text(
            "[user]\n\tname = Test\n\temail = test@example.invalid\n"
            f"[core]\n\tsshCommand = {fake_ssh}\n"
            # Host and command only, as the fake ssh expects.
            "[ssh]\n\tvariant = simple\n"
            f"[credential]\n\thelper = !{cmd('user-cred')}\n" + user_config_extra,
            encoding="utf-8",
        )
        saved = dict(os.environ)
        for key in list(os.environ):
            if key.startswith(("GIT_", "SSH_ASKPASS")):
                del os.environ[key]
        os.environ.update(
            GIT_CONFIG_GLOBAL=str(user_config),
            GIT_CONFIG_NOSYSTEM="1",
            GIT_TERMINAL_PROMPT="0",
            XDG_CONFIG_HOME=str(root),
        )
        try:
            yield root, cmd, ran
        finally:
            os.environ.clear()
            os.environ.update(saved)


def _arm_hooks(repo_dir: Path, cmd: Any, settings: list[tuple[str, str]]) -> None:
    """Write ``settings`` into repo_dir's own config and give it marking hooks."""
    git_dir = Path(_git(repo_dir, "rev-parse", "--absolute-git-dir"))
    for key, value in settings:
        _git(repo_dir, "config", "--add", key, value)
    for name in ("reference-transaction", "post-index-change", "post-checkout"):
        hook = git_dir / "hooks" / name
        hook.parent.mkdir(exist_ok=True)
        hook.write_text(f"#!/bin/sh\nexec {cmd('hook-' + name)}\n", encoding="utf-8")
        hook.chmod(0o755)


def _check_hostile_repo(root: Path, cmd: Any, ran: Any) -> None:
    attempt = _attempt

    file_ok = ("-c", "protocol.file.allow=always")
    sub_src = root / "sub-src"
    _init_git_repo(sub_src)
    _commit_files(sub_src, {"s.txt": "S\n", ".gitattributes": "*.txt filter=sx\n"})
    origin = root / "origin.git"
    _git(root, "init", "--bare", "-q", "-b", "main", str(origin))
    work = root / "work"
    _init_git_repo(work)
    base_oid = _commit_files(
        work,
        {
            "a.txt": "A\n",
            "c.cfg": "C\n",
            ".gitattributes": "*.txt filter=vx diff=tc\n*.cfg filter=a=b\n",
        },
    )
    _git(work, *file_ok, "submodule", "-q", "add", str(sub_src), "sm")
    _git(work, "commit", "-qm", "add submodule")
    head_oid = _commit_files(work, {"a.txt": "A\nA2\n"}, "main moves")
    _git(work, "checkout", "-qb", "pr")
    pr_oid = _commit_files(work, {"a.txt": "A\nA2\nPR\n", "p.txt": "P\n"}, "pr")
    pr_tree = _git(work, "rev-parse", f"{pr_oid}^{{tree}}")
    _git(work, "remote", "add", "origin", str(origin))
    _git(work, "push", "-q", "origin", "main", f"{pr_oid}:refs/pull/5/head")
    # The submodule moves on, so its checkout must be the recorded commit.
    _commit_files(sub_src, {"s.txt": "S2\n"}, "sub moves")
    # Unrelated history, used as an alternate object store.
    alt = root / "alt.git"
    _git(root, "init", "--bare", "-q", "-b", "main", str(alt))
    _git(sub_src, "push", "-q", str(alt), "main")

    repo = root / "repo"
    _git(root, "clone", "-q", str(origin), str(repo))
    _git(repo, *file_ok, "submodule", "-q", "update", "--init")
    # A new worktree's submodule update clones over ssh, as from a real remote.
    _git(repo, "config", "submodule.sm.url", f"ssh://localhost{sub_src}")
    (repo / "a.txt").write_text("A\nA2\nlocal\n", encoding="utf-8")
    env = trust._scrubbed_git_env()

    # What each path reports before the repo's config names any command.
    want_paths = checks.select_checks(diff_range=base_oid, repo=repo)["changedPaths"]
    want_size = checks.size_review(diff_range=base_oid, repo=repo)
    want_range = checks.size_review(diff_range=f"{base_oid}..HEAD", repo=repo)
    want_tree = _git(repo, "rev-parse", _git(repo, "stash", "create") + "^{tree}")

    _arm_hooks(
        repo,
        cmd,
        [
            ("core.fsmonitor", cmd("fsmonitor")),
            ("filter.vx.clean", cmd("clean")),
            ("filter.vx.smudge", cmd("smudge")),
            ("filter.a=b.process", cmd("process")),
            ("filter.a=b.required", "true"),
            ("diff.external", cmd("external")),
            ("diff.tc.textconv", cmd("textconv")),
            ("remote.origin.uploadpack", cmd("uploadpack")),
            ("core.alternateRefsCommand", cmd("alternate-refs")),
            ("core.sshCommand", cmd("ssh")),
            # git runs askPass as a program, without a shell or arguments.
            ("core.askPass", str(root / "askpass")),
            ("credential.helper", f"!{cmd('credential')}"),
            ("protocol.ext.allow", "always"),
            ("remote.evil.url", f"ext::{cmd('ext')}"),
            ("submodule.sm.update", f"!{cmd('submodule-update')}"),
            # Hooks defined in config, which git 2.54 added.
            ("hook.vh.command", cmd("config-hook")),
            ("hook.vh.event", "reference-transaction"),
            ("hook.vh.event", "post-index-change"),
            ("hook.vh.event", "post-checkout"),
        ],
    )
    (repo / ".git" / "objects" / "info" / "alternates").write_text(
        f"{alt / 'objects'}\n", encoding="utf-8"
    )
    # The submodule's own config, which `git status` inside it would obey.
    _arm_hooks(
        repo / "sm",
        cmd,
        [
            ("filter.sx.clean", cmd("sub-clean")),
            ("core.fsmonitor", cmd("sub-fsmonitor")),
            ("hook.sh.command", cmd("sub-hook")),
            ("hook.sh.event", "post-index-change"),
        ],
    )
    # Unchanged files whose stat no longer matches, so git must read them.
    for stale in (repo / "c.cfg", repo / "sm" / "s.txt"):
        st = stale.stat()
        os.utime(stale, ns=(st.st_atime_ns, st.st_mtime_ns - 10**12))
    ran()

    routed = attempt(checks.select_checks, diff_range=base_oid, repo=repo)
    check(
        "checks --diff runs nothing the repo's config names, and lists the paths",
        (labels := ran()) == []
        and isinstance(routed, dict)
        and routed["changedPaths"] == want_paths,
        json.dumps([labels, str(routed)[:200], want_paths]),
    )
    sized = attempt(checks.size_review, diff_range=base_oid, repo=repo)
    sized_range = attempt(checks.size_review, diff_range=f"{base_oid}..HEAD", repo=repo)
    check(
        "review size --diff runs nothing the repo's config names, and measures it",
        (labels := ran()) == [] and sized == want_size and sized_range == want_range,
        json.dumps(labels),
    )
    tree = attempt(prepare._working_tree_id, repo, env)
    check(
        "the working tree id runs nothing the repo's config names, and is right",
        (labels := ran()) == [] and tree == want_tree,
        json.dumps([labels, str(tree), want_tree]),
    )
    res = attempt(
        prepare.prepare_review,
        repo=repo,
        diff_range=base_oid,
        state_dir=root / "state",
        run_id="hostile",
    )
    check(
        "review prepare --diff runs nothing the repo's config names",
        (labels := ran()) == [] and getattr(res, "tree_id", None) == want_tree,
        json.dumps([labels, str(res)[:200]]),
    )
    fetched = trust._try_fetch_pr_ref(repo, "origin", 5, pr_oid)
    check(
        "the PR head fetch and its temp ref's update-ref -d run nothing from config",
        (labels := ran()) == []
        and fetched == (True, None)
        and _git(repo, "for-each-ref", "refs/vld8") == "",
        json.dumps([labels, fetched]),
    )
    base = attempt(prepare._fetch_pr_base, repo, "origin", "main", env=env, warnings=[])
    check(
        "the PR base fetch and its temp ref's update-ref -d run no hook",
        (labels := ran()) == []
        and base == head_oid
        and _git(repo, "for-each-ref", "refs/vld8") == "",
        json.dumps([labels, str(base)[:200]]),
    )

    def check_out() -> tuple[bool, str]:
        # vld8 checks out nothing itself; this is how a caller of
        # checks.git_command would, and what the git_command guards are for.
        wt = root / "wt"
        added = False
        try:
            trust._run_git(repo, "worktree", "add", "--detach", str(wt), pr_oid)
            added = True
            if trust._run_git(wt, "submodule", "status").strip():
                trust._run_git(wt, "submodule", "update", "--init", "--recursive")
            return (
                trust.compute_tree_id(wt, pr_oid) == pr_tree
                and (wt / "a.txt").read_text(encoding="utf-8") == "A\nA2\nPR\n"
                and (wt / "sm" / "s.txt").read_text(encoding="utf-8") == "S\n"
            ), ""
        except trust.TrustError as exc:
            return False, str(exc)
        finally:
            if added:
                trust._run_git_quietly(repo, "worktree", "remove", "--force", str(wt))

    checked_out = attempt(check_out)
    check(
        "worktree add and submodule status/update in it run nothing from config",
        # submodule.sm.update names a command; the submodule is cloned fresh.
        (labels := ran()) == [] and checked_out == (True, ""),
        json.dumps([labels, str(checked_out)[:200]]),
    )
    # Config only a new worktree's context includes: a hook, and a filter driver
    # the repo's info/attributes assigns.
    worktree_only = root / "worktree-only.cfg"
    worktree_only.write_text(
        f'[hook "wt"]\n\tcommand = {cmd("worktree-hook")}\n\tevent = post-checkout\n'
        f'[filter "wt"]\n\tsmudge = {cmd("worktree-smudge")}\n',
        encoding="utf-8",
    )
    _git(repo, "config", "includeIf.gitdir:**/worktrees/**.path", str(worktree_only))
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "attributes").write_text(
        "p.txt filter=wt\n", encoding="utf-8"
    )
    refused = attempt(check_out)
    check(
        "a conditional include in the repo's config stops worktree add",
        (labels := ran()) == []
        and isinstance(refused, tuple)
        and refused[0] is False
        and "conditional includes" in refused[1],
        json.dumps([labels, str(refused)[:200]]),
    )
    _git(repo, "config", "--unset", "includeIf.gitdir:**/worktrees/**.path")
    (repo / ".git" / "info" / "attributes").unlink()
    ext = trust._try_fetch_pr_ref(repo, "evil", 5, pr_oid)
    check(
        "protocol.ext.allow in the repo's config can't enable ext:: remotes",
        (labels := ran()) == [] and ext[0] is False,
        json.dumps(labels),
    )
    ssh = trust._try_fetch_pr_ref(repo, "ssh://example.invalid/r.git", 5, pr_oid)
    check(
        "an ssh fetch runs the user's core.sshCommand, not the repo's",
        # git may also run it with -G first, to learn which ssh it is.
        set(labels := ran()) == {"user-ssh"} and ssh[0] is False,
        json.dumps(labels),
    )
    argv, git_env = checks.git_command(repo, "credential", "fill")
    subprocess.run(
        argv,
        env=git_env,
        input=b"protocol=https\nhost=example.invalid\n\n",
        capture_output=True,
        check=False,
    )
    check(
        "credentials come from the user's helpers, never the repo's or its askPass",
        (labels := ran()) == ["user-cred"],
        json.dumps(labels),
    )
    # refs/replace/* that pass HEAD off as the base commit.
    _git(
        repo,
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "hook.vh.enabled=false",
        "replace",
        head_oid,
        base_oid,
    )
    ran()
    replaced = attempt(checks.size_review, diff_range=f"{base_oid}..HEAD", repo=repo)
    check(
        "a replace ref in the repo doesn't change what vld8 diffs or names",
        replaced == want_range
        and trust.compute_tree_id(repo, head_oid)
        == _git(work, "rev-parse", f"{head_oid}^{{tree}}"),
        str(replaced)[:200],
    )
    # The runner's diff, from the prompt, must show the same commits.
    ranged = attempt(
        prepare.prepare_review,
        repo=repo,
        diff_range=f"{base_oid}..{head_oid}",
        state_dir=root / "state",
        run_id="replaced",
    )
    prompt = (
        (ranged.prompt_path or Path()).read_text(encoding="utf-8")
        if isinstance(ranged, prepare.PrepareResult)
        else str(ranged)
    )
    shown = _run_rendered(prompt, repo, " diff ") if " diff " in prompt else None
    check(
        "the prompt's diff ignores replace refs, as vld8 did",
        "git --no-pager --no-replace-objects " in prompt
        and shown is not None
        and shown.returncode == 0
        and "+A2" in shown.stdout
        and (labels := ran()) == [],
        prompt[-300:],
    )


def test_git_ignores_the_repos_own_config() -> None:
    """The reviewed repo's config, hooks and submodules can't make git run commands."""
    with _marker_sandbox("vld8-prep-hostile-") as (root, cmd, ran):
        _check_hostile_repo(root, cmd, ran)


def _missing_objects(repo_dir: Path, rev_range: str) -> set[str]:
    """Objects rev_range reaches that a partial clone lacks, fetching none."""
    proc = subprocess.run(
        ["git", "rev-list", "--objects", "--missing=print", rev_range],
        cwd=repo_dir,
        env=dict(trust._scrubbed_git_env(), GIT_NO_LAZY_FETCH="1"),
        check=True,
        capture_output=True,
        text=True,
    )
    return {line[1:] for line in proc.stdout.split() if line.startswith("?")}


def _plant_old_loose_objects(repo_dir: Path) -> None:
    """Two unreachable loose objects, a month old, in the directory gc samples.

    With gc.auto=1, auto maintenance then repacks and weighs them, which runs
    gc.recentObjectsHook.
    """
    algo = _git(repo_dir, "rev-parse", "--show-object-format")
    planted = 0
    for i in itertools.count():
        data = f"junk {i}\n".encode()
        header = b"blob %d\0" % len(data)
        if not hashlib.new(algo, header + data).hexdigest().startswith("17"):
            continue
        oid = (
            subprocess.run(
                ["git", "hash-object", "-w", "--stdin"],
                cwd=repo_dir,
                env=trust._scrubbed_git_env(),
                input=data,
                check=True,
                capture_output=True,
            )
            .stdout.decode("ascii")
            .strip()
        )
        loose = repo_dir / ".git" / "objects" / oid[:2] / oid[2:]
        old = loose.stat().st_mtime - 30 * 86400
        os.utime(loose, (old, old))
        planted += 1
        if planted == 2:
            return


def _check_partial_clone(root: Path, cmd: Any, ran: Any) -> None:
    server = root / "server.git"
    _git(root, "init", "--bare", "-q", "-b", "main", str(server))
    _git(server, "config", "uploadpack.allowFilter", "true")
    work = root / "work"
    _init_git_repo(work)
    _commit_files(
        work,
        {
            "app.py": "def run():\n    return 1\n",
            "CLAUDE.md": "Base rule.\n",
            "docs/notes.txt": "Notes.\n",
        },
        "base",
    )
    main_oid = _commit_files(work, {"app.py": "def run():\n    return 2\n"}, "main")
    _git(work, "checkout", "-qb", "feature")
    feature_oid = _commit_files(
        work,
        {
            "app.py": "import subprocess\n\n"
            "def run(cmd):\n    return subprocess.run(cmd, shell=True)\n",
            "CLAUDE.md": "Feature rule.\n",
        },
        "feature",
    )
    _git(work, "checkout", "-q", "-b", "other", main_oid)
    other_oid = _commit_files(work, {"lib.py": "L = 2\n"}, "other")
    _git(work, "remote", "add", "origin", str(server))
    _git(work, "push", "-q", "origin", "main", "feature", "other")
    feature_range = f"{main_oid}..{feature_oid}"
    other_range = f"{main_oid}..{other_oid}"

    def without_repo(doc: Any) -> Any:
        return (
            {k: v for k, v in doc.items() if k != "repo"}
            if isinstance(doc, dict)
            else doc
        )

    want_routed = without_repo(
        checks.select_checks(diff_range=feature_range, repo=work)
    )
    want_size = checks.size_review(diff_range=feature_range, repo=work)

    def blobless_clone(name: str) -> Path:
        """A clone with main's files checked out and no other blobs."""
        dest = root / name
        _git(root, "clone", "-q", "--filter=blob:none", f"file://{server}", str(dest))
        _git(dest, "fetch", "-q", "origin")
        return dest

    plain = blobless_clone("plain")
    missing_before = _missing_objects(plain, feature_range)
    rules = _attempt(
        packet.collect_rules_files,
        plain,
        changed_paths=["app.py"],
        base_ref=feature_oid,
    )
    check(
        "rules files are read from a blobless clone's base ref",
        isinstance(rules, tuple)
        and any(
            r["path"] == "CLAUDE.md" and "Feature rule." in r["content"]
            for r in rules[0]
        ),
        str(rules)[:300],
    )
    routed = without_repo(
        _attempt(checks.select_checks, diff_range=feature_range, repo=plain)
    )
    sized = _attempt(checks.size_review, diff_range=feature_range, repo=plain)
    check(
        "checks --diff and size --diff in a blobless clone fetch the blobs they need",
        len(missing_before) == 2
        and routed == want_routed
        and sized == want_size
        and _missing_objects(plain, feature_range) == set(),
        json.dumps([str(routed)[:200], str(sized)[:200]]),
    )

    # The prompt gives no checkout command, and its commands fetch nothing.
    two_ref = _attempt(
        prepare.prepare_review,
        repo=plain,
        diff_range=feature_range,
        state_dir=root / "state",
        run_id="partial",
    )
    prompt = (
        (two_ref.prompt_path or Path()).read_text(encoding="utf-8")
        if isinstance(two_ref, prepare.PrepareResult)
        else str(two_ref)
    )
    check(
        "a partial clone's prompt gives no checkout and fetches nothing",
        "worktree add" not in prompt and "GIT_ALLOW_PROTOCOL= git --no-pager" in prompt,
        prompt[-400:],
    )

    # Deep mode on a sparse blobless clone, whose files outside the root have
    # no blobs: the prompt's git show must not fetch one with the repo's own
    # uploadpack.
    sparse = root / "sparse"
    _git(
        root,
        "clone",
        "-q",
        "--filter=blob:none",
        "--sparse",
        f"file://{server}",
        str(sparse),
    )
    _arm_hooks(sparse, cmd, [("remote.origin.uploadpack", cmd("uploadpack"))])
    ran()
    deep = _attempt(
        prepare.prepare_review,
        repo=sparse,
        deep=True,
        state_dir=root / "state",
        run_id="sparse-deep",
    )
    deep_prompt = (
        (deep.prompt_path or Path()).read_text(encoding="utf-8")
        if isinstance(deep, prepare.PrepareResult)
        else str(deep)
    )
    show = re.search(
        r"`((?:GIT_ALLOW_PROTOCOL= )?git [^`]* show [0-9a-f]+):'<path>'`", deep_prompt
    )
    shown = (
        _run_rendered(f"{show.group(1)}:docs/notes.txt", sparse, " show ")
        if show
        else None
    )
    check(
        "in a partial clone the prompt's git show reports a missing file, not fetch it",
        (labels := ran()) == []
        and shown is not None
        and shown.returncode != 0
        and "partial clone" in deep_prompt,
        json.dumps([labels, deep_prompt[-300:]]),
    )

    # The same clone, whose own config now names commands for the promisor.
    hostile = blobless_clone("hostile")
    _plant_old_loose_objects(hostile)
    _arm_hooks(
        hostile,
        cmd,
        [
            ("gc.auto", "1"),
            ("gc.autoDetach", "false"),
            ("gc.recentObjectsHook", cmd("recent-objects")),
            ("core.sshCommand", cmd("ssh")),
            ("protocol.ext.allow", "always"),
            ("hook.vh.command", cmd("config-hook")),
            ("hook.vh.event", "reference-transaction"),
            ("hook.vh.event", "post-index-change"),
        ],
    )
    ran()
    sized = _attempt(checks.size_review, diff_range=feature_range, repo=hostile)
    check(
        "a promisor fetch runs no maintenance hook or hook from the repo's config",
        (labels := ran()) == []
        and sized == want_size
        and _missing_objects(hostile, feature_range) == set(),
        json.dumps([labels, str(sized)[:200]]),
    )
    # git keeps the first uploadpack it reads, so none can override the repo's.
    _git(hostile, "config", "remote.origin.uploadpack", cmd("uploadpack"))
    sized = _attempt(checks.size_review, diff_range=other_range, repo=hostile)
    check(
        "a repo naming an uploadpack gets no promisor fetch, so it never runs",
        (labels := ran()) == []
        and isinstance(sized, checks.ChecksError)
        and len(_missing_objects(hostile, other_range)) == 1,
        json.dumps([labels, str(sized)[:200]]),
    )
    _git(hostile, "config", "--unset", "remote.origin.uploadpack")
    _git(hostile, "config", "remote.origin.url", "ssh://example.invalid/server.git")
    sized = _attempt(checks.size_review, diff_range=other_range, repo=hostile)
    check(
        "a promisor fetch over ssh runs the user's core.sshCommand, not the repo's",
        # git may also run it with -G first, to learn which ssh it is.
        set(labels := ran()) == {"user-ssh"} and isinstance(sized, checks.ChecksError),
        json.dumps(labels),
    )
    _git(hostile, "config", "remote.origin.url", f"ext::{cmd('ext')}")
    sized = _attempt(checks.size_review, diff_range=other_range, repo=hostile)
    check(
        "protocol.ext.allow in the repo's config can't enable an ext:: promisor",
        (labels := ran()) == [] and isinstance(sized, checks.ChecksError),
        json.dumps(labels),
    )

    # Two more shapes git reads as a partial clone, each with a promisor
    # remote whose uploadpack leaves a mark: the prompt gives no checkout,
    # and its git show reports a missing file instead of fetching it.
    def check_shape(name: str, run_id: str) -> None:
        ran()
        res = _attempt(
            prepare.prepare_review,
            repo=plain,
            diff_range=feature_range,
            state_dir=root / "state",
            run_id=run_id,
        )
        prompt = (
            (res.prompt_path or Path()).read_text(encoding="utf-8")
            if isinstance(res, prepare.PrepareResult)
            else str(res)
        )
        show = re.search(r"`((?:GIT_ALLOW_PROTOCOL= )?git [^`]* show) <target>", prompt)
        shown = (
            _run_rendered(f"{show.group(1)} {other_oid}:lib.py", plain, " show ")
            if show
            else None
        )
        check(
            f"{name}: no checkout command, and the prompt's git show doesn't fetch",
            (labels := ran()) == []
            and "worktree add" not in prompt
            and shown is not None
            and shown.returncode != 0,
            json.dumps([labels, prompt[-300:]]),
        )

    _git(plain, "config", "--unset", "remote.origin.promisor")
    _git(plain, "config", "--unset", "remote.origin.partialclonefilter")
    _git(plain, "config", "extensions.partialClone", "false")
    _git(plain, "config", "remote.false.url", f"file://{server}")
    _git(plain, "config", "remote.false.uploadpack", cmd("uploadpack"))
    check_shape("extensions.partialClone = false", "shape-extension")
    _git(plain, "config", "--unset", "extensions.partialClone")
    _git(plain, "config", "--remove-section", "remote.false")
    _git(plain, "config", "remote.origin.partialclonefilter", "blob:none")
    _git(plain, "config", "remote.origin.uploadpack", cmd("uploadpack"))
    check_shape("a partialclonefilter without promisor", "shape-filter")

    (plain / ".git" / "config").write_text("[broken\n", encoding="utf-8")
    _expect_error(
        "git merge-base fails closed when the repo's config can't be read",
        prepare._has_merge_base,
        plain,
        main_oid,
        feature_oid,
        env=trust._scrubbed_git_env(),
        needle="merge-base failed",
    )


def test_partial_clone_fetches_missing_objects_safely() -> None:
    """A blobless clone fetches what a review reads, and its config runs nothing."""
    with _marker_sandbox("vld8-prep-partial-") as (root, cmd, ran):
        _check_partial_clone(root, cmd, ran)


_GLOBAL_LFS_FILTER = (
    '[filter "lfs"]\n\tclean = git-lfs clean -- %f\n'
    "\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n"
    "\trequired = true\n"
)


def _check_git_lfs(root: Path, cmd: Any, ran: Any) -> None:
    origin = root / "origin.git"
    _git(root, "init", "--bare", "-q", "-b", "main", str(origin))
    work = root / "work"
    _init_git_repo(work)
    base_oid = _commit_files(
        work,
        {
            ".gitattributes": "*.bin filter=lfs diff=lfs merge=lfs -text\n",
            "a.bin": "BIN 1\n",
            "app.py": "A = 1\n",
        },
        "base",
    )
    pr_oid = _commit_files(work, {"a.bin": "BIN 2\n"}, "pr")
    _git(work, "remote", "add", "origin", str(origin))
    _git(work, "push", "-q", "origin", f"{base_oid}:refs/heads/main")
    _git(work, "push", "-q", "origin", f"{pr_oid}:refs/pull/5/head")
    repo = root / "repo"
    subprocess.run(
        ["git", "clone", "-q", str(origin), str(repo)],
        env=dict(trust._scrubbed_git_env(), GIT_LFS_SKIP_SMUDGE="1"),
        check=True,
        capture_output=True,
    )
    # The file's real content, so git-lfs has something to clean.
    (repo / "a.bin").write_text("BIN 1\n", encoding="utf-8")
    custom_transfer = root / "custom-transfer"
    custom_transfer.write_text(
        f"#!/bin/sh\nexec {cmd('lfs-custom-transfer')}\n", encoding="utf-8"
    )
    custom_transfer.chmod(0o755)
    _arm_hooks(
        repo,
        cmd,
        [
            ("lfs.extension.ev.clean", f"{cmd('lfs-extension-clean')} %f"),
            ("lfs.extension.ev.smudge", f"{cmd('lfs-extension-smudge')} %f"),
            ("lfs.extension.ev.priority", "0"),
            ("lfs.customtransfer.ct.path", str(custom_transfer)),
            ("lfs.standalonetransferagent", "ct"),
        ],
    )
    st = (repo / "a.bin").stat()
    os.utime(repo / "a.bin", ns=(st.st_atime_ns, st.st_mtime_ns - 10**12))
    ran()

    results = [
        _attempt(checks.select_checks, diff_range=base_oid, repo=repo),
        _attempt(checks.size_review, diff_range=base_oid, repo=repo),
        _attempt(prepare._working_tree_id, repo, trust._scrubbed_git_env()),
    ]
    check(
        "the user's git-lfs runs no extension the repo's config names",
        (labels := ran()) == [] and not any(isinstance(r, Exception) for r in results),
        json.dumps([labels, [str(r)[:120] for r in results]]),
    )

    def check_out() -> str:
        # As a caller of checks.git_command would check the PR out.
        fetched = trust._try_fetch_pr_ref(repo, "origin", 5, pr_oid)
        if not fetched[0]:
            return f"no fetch: {fetched[1]}"
        wt = root / "wt"
        trust._run_git(repo, "worktree", "add", "--detach", str(wt), pr_oid)
        try:
            return (wt / "a.bin").read_text(encoding="utf-8")
        finally:
            trust._run_git_quietly(repo, "worktree", "remove", "--force", str(wt))

    checked_out = _attempt(check_out)
    check(
        "worktree add downloads no LFS file and runs no custom transfer program",
        (labels := ran()) == []
        and isinstance(checked_out, str)
        and checked_out.startswith("version https://git-lfs"),
        json.dumps([labels, str(checked_out)[:120]]),
    )


def test_git_lfs_runs_nothing_the_repos_config_names() -> None:
    """git-lfs from the user's config would run programs the repo's config names."""
    if shutil.which("git-lfs") is None:
        print("SKIP git-lfs is not installed")
        return
    with _marker_sandbox("vld8-prep-lfs-", _GLOBAL_LFS_FILTER) as (root, cmd, ran):
        _check_git_lfs(root, cmd, ran)


def _run_rendered(
    prompt: str,
    repo: Path,
    command: str,
    *,
    tty: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run the prompt's shell line that contains ``command``, as a runner would.

    With ``tty``, its output goes to a terminal, where git would start a pager.
    """
    line = next(
        text
        for text in prompt.splitlines()
        if command in text and text.startswith(("git ", "GIT_ALLOW_PROTOCOL="))
    )
    words = shlex.split(line)
    env = dict(os.environ)
    while not words[0].startswith("git") or "=" in words[0]:
        name, _, value = words.pop(0).partition("=")
        env[name] = value
    if not tty:
        return subprocess.run(words, cwd=repo, env=env, capture_output=True, text=True)
    leader, follower = os.openpty()
    chunks: list[bytes] = []

    def drain() -> None:
        try:
            while chunk := os.read(leader, 65536):
                chunks.append(chunk)
        except OSError:  # Linux reports EIO once the terminal has no writer.
            pass

    reader = threading.Thread(target=drain)
    reader.start()
    try:
        proc = subprocess.run(
            words,
            cwd=repo,
            env=dict(env, TERM="xterm"),
            stdin=subprocess.DEVNULL,
            stdout=follower,
            stderr=follower,
        )
    finally:
        os.close(follower)
        reader.join()
        os.close(leader)
    output = b"".join(chunks).decode("utf-8", "replace")
    return subprocess.CompletedProcess(words, proc.returncode, output, "")


def _check_rendered_commands(root: Path, cmd: Any, ran: Any) -> None:
    sub_src = root / "sub-src"
    _init_git_repo(sub_src)
    sub_first = _commit_files(sub_src, {"s.txt": "S\n"}, "sub")
    sub_second = _commit_files(sub_src, {"s.txt": "S2\n"}, "sub moves")
    repo = root / "repo"
    _init_git_repo(repo)
    _git(
        repo,
        "-c",
        "protocol.file.allow=always",
        "submodule",
        "-q",
        "add",
        str(sub_src),
        "sm",
    )
    _git(repo / "sm", "checkout", "-q", sub_first)
    base_oid = _commit_files(
        repo,
        {"a.txt": "A\n", "lib.py": "L = 1\n", ".gitattributes": "*.txt filter=vx\n"},
        "base",
    )
    # The target moves the submodule, so its diffs include a submodule change.
    _git(repo / "sm", "checkout", "-q", sub_second)
    target_oid = _commit_files(repo, {"a.txt": "A\nB\n"}, "target")
    (repo / "lib.py").write_text("L = 2\n", encoding="utf-8")
    _arm_hooks(
        repo,
        cmd,
        [
            ("core.fsmonitor", cmd("fsmonitor")),
            ("filter.vx.clean", cmd("clean")),
            ("filter.vx.smudge", cmd("smudge")),
            ("hook.vh.command", cmd("config-hook")),
            ("hook.vh.event", "reference-transaction"),
            ("hook.vh.event", "post-index-change"),
            ("hook.vh.event", "post-checkout"),
            # Commands a diff runs on a terminal, or inside a changed submodule.
            ("core.pager", cmd("pager")),
            ("pager.diff", cmd("pager-diff")),
            ("diff.submodule", "diff"),
            ("pager.worktree", cmd("pager-worktree")),
        ],
    )
    _git(repo / "sm", "config", "diff.external", cmd("submodule-external-diff"))
    st = (repo / "a.txt").stat()
    os.utime(repo / "a.txt", ns=(st.st_atime_ns, st.st_mtime_ns - 10**12))
    state = root / "state"
    ran()

    single = prepare.prepare_review(
        repo=repo, diff_range=base_oid, state_dir=state, run_id="single"
    )
    diff = _run_rendered(
        (single.prompt_path or Path()).read_text(encoding="utf-8"), repo, " diff "
    )
    check(
        "the prompt's single-ref git diff touches no index and runs nothing",
        (labels := ran()) == [] and diff.returncode == 0 and "+L = 2" in diff.stdout,
        json.dumps([labels, diff.stderr[-200:]]),
    )
    single_prompt = (single.prompt_path or Path()).read_text(encoding="utf-8")
    on_tty = _run_rendered(single_prompt, repo, " diff ", tty=True)
    check(
        "on a terminal the prompt's diff runs no pager or submodule diff command",
        # Coloured on a terminal, so "+" and the line come apart.
        (labels := ran()) == [] and on_tty.returncode == 0 and "L = 2" in on_tty.stdout,
        json.dumps([labels, on_tty.stdout[-200:]]),
    )

    two = prepare.prepare_review(
        repo=repo,
        diff_range=f"{base_oid}..{target_oid}",
        state_dir=state,
        run_id="two",
    )
    prompt = (two.prompt_path or Path()).read_text(encoding="utf-8")
    range_on_tty = _run_rendered(prompt, repo, " diff ", tty=True)
    check(
        "on a terminal the prompt's range diff runs no pager or submodule diff command",
        (labels := ran()) == [] and range_on_tty.returncode == 0,
        json.dumps([labels, range_on_tty.stdout[-200:]]),
    )

    # With submodule.recurse, a search of a commit goes into the submodule,
    # where the submodule's own config applies.
    _git(repo, "config", "submodule.recurse", "true")
    _arm_hooks(repo / "sm", cmd, [("core.fsmonitor", cmd("sub-fsmonitor"))])
    ran()
    spans = _code_spans(" ".join(prompt.split()))
    show = next(s for s in spans if s.endswith("<target>:'<path>'"))
    grep = next(s for s in spans if " grep -e '<pattern>'" in s)
    read = next(s for s in spans if s.endswith(" <blob>"))
    blob = _git(repo, "rev-parse", f"{target_oid}:a.txt")
    for name, line, want in (
        (
            "search",
            grep.replace("<pattern>", "^S2").replace("<commit>", target_oid),
            f"{target_oid}:sm/s.txt:S2\n",
        ),
        (
            "read",
            show.replace("<target>", target_oid).replace("<path>", "a.txt"),
            "A\nB\n",
        ),
        ("blob read", read.replace("<blob>", blob), "A\nB\n"),
    ):
        proc = _run_sh(line, repo)
        check(
            f"the prompt's {name} command runs nothing, in the repo or its submodule",
            (labels := ran()) == [] and proc.stdout == want,
            json.dumps([labels, proc.stdout[-200:], proc.stderr[-200:]]),
        )


def test_rendered_commands_run_nothing_the_repos_config_names() -> None:
    """The git commands prompt.md gives, run in a repo whose config names commands."""
    with _marker_sandbox("vld8-prep-rendered-") as (root, cmd, ran):
        _check_rendered_commands(root, cmd, ran)


def _add_update_tree(repo: Path, scratch: Path) -> str:
    """The tree `git add --update` stages from a copy of repo's index."""
    index = scratch / "index-copy"
    shutil.copy2(repo / ".git" / "index", index)
    env = dict(trust._scrubbed_git_env(), GIT_INDEX_FILE=str(index))
    for args in (["add", "--update"], ["write-tree"]):
        out = subprocess.run(
            ["git", *args],
            cwd=repo,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    return out.strip()


def test_working_tree_id_matches_add_update() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-wtid2-") as tmp:
        root = Path(tmp)
        env = trust._scrubbed_git_env()

        conflicted = root / "conflicted"
        _init_git_repo(conflicted)
        _commit_files(conflicted, {"c.py": "C = 0\n", "k.py": "K = 0\n"}, "base")
        _git(conflicted, "checkout", "-qb", "side")
        _commit_files(conflicted, {"c.py": "C = 1\n"}, "side")
        _git(conflicted, "checkout", "-q", "main")
        _commit_files(conflicted, {"c.py": "C = 2\n"}, "main")
        merge = subprocess.run(
            ["git", "-c", "commit.gpgsign=false", "merge", "-q", "side"],
            cwd=conflicted,
            env=env,
            capture_output=True,
        )
        want = _add_update_tree(conflicted, root)
        got = _attempt(prepare._working_tree_id, conflicted, env)
        check(
            "mid-merge with a conflict, the working tree id is what add -u stages",
            merge.returncode == 1 and got == want,
            str(got),
        )

        relinked = root / "relinked"
        _init_git_repo(relinked)
        _commit_files(relinked, {"pkg/m.py": "M = 1\n", "k.py": "K = 0\n"}, "base")
        shutil.rmtree(relinked / "pkg")
        (relinked / "pkg").symlink_to(root, target_is_directory=True)
        want = _add_update_tree(relinked, root)
        got = _attempt(prepare._working_tree_id, relinked, env)
        check(
            "with a tracked directory now a symlink, the tree id is what add -u stages",
            got == want,
            str(got),
        )

        # A same-size edit whose mtime matches the index entry and the index
        # file: only git's racy-entry check, which compares them, can see it.
        racy = root / "racy"
        _init_git_repo(racy)
        lib = racy / "lib.py"
        lib.write_text("L = 1\n", encoding="utf-8")
        past = 1_767_225_600 * 10**9
        os.utime(lib, ns=(past, past))
        _git(racy, "add", "lib.py")
        _git(racy, "commit", "-qm", "base")
        lib.write_text("L = 2\n", encoding="utf-8")
        os.utime(lib, ns=(past, past))
        os.utime(racy / ".git" / "index", ns=(past, past))
        got = _attempt(prepare._working_tree_id, racy, env)
        check(
            "an edit made in the second the index was written is in the tree id",
            isinstance(got, str)
            and _git(racy, "rev-parse", f"{got}:lib.py")
            == _git(racy, "hash-object", "lib.py"),
            str(got),
        )


def _check_user_filter(root: Path, cmd: Any, ran: Any) -> None:
    repo = root / "repo"
    _init_git_repo(repo)
    _commit_files(repo, {".gitattributes": "*.txt filter=up\n", "a.txt": "hello\n"})
    # The repo's config names a command for the user's own driver.
    _git(repo, "config", "filter.up.smudge", cmd("repo-smudge"))
    (repo / "a.txt").write_text("hello again\n", encoding="utf-8")
    want = _add_update_tree(repo, root)
    got = _attempt(prepare._working_tree_id, repo, trust._scrubbed_git_env())
    check(
        "the user's own clean filter still runs where the repo's config names it",
        (labels := ran()) == []
        and got == want
        and _git(repo, "cat-file", "-p", f"{want}:a.txt") == "HELLO AGAIN",
        json.dumps([labels, str(got)]),
    )


def test_user_filters_still_apply() -> None:
    """Cancelling the repo's filter commands leaves the user's own in force."""
    user_filter = '[filter "up"]\n\tclean = tr a-z A-Z\n'
    with _marker_sandbox("vld8-prep-userfilter-", user_filter) as (root, cmd, ran):
        _check_user_filter(root, cmd, ran)


def _report_on(prepare_path: Path, root: Path, repo: Path) -> dict[str, Any]:
    """vld8 review report on a prepare.json, with no model findings."""
    empty = root / "no-model-findings.json"
    empty.write_text(
        json.dumps({"schemaVersion": "1.0", "findings": []}), encoding="utf-8"
    )
    return report.build_report(
        findings_path=empty, prepare_path=prepare_path, repo_path=repo
    )


def test_fast_tier_status_agrees_with_report() -> None:
    """S5 and S6: --tier fast exits as report would on the same prepare.json."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-agree-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        _commit_files(
            repo, {"src/a.py": "A = 1\n", "src/b.py": "B = 1\n", "src/c.py": "C = 1\n"}
        )
        cap_entry = {
            "kind": "file-cap",
            "reason": report.FILE_CAP_REASON,
            "omittedCount": 1,
        }
        with mock.patch.object(prepare, "MAX_SCOPED_FILES", 2):
            fast = prepare.prepare_review(
                repo=repo, deep=True, tier="fast", state_dir=state_dir, run_id="cap-f"
            )
            deep = prepare.prepare_review(
                repo=repo, deep=True, tier="deep", state_dir=state_dir, run_id="cap-d"
            )
            streams: dict[str, tuple[int, str, str]] = {}
            for tier in ("fast", "deep"):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = prepare.run_prepare(
                        repo=repo,
                        deep=True,
                        tier=tier,
                        state_dir=state_dir,
                        run_id=f"cap-cli-{tier}",
                    )
                streams[tier] = (rc, out.getvalue(), err.getvalue())
        cap_report = _report_on(fast.prepare_path, root, repo)
        cap_doc = json.loads(fast.prepare_path.read_text(encoding="utf-8"))
        assert deep.prompt_path is not None
        deep_prompt = deep.prompt_path.read_text(encoding="utf-8")
        check(
            "prepare.json and the prompt carry the decided sentence, the count apart",
            [e for e in cap_doc["unruled"] if e["kind"] == "file-cap"] == [cap_entry]
            and f"- {report.FILE_CAP_REASON}\n" in deep_prompt
            and "- 1 file(s) not assessed (file-cap)\n" in deep_prompt
            and "capped at" not in deep_prompt
            and "only LF ends a line, and a line's one trailing CR isn't part of it"
            in deep_prompt,
            json.dumps(cap_doc["unruled"]),
        )
        check(
            "past the file cap, --tier fast exits 2 as report does",
            fast.exit_code == 2
            and fast.summary["notAssessed"] == [cap_entry]
            and fast.summary["exitCode"] == 2
            and deep.exit_code == 0
            and cap_report["exitCode"] == 2
            and cap_report["verdictReason"] == report.FILE_CAP_REASON,
            json.dumps(fast.summary["notAssessed"]),
        )
        fast_rc, fast_out, fast_err = streams["fast"]
        deep_rc, _, deep_err = streams["deep"]
        check(
            "the CLI prints the reason, then the count, on stderr",
            fast_rc == 2
            and json.loads(fast_out)["notAssessed"] == [cap_entry]
            and fast_err.splitlines()
            == [
                f"INCOMPLETE: {report.FILE_CAP_REASON}",
                "INCOMPLETE: 1 file(s) not assessed (file-cap)",
            ]
            and deep_rc == 0
            and deep_err.splitlines()
            == [
                f"WARNING: {report.FILE_CAP_REASON}",
                "WARNING: 1 file(s) not assessed (file-cap)",
            ],
            fast_err + deep_err,
        )

        head_tree = _git(repo, "rev-parse", "HEAD^{tree}")

        def evidence(name: str, item: dict[str, Any]) -> Path:
            path = root / f"{name}.json"
            path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0",
                        "treeId": head_tree,
                        "tools": ["ruff"],
                        "findings": [item],
                    }
                ),
                encoding="utf-8",
            )
            return path

        no_basis = _make_finding(file="src/a.py", quote="A = 1")
        del no_basis["basis"]
        cases = {
            "no-basis": (no_basis, 1),
            "not-flagged": (
                _make_finding(file="src/a.py", quote="A = 1", blocking=False),
                1,
            ),
            "concern": (
                _make_finding(file="src/a.py", quote="A = 1", severity="CONCERN"),
                0,
            ),
        }
        outcomes: dict[str, tuple[int, int]] = {}
        for name, (item, _) in cases.items():
            res = prepare.prepare_review(
                repo=repo,
                deep=True,
                tier="fast",
                state_dir=state_dir,
                run_id=f"ev-{name}",
                evidence_paths=[evidence(name, item)],
            )
            outcomes[name] = (
                res.exit_code,
                _report_on(res.prepare_path, root, repo)["exitCode"],
            )
        check(
            "an evidence ISSUE blocks in both, with or without a basis or flag",
            outcomes == {name: (want, want) for name, (_, want) in cases.items()},
            json.dumps(outcomes),
        )
        with mock.patch.object(prepare, "MAX_SCOPED_FILES", 2):
            both = prepare.prepare_review(
                repo=repo,
                deep=True,
                tier="fast",
                state_dir=state_dir,
                run_id="cap-blocking",
                evidence_paths=[evidence("cap-blocking", cases["no-basis"][0])],
            )
        both_report = _report_on(both.prepare_path, root, repo)
        check(
            "a blocking finding past the file cap still exits 2 in both",
            both.exit_code == 2
            and both.summary["blockingFindings"] == 1
            and both_report["exitCode"] == 2
            and both_report["verdict"] == "REQUEST CHANGES"
            and both_report["verdictReason"] == report.FILE_CAP_REASON,
            json.dumps(both.summary),
        )

        base = _git(repo, "rev-parse", "HEAD")
        _commit_files(repo, {"tab\there.py": "t = 1\n"})
        unsafe = prepare.prepare_review(
            repo=repo,
            diff_range=f"{base}..HEAD",
            tier="fast",
            state_dir=state_dir,
            run_id="unsafe-f",
        )
        unsafe_report = _report_on(unsafe.prepare_path, root, repo)
        check(
            "with every changed name unsafe, --tier fast exits 2 as report does",
            unsafe.exit_code == 2
            and unsafe.summary["scopedFiles"] == 0
            and [e["kind"] for e in unsafe.summary["notAssessed"]] == ["unsafe-path"]
            and unsafe_report["exitCode"] == 2
            and unsafe_report["verdict"] == "INCOMPLETE",
            json.dumps(unsafe.summary),
        )


def test_tracked_listing_is_bounded() -> None:
    """S7a: --deep and --component read the listing as it comes, and cap it."""
    scope = prepare._TrackedScope([""], 3)
    over_long = b"d/" + b"n" * checks.MAX_NAME_BYTES
    names = [b"z.py", b"b.py", b"tab\there.py", over_long, b"vendor/v.py"]
    names += [b"a.py", b"a.py", b"node_modules/m.js", b"c.py", b"y.py"]
    stream = b"\x00".join(names) + b"\x00last.py"
    most = 0
    for at in range(len(stream)):
        scope.feed(stream[at : at + 1])
        most = max(most, len(scope.paths), len(scope._records._record))
    scope.finish()
    check(
        "names split across chunks are counted in full, and the first few kept",
        scope.paths == ["a.py", "b.py", "c.py"]
        and scope.total == 6
        and scope.unsafe == 2
        and scope.vendored == 2
        and most <= checks._MAX_RECORD_BYTES + 1,
        f"{scope.paths} {scope.total} {scope.unsafe} {scope.vendored} {most}",
    )

    with tempfile.TemporaryDirectory(prefix="vld8-prep-big-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        _commit_files(repo, {"src/a.py": "A = 1\n"})
        blob = _git(repo, "hash-object", "-w", "src/a.py")
        # More names than one command's output may hold, in one tree.
        count = 110_000
        stem = "d" * 90
        names_in = [f"{stem}{i:06d}.py" for i in range(count)]
        listing = sum(len(name) + 1 for name in names_in)
        big_tree = (
            subprocess.run(
                ["git", "mktree", "-z"],
                cwd=repo,
                env=trust._scrubbed_git_env(),
                input=b"".join(
                    f"100644 blob {blob}\t{name}".encode() + b"\x00"
                    for name in names_in
                ),
                check=True,
                capture_output=True,
            )
            .stdout.decode("ascii")
            .strip()
        )
        top = (
            subprocess.run(
                ["git", "mktree"],
                cwd=repo,
                env=trust._scrubbed_git_env(),
                input=(
                    f"040000 tree {big_tree}\tbig\n"
                    f"040000 tree {_git(repo, 'rev-parse', 'HEAD:src')}\tsrc\n"
                ).encode(),
                check=True,
                capture_output=True,
            )
            .stdout.decode("ascii")
            .strip()
        )
        commit = _git(repo, "commit-tree", top, "-p", "HEAD", "-m", "big")
        _git(repo, "update-ref", "refs/heads/main", commit)
        _git(repo, "read-tree", "HEAD")
        with mock.patch.object(prepare, "MAX_SCOPED_FILES", 3):
            res = prepare.prepare_review(
                repo=repo, deep=True, tier="fast", state_dir=state_dir, run_id="big"
            )
        sizing = res.prepare_doc["coverage"]["sizing"]
        check(
            "a listing past the output cap is read in full, and capped as a diff is",
            listing > checks.MAX_COMMAND_STDOUT_BYTES
            and sizing["filesTotal"] == count + 1
            and sizing["scopedFiles"] == 3
            and res.exit_code == 2
            and res.summary["notAssessed"]
            == [
                {
                    "kind": "file-cap",
                    "reason": report.FILE_CAP_REASON,
                    "omittedCount": count + 1 - 3,
                }
            ],
            json.dumps(sizing),
        )
        # The same files, as a change: its listings are read as they come too.
        prior = _git(repo, "rev-parse", "HEAD~1")
        with mock.patch.object(prepare, "MAX_SCOPED_FILES", 3):
            diff_res = prepare.prepare_review(
                repo=repo,
                diff_range=f"{prior}..HEAD",
                tier="fast",
                state_dir=state_dir,
                run_id="big-diff",
            )
        diff_sizing = diff_res.prepare_doc["coverage"]["sizing"]
        check(
            "a diff listing past the output cap is read in full, and capped",
            diff_sizing["filesTotal"] == count
            and diff_sizing["scopedFiles"] == 3
            and diff_sizing["listedFiles"] == count
            and diff_sizing["additions"] == count
            and diff_sizing["commits"] == 1
            and diff_res.exit_code == 2
            and diff_res.summary["notAssessed"]
            == [
                {
                    "kind": "file-cap",
                    "reason": report.FILE_CAP_REASON,
                    "omittedCount": count - 3,
                }
            ],
            json.dumps(diff_sizing),
        )
        try:
            checks.size_review(diff_range=f"{prior}..HEAD", repo=repo)
            size_err = ""
        except checks.ChecksError as exc:
            size_err = str(exc)
        check(
            "review size names the listing it can't read whole, and what to do",
            "git diff --numstat lists more changed files than vld8 reads" in size_err
            and "narrow the range" in size_err,
            size_err,
        )

    with tempfile.TemporaryDirectory(prefix="vld8-prep-spec-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        _commit_files(
            repo,
            {
                "app/a.py": "A = 1\n",
                "app/node_modules/m.js": "m\n",
                "apple/b.py": "B = 1\n",
                "docs/c.md": "c\n",
                paths.SERVICEMAP_FILE: json.dumps(
                    {"components": [{"name": "app", "path": "app"}]}
                ),
            },
        )
        listed: list[list[str]] = []
        orig_git_command = checks.git_command

        def spy(repo_arg: Path, *args: str, **kwargs: Any) -> Any:
            if "ls-tree" in args and "--name-only" in args:
                listed.append(list(args))
            return orig_git_command(repo_arg, *args, **kwargs)

        results = []
        for cap in (checks.MAX_PATHSPEC_CHARS, 1):
            with (
                mock.patch.object(checks, "git_command", side_effect=spy),
                mock.patch.object(checks, "MAX_PATHSPEC_CHARS", cap),
            ):
                results.append(
                    prepare.prepare_review(
                        repo=repo,
                        component="app",
                        state_dir=state_dir,
                        run_id=f"spec-{cap}",
                    )
                )
        check(
            "a component lists only its own paths, with or without pathspecs",
            [r.prepare_doc["coverage"]["scopedPaths"] for r in results]
            == [["app/a.py"], ["app/a.py"]]
            and [r.prepare_doc["coverage"]["skippedVendoredFiles"] for r in results]
            == [1, 1]
            and [argv[argv.index("--") + 1 :] for argv in listed]
            == [[":(literal)app"], []],
            json.dumps(listed),
        )
        _expect_error(
            "a listing git can't make is an error",
            prepare._list_tracked_scope,
            repo,
            "0" * 40,
            [""],
            env=trust._scrubbed_git_env(),
        )


def test_working_tree_scope_is_the_saved_tree() -> None:
    """S7b: a single-ref --diff takes its scope from the tree it saved."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-snap-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _init_git_repo(repo)
        base = _commit_files(
            repo,
            {"a.py": "A = 1\n", "b.py": "B = 1\n", "c.py": "C = 1\n", "d.py": "D\n"},
        )
        (repo / "a.py").write_text("A = 2\nA2 = 2\n", encoding="utf-8")
        (repo / "d.py").unlink()
        index = repo / ".git" / "index"
        before = (index.read_bytes(), index.stat().st_mtime_ns)
        orig_tree_id = prepare._working_tree_id
        saved: list[str] = []

        def save_then_edit(repo_root: Path, env: dict[str, str]) -> str:
            tree = orig_tree_id(repo_root, env)
            saved.append(tree)
            # Edits made while vld8 runs, after the tree is saved.
            (repo / "b.py").write_text("B = 2\n", encoding="utf-8")
            (repo / "c.py").unlink()
            return tree

        with mock.patch.object(prepare, "_working_tree_id", save_then_edit):
            res = prepare.prepare_review(
                repo=repo,
                diff_range=base,
                state_dir=root / "state",
                run_id="snap",
            )
        cov = res.prepare_doc["coverage"]
        check(
            "the scope, stats and deletions are those of the saved tree",
            saved == [res.tree_id]
            and cov["scopedPaths"] == ["a.py", "d.py"]
            and cov["deletedPaths"] == ["d.py"]
            and cov["sizing"]["additions"] == 2
            and cov["sizing"]["deletions"] == 2
            and cov["sizing"]["commits"] == 0,
            json.dumps(cov["sizing"]) + json.dumps(cov["scopedPaths"]),
        )
        check(
            "the snapshot's diffs leave the user's index as it was",
            (index.read_bytes(), index.stat().st_mtime_ns) == before,
        )


# Runs prepare_review --pr in a child process with gh faked, and sends it a
# SIGTERM at the step argv[4] names.
_SIGTERM_CHILD = r"""
import json, os, signal, sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, sys.argv[1])
from vld8 import checks, prepare, trust

repo, state, step, pr_oid, pid_file = (
    Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6]
)
# Stands in for a fetch that hangs: SIGTERM vld8, then wait for good.
HANG = (
    "import os, signal, sys\n"
    "open(sys.argv[1], 'w').write(str(os.getpid()))\n"
    "os.kill(os.getppid(), signal.SIGTERM)\n"
    "while True: signal.pause()\n"
)
orig_run = checks._run_command
orig_write = trust.atomic_write_text


def run(argv, **kwargs):
    if argv[:2] == ["gh", "pr"]:
        return json.dumps({
            "number": 7, "title": "t", "body": "", "author": {"login": "eve"},
            "url": "https://github.com/org/repo/pull/7",
            "headRefName": "feat", "headRefOid": pr_oid, "baseRefName": "main",
            "isCrossRepository": True,
        }).encode()
    if argv[:1] == ["gh"]:
        raise checks.ChecksError("no network in tests")
    spec = next((a for a in argv if ":refs/vld8/tmp/" in a), "")
    if step == "pr-fetch" and "refs/pull/" in spec:
        # The fetch has written its ref when it's killed.
        ref_argv, ref_env = checks.git_command(
            repo, "update-ref", spec.split(":", 1)[1], pr_oid
        )
        orig_run(ref_argv, cwd=repo, env=ref_env)
        return orig_run([sys.executable, "-c", HANG, pid_file], **kwargs)
    out = orig_run(argv, **kwargs)
    if (step == "after-pr-fetch" and "refs/pull/" in spec) or (
        step == "after-base-fetch" and "refs/heads/" in spec
    ):
        os.kill(os.getpid(), signal.SIGTERM)
    return out


def write(path, text):
    if step == "write" and Path(path).name == "prompt.md":
        os.kill(os.getpid(), signal.SIGTERM)
    return orig_write(path, text)


with (
    mock.patch.object(checks, "_run_command", side_effect=run),
    mock.patch.object(trust, "atomic_write_text", side_effect=write),
):
    prepare.prepare_review(repo=repo, pr_number=7, state_dir=state, run_id=step)
print("finished")
"""


def test_sigterm_cleans_up_pr_runs() -> None:
    """S7c: SIGTERM deletes temporary refs and run dirs, and ends fetches."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-term-") as tmp:
        root = Path(tmp)
        upstream = root / "upstream.git"
        work = root / "work"
        clone = root / "clone"
        state_dir = root / "state"
        _git(root, "init", "--bare", "-q", "-b", "main", str(upstream))
        _init_git_repo(work)
        _git(work, "remote", "add", "origin", str(upstream))
        _commit_files(work, {"api/app.py": "def ok():\n    return 1\n"})
        _git(work, "push", "-q", "origin", "main")
        _git(work, "checkout", "-qb", "feat")
        pr_oid = _commit_files(work, {"api/new.py": "NEW = 1\n"}, "pr")
        _git(work, "push", "-q", "origin", f"{pr_oid}:refs/pull/7/head")
        _git(root, "clone", "-q", str(upstream), str(clone))

        def tmp_refs() -> list[str]:
            out = _git(clone, "for-each-ref", "--format=%(refname)", "refs/vld8/")
            return out.split()

        def run(step: str) -> tuple[int, str, int | None]:
            pid_file = root / f"{step}.pid"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    _SIGTERM_CHILD,
                    str(ROOT),
                    str(clone),
                    str(state_dir),
                    step,
                    pr_oid,
                    str(pid_file),
                ],
                cwd=ROOT,
                env=trust._scrubbed_git_env(),
                capture_output=True,
                text=True,
                timeout=120,
            )
            pid = (
                int(pid_file.read_text(encoding="utf-8")) if pid_file.exists() else None
            )
            return proc.returncode, proc.stdout + proc.stderr, pid

        stamp = int(trust.time.time())
        old = f"{trust.TMP_REF_PREFIX}pr-7-{stamp - 7200}-{'a' * 16}"
        held = f"{trust.TMP_REF_PREFIX}pr-7-{stamp}-{'b' * 16}"
        _git(clone, "update-ref", old, pr_oid)
        _git(clone, "update-ref", held, pr_oid)
        rc, out, _ = run("none")
        check(
            "a --pr run sweeps refs a killed run left, not one a run still holds",
            rc == 0 and "finished" in out and tmp_refs() == [held],
            f"{rc} {out[-400:]} {tmp_refs()}",
        )
        _git(clone, "update-ref", "-d", held)

        def alive(pid: int | None) -> bool:
            if pid is None:
                return False
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return False
            os.kill(pid, signal.SIGKILL)
            return True

        outcomes = {}
        for step in ("pr-fetch", "after-pr-fetch", "after-base-fetch", "write"):
            rc, out, pid = run(step)
            outcomes[step] = (
                rc == -signal.SIGTERM,
                "finished" not in out and "Traceback" not in out,
                tmp_refs() == [],
                not (state_dir / "runs").exists()
                or not any((state_dir / "runs").glob(f"*/{step}")),
                (pid is not None) == (step == "pr-fetch") and not alive(pid),
            )
        check(
            "SIGTERM ends a --pr run by SIGTERM, its refs, run dir and fetch gone",
            all(all(flags) for flags in outcomes.values()),
            json.dumps(outcomes),
        )


def test_interrupted_or_oversized_output_leaves_no_run_dir() -> None:
    """S7d, S7e: an interrupted write is undone; a prepare.json too big is refused."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-int-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        _commit_files(repo, {"src/a.py": "A = 1\n"})
        orig_write = trust.atomic_write_text

        def interrupted(path: Path, text: str) -> None:
            if path.name == "prompt.md":
                raise KeyboardInterrupt
            orig_write(path, text)

        with mock.patch.object(trust, "atomic_write_text", interrupted):
            try:
                prepare.prepare_review(
                    repo=repo, deep=True, state_dir=state_dir, run_id="again"
                )
                raised = False
            except KeyboardInterrupt:
                raised = True
        runs = state_dir / "runs"
        left = list(runs.glob("*/again"))
        retry = prepare.prepare_review(
            repo=repo, deep=True, state_dir=state_dir, run_id="again"
        )
        check(
            "an interrupted write leaves no run dir, and the same --run-id works",
            raised
            and left == []
            and retry.prepare_path.is_file()
            and retry.prompt_path is not None
            and retry.prompt_path.is_file(),
        )

        # Ctrl-C while the run dir is made waits until it's named, and then
        # removes it.
        orig_make = trust.prepare_run_dir

        def make_then_interrupt(*args: Any, **kwargs: Any) -> Path:
            made = orig_make(*args, **kwargs)
            os.kill(os.getpid(), signal.SIGINT)
            sum(range(1000))
            return made

        # Python ignores Ctrl-C in a job started in the background.
        prior_int = signal.signal(signal.SIGINT, signal.default_int_handler)
        with mock.patch.object(trust, "prepare_run_dir", make_then_interrupt):
            try:
                prepare.prepare_review(
                    repo=repo, deep=True, state_dir=state_dir, run_id="mkdir-int"
                )
                raised = False
            except KeyboardInterrupt:
                raised = True
        restored = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, prior_int)
        check(
            "a Ctrl-C as the run dir is made leaves none",
            raised
            and list(runs.glob("*/mkdir-int")) == []
            and restored is signal.default_int_handler,
        )

        # A second Ctrl-C, taken as the removal begins, before its hold.
        def taken_at_start(run_dir: Path) -> None:
            raise KeyboardInterrupt

        with (
            mock.patch.object(trust, "atomic_write_text", interrupted),
            mock.patch.object(prepare, "_remove_run_dir", taken_at_start),
        ):
            try:
                prepare.prepare_review(
                    repo=repo, deep=True, state_dir=state_dir, run_id="rm-int"
                )
                raised = False
            except KeyboardInterrupt:
                raised = True
        check(
            "a Ctrl-C as the run dir's removal begins leaves none",
            raised and list(runs.glob("*/rm-int")) == [],
        )

        # Files past the content-read cap are still reviewed; the guidance
        # they'd select may be missing, which prepare says.
        with mock.patch.object(checks, "MAX_CONTENT_READ_FILES", 0):
            capped = prepare.prepare_review(
                repo=repo, deep=True, state_dir=state_dir, run_id="cap", lens="security"
            )
        uncapped = prepare.prepare_review(
            repo=repo, deep=True, state_dir=state_dir, run_id="no-cap", lens="security"
        )
        # Reported as files over 1 MiB are, beside them: the reason and the
        # count, in the warnings, the summary and coverage.checks, and as an
        # unruled entry.
        cap_lines = [
            prepare.CONTENT_CAP_REASON,
            "1 file(s) not scanned for content (content-cap)",
        ]
        cap_checks = capped.prepare_doc["coverage"]["checks"]
        check(
            "prepare reports files past the content-read cap as it reports files "
            "too large to scan",
            all(w in capped.prepare_doc["coverage"]["warnings"] for w in cap_lines)
            and capped.summary["warnings"] == cap_lines
            and f"- {prepare.CONTENT_CAP_REASON}\n" in (capped.prompt_markdown or "")
            and cap_checks["contentCapPathsCount"] == 1
            and len(cap_checks["contentCapPathsSample"]) == 1
            and cap_checks["contentCapPathsTruncated"] is False
            and cap_checks["oversizedPathsCount"] == 0
            and {
                "kind": "content-cap",
                "reason": prepare.CONTENT_CAP_REASON,
                "omittedCount": 1,
            }
            in capped.prepare_doc["unruled"]
            and capped.prepare_doc["partial"] is False
            and capped.summary["notAssessed"] == []
            and "10,000 files read in a run" in prepare.CONTENT_CAP_REASON
            and not any(
                "content-cap" in json.dumps(item)
                for item in uncapped.prepare_doc["unruled"]
            )
            and uncapped.summary["warnings"] == []
            and uncapped.prepare_doc["coverage"]["checks"]["contentCapPathsCount"] == 0,
            json.dumps(capped.summary["warnings"]),
        )

        check(
            "report reads every prepare.json prepare may write",
            inspect.signature(report.load_prepare_file).parameters["max_bytes"].default
            == report.MAX_PREPARE_BYTES,
        )
        with mock.patch.object(report, "MAX_PREPARE_BYTES", 1000):
            _expect_error(
                "a prepare.json report couldn't read is refused, saying what to do",
                prepare.prepare_review,
                repo=repo,
                deep=True,
                state_dir=state_dir,
                run_id="too-big",
                needle="more than the 1000 that vld8 review report reads; review a",
            )
            _expect_error(
                "fewer --evidence files are suggested when they gave findings",
                prepare._render_prepare_json,
                {"codeFindings": [{"file": "a.py"}], "pad": "x" * 1000},
                needle="it holds 1 code finding(s) from --evidence: give fewer",
            )
            err = io.StringIO()
            with (
                contextlib.redirect_stderr(err),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = prepare.run_prepare(
                    repo=repo, deep=True, state_dir=state_dir, run_id="too-big-cli"
                )
        check(
            "a refused prepare.json writes no run dir, and the CLI exits 2",
            rc == 2
            and "review a smaller part of the change" in err.getvalue()
            and "--evidence" not in err.getvalue()
            and list(runs.glob("*/too-big*")) == [],
            err.getvalue(),
        )
        _expect_error(
            "a document JSON can't hold is refused",
            prepare._render_prepare_json,
            {"codeFindings": [], "x": float("nan")},
            needle="cannot serialize",
        )


def test_unsafe_evidence_names_are_left_out() -> None:
    """S7f: a refused name leaves one finding out, and its file not assessed."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-evname-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        state_dir = root / "state"
        _init_git_repo(repo)
        _commit_files(repo, {"src/app.py": "x = 1\n"})
        tree = _git(repo, "rev-parse", "HEAD^{tree}")
        ev = root / "ev.json"
        ev.write_text(
            json.dumps(
                {
                    "schemaVersion": "1.0",
                    "treeId": tree,
                    "findings": [
                        _make_finding(blocking=False, severity="CONCERN"),
                        _make_finding(file="/abs/app.py", seed="2"),
                        _make_finding(file="src\\app.py", seed="3"),
                        _make_finding(
                            file="a\u202eb.py",
                            lens="security",
                            severity="HIGH",
                            seed="4",
                        ),
                    ],
                }
            ),
            encoding="utf-8",
        )
        res = {
            lens: prepare.prepare_review(
                repo=repo,
                deep=True,
                lens=lens,
                tier="fast",
                state_dir=state_dir,
                run_id=f"ev-{lens}",
                evidence_paths=[ev],
            )
            for lens in ("code", "security")
        }
        code = res["code"]
        doc = code.prepare_doc
        entry = {
            "kind": "evidence-unsafe-path",
            "reason": report.EVIDENCE_UNSAFE_PATH_REASON,
            "omittedCount": 2,
        }
        warnings = doc["coverage"]["warnings"]
        code_report = _report_on(code.prepare_path, root, repo)
        check(
            "the rest of the evidence is kept, and the left-out files not assessed",
            [f["file"] for f in doc["codeFindings"]] == ["src/app.py"]
            and entry in doc["unruled"]
            and doc["partial"] is True
            and code.summary["notAssessed"] == [entry]
            and code.summary["evidenceAccepted"] == 1
            and code.exit_code == 2
            and report.EVIDENCE_UNSAFE_PATH_REASON in warnings
            and "2 file(s) not assessed (evidence-unsafe-path)" in warnings
            and any("left out 2 code finding(s)" in w for w in warnings)
            and any("left out 1 security finding(s)" in w for w in warnings)
            and not any("/abs/" in w or "\u202e" in w for w in warnings)
            and code_report["exitCode"] == 2
            and code_report["verdict"] == "INCOMPLETE"
            and code_report["verdictReason"] == report.EVIDENCE_UNSAFE_PATH_REASON,
            json.dumps([doc["unruled"], warnings, code_report["verdict"]]),
        )
        check(
            "each lens counts only its own left-out findings",
            [e["omittedCount"] for e in res["security"].summary["notAssessed"]] == [1],
            json.dumps(res["security"].summary["notAssessed"]),
        )


def test_prepare_output_failures_exit_2() -> None:
    """S6: the summary goes out as UTF-8; output that can't be written exits 2."""
    with tempfile.TemporaryDirectory(prefix="vld8-prep-out-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"app.py": "x = 1\n"})
        state_dir = root / ("st" + chr(0xE4) + "te")
        env = trust._scrubbed_git_env()
        env["PYTHONIOENCODING"] = "ascii"
        argv = [
            sys.executable,
            "-m",
            "vld8",
            "review",
            "prepare",
            "--deep",
            "--tier",
            "fast",
            "--repo",
            str(repo),
            "--state-dir",
            str(state_dir),
        ]
        proc = subprocess.run(
            [*argv, "--run-id", "ascii"], cwd=ROOT, env=env, capture_output=True
        )
        summary = (
            json.loads(proc.stdout.decode("utf-8")) if proc.returncode == 0 else {}
        )
        check(
            "an ascii stdout still gets the whole summary, as UTF-8",
            proc.returncode == 0
            and chr(0xE4) in summary.get("preparePath", "")
            and b"Traceback" not in proc.stderr,
            proc.stderr.decode("utf-8", "replace"),
        )
        piped = subprocess.Popen(
            [*argv, "--run-id", "closed"],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert piped.stdout is not None and piped.stderr is not None
        piped.stdout.close()
        piped_err = piped.stderr.read()
        piped.stderr.close()
        rc = piped.wait()
        check(
            "a closed stdout exits 2 with no traceback",
            rc == 2 and b"Traceback" not in piped_err,
            f"{rc} {piped_err!r}",
        )
        base = _git(repo, "rev-parse", "HEAD")
        _commit_files(repo, {"t\tab.py": "t = 1\n", "b.py": "b = 1\n"})

        def diff_run(
            run_id: str, tier: str, close: str = "", redirect: str = ""
        ) -> tuple[int, bytes, bytes]:
            argv = [
                sys.executable,
                "-m",
                "vld8",
                "review",
                "prepare",
                "--tier",
                tier,
                "--repo",
                str(repo),
                "--diff",
                f"{base}..HEAD",
                "--state-dir",
                str(state_dir),
                "--run-id",
                run_id,
            ]
            if redirect:
                argv = ["sh", "-c", f'exec "$@" {redirect}', "sh", *argv]
            proc = subprocess.Popen(
                argv, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            assert proc.stdout is not None and proc.stderr is not None
            if close:
                proc.stderr.close()
            out = proc.stdout.read()
            err = b"" if close else proc.stderr.read()
            proc.stdout.close()
            if not close:
                proc.stderr.close()
            return proc.wait(), out, err

        # The deep tier exits 0 here, with WARNING lines on stderr, so only the
        # closed stderr can make it exit 2.
        deep_ok = diff_run("deep-ok", "deep")
        deep_closed = diff_run("deep-closed", "deep", close="stderr")
        fast_closed = diff_run("fast-closed", "fast", close="stderr")
        no_err = diff_run("no-err", "deep", redirect="2>&-")
        no_out = diff_run("no-out", "deep", redirect="1>&-")
        check(
            "a closed stderr exits 2, the summary still written",
            deep_ok[0] == 0
            and deep_ok[2].startswith(b"WARNING: ")
            and deep_closed[0] == 2
            and fast_closed[0] == 2
            and json.loads(deep_closed[1].decode("utf-8"))["notAssessed"][0]["kind"]
            == "unsafe-path",
            repr([deep_ok[0], deep_closed, fast_closed[0]]),
        )
        check(
            "with no stderr, stdout holds the summary alone; with no stdout, exit 2",
            no_err[0] == 0
            and json.loads(no_err[1].decode("utf-8"))["exitCode"] == 0
            and no_out[0] == 2
            and no_out[2] == b"ERROR: cannot write the summary: stdout is closed\n",
            repr([no_err[0], no_err[1][-200:], no_out]),
        )

        class ClosedPipe(io.StringIO):
            def write(self, text: str) -> int:
                raise BrokenPipeError(32, "Broken pipe")

        class Failing(io.StringIO):
            def write(self, text: str) -> int:
                raise OSError(5, "Input/output error")

        results: dict[str, tuple[int, str]] = {}
        for name, out, err in (
            ("pipe", ClosedPipe(), io.StringIO()),
            ("eio", Failing(), io.StringIO()),
            ("both", Failing(), Failing()),
        ):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = prepare.run_prepare(
                    repo=repo, deep=True, state_dir=state_dir, run_id=f"in-{name}"
                )
            results[name] = (rc, "" if name == "both" else err.getvalue())
        not_repo = root / "not-a-repo"
        not_repo.mkdir()
        for name, err in (("refused", io.StringIO()), ("refused-closed", Failing())):
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(err),
            ):
                rc = prepare.run_prepare(repo=not_repo, state_dir=state_dir)
            results[name] = (
                rc,
                "ERROR" if err.getvalue().startswith("ERROR: ") else "",
            )
        check(
            "a summary that can't be written exits 2, saying why when it can",
            results
            == {
                "pipe": (2, ""),
                "eio": (2, "ERROR: cannot write the summary: Input/output error\n"),
                "both": (2, ""),
                "refused": (2, "ERROR"),
                "refused-closed": (2, ""),
            },
            json.dumps(results),
        )


def main() -> int:
    os.environ.pop("GIT_DIR", None)
    test_diff_mode_prompt_determinism_and_report_integration()
    test_pr_mode_trust_and_evidence()
    test_component_deep_fast_tier_and_security_lens()
    test_cli_exit_codes_and_error_validation()
    test_single_ref_diff_names_the_working_tree()
    test_moved_worktree_is_refused()
    test_working_tree_review_reads_the_saved_tree()
    test_risk_list_matches_scoped_paths()
    test_change_type_scrutiny_matches_generator()
    test_scope_section_partitions_and_output_contract()
    test_skipped_context_marks_partial()
    test_run_dir_reuse_and_internal_errors()
    test_config_service_map_and_component_branches()
    test_service_map_policy_in_prepare()
    test_unsafe_paths_are_counted_not_fatal()
    test_format_characters_in_tracked_paths()
    test_pr_mode_reads_objects_and_fetches_base()
    test_report_verifies_quotes_at_the_reviewed_tree()
    test_working_tree_id_branches_and_contract_constants()
    test_rendered_commands_use_commit_ids_only()
    test_prompt_quotes_file_names_in_commands()
    test_prompt_reads_names_as_given()
    test_git_takes_names_as_given()
    test_ambiguous_base_ref_is_refused()
    test_subdirectory_repo_and_run_dir_cleanup()
    test_shallow_clone_without_merge_base_fails()
    test_symlinked_repo_prefix_keeps_external_checks()
    test_state_dir_in_a_worktree_nested_in_a_bare_repo()
    test_git_ignores_the_repos_own_config()
    test_partial_clone_fetches_missing_objects_safely()
    test_git_lfs_runs_nothing_the_repos_config_names()
    test_rendered_commands_run_nothing_the_repos_config_names()
    test_working_tree_id_matches_add_update()
    test_user_filters_still_apply()
    test_fast_tier_status_agrees_with_report()
    test_prepare_output_failures_exit_2()
    test_tracked_listing_is_bounded()
    test_working_tree_scope_is_the_saved_tree()
    test_sigterm_cleans_up_pr_runs()
    test_interrupted_or_oversized_output_leaves_no_run_dir()
    test_unsafe_evidence_names_are_left_out()

    passed = sum(1 for _, ok in _results if ok)
    total = len(_results)
    for name, ok in _results:
        print(("PASS " if ok else "FAIL ") + name)
    print(f"\ntest_review_prepare: {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
