#!/usr/bin/env python3
"""Tests for trust boundaries, external state, PR fetches, and evidence (#128).

Dependency-free (no pytest): run from the repo root with

    python tests/test_prepare_trust.py
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vld8 import checks, findings, trust  # noqa: E402

_results: list[tuple[str, bool]] = []


def check(name: str, cond: object) -> None:
    _results.append((name, bool(cond)))


def _expect_error(
    name: str, fn: Any, *args: Any, needle: str = "", **kwargs: Any
) -> None:
    try:
        fn(*args, **kwargs)
        check(name, False)
    except trust.TrustError as exc:
        msg = str(exc)
        check(name, not needle or needle in msg)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo: Path, branch: str = "main") -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q", "-b", branch)
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")


def _commit_files(repo: Path, files: dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", msg)
    return _git(repo, "rev-parse", "HEAD")


def _make_code_finding(
    file: str = "app.py",
    line_start: int = 1,
    line_end: int = 1,
    quote: str = "x = 1",
    check_id: str = "ruff-s101",
    source: str = "code",
) -> dict[str, Any]:
    return {
        "file": file,
        "lineStart": line_start,
        "lineEnd": line_end,
        "quote": quote,
        "lens": "code",
        "checkId": check_id,
        "claim": "Deterministic check matched.",
        "evidence": "Rule matched.",
        "severity": "ISSUE",
        "basis": "written rule",
        "blocking": True,
        "source": source,
        "fingerprint": findings.compute_fingerprint(check_id, quote),
    }


def test_state_dir_run_dir_and_atomic_writes() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-trust-state-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _init_git_repo(repo)
        head_oid = _commit_files(repo, {"a.py": "x = 1\n"}, "init")
        tree_id = trust.compute_tree_id(repo, head_oid)
        check(
            "compute_tree_id returns 40/64 hex tree OID",
            len(tree_id) in (40, 64)
            and findings._TREE_ID_RE.match(tree_id) is not None,
        )
        _expect_error(
            "compute_tree_id rejects git range '..'",
            trust.compute_tree_id,
            repo,
            "HEAD~1..HEAD",
        )
        _expect_error(
            "compute_tree_id rejects leading-dash ref",
            trust.compute_tree_id,
            repo,
            "--all",
        )

        # Default state_dir uses <git-common-dir>/vld8, shared across linked worktrees.
        default_state = trust.resolve_state_dir(repo)
        wt_path = root / "linked-wt"
        _git(repo, "worktree", "add", "--detach", str(wt_path), "HEAD")
        try:
            wt_state = trust.resolve_state_dir(wt_path)
            check(
                "linked worktree shares <git-common-dir>/vld8 state dir",
                default_state == wt_state and default_state.name == "vld8",
            )
        finally:
            _git(repo, "worktree", "remove", "--force", str(wt_path))

        # Explicit --state-dir outside repo works; inside repo or symlink rejected.
        ext_state = root / "ext-state"
        resolved_ext = trust.resolve_state_dir(repo, ext_state)
        check(
            "explicit external state-dir resolves cleanly",
            resolved_ext == ext_state.resolve(),
        )

        _expect_error(
            "--state-dir inside reviewed worktree rejected",
            trust.resolve_state_dir,
            repo,
            repo / ".vld8-inside",
            needle="outside",
        )
        link_inside = root / "state-link"
        link_inside.symlink_to(repo / "sub")
        _expect_error(
            "symlinked --state-dir rejected",
            trust.resolve_state_dir,
            repo,
            link_inside,
            needle="symlink",
        )
        _expect_error(
            "control chars in --state-dir rejected",
            trust.resolve_state_dir,
            repo,
            "bad\x1bdir",
        )

        # prepare_run_dir creates <state>/runs/<treeId>/<runId>/ safely.
        run_dir = trust.prepare_run_dir(resolved_ext, tree_id, run_id="run-01")
        check(
            "prepare_run_dir creates runs/<treeId>/<runId> outside worktree",
            run_dir.is_dir()
            and run_dir.parent.name == tree_id
            and run_dir.name == "run-01"
            and not run_dir.is_relative_to(repo.resolve()),
        )
        rand_dir = trust.prepare_run_dir(resolved_ext, tree_id)
        check("prepare_run_dir generates safe default runId", rand_dir.is_dir())

        _expect_error(
            "prepare_run_dir rejects traversal runId",
            trust.prepare_run_dir,
            resolved_ext,
            tree_id,
            run_id="../escape",
        )
        _expect_error(
            "prepare_run_dir rejects traversal treeId",
            trust.prepare_run_dir,
            resolved_ext,
            "../bad",
            run_id="ok",
        )

        # Symlink component inside runs dir is rejected.
        sym_run = resolved_ext / "runs" / tree_id / "sym-run"
        sym_run.symlink_to(root)
        _expect_error(
            "prepare_run_dir rejects symlinked run directory",
            trust.prepare_run_dir,
            resolved_ext,
            tree_id,
            run_id="sym-run",
            needle="symlink",
        )

        # Atomic JSON/text writes leave no temp files on success or failure.
        out_json = run_dir / "prepare.json"
        trust.atomic_write_json(out_json, {"b": 2, "a": 1})
        written = json.loads(out_json.read_text(encoding="utf-8"))
        leftover_tmps = list(run_dir.glob(".vld8-tmp-*"))
        check(
            "atomic_write_json writes sorted UTF-8 JSON with no leftover tempfiles",
            written == {"a": 1, "b": 2} and not leftover_tmps,
        )
        _expect_error(
            "atomic_write_text rejects surrogates cleanly",
            trust.atomic_write_text,
            run_dir / "bad.txt",
            "bad\ud800text",
        )
        check(
            "failed atomic write leaves no leftover tempfiles",
            not list(run_dir.glob(".vld8-tmp-*")),
        )


def test_pr_metadata_fork_bot_and_fetch() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-trust-pr-") as tmp:
        root = Path(tmp)
        upstream_bare = root / "upstream.git"
        origin_bare = root / "origin.git"
        work_repo = root / "dev"
        clone_repo = root / "clone"

        _git(root, "init", "-q", "--bare", str(upstream_bare))
        _git(root, "init", "-q", "--bare", str(origin_bare))
        _init_git_repo(work_repo)
        base_oid = _commit_files(
            work_repo,
            {"app.py": "x = 1\n", ".vld8.toml": "[review]\nmax = 10\n"},
            "base",
        )
        _git(work_repo, "branch", "-M", "main")
        _git(work_repo, "remote", "add", "origin", str(origin_bare))
        _git(work_repo, "remote", "add", "upstream", str(upstream_bare))
        _git(work_repo, "push", "-q", "upstream", "main")

        # Create PR commit on feat and expose as refs/pull/7/head on upstream ONLY
        # (so origin fetch fails and fallback to upstream remote succeeds).
        _git(work_repo, "checkout", "-qb", "feat")
        pr_oid = _commit_files(
            work_repo,
            {"app.py": "x = 2\n", ".vld8.toml": "[review]\nmax = 999\n"},
            "pr change",
        )
        _git(work_repo, "push", "-q", "upstream", f"{pr_oid}:refs/pull/7/head")

        # Push different commit to origin pull/7/head to verify OID mismatch falls back.
        _git(work_repo, "checkout", "-q", "main")
        wrong_oid = _commit_files(work_repo, {"evil.py": "bad\n"}, "wrong")
        _git(work_repo, "push", "-q", "origin", f"{wrong_oid}:refs/pull/7/head")
        _git(work_repo, "push", "-q", "origin", "main")

        _git(root, "clone", "-q", str(origin_bare), str(clone_repo))
        _git(clone_repo, "remote", "add", "upstream", str(upstream_bare))

        def _fake_gh_same(argv: list[str], **_kwargs: Any) -> bytes:
            return json.dumps(
                {
                    "number": 7,
                    "title": "Trusted same-repo PR",
                    "body": "Fix something",
                    "url": "https://github.com/org/repo/pull/7",
                    "author": {"login": "alice", "is_bot": False},
                    "headRefName": "feat",
                    "headRefOid": pr_oid,
                    "baseRefName": "main",
                    "isCrossRepository": False,
                }
            ).encode("utf-8")

        with mock.patch("vld8.checks._run_command", side_effect=_fake_gh_same):
            meta_same = trust.fetch_pr_metadata(clone_repo, 7)
        check(
            "trusted same-repo PR marked trusted=True",
            meta_same.trusted is True
            and meta_same.untrusted_reasons == ()
            and meta_same.head_ref_oid == pr_oid,
        )

        # Fork, bot variants, and force_untrusted all produce trusted=False.
        for label, author_obj, cross, forced, expected_reasons in [
            ("fork", {"login": "bob", "is_bot": False}, True, False, ("fork",)),
            ("is_bot", {"login": "dep", "is_bot": True}, False, False, ("bot",)),
            ("type Bot", {"login": "dep", "type": "Bot"}, False, False, ("bot",)),
            ("suffix [bot]", {"login": "dependabot[bot]"}, False, False, ("bot",)),
            ("prefix app/", {"login": "app/renovate"}, False, False, ("bot",)),
            (
                "fork+bot+forced",
                {"login": "app/bot", "is_bot": True},
                True,
                True,
                ("fork", "bot", "forced-untrusted"),
            ),
        ]:
            payload = {
                "number": 8,
                "title": "PR",
                "body": "",
                "url": "https://github.com/org/repo/pull/8",
                "author": author_obj,
                "headRefName": "feat",
                "headRefOid": pr_oid,
                "baseRefName": "main",
                "isCrossRepository": cross,
            }
            with mock.patch(
                "vld8.checks._run_command",
                return_value=json.dumps(payload).encode("utf-8"),
            ):
                m = trust.fetch_pr_metadata(clone_repo, 8, force_untrusted=forced)
                check(
                    f"untrusted PR detection ({label})",
                    m.trusted is False and m.untrusted_reasons == expected_reasons,
                )

        # Reject invalid metadata fields safely.
        bad_payloads: list[tuple[str, dict[str, Any]]] = [
            ("http url rejected", {"url": "http://github.com/org/repo/pull/8"}),
            ("bad oid rejected", {"headRefOid": "not-hex"}),
            ("dash ref rejected", {"baseRefName": "-bad"}),
            ("non-bool cross", {"isCrossRepository": "false"}),
            ("mismatched num", {"number": 99}),
        ]
        for label, overrides in bad_payloads:
            bad = {
                "number": 8,
                "title": "T",
                "body": "",
                "url": "https://github.com/org/repo/pull/8",
                "author": {"login": "alice", "is_bot": False},
                "headRefName": "feat",
                "headRefOid": pr_oid,
                "baseRefName": "main",
                "isCrossRepository": False,
            }
            bad.update(overrides)
            with mock.patch(
                "vld8.checks._run_command",
                return_value=json.dumps(bad).encode("utf-8"),
            ):
                _expect_error(
                    f"fetch_pr_metadata rejects {label}",
                    trust.fetch_pr_metadata,
                    clone_repo,
                    8,
                )

        # origin's pull/7/head is another commit, so the head fetch falls back to
        # upstream. Each fetch goes to a private ref, deleted afterwards: never
        # FETCH_HEAD, which a concurrent run can overwrite, and never a
        # remote-tracking ref, even with a refs/pull/* refspec configured.
        _git(
            clone_repo,
            "config",
            "--add",
            "remote.origin.fetch",
            "+refs/pull/*/head:refs/remotes/origin/pr/*",
        )
        fetch_head = clone_repo / ".git" / "FETCH_HEAD"
        fetch_head.write_text(f"{base_oid}\t\tsentinel\n", encoding="utf-8")
        mismatch = trust._try_fetch_pr_ref(clone_repo, "origin", 7, pr_oid)
        check(
            "a fetched PR head that isn't headRefOid is refused",
            mismatch[0] is False
            and f"the fetched PR head ({wrong_oid})" in (mismatch[1] or ""),
        )
        fetched = trust._fetch_pr_head(clone_repo, 7, pr_oid)
        check(
            "the PR head fetch checks headRefOid and falls back to upstream",
            fetched == (True, "upstream", None)
            and _git(clone_repo, "cat-file", "-t", pr_oid) == "commit",
        )
        check(
            "the PR head fetch leaves FETCH_HEAD, remote-tracking refs and no temp ref",
            fetch_head.read_text(encoding="utf-8") == f"{base_oid}\t\tsentinel\n"
            and _git(clone_repo, "for-each-ref", "refs/remotes/origin/pr") == ""
            and _git(clone_repo, "for-each-ref", "refs/vld8") == "",
        )

        # An unfetchable headRefOid fails with a reason; nothing falls back.
        with mock.patch(
            "vld8.trust._resolve_gh_repo_url",
            return_value=None,
        ):
            missing = trust._fetch_pr_head(clone_repo, 999, "deadbeef" * 5)
        check(
            "an unfetchable PR head fails with a reason for each remote tried",
            missing[:2] == (False, None)
            and "origin: " in (missing[2] or "")
            and "upstream: " in (missing[2] or "")
            and _git(clone_repo, "for-each-ref", "refs/vld8") == "",
        )

        # Trusted base-ref config ignores PR branch's modified .vld8.toml (`max = 999`).
        _git(work_repo, "push", "-q", "upstream", "main")
        _git(clone_repo, "fetch", "-q", "origin", "main")
        cfg, prov = trust.load_trusted_config(
            work_repo, base_ref=base_oid, config_rel_path=".vld8.toml"
        )
        check(
            "load_trusted_config reads TOML from base_ref, ignoring PR working tree",
            cfg == {"review": {"max": 10}}
            and prov["source"] == "base-ref"
            and prov["ref"] == base_oid,
        )

        # Missing config on ref returns default empty dict cleanly.
        empty_cfg, empty_prov = trust.load_trusted_config(
            work_repo, base_ref=base_oid, config_rel_path="no_such.toml"
        )
        check(
            "missing base-ref config falls back to empty defaults",
            empty_cfg == {} and empty_prov["source"] == "default",
        )


def test_config_evidence_and_trusted_execution() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-trust-ev-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _init_git_repo(repo)
        base_oid = _commit_files(
            repo,
            {"pyproject.toml": "[tool.ruff]\nline-length = 88\n"},
            "base config",
        )
        # Symlinked config in git tree must be ignored by extract_base_tool_config.
        (repo / "link.toml").symlink_to("pyproject.toml")
        _git(repo, "add", "link.toml")
        _git(repo, "commit", "-qm", "add symlink config")
        _git(repo, "checkout", "-qb", "pr-branch")
        _commit_files(
            repo,
            {"pyproject.toml": "[tool.ruff]\nline-length = 999\n"},
            "pr alters config",
        )

        # External TOML config outside repo works; inside repo or symlink rejected.
        ext_cfg_path = root / "external.toml"
        ext_cfg_path.write_text("[rules]\nenabled = true\n", encoding="utf-8")
        ext_cfg, ext_prov = trust.load_trusted_config(
            repo, external_config=ext_cfg_path
        )
        check(
            "load_trusted_config loads external TOML outside repo",
            ext_cfg == {"rules": {"enabled": True}}
            and ext_prov["source"] == "external",
        )
        _expect_error(
            "load_trusted_config rejects external config inside repo",
            trust.load_trusted_config,
            repo,
            external_config=repo / "pyproject.toml",
            needle="outside",
        )
        sym_ext = root / "sym_ext.toml"
        sym_ext.symlink_to(ext_cfg_path)
        _expect_error(
            "load_trusted_config rejects symlinked external config",
            trust.load_trusted_config,
            repo,
            external_config=sym_ext,
        )

        # extract_base_tool_config extracts base_ref config into external dest only.
        out_cfg_dir = root / "extracted"
        extracted = trust.extract_base_tool_config(
            repo, base_oid, "pyproject.toml", out_cfg_dir
        )
        check(
            "extract_base_tool_config extracts base-ref file without PR changes",
            extracted is not None
            and extracted.read_text(encoding="utf-8")
            == "[tool.ruff]\nline-length = 88\n"
            and not extracted.is_relative_to(repo.resolve()),
        )
        check(
            "extract_base_tool_config ignores symlinked config in git tree",
            trust.extract_base_tool_config(repo, "HEAD", "link.toml", out_cfg_dir)
            is None,
        )
        _expect_error(
            "extract_base_tool_config rejects dest inside repo",
            trust.extract_base_tool_config,
            repo,
            base_oid,
            "pyproject.toml",
            repo / "out",
        )

        # --evidence validation (vld8 format + SARIF 2.1.0 + treeId matching).
        tree_id = trust.compute_tree_id(repo, "HEAD")
        other_tree_id = trust.compute_tree_id(repo, base_oid)

        ev_ok_path = root / "ev_ok.json"
        ev_ok_path.write_text(
            json.dumps(
                {
                    "schemaVersion": "1.0",
                    "treeId": tree_id,
                    "tools": ["ruff"],
                    "exclusions": ["ruff:E501"],
                    "findings": [_make_code_finding()],
                }
            ),
            encoding="utf-8",
        )
        ev_ok = trust.load_evidence(ev_ok_path, expected_tree_id=tree_id)
        check(
            "load_evidence accepts matching treeId with exclusions and findings",
            ev_ok["accepted"] is True
            and ev_ok["format"] == "vld8"
            and ev_ok["exclusions"] == ["ruff:E501"]
            and len(ev_ok["findings"]) == 1,
        )

        # Mismatched treeId NEVER grants exclusions or findings.
        ev_stale = trust.load_evidence(ev_ok_path, expected_tree_id=other_tree_id)
        check(
            "load_evidence refuses exclusions when treeId mismatches",
            ev_stale["accepted"] is False
            and ev_stale["exclusions"] == []
            and ev_stale["findings"] == []
            and "does not match" in (ev_stale["reason"] or ""),
        )

        # SARIF 2.1.0 evidence (matching + mismatching + conflicting multi-run).
        sarif_path = root / "ev_sarif.sarif"
        sarif_path.write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "properties": {"treeId": tree_id},
                            "tool": {"driver": {"name": "ruff"}},
                            "results": [
                                {
                                    "ruleId": "S602",
                                    "level": "error",
                                    "message": {"text": "Bad \x1b[31mmsg\x1b[0m"},
                                }
                            ],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        ev_sarif = trust.load_evidence(sarif_path, expected_tree_id=tree_id)
        check(
            "load_evidence accepts matching SARIF 2.1.0 and sanitizes text",
            ev_sarif["accepted"] is True
            and ev_sarif["format"] == "sarif"
            and ev_sarif["tools"] == ["ruff"]
            and "\x1b" not in (ev_sarif["sarifResults"][0]["message"] or ""),
        )
        ev_sarif_bad = trust.load_evidence(sarif_path, expected_tree_id=other_tree_id)
        check(
            "load_evidence rejects mismatched SARIF treeId",
            ev_sarif_bad["accepted"] is False and ev_sarif_bad["sarifResults"] == [],
        )

        # Conflicting treeIds across SARIF runs, duplicates, bad source, symlinks.
        sarif_conflict = root / "sarif_conflict.sarif"
        sarif_conflict.write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {"properties": {"treeId": tree_id}, "results": []},
                        {"properties": {"treeId": other_tree_id}, "results": []},
                    ],
                }
            ),
            encoding="utf-8",
        )
        _expect_error(
            "SARIF with conflicting run treeIds raises TrustError",
            trust.load_evidence,
            sarif_conflict,
            expected_tree_id=tree_id,
            needle="conflicting treeId",
        )

        dup_ev = root / "dup_ev.json"
        dup_ev.write_text('{"treeId": "a", "treeId": "b"}', encoding="utf-8")
        _expect_error(
            "evidence rejects duplicate JSON keys",
            trust.load_evidence,
            dup_ev,
            expected_tree_id=tree_id,
        )

        bad_src_ev = root / "bad_src.json"
        bad_src_ev.write_text(
            json.dumps(
                {"treeId": tree_id, "findings": [_make_code_finding(source="model")]}
            ),
            encoding="utf-8",
        )
        _expect_error(
            "evidence rejects findings without source='code'",
            trust.load_evidence,
            bad_src_ev,
            expected_tree_id=tree_id,
        )

        sym_ev = root / "sym_ev.json"
        sym_ev.symlink_to(ev_ok_path)
        _expect_error(
            "evidence rejects symlink input",
            trust.load_evidence,
            sym_ev,
            expected_tree_id=tree_id,
        )

        # Trusted command execution guard.
        check(
            "can_run_repo_tools matches bool",
            trust.can_run_repo_tools(False) is False,
        )
        _expect_error(
            "run_trusted_command refuses untrusted PR execution",
            trust.run_trusted_command,
            ["git", "status"],
            cwd=repo,
            trusted=False,
            needle="untrusted PR",
        )
        cmd_out = trust.run_trusted_command(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=repo,
            trusted=True,
        )
        check(
            "run_trusted_command executes cleanly when trusted=True",
            cmd_out.strip() == b"true",
        )


def test_extended_trust_and_edge_branches() -> None:
    # _is_safe_git_fetch_url safety rules.
    for safe_url in (
        "https://github.com/org/repo.git",
        "ssh://git@github.com/org/repo.git",
        "git@github.com:org/repo.git",
    ):
        check(
            f"_is_safe_git_fetch_url accepts {safe_url}",
            trust._is_safe_git_fetch_url(safe_url) is True,
        )
    for bad_url in (
        "",
        "-upload-pack=evil",
        "https://user:token@github.com/org/repo.git",
        "ext::sh -c evil",
        "https://github.com/org/repo with space",
        "https://\x1b[31mevil",
        "file:///local/path",
    ):
        check(
            f"_is_safe_git_fetch_url rejects {checks.safe_error_text(bad_url)}",
            trust._is_safe_git_fetch_url(bad_url) is False,
        )

    with tempfile.TemporaryDirectory(prefix="vld8-trust-ext-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _init_git_repo(repo)
        head_oid = _commit_files(
            repo,
            {".vld8.toml": "[head]\nok = true\n", "bad.toml": "broken = [\n"},
            "init",
        )
        tree_id = trust.compute_tree_id(repo)

        # Metadata serialization, author=None, missing/invalid fields, bad JSON.
        valid_meta = trust.PRMetadata(
            number=12,
            title="PR",
            body="Desc",
            url="https://github.com/org/repo/pull/12",
            author_login="alice",
            author_is_bot=False,
            head_ref_name="feat",
            head_ref_oid=head_oid,
            base_ref_name="main",
            is_cross_repository=False,
            trusted=True,
            untrusted_reasons=(),
        )
        as_dict = valid_meta.to_dict()
        check(
            "PRMetadata.to_dict uses camelCase keys",
            as_dict["schemaVersion"] == "1.0"
            and as_dict["headRefOid"] == head_oid
            and as_dict["isCrossRepository"] is False
            and as_dict["untrustedReasons"] == [],
        )

        with mock.patch(
            "vld8.checks._run_command",
            return_value=json.dumps(
                {
                    "number": 12,
                    "title": "Ghost author PR",
                    "body": "",
                    "url": "https://github.com/org/repo/pull/12",
                    "author": None,
                    "headRefName": "feat",
                    "headRefOid": head_oid,
                    "baseRefName": "main",
                    "isCrossRepository": False,
                }
            ).encode("utf-8"),
        ):
            ghost_meta = trust.fetch_pr_metadata(repo, 12)
            check(
                "author=None produces empty login cleanly",
                ghost_meta.author_login == "" and ghost_meta.author_is_bot is False,
            )

        for label, bad_raw in [
            ("non-json", b"{"),
            ("non-object json", b"[]"),
            ("missing field", json.dumps({"number": 12}).encode("utf-8")),
            (
                "bad author type",
                json.dumps(
                    {
                        "number": 12,
                        "title": "T",
                        "body": "",
                        "url": "https://github.com/org/repo/pull/12",
                        "author": "bad",
                        "headRefName": "feat",
                        "headRefOid": head_oid,
                        "baseRefName": "main",
                        "isCrossRepository": False,
                    }
                ).encode("utf-8"),
            ),
            (
                "ctrl login",
                json.dumps(
                    {
                        "number": 12,
                        "title": "T",
                        "body": "",
                        "url": "https://github.com/org/repo/pull/12",
                        "author": {"login": "alice\x1b"},
                        "headRefName": "feat",
                        "headRefOid": head_oid,
                        "baseRefName": "main",
                        "isCrossRepository": False,
                    }
                ).encode("utf-8"),
            ),
            (
                "nul title",
                json.dumps(
                    {
                        "number": 12,
                        "title": "T\x00x",
                        "body": "",
                        "url": "https://github.com/org/repo/pull/12",
                        "author": {"login": "alice"},
                        "headRefName": "feat",
                        "headRefOid": head_oid,
                        "baseRefName": "main",
                        "isCrossRepository": False,
                    }
                ).encode("utf-8"),
            ),
        ]:
            with mock.patch("vld8.checks._run_command", return_value=bad_raw):
                _expect_error(
                    f"fetch_pr_metadata rejects {label}",
                    trust.fetch_pr_metadata,
                    repo,
                    12,
                )

        # _resolve_gh_repo_url prefers sshUrl for git@ origin and url for https origin.
        def _gh_repo_view(argv: list[str], **_kwargs: Any) -> bytes:
            if "get-url" in argv:
                return b"git@github.com:org/repo.git\n"
            return json.dumps(
                {
                    "url": "https://github.com/org/repo",
                    "sshUrl": "git@github.com:org/repo.git",
                }
            ).encode("utf-8")

        with mock.patch("vld8.checks._run_command", side_effect=_gh_repo_view):
            check(
                "_resolve_gh_repo_url picks sshUrl when origin uses SSH",
                trust._resolve_gh_repo_url(repo) == "git@github.com:org/repo.git",
            )
        with mock.patch(
            "vld8.checks._run_command",
            return_value=json.dumps({"url": "https://github.com/org/repo"}).encode(
                "utf-8"
            ),
        ):
            check(
                "_resolve_gh_repo_url falls back to https url",
                trust._resolve_gh_repo_url(repo) == "https://github.com/org/repo",
            )

        # _fetch_pr_head: origin direct hit, then the gh-url fallback.
        origin_bare = root / "org_direct.git"
        _git(root, "init", "-q", "--bare", str(origin_bare))
        _git(repo, "remote", "add", "origin", str(origin_bare))
        _git(repo, "push", "-q", "origin", f"{head_oid}:refs/pull/12/head")
        check(
            "_fetch_pr_head succeeds directly via origin",
            trust._fetch_pr_head(repo, 12, head_oid) == (True, "origin", None),
        )

        with (
            mock.patch(
                "vld8.trust._try_fetch_pr_ref",
                side_effect=[(False, "no origin"), (True, None)],
            ),
            mock.patch(
                "vld8.trust._resolve_gh_repo_url",
                return_value="https://github.com/org/repo",
            ),
        ):
            ok_gh, src_gh, _ = trust._fetch_pr_head(repo, 12, head_oid)
            check(
                "_fetch_pr_head falls back to gh-url cleanly",
                ok_gh is True and src_gh == "gh-url",
            )

        # State/atomic/config/evidence edge error paths.
        _expect_error(
            "resolve_state_dir rejects empty state-dir",
            trust.resolve_state_dir,
            repo,
            "   ",
        )
        file_as_dir = root / "not-a-dir"
        file_as_dir.write_text("x", encoding="utf-8")
        _expect_error(
            "prepare_run_dir rejects regular file as state-dir",
            trust.prepare_run_dir,
            file_as_dir,
            tree_id,
            run_id="r1",
        )
        _expect_error(
            "atomic_write_text rejects directory target",
            trust.atomic_write_text,
            root,
            "abc",
        )
        _expect_error(
            "atomic_write_text rejects NUL in path",
            trust.atomic_write_text,
            root / "bad\x00.txt",
            "abc",
        )
        _expect_error(
            "atomic_write_text rejects non-str",
            trust.atomic_write_text,
            root / "x.txt",
            123,  # type: ignore[arg-type]
        )
        link_target = root / "link-target.txt"
        link_target.write_text("kept", encoding="utf-8")
        (root / "out-link.txt").symlink_to(link_target)
        _expect_error(
            "atomic_write_text refuses a symlink and leaves its target alone",
            trust.atomic_write_text,
            root / "out-link.txt",
            "abc",
            needle="out-link.txt must not be a symlink",
        )
        check(
            "the refused symlink's target is unchanged",
            link_target.read_text(encoding="utf-8") == "kept",
        )
        _expect_error(
            "atomic_write_text wraps a failed write into TrustError",
            trust.atomic_write_text,
            root / "no-such-dir" / "x.txt",
            "abc",
            needle="cannot write output file x.txt: ",
        )
        _expect_error(
            "atomic_write_text names a path it can't inspect",
            trust.atomic_write_text,
            link_target / "x.txt",
            "abc",
            needle="cannot inspect x.txt: ",
        )

        # load_trusted_config requires explicit base_ref XOR external_config.
        _expect_error(
            "load_trusted_config rejects omitted base_ref and external_config",
            trust.load_trusted_config,
            repo,
        )
        ext_ok_cfg = root / "ext_ok_cfg.toml"
        ext_ok_cfg.write_text("[ext]\nok = true\n", encoding="utf-8")
        _expect_error(
            "load_trusted_config rejects passing both base_ref and external_config",
            trust.load_trusted_config,
            repo,
            base_ref="HEAD",
            external_config=ext_ok_cfg,
        )
        head_cfg, head_prov = trust.load_trusted_config(repo, base_ref="HEAD")
        check(
            "load_trusted_config reads HEAD tree when base_ref='HEAD' is explicit",
            head_cfg == {"head": {"ok": True}} and head_prov["source"] == "base-ref",
        )
        _expect_error(
            "load_trusted_config rejects invalid TOML in base_ref",
            trust.load_trusted_config,
            repo,
            base_ref="HEAD",
            config_rel_path="bad.toml",
        )
        bad_ext_toml = root / "bad_ext.toml"
        bad_ext_toml.write_text("bad = [\n", encoding="utf-8")
        _expect_error(
            "load_trusted_config rejects invalid external TOML",
            trust.load_trusted_config,
            repo,
            external_config=bad_ext_toml,
        )

        # Evidence error cases + top-level SARIF properties.treeId.
        sarif_top = root / "sarif_top.sarif"
        sarif_top.write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "properties": {"treeId": tree_id},
                    "runs": [{"tool": {"driver": {"name": "semgrep"}}, "results": []}],
                }
            ),
            encoding="utf-8",
        )
        ev_top = trust.load_evidence(sarif_top, expected_tree_id=tree_id)
        check(
            "load_evidence reads top-level SARIF properties.treeId",
            ev_top["accepted"] is True and ev_top["tools"] == ["semgrep"],
        )

        no_tree_ev = root / "no_tree.json"
        no_tree_ev.write_text('{"exclusions": ["a"]}', encoding="utf-8")
        ev_missing_tree = trust.load_evidence(no_tree_ev, expected_tree_id=tree_id)
        check(
            "load_evidence rejects missing treeId without raising",
            ev_missing_tree["accepted"] is False
            and ev_missing_tree["treeId"] is None
            and ev_missing_tree["exclusions"] == [],
        )

        for label, bad_payload in [
            ("unknown keys", {"treeId": tree_id, "extra": 1}),
            ("bad schemaVersion", {"schemaVersion": "9.9", "treeId": tree_id}),
            ("bad tools", {"treeId": tree_id, "tools": "ruff"}),
            ("empty tool", {"treeId": tree_id, "tools": [""]}),
            ("ctrl exclusion", {"treeId": tree_id, "exclusions": ["bad\x1b"]}),
            ("bad finding", {"treeId": tree_id, "findings": [{}]}),
            ("sarif version", {"version": "1.0", "runs": []}),
            ("sarif non-list runs", {"version": "2.1.0", "runs": {}}),
            ("sarif bad run", {"version": "2.1.0", "runs": ["bad"]}),
            (
                "sarif bad result",
                {"version": "2.1.0", "runs": [{"results": ["bad"]}]},
            ),
            (
                "sarif non-str treeId",
                {"version": "2.1.0", "runs": [{"properties": {"treeId": 42}}]},
            ),
        ]:
            bp = root / "bad_ev_case.json"
            bp.write_text(json.dumps(bad_payload), encoding="utf-8")
            _expect_error(
                f"load_evidence rejects {label}",
                trust.load_evidence,
                bp,
                expected_tree_id=tree_id,
            )

        _expect_error(
            "run_trusted_command wraps ChecksError into TrustError",
            trust.run_trusted_command,
            ["git", "rev-parse", "--verify", "nonexistent-ref"],
            cwd=repo,
            trusted=True,
        )

        # Hardening assertions (#128).
        cred_url_payload = json.dumps(
            {
                "number": 12,
                "title": "Cred URL",
                "body": "",
                "url": "https://user:pass@github.com/org/repo/pull/12",
                "author": {"login": "alice"},
                "headRefName": "feat",
                "headRefOid": head_oid,
                "baseRefName": "main",
                "isCrossRepository": False,
            }
        ).encode("utf-8")
        with mock.patch("vld8.checks._run_command", return_value=cred_url_payload):
            _expect_error(
                "fetch_pr_metadata rejects userinfo in PR URL",
                trust.fetch_pr_metadata,
                repo,
                12,
            )

        for bad_fetch in [
            "ssh://-oProxyCommand=evil/repo.git",
            "ssh://-user@github.com/org/repo.git",
            "git@github.com:-evil",
            "git@github.com:org/../repo.git",
        ]:
            check(
                f"_is_safe_git_fetch_url rejects {bad_fetch}",
                not trust._is_safe_git_fetch_url(bad_fetch),
            )

        ok_flag, _ = trust._try_fetch_pr_ref(repo, "-evil", 12, head_oid)
        check("_try_fetch_pr_ref rejects leading-dash remote", not ok_flag)

        outside_dir = root / "outside_target"
        outside_dir.mkdir()
        (outside_dir / "cfg.toml").write_text("[ok]\nx = 1\n", encoding="utf-8")
        repo_sym_parent = repo / "symlink_out"
        repo_sym_parent.symlink_to(outside_dir)
        _expect_error(
            "resolve_state_dir rejects symlink-parent path inside repo",
            trust.resolve_state_dir,
            repo,
            repo_sym_parent / "state",
        )
        _expect_error(
            "load_trusted_config rejects symlink-parent path inside repo",
            trust.load_trusted_config,
            repo,
            external_config=repo_sym_parent / "cfg.toml",
        )

        _expect_error(
            "atomic_write_json rejects NaN",
            trust.atomic_write_json,
            root / "nan.json",
            {"val": float("nan")},
        )

        partial_sarif = root / "partial.sarif"
        partial_sarif.write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "properties": {"treeId": tree_id},
                            "tool": {"driver": {"name": "ruff"}},
                            "results": [],
                        },
                        {
                            "tool": {"driver": {"name": "semgrep"}},
                            "results": [],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        ev_partial = trust.load_evidence(partial_sarif, expected_tree_id=tree_id)
        check(
            "load_evidence rejects partially stamped multi-run SARIF",
            ev_partial["accepted"] is False and ev_partial["treeId"] is None,
        )

        for label, bad_payload in [
            ("non-str vld8 treeId", {"treeId": 123, "exclusions": []}),
            (
                "oversized exclusion",
                {
                    "treeId": tree_id,
                    "exclusions": ["e" * (findings.MAX_IDENTIFIER_LENGTH + 1)],
                },
            ),
        ]:
            bp = root / "bad_ev_hardened.json"
            bp.write_text(json.dumps(bad_payload), encoding="utf-8")
            _expect_error(
                f"load_evidence rejects {label}",
                trust.load_evidence,
                bp,
                expected_tree_id=tree_id,
            )

        # Round 1 review fixes (#157 / #128).
        check(
            "can_run_repo_tools rejects non-bool truthy values",
            trust.can_run_repo_tools("false") is False
            and trust.can_run_repo_tools(1) is False
            and trust.can_run_repo_tools(True) is True,
        )
        _expect_error(
            "run_trusted_command rejects bare string argv",
            trust.run_trusted_command,
            "git",  # type: ignore[arg-type]
            cwd=repo,
            trusted=True,
        )
        _expect_error(
            "run_trusted_command rejects non-bool truthy trusted arg",
            trust.run_trusted_command,
            ["git", "--version"],
            cwd=repo,
            trusted="false",  # type: ignore[arg-type]
        )

        # SARIF executionSuccessful=false & malformed invocations / fields.
        failed_sarif = root / "failed_inv.sarif"
        failed_sarif.write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "properties": {"treeId": tree_id},
                            "tool": {"driver": {"name": "ruff"}},
                            "invocations": [{"executionSuccessful": False}],
                            "results": [],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        ev_failed_inv = trust.load_evidence(failed_sarif, expected_tree_id=tree_id)
        check(
            "load_evidence rejects SARIF invocation with executionSuccessful=false",
            ev_failed_inv["accepted"] is False
            and "executionSuccessful" in (ev_failed_inv["reason"] or ""),
        )

        blank_driver_sarif = root / "blank_driver.sarif"
        blank_driver_sarif.write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "properties": {"treeId": tree_id},
                            "tool": {"driver": {"name": "   "}},
                            "invocations": [{"executionSuccessful": True}],
                            "results": [],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        ev_blank_driver = trust.load_evidence(
            blank_driver_sarif, expected_tree_id=tree_id
        )
        check(
            "SARIF blank driver.name is ignored cleanly",
            ev_blank_driver["accepted"] is True and ev_blank_driver["tools"] == [],
        )

        for label, bad_payload in [
            (
                "sarif non-list invocations",
                {"version": "2.1.0", "runs": [{"invocations": {}}]},
            ),
            (
                "sarif non-bool executionSuccessful",
                {
                    "version": "2.1.0",
                    "runs": [{"invocations": [{"executionSuccessful": "false"}]}],
                },
            ),
            (
                "sarif non-str ruleId",
                {"version": "2.1.0", "runs": [{"results": [{"ruleId": 123}]}]},
            ),
            (
                "sarif non-str level",
                {"version": "2.1.0", "runs": [{"results": [{"level": ["warn"]}]}]},
            ),
        ]:
            bp_s = root / "bad_sarif_r1.sarif"
            bp_s.write_text(json.dumps(bad_payload), encoding="utf-8")
            _expect_error(
                f"load_evidence rejects {label}",
                trust.load_evidence,
                bp_s,
                expected_tree_id=tree_id,
            )

        ansi_keys_ev = root / "ansi_keys.json"
        ansi_keys_ev.write_text(
            json.dumps(
                {
                    "treeId": tree_id,
                    "\x1b[31mINJECT\x1b[0m": 1,
                    "k2": 2,
                    "k3": 3,
                    "k4": 4,
                    "k5": 5,
                    "k6": 6,
                }
            ),
            encoding="utf-8",
        )
        try:
            trust.load_evidence(ansi_keys_ev, expected_tree_id=tree_id)
            check("load_evidence sanitizes and bounds unknown JSON keys", False)
        except trust.TrustError as exc:
            msg = str(exc)
            check(
                "load_evidence sanitizes and bounds unknown JSON keys",
                "\x1b" not in msg and "(+1 more)" in msg,
            )

        # Allow <git-common-dir>/vld8/runs/... on standard clones.
        std_state_dir = trust.resolve_state_dir(repo)
        std_run_dir = trust.prepare_run_dir(std_state_dir, tree_id, run_id="std1")
        _commit_files(repo, {"pyproject.toml": "[tool.x]\nv = 1\n"}, "add toolcfg")
        std_cfg = trust.extract_base_tool_config(
            repo, "HEAD", "pyproject.toml", std_run_dir / "toolcfg"
        )
        check(
            "extract_base_tool_config allows <git-common-dir>/vld8/runs/... on clones",
            std_cfg is not None and std_cfg.is_file(),
        )
        _expect_error(
            "extract_base_tool_config still rejects .git/hooks",
            trust.extract_base_tool_config,
            repo,
            "HEAD",
            "pyproject.toml",
            repo / ".git" / "hooks",
        )
        sym_to_runs = repo / "sym_to_runs"
        sym_to_runs.symlink_to(std_run_dir)
        _expect_error(
            "extract_base_tool_config rejects repo symlink into .git/vld8/runs",
            trust.extract_base_tool_config,
            repo,
            "HEAD",
            "pyproject.toml",
            sym_to_runs / "toolcfg",
        )

        # prepare_run_dir state_dir validation + deep RecursionError guards.
        _expect_error(
            "prepare_run_dir rejects blank state_dir",
            trust.prepare_run_dir,
            "   ",
            tree_id,
            run_id="r1",
        )
        _commit_files(
            repo,
            {"deep.toml": "x = " + ("[" * 5000) + ("]" * 5000) + "\n"},
            "deep toml",
        )
        _expect_error(
            "load_trusted_config wraps TOML RecursionError into TrustError",
            trust.load_trusted_config,
            repo,
            base_ref="HEAD",
            config_rel_path="deep.toml",
        )
        cyclic: dict[str, Any] = {}
        cyclic["self"] = cyclic
        _expect_error(
            "atomic_write_json wraps cyclic JSON error into TrustError",
            trust.atomic_write_json,
            root / "cyclic.json",
            cyclic,
        )
        with mock.patch("vld8.trust.json.dumps", side_effect=RecursionError("depth")):
            _expect_error(
                "atomic_write_json wraps JSON RecursionError into TrustError",
                trust.atomic_write_json,
                root / "deep_json.json",
                {"a": 1},
            )

        # Oversized file in base_ref raises TrustError cleanly via load_trusted_file.
        _commit_files(
            repo,
            {"huge.txt": "a" * (trust.MAX_CONFIG_BYTES + 16)},
            "oversized base file",
        )
        _expect_error(
            "load_trusted_file raises TrustError on oversized base-ref file",
            trust.load_trusted_file,
            repo,
            base_ref="HEAD",
            rel_path="huge.txt",
        )
        raw_head_toml, raw_prov = trust.load_trusted_file(
            repo, base_ref="HEAD", rel_path=".vld8.toml"
        )
        check(
            "load_trusted_file reads base-ref bytes cleanly",
            raw_head_toml is not None and raw_prov["source"] == "base-ref",
        )

        # PR title rejects controls; PR body escapes ANSI while keeping newlines.
        with mock.patch(
            "vld8.checks._run_command",
            return_value=json.dumps(
                {
                    "number": 12,
                    "title": "Bad\nTitle",
                    "body": "Body",
                    "url": "https://github.com/org/repo/pull/12",
                    "author": {"login": "alice"},
                    "headRefName": "feat",
                    "headRefOid": head_oid,
                    "baseRefName": "main",
                    "isCrossRepository": False,
                }
            ).encode("utf-8"),
        ):
            _expect_error(
                "fetch_pr_metadata rejects newline in title",
                trust.fetch_pr_metadata,
                repo,
                12,
            )

        with mock.patch(
            "vld8.checks._run_command",
            return_value=json.dumps(
                {
                    "number": 12,
                    "title": "Clean title",
                    "body": "Line 1\x1b[31mRED\x1b[0m\n\tLine 2\x07",
                    "url": "https://github.com/org/repo/pull/12",
                    "author": {"login": "alice"},
                    "headRefName": "feat",
                    "headRefOid": head_oid,
                    "baseRefName": "main",
                    "isCrossRepository": False,
                }
            ).encode("utf-8"),
        ):
            san_meta = trust.fetch_pr_metadata(repo, 12)
            san_dict = san_meta.to_dict()
            check(
                "fetch_pr_metadata escapes ANSI/controls in body and keeps newlines",
                "\x1b" not in san_dict["body"]
                and "\x07" not in san_dict["body"]
                and "\\x07" in san_dict["body"]
                and "\n\tLine 2" in san_dict["body"],
            )

        # GIT_DIR override in env must not hijack resolve_state_dir / compute_tree_id.
        expected_cur_tree = trust.compute_tree_id(repo, "HEAD")
        other_repo = root / "other_git_env_repo"
        _init_git_repo(other_repo)
        _commit_files(other_repo, {"other.txt": "hi\n"}, "other")
        prev_git_dir = os.environ.get("GIT_DIR")
        os.environ["GIT_DIR"] = str(other_repo / ".git")
        try:
            env_state = trust.resolve_state_dir(repo)
            env_tree = trust.compute_tree_id(repo, "HEAD")
            env_git_dir = Path(
                trust.run_trusted_command(
                    ["git", "rev-parse", "--path-format=absolute", "--git-dir"],
                    cwd=repo,
                    trusted=True,
                )
                .decode("utf-8")
                .strip()
            ).resolve()
            seen_gh_envs: list[dict[str, str] | None] = []

            def _spy_gh(argv: list[str], **kwargs: Any) -> bytes:
                seen_gh_envs.append(kwargs.get("env"))
                if "pr" in argv:
                    return json.dumps(
                        {
                            "number": 12,
                            "title": "Env test",
                            "body": "",
                            "url": "https://github.com/org/repo/pull/12",
                            "author": {"login": "alice"},
                            "headRefName": "feat",
                            "headRefOid": head_oid,
                            "baseRefName": "main",
                            "isCrossRepository": False,
                        }
                    ).encode("utf-8")
                return json.dumps({"url": "https://github.com/org/repo"}).encode(
                    "utf-8"
                )

            with mock.patch("vld8.checks._run_command", side_effect=_spy_gh):
                trust.fetch_pr_metadata(repo, 12)
                trust._resolve_gh_repo_url(repo)

            check(
                "git, gh, and run_trusted_command scrub caller GIT_DIR override",
                env_state == (repo.resolve() / ".git" / "vld8")
                and env_tree == expected_cur_tree
                and env_git_dir == (repo.resolve() / ".git")
                and len(seen_gh_envs) >= 2
                and all(e is not None and "GIT_DIR" not in e for e in seen_gh_envs),
            )
        finally:
            if prev_git_dir is None:
                os.environ.pop("GIT_DIR", None)
            else:
                os.environ["GIT_DIR"] = prev_git_dir

        # Round 2 review regression tests (#157 / #128).
        real_parent = root / "real_parent"
        real_parent.mkdir()
        sub_repo = real_parent / "r"
        _init_git_repo(sub_repo)
        _commit_files(sub_repo, {"pyproject.toml": "[tool.z]\nv = 9\n"}, "init sub")
        alias_parent = root / "alias_parent"
        alias_parent.symlink_to(real_parent)
        sub_tree = trust.compute_tree_id(sub_repo, "HEAD")
        alias_dest = alias_parent / "r" / ".git" / "vld8" / "runs" / sub_tree / "r1"
        alias_cfg = trust.extract_base_tool_config(
            sub_repo.resolve(),
            "HEAD",
            "pyproject.toml",
            alias_dest / "toolcfg",
        )
        check(
            "extract_base_tool_config handles resolved repo + parent symlink dest",
            alias_cfg is not None and alias_cfg.is_file(),
        )

        sym_run_target = std_state_dir / "runs" / tree_id / "target_run"
        sym_run_target.mkdir(parents=True, exist_ok=True)
        sym_run_link = std_state_dir / "runs" / tree_id / "sym_run"
        sym_run_link.symlink_to(sym_run_target)
        _expect_error(
            "extract_base_tool_config rejects intermediate symlink inside runs dir",
            trust.extract_base_tool_config,
            repo,
            "HEAD",
            "pyproject.toml",
            sym_run_link / "toolcfg",
        )

        for label, bad_ev_arg in [("nul", "bad\x00ev.json"), ("blank", "   ")]:
            try:
                trust.load_evidence(bad_ev_arg, expected_tree_id=tree_id)
                check(f"load_evidence raises TrustError on {label} path", False)
            except Exception as exc:
                check(
                    f"load_evidence raises TrustError on {label} path",
                    type(exc) is trust.TrustError,
                )

        omit_exec_sarif = root / "omit_exec.sarif"
        omit_exec_sarif.write_text(
            json.dumps(
                {
                    "version": "2.1.0",
                    "runs": [
                        {
                            "properties": {"treeId": tree_id},
                            "tool": {"driver": {"name": "ruff"}},
                            "invocations": [{"exitCode": 1}],
                            "results": [],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        ev_omit_exec = trust.load_evidence(omit_exec_sarif, expected_tree_id=tree_id)
        check(
            "load_evidence rejects SARIF invocation omitting executionSuccessful",
            ev_omit_exec["accepted"] is False,
        )

        many_errs_ev = root / "many_errs.json"
        many_errs_ev.write_text(
            json.dumps({"treeId": tree_id, "findings": [{}]}),
            encoding="utf-8",
        )
        try:
            trust.load_evidence(many_errs_ev, expected_tree_id=tree_id)
            check("load_evidence caps validate_finding error list", False)
        except trust.TrustError as exc:
            msg = str(exc)
            check(
                "load_evidence caps validate_finding error list",
                "(+" in msg and "more)" in msg,
            )


def test_outside_repo_checks_follow_the_path_as_walked() -> None:
    """#172: the outside-the-repository checks see what the OS walks through."""
    with tempfile.TemporaryDirectory(prefix="vld8-trust-walk-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _init_git_repo(repo)
        head_oid = _commit_files(repo, {"pyproject.toml": "[x]\nv = 1\n"}, "init")
        far = root / "far" / "a" / "b"
        far.mkdir(parents=True)
        (root / "cfg.toml").write_text("[ok]\nx = 1\n", encoding="utf-8")
        (repo / "sub").mkdir()
        # lnk/../../.. leaves the repo by the symlink's target, not by the repo.
        (repo / "lnk").symlink_to(far, target_is_directory=True)
        through_link = repo / "lnk" / ".." / ".." / ".."
        check(
            "the test path reaches a file outside the repo, through an in-repo link",
            (through_link / "cfg.toml").resolve() == (root / "cfg.toml").resolve(),
        )
        _expect_error(
            "--state-dir with .. after an in-repo symlink is refused",
            trust.resolve_state_dir,
            repo,
            through_link / "state",
            needle="outside",
        )
        _expect_error(
            "--config with .. after an in-repo symlink is refused",
            trust.load_trusted_config,
            repo,
            external_config=through_link / "cfg.toml",
            needle="outside",
        )
        _expect_error(
            "a dest dir with .. after an in-repo symlink is refused",
            trust.extract_base_tool_config,
            repo,
            head_oid,
            "pyproject.toml",
            through_link / "dest",
            needle="outside",
        )
        _expect_error(
            "a missing directory and .. before an in-repo symlink are walked too",
            trust.resolve_state_dir,
            repo,
            repo / "missing" / ".." / "lnk" / ".." / ".." / ".." / "state",
            needle="outside",
        )
        cfg, _ = trust.load_trusted_config(
            repo, external_config=repo / "sub" / ".." / ".." / "cfg.toml"
        )
        check("a .. out of a real in-repo directory is still accepted", cfg != {})
        prev_cwd = os.getcwd()
        os.chdir(repo)
        try:
            rel_state = trust.resolve_state_dir(repo, "../rel-state")
        finally:
            os.chdir(prev_cwd)
        check(
            "a relative --state-dir of ../ from the repo's top level is accepted",
            rel_state == (root / "rel-state").resolve(),
        )

        # The repo named by its resolved path, the files through an alias of it.
        alias = root / "alias"
        alias.symlink_to(root, target_is_directory=True)
        _expect_error(
            "--state-dir through an aliased repo prefix and an in-repo link is refused",
            trust.resolve_state_dir,
            repo.resolve(),
            alias / "repo" / "lnk" / "state",
            needle="outside",
        )
        _expect_error(
            "--config through an aliased repo prefix and an in-repo link is refused",
            trust.load_trusted_config,
            repo.resolve(),
            external_config=alias / "repo" / "sub" / "cfg.toml",
            needle="outside",
        )

        # The git common dir is where the default state dir lives.
        git_state = repo / ".git" / "vld8-alt"
        check(
            "--state-dir in the git common dir is accepted",
            trust.resolve_state_dir(repo, git_state) == git_state.resolve()
            and trust.resolve_state_dir(repo, repo / ".git")
            == (repo / ".git").resolve(),
        )
        (repo / "to-git").symlink_to(repo / ".git", target_is_directory=True)
        _expect_error(
            "--state-dir into the git common dir through an in-repo symlink is refused",
            trust.resolve_state_dir,
            repo,
            repo / "to-git" / "vld8-alt",
            needle="git common dir",
        )
        _expect_error(
            "--state-dir that .. takes from .git back into the worktree is refused",
            trust.resolve_state_dir,
            repo,
            repo / ".git" / ".." / "inside",
            needle="outside the reviewed repository",
        )
        with mock.patch(
            "vld8.trust._git_common_dir", side_effect=trust.TrustError("no git dir")
        ):
            _expect_error(
                "--state-dir in the repo is refused when the git dir can't be read",
                trust.resolve_state_dir,
                repo,
                git_state,
                needle="outside",
            )
        wt_path = root / "linked-wt"
        _git(repo, "worktree", "add", "-q", "--detach", str(wt_path), "HEAD")
        try:
            check(
                "a linked worktree may keep state in the shared git common dir",
                trust.resolve_state_dir(wt_path, git_state) == git_state.resolve(),
            )
        finally:
            _git(repo, "worktree", "remove", "--force", str(wt_path))

        # Another spelling of the repo on a case-insensitive file system.
        upper = root / "REPO"
        if upper.exists():
            _expect_error(
                "--state-dir that spells the repo in another case is refused",
                trust.resolve_state_dir,
                repo,
                upper / "state",
                needle="outside",
            )
            _expect_error(
                "--config that spells the repo in another case is refused",
                trust.load_trusted_config,
                repo,
                external_config=upper / "pyproject.toml",
                needle="outside",
            )
            check(
                "the repo-relative path of another spelling is found by identity",
                trust._repo_relative_path(upper.resolve() / "sub" / "x.md", repo)
                == "sub/x.md",
            )
        else:
            print("SKIP the file system is case-sensitive")

        # Symlink chains: an outside link whose target is, or passes through, a
        # symlink the repo holds. The tree's link decides what's read.
        elsewhere = root / "elsewhere" / "d"
        (elsewhere / "sub").mkdir(parents=True)
        for name in ("map.json", "sub/map.json"):
            (elsewhere / name).write_text('{"components": []}', encoding="utf-8")
        (elsewhere / "cfg.toml").write_text("[ok]\nx = 1\n", encoding="utf-8")
        (repo / "configs").symlink_to(
            os.path.relpath(elsewhere, repo), target_is_directory=True
        )
        out = root / "out"
        out.mkdir()
        (out / "lnk").symlink_to(repo / "configs", target_is_directory=True)
        (out / "lnk2").symlink_to(repo / "configs" / "sub", target_is_directory=True)
        (out / "plain").symlink_to(elsewhere, target_is_directory=True)
        # Relative targets are spliced in where the link sits; a later .. then
        # steps out of the target, not out of the link's own directory.
        (out / "rel").symlink_to(
            os.path.relpath(repo / "configs", out), target_is_directory=True
        )
        (out / "rel2").symlink_to(
            os.path.relpath(repo / "sub", out), target_is_directory=True
        )
        check(
            "an outside link to an in-repo symlink reaches the repo",
            trust._path_reaches_repo(out / "lnk" / "map.json", repo) is True
            and trust._path_reaches_repo(out / "lnk2" / "map.json", repo) is True,
        )
        check(
            "an outside relative link to an in-repo symlink reaches the repo",
            trust._path_reaches_repo(out / "rel" / "map.json", repo) is True
            and trust._path_reaches_repo(
                out / "rel2" / ".." / "configs" / "map.json", repo
            )
            is True,
        )
        _expect_error(
            "--config through an outside relative link to an in-repo link is refused",
            trust.load_trusted_config,
            repo,
            external_config=out / "rel" / "cfg.toml",
            needle="outside",
        )
        _expect_error(
            "--config through an outside link to an in-repo symlink is refused",
            trust.load_trusted_config,
            repo,
            external_config=out / "lnk" / "cfg.toml",
            needle="outside",
        )
        plain_cfg, _ = trust.load_trusted_config(
            repo, external_config=out / "plain" / "cfg.toml"
        )
        check("an outside link chain that never enters the repo is accepted", plain_cfg)
        (out / "loop1").symlink_to(out / "loop2")
        (out / "loop2").symlink_to(out / "loop1")
        check(
            "a symlink loop fails closed",
            trust._path_reaches_repo(out / "loop1" / "x", repo) is True,
        )
        try:
            trust._follows_repo_symlink(out / "loop1" / "x", trust._dir_identity(repo))
            check("the symlink walk stops after its hop limit", False)
        except OSError:
            check("the symlink walk stops after its hop limit", True)

        # Fail closed: a path that can't be inspected counts as in the repo.
        with mock.patch("vld8.trust._dir_identity", side_effect=OSError("gone")):
            check(
                "_path_reaches_repo fails closed when the repo can't be stat'ed",
                trust._path_reaches_repo(root / "elsewhere", repo) is True,
            )
            check(
                "_repo_relative_path is None when the repo can't be stat'ed",
                trust._repo_relative_path(repo / "a.md", repo) is None,
            )
        real_lstat = os.lstat

        def _denied_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            if Path(path).name == "lnk":
                raise PermissionError("denied")
            return real_lstat(path, *args, **kwargs)

        with mock.patch("vld8.trust.os.lstat", side_effect=_denied_lstat):
            check(
                "_path_reaches_repo fails closed when an in-repo entry can't be read",
                trust._path_reaches_repo(through_link / "cfg.toml", repo) is True,
            )
        std_runs = trust.prepare_run_dir(trust.resolve_state_dir(repo), "a" * 40, "r")
        real_walk = trust._follows_repo_symlink

        def _denied_dest_walk(candidate: Path, identity: Any) -> bool:
            if "dest" in candidate.parts:
                raise PermissionError("denied")
            return real_walk(candidate, identity)

        with mock.patch(
            "vld8.trust._follows_repo_symlink", side_effect=_denied_dest_walk
        ):
            _expect_error(
                "a dest dir in the runs dir is refused when its path can't be walked",
                trust.extract_base_tool_config,
                repo,
                head_oid,
                "pyproject.toml",
                std_runs / "dest",
                needle="vld8/runs",
            )


def test_state_in_a_worktree_nested_in_the_git_dir() -> None:
    """A worktree inside a bare repository's directory is still the worktree."""
    with tempfile.TemporaryDirectory(prefix="vld8-trust-bare-") as tmp:
        root = Path(tmp)
        src = root / "src"
        _init_git_repo(src)
        _commit_files(src, {"a.py": "x = 1\n"}, "init")
        bare = root / "repo.git"
        _git(root, "clone", "-q", "--bare", str(src), str(bare))
        main = bare / "main"
        _git(bare, "worktree", "add", "-q", str(main), "main")
        check(
            "a nested worktree's default state dir is in the bare repository",
            trust.resolve_state_dir(main) == bare.resolve() / "vld8",
        )
        for label, state in (("in", main / "state"), ("at the top of", main)):
            _expect_error(
                f"--state-dir {label} a worktree nested in the git dir is refused",
                trust.resolve_state_dir,
                main,
                state,
                needle="outside",
            )
        check(
            "--state-dir in the bare repository beside its nested worktree is accepted",
            trust.resolve_state_dir(main, bare / "vld8-alt")
            == (bare / "vld8-alt").resolve(),
        )

        # A worktree that is, or sits in, the state dir or its runs dir would
        # receive run directories, the default state dir's included.
        layouts = (
            ("vld8", "vld8/runs/x"),
            ("vld8/runs", "vld8/runs/x"),
            ("vld8/runs/wt", "vld8/runs/wt/x"),
        )
        for idx, (layout, dest) in enumerate(layouts):
            layout_bare = root / f"layout{idx}.git"
            _git(root, "clone", "-q", "--bare", str(src), str(layout_bare))
            wt = layout_bare / layout
            wt.parent.mkdir(parents=True, exist_ok=True)
            _git(layout_bare, "worktree", "add", "-q", "--detach", str(wt), "main")
            _expect_error(
                f"the default state dir is refused for a worktree at <common>/{layout}",
                trust.resolve_state_dir,
                wt,
                needle="pass --state-dir",
            )
            _expect_error(
                f"--state-dir <common>/vld8 is refused for a worktree at {layout}",
                trust.resolve_state_dir,
                wt,
                layout_bare / "vld8",
                needle="runs dir",
            )
            _expect_error(
                f"a dest dir at <common>/{dest} is refused for a worktree at {layout}",
                trust.extract_base_tool_config,
                wt,
                "HEAD",
                "a.py",
                layout_bare / dest,
            )
            check(
                f"an external --state-dir still works for a worktree at {layout}",
                trust.resolve_state_dir(wt, root / f"ext-{idx}")
                == (root / f"ext-{idx}").resolve(),
            )


def test_unreadable_repo_config_fails_closed() -> None:
    """Git commands are built from the repo's config; if it can't be read, none run."""
    with tempfile.TemporaryDirectory(prefix="vld8-trust-badcfg-") as tmp:
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "x = 1\n"}, "init")
        (repo / ".git" / "config").write_text("[broken\n", encoding="utf-8")
        _expect_error(
            "a git command whose repo config can't be read raises TrustError",
            trust._run_git,
            repo,
            "fetch",
            "origin",
            needle="git exited with status",
        )
        try:
            trust._run_git_quietly(repo, "update-ref", "-d", "refs/vld8/tmp/x")
            check("a cleanup git command ignores an unreadable repo config", True)
        except checks.ChecksError:
            check("a cleanup git command ignores an unreadable repo config", False)


def main() -> int:
    os.environ.pop("GIT_DIR", None)
    test_state_dir_run_dir_and_atomic_writes()
    test_pr_metadata_fork_bot_and_fetch()
    test_config_evidence_and_trusted_execution()
    test_extended_trust_and_edge_branches()
    test_outside_repo_checks_follow_the_path_as_walked()
    test_state_in_a_worktree_nested_in_the_git_dir()
    test_unreadable_repo_config_fails_closed()

    passed = sum(1 for _, ok in _results if ok)
    total = len(_results)
    for name, ok in _results:
        print(("PASS " if ok else "FAIL ") + name)
    print(f"\ntest_prepare_trust: {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
