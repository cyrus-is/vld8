#!/usr/bin/env python3
"""Comprehensive tests for vld8 review report (vld8/report.py and CLI).

Dependency-free (no pytest): run from the repo root with

    python tests/test_review_report.py
"""

from __future__ import annotations

import copy
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vld8 import checks, cli, findings, report  # noqa: E402

_results: list[tuple[str, bool, str]] = []


def check(name: str, cond: object, detail: str = "") -> None:
    _results.append((name, bool(cond), detail))


def run_cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "vld8", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
    )


def _fp(
    check_id: str,
    quote: str,
    *,
    package: str | None = None,
    version: str | None = None,
) -> str:
    return findings.compute_fingerprint(
        check_id, quote, package=package, version=version
    )


def _cfp(check_id: str, fix_file: str, fix_region: str) -> str:
    return findings.compute_class_fingerprint(check_id, fix_file, fix_region)


def _write_repo_file(repo: Path, rel: str, content: str | bytes) -> Path:
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8")
    return target


def _make_finding(
    *,
    file: str = "app/main.py",
    line_start: int = 1,
    line_end: int = 1,
    quote: str = "x = 1",
    lens: str = "code",
    check_id: str = "py-check-1",
    category: str | None = "correctness",
    claim: str = "Issue found.",
    evidence: str = "Observed problematic code.",
    severity: str = "ISSUE",
    basis: str | None = "written rule",
    blocking: bool = True,
    source: str = "model",
    package: str | None = None,
    version: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    item: dict[str, Any] = {
        "file": file,
        "lineStart": line_start,
        "lineEnd": line_end,
        "quote": quote,
        "lens": lens,
        "checkId": check_id,
        "claim": claim,
        "evidence": evidence,
        "severity": severity,
        "blocking": blocking,
        "source": source,
        "fingerprint": extra.pop(
            "fingerprint",
            _fp(check_id, quote, package=package, version=version),
        ),
    }
    if category is not None:
        item["category"] = category
    if basis is not None:
        item["basis"] = basis
    if package is not None:
        item["package"] = package
    if version is not None:
        item["version"] = version
    item.update(extra)
    return item


def _make_doc(
    items: list[dict[str, Any]],
    *,
    lens: str | None = None,
    tree_id: str | None = "tree123",
    dismissals: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schemaVersion": "1.0",
        "findings": items,
    }
    if lens is not None:
        doc["lens"] = lens
    if tree_id is not None:
        doc["treeId"] = tree_id
    if dismissals is not None:
        doc["dismissals"] = dismissals
    return doc


def _write_json(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", *args],
        cwd=cwd,
        env=checks._scrubbed_git_env(),
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def test_cli_and_help() -> None:
    p_help = run_cli("review", "report", "--help")
    check("`vld8 review report --help` exits 0", p_help.returncode == 0)
    for flag in ("--findings", "--prepare", "--prior", "--repo", "--format", "--out"):
        check(f"help documents {flag}", flag in p_help.stdout)

    p_rev_help = run_cli("review", "--help")
    check("`vld8 review --help` exits 0", p_rev_help.returncode == 0)

    # Preserved existing commands & passthrough.
    check("`vld8 --version` still exits 0", run_cli("--version").returncode == 0)
    check(
        "`vld8 mcp analyze --help` still exits 0",
        run_cli("mcp", "analyze", "--help").returncode == 0,
    )
    check(
        "`vld8 map validate --help` still exits 0",
        run_cli("map", "validate", "--help").returncode == 0,
    )
    check(
        "`vld8 map schema` still exits 0",
        run_cli("map", "schema").returncode == 0,
    )

    p_no_args = run_cli("review", "report")
    check(
        "review report without --findings is a usage error that names it",
        p_no_args.returncode == 2
        and p_no_args.stdout == ""
        and "arguments are required: --findings" in p_no_args.stderr,
    )
    p_no_file = run_cli("review", "report", "--findings", "no-such-findings.json")
    check(
        "review report with a --findings file that isn't there is INCOMPLETE",
        p_no_file.returncode == 2
        and "**Verdict:** INCOMPLETE (exit code 2)" in p_no_file.stdout
        and "ERROR: --findings: cannot open findings file" in p_no_file.stderr,
    )
    no_findings = report.build_report(findings_path=None)
    check(
        "build_report without findings is INCOMPLETE and says why",
        no_findings["exitCode"] == 2
        and no_findings["errors"]["inputErrors"] == ["--findings: path is required"],
    )

    err_buf = io.StringIO()
    bad_fmt_code = report.run_report(findings_path=None, fmt="xml", stderr=err_buf)
    check(
        "run_report rejects invalid format with exit 2",
        bad_fmt_code == 2 and "unsupported --format" in err_buf.getvalue(),
    )

    parser = cli.build_parser()
    ns = parser.parse_args(
        [
            "review",
            "report",
            "--findings",
            "m.json",
            "--prepare",
            "p.json",
            "--prior",
            "old.json",
            "--repo",
            ".",
            "--format",
            "sarif",
            "--out",
            "out.sarif",
        ]
    )
    check(
        "CLI parser binds review report args cleanly",
        ns.findings == "m.json"
        and ns.prepare == "p.json"
        and ns.prior == "old.json"
        and ns.format == "sarif"
        and ns.out == "out.sarif",
    )


def test_prepare_loading_and_resilience() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-prep-test-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(repo, "src/app.py", "def run():\n    return 1\n")

        valid_prep = {
            "schemaVersion": "1.0",
            "lens": "code",
            "treeId": "abc123",
            "partial": True,
            "candidates": [
                {
                    "candidateId": "cand-1",
                    "file": "src/app.py",
                    "lineStart": 1,
                    "lineEnd": None,
                    "checkId": "py-check-1",
                    "rule": "Rule text",
                    "reason": "Triggered",
                    "quote": "def run():",
                }
            ],
            "codeFindings": [
                _make_finding(
                    file="src/app.py",
                    line_start=1,
                    line_end=2,
                    quote="def run():\n    return 1",
                    source="code",
                    check_id="osv-pkg",
                    package="pyyaml",
                    version="5.3",
                    proof={"kind": "osv", "status": "verified"},
                )
            ],
            "unruled": [
                "budget reached on foo",
                {"candidateId": "cand-99", "count": 2, "ratio": 0.5, "flag": True},
            ],
            "coverage": {"checks": [{"id": "py-check-1", "blindSpots": ["eval"]}]},
        }
        prep_path = _write_json(root / "prepare.json", valid_prep)
        loaded = report.load_prepare_file(prep_path)
        check("load_prepare_file accepts valid contract", loaded["partial"] is True)

        # Missing/bad --prepare file errors
        for bad_target, label in [
            (root / "missing.json", "missing prepare"),
            (root, "directory as prepare"),
        ]:
            try:
                report.load_prepare_file(bad_target)
                check(f"prepare rejects {label}", False)
            except findings.FindingsError:
                check(f"prepare rejects {label}", True)

        if hasattr(os, "mkfifo"):
            fifo = root / "pipe.json"
            os.mkfifo(fifo)
            try:
                report.load_prepare_file(fifo)
                check("prepare rejects FIFO non-regular file", False)
            except findings.FindingsError:
                check("prepare rejects FIFO non-regular file", True)

        bad_utf8 = root / "bad_utf8.json"
        bad_utf8.write_bytes(b"\xff\xfe")
        try:
            report.load_prepare_file(bad_utf8)
            check("prepare rejects bad UTF-8", False)
        except findings.FindingsError:
            check("prepare rejects bad UTF-8", True)

        oversized = root / "big.json"
        oversized.write_text('{"schemaVersion":"1.0"}', encoding="utf-8")
        try:
            report.load_prepare_file(oversized, max_bytes=10)
            check("prepare rejects oversized file", False)
        except findings.FindingsError:
            check("prepare rejects oversized file", True)

        for raw_text, label in [
            ("{bad", "malformed JSON"),
            ("[]", "non-object JSON root"),
            ('{"a":1,"a":2}', "duplicate keys"),
            ('{"x":NaN}', "NaN constant"),
            ('{"x":Infinity}', "Infinity constant"),
        ]:
            p = root / "bad.json"
            p.write_text(raw_text, encoding="utf-8")
            try:
                report.load_prepare_file(p)
                check(f"prepare rejects {label}", False)
            except findings.FindingsError:
                check(f"prepare rejects {label}", True)

        # Schema-level validation rejections
        bad_docs: list[tuple[Any, str]] = [
            (["not-dict"], "non-dict"),
            ({"unknownKey": 1}, "unknown root key"),
            ({"schemaVersion": "2.0"}, "wrong schemaVersion"),
            ({"lens": "bogus"}, "invalid lens"),
            ({"treeId": "../bad"}, "invalid treeId"),
            ({"partial": "yes"}, "non-bool partial"),
            ({"candidates": "bad"}, "non-list candidates"),
            (
                {"candidates": [{}] * (report.MAX_CANDIDATES_COUNT + 1)},
                "oversized candidates",
            ),
            ({"candidates": ["not-obj"]}, "non-dict candidate"),
            ({"candidates": [{}]}, "missing candidateId"),
            (
                {"candidates": [{"candidateId": "c1"}, {"candidateId": "c1"}]},
                "duplicate candidateId",
            ),
            (
                {"candidates": [{"candidateId": "c1", "extra": 1}]},
                "unknown candidate key",
            ),
            (
                {"candidates": [{"candidateId": "c1", "lineStart": 5, "lineEnd": 3}]},
                "candidate lineEnd < lineStart",
            ),
            (
                {"candidates": [{"candidateId": "c1", "classProposal": "bad"}]},
                "bad classProposal type",
            ),
            (
                {
                    "candidates": [
                        {
                            "candidateId": "c1",
                            "classProposal": {
                                "rule": "r",
                                "sites": [
                                    {"file": "a.py", "lineStart": 1, "lineEnd": 1}
                                ],
                                "fixSite": {
                                    "file": "a.py",
                                    "lineStart": 1,
                                    "lineEnd": 1,
                                },
                                "closes": {"closed": 0, "total": 1},
                                "classFingerprint": "not-sha",
                            },
                        }
                    ]
                },
                "bad classProposal.classFingerprint",
            ),
            ({"codeFindings": "bad"}, "non-list codeFindings"),
            (
                {"codeFindings": [{}] * (findings.MAX_FINDINGS_COUNT + 1)},
                "oversized codeFindings",
            ),
            (
                {"codeFindings": [_make_finding(source="model")]},
                "codeFindings requires source=='code'",
            ),
            (
                {
                    "lens": "code",
                    "codeFindings": [
                        _make_finding(lens="security", severity="HIGH", source="code")
                    ],
                },
                "codeFindings lens mismatch",
            ),
            ({"unruled": "bad"}, "non-list unruled"),
            (
                {"unruled": ["x"] * (report.MAX_UNRULED_COUNT + 1)},
                "oversized unruled",
            ),
            ({"unruled": [123]}, "invalid unruled item type"),
            ({"unruled": ["   "]}, "blank unruled string"),
            ({"coverage": "bad"}, "scalar coverage"),
            ({"coverage": {"x": float("nan")}}, "non-finite float in coverage"),
            ({"coverage": {"x": "a\x00b"}}, "NUL in coverage"),
            ({"coverage": {"x": "a\ud800b"}}, "surrogate in coverage"),
            ({"coverage": {"": 1}}, "empty key in coverage"),
            ({"coverage": {"k" * 200: 1}}, "oversized key in coverage"),
            ({"coverage": {"k\n": 1}}, "control char key in coverage"),
            (
                {"coverage": {"a": {"b": {"c": {"d": {"e": {"f": {"g": 1}}}}}}}},
                "excessive nesting in coverage",
            ),
        ]
        for doc, label in bad_docs:
            check(
                f"validate_prepare_doc rejects {label}",
                bool(report.validate_prepare_doc(doc)),
            )

        # Huge node count in coverage (stays under MAX_UNRULED_COUNT per container)
        per_bucket = 100
        buckets = (report.MAX_COVERAGE_NODES // (per_bucket * 10)) + 2
        huge_cov = {
            f"g{g}": [[1] * per_bucket for _ in range(10)] for g in range(buckets)
        }
        cov_errs = report.validate_prepare_doc({"coverage": huge_cov})
        check(
            "validate_prepare_doc rejects oversized coverage nodes",
            any("nodes" in err and "max" in err for err in cov_errs),
        )

        # Resilience: missing/invalid --findings STILL emits codeFindings.
        bad_json_f = root / "bad_findings.json"
        bad_json_f.write_text("{corrupt", encoding="utf-8")
        bad_schema_f = _write_json(root / "bad_schema.json", {"schemaVersion": "1.0"})

        for f_arg, label in [
            (None, "omitted --findings"),
            (root / "nonexistent.json", "missing --findings file"),
            (bad_json_f, "malformed --findings JSON"),
            (bad_schema_f, "invalid --findings schema"),
        ]:
            for fmt in ("md", "json", "sarif"):
                out_buf = io.StringIO()
                err_buf = io.StringIO()
                code = report.run_report(
                    findings_path=f_arg,
                    prepare_path=prep_path,
                    repo_path=repo,
                    fmt=fmt,
                    stdout=out_buf,
                    stderr=err_buf,
                )
                txt = out_buf.getvalue()
                check(
                    f"resilience ({label}, {fmt}): exit 2 and codeFinding listed",
                    code == 2 and "osv-pkg" in txt and "src/app.py" in txt,
                )

        # Resilience: bad --prepare or bad --prior still runs --findings and exits 2
        good_f = _write_json(
            root / "good_model.json",
            _make_doc(
                [
                    _make_finding(
                        file="src/app.py",
                        line_start=1,
                        line_end=2,
                        quote="def run():\n    return 1",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                    )
                ]
            ),
        )
        r_bad_prep = report.build_report(
            findings_path=good_f,
            prepare_path=root / "missing_prep.json",
            repo_path=repo,
        )
        check(
            "bad --prepare returns exit 2 while still rendering model findings",
            r_bad_prep["exitCode"] == 2 and len(r_bad_prep["findings"]) == 1,
        )
        r_bad_prior = report.build_report(
            findings_path=good_f, prior_path=root / "missing_prior.json", repo_path=repo
        )
        check(
            "bad --prior returns exit 2 while still rendering model findings",
            r_bad_prior["exitCode"] == 2 and len(r_bad_prior["findings"]) == 1,
        )

        # Cross-document lens and treeId mismatch
        mismatch_prep = _write_json(
            root / "mismatch_prep.json",
            {"schemaVersion": "1.0", "lens": "security", "treeId": "other"},
        )
        scoped_f = _write_json(
            root / "scoped.json",
            _make_doc([], lens="code", tree_id="tree123"),
        )
        r_mismatch = report.build_report(
            findings_path=scoped_f, prepare_path=mismatch_prep, repo_path=repo
        )
        errs_joined = "\n".join(r_mismatch["errors"]["validationErrors"])
        check(
            "cross-doc lens and treeId mismatches flagged",
            r_mismatch["exitCode"] == 2
            and "lens mismatch" in errs_joined
            and "treeId mismatch" in errs_joined,
        )


def test_citations_and_security() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-cit-test-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        outside = root / "secret.txt"
        outside.write_text("TOP_SECRET_OUTSIDE\n", encoding="utf-8")

        _write_repo_file(
            repo,
            "src/sample.py",
            "    def fn(arg):   \r\n"
            "        if arg:\r\n"
            "            eval(arg)\r\n"
            "        return 0\r\n"
            "    tail = 'other_line'\r\n",
        )
        _write_repo_file(repo, "src/empty.py", "")
        _write_repo_file(
            repo,
            "src/latin1.py",
            b"# \xff\xfe bad utf8 comment\nval = compute()\n",
        )
        _write_repo_file(repo, "src/bin.dat", b"abc\x00def\n")
        _write_repo_file(
            repo,
            "src/fix.py",
            "def safe():\n    pass\n",
        )
        _write_repo_file(
            repo,
            "src/big.py",
            b"x = 1\n" * (1_000_000),  # ~6 MiB > 5 MiB limit
        )

        # Symlinks (escaping file, escaping dir, internal symlink)
        (repo / "escape.py").symlink_to(outside)
        outside_dir = root / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "leak.py").write_text("secret = 1\n", encoding="utf-8")
        (repo / "dir_link").symlink_to(outside_dir)
        (repo / "internal_link.py").symlink_to(repo / "src" / "sample.py")
        (repo / "subdir").mkdir()

        # Valid citation edge cases:
        # 1) dedented + trailing whitespace + CRLF full range
        # 2) single-line partial snippet inside [1, 4]
        # 3) multi-line contiguous indented excerpt inside [1, 4]
        # 4) multi-line mid-line substring
        # 5) non-UTF-8 earlier line doesn't break UTF-8 line 2
        # 6) class.fixSite without quote + class.sites with quote
        good_items = [
            _make_finding(
                file="src/sample.py",
                line_start=1,
                line_end=3,
                quote="def fn(arg):\n    if arg:\n        eval(arg)",
                check_id="cit-dedent",
                severity="CONCERN",
                basis=None,
                blocking=False,
            ),
            _make_finding(
                file="src/sample.py",
                line_start=1,
                line_end=4,
                quote="eval(arg)",
                check_id="cit-partial-1line",
                severity="CONCERN",
                basis=None,
                blocking=False,
            ),
            _make_finding(
                file="src/sample.py",
                line_start=1,
                line_end=4,
                quote="if arg:\n    eval(arg)",
                check_id="cit-subrange",
                severity="CONCERN",
                basis=None,
                blocking=False,
            ),
            _make_finding(
                file="src/sample.py",
                line_start=1,
                line_end=3,
                quote="fn(arg):\n        if arg:",
                check_id="cit-midline-multi",
                severity="CONCERN",
                basis=None,
                blocking=False,
            ),
            _make_finding(
                file="src/latin1.py",
                line_start=2,
                line_end=2,
                quote="val = compute()",
                check_id="cit-nonutf8-safe",
                severity="CONCERN",
                basis=None,
                blocking=False,
                classFingerprint=_cfp("cit-nonutf8-safe", "src/fix.py", "def safe():"),
                **{
                    "class": {
                        "rule": "Use helper",
                        "sites": [
                            {
                                "file": "src/sample.py",
                                "lineStart": 3,
                                "lineEnd": 3,
                                "quote": "eval(arg)",
                            }
                        ],
                        "fixSite": {
                            "file": "src/fix.py",
                            "lineStart": 1,
                            "lineEnd": 2,
                        },
                        "closes": {"closed": 0, "total": 1},
                    }
                },
            ),
        ]
        good_f = _write_json(root / "good_cits.json", _make_doc(good_items))
        res_good = report.build_report(findings_path=good_f, repo_path=repo)
        check(
            "all valid citation edge cases verify cleanly",
            res_good["exitCode"] == 0
            and len(res_good["findings"]) == len(good_items)
            and res_good["errors"]["badCitations"] == [],
        )

        # Invalid citations + accounting interaction
        bad_items = [
            _make_finding(
                file="src/missing.py",
                line_start=1,
                line_end=1,
                quote="x",
                check_id="bad-missing",
                candidateIds=["cand-bad"],
            ),
            _make_finding(
                file="src/sample.py",
                line_start=1,
                line_end=99,
                quote="eval(arg)",
                check_id="bad-oob",
            ),
            _make_finding(
                file="src/empty.py",
                line_start=1,
                line_end=1,
                quote="x",
                check_id="bad-empty-file",
            ),
            _make_finding(
                file="src/sample.py",
                line_start=1,
                line_end=2,
                quote="other_line",
                check_id="bad-wrong-lines",
            ),
            _make_finding(
                file="src/sample.py",
                line_start=1,
                line_end=4,
                quote="fabricated_call()\nmore_fake()",
                check_id="bad-fabricated-multi",
            ),
            _make_finding(
                file="escape.py",
                line_start=1,
                line_end=1,
                quote="TOP_SECRET_OUTSIDE",
                check_id="bad-symlink-file",
            ),
            _make_finding(
                file="dir_link/leak.py",
                line_start=1,
                line_end=1,
                quote="secret = 1",
                check_id="bad-symlink-dir",
            ),
            _make_finding(
                file="internal_link.py",
                line_start=1,
                line_end=1,
                quote="def fn(arg):",
                check_id="bad-internal-symlink",
            ),
            _make_finding(
                file="subdir",
                line_start=1,
                line_end=1,
                quote="x",
                check_id="bad-dir-target",
            ),
            _make_finding(
                file="src/big.py",
                line_start=1,
                line_end=1,
                quote="x = 1",
                check_id="bad-oversized",
            ),
            _make_finding(
                file="src/bin.dat",
                line_start=1,
                line_end=1,
                quote="abc",
                check_id="bad-nul-byte",
            ),
            _make_finding(
                file="src/sample.py",
                line_start=1,
                line_end=1,
                quote="def fn(arg):",
                check_id="bad-fixsite",
                classFingerprint=_cfp("bad-fixsite", "src/fix.py", "def safe():"),
                **{
                    "class": {
                        "rule": "r",
                        "sites": [
                            {
                                "file": "src/sample.py",
                                "lineStart": 1,
                                "lineEnd": 1,
                                "quote": "WRONG_SITE_QUOTE",
                            }
                        ],
                        "fixSite": {
                            "file": "src/fix.py",
                            "lineStart": 1,
                            "lineEnd": 50,
                        },
                        "closes": {"closed": 0, "total": 1},
                    }
                },
            ),
        ]
        prep = _write_json(
            root / "prep.json",
            {"schemaVersion": "1.0", "candidates": [{"candidateId": "cand-bad"}]},
        )
        bad_f = _write_json(root / "bad_cits.json", _make_doc(bad_items))
        res_bad = report.build_report(
            findings_path=bad_f, prepare_path=prep, repo_path=repo
        )
        bad_checks = {c["checkId"] for c in res_bad["errors"]["badCitations"]}
        bad_locs = {c["location"] for c in res_bad["errors"]["badCitations"]}
        check(
            "every bad citation rejected, excluded, and fails accounting",
            res_bad["exitCode"] == 2
            and res_bad["verdict"] == "INCOMPLETE"
            and res_bad["findings"] == []
            and res_bad["errors"]["unaccountedCandidates"] == ["cand-bad"]
            and len(bad_checks) == len(bad_items)
            and {"primary", "class.fixSite", "class.sites[0]"} <= bad_locs,
        )

        # Invalid --repo paths
        for bad_repo, label in [
            (root / "no_repo", "missing --repo"),
            (outside, "file as --repo"),
            ("", "empty --repo"),
            ("bad\x00repo", "NUL in --repo"),
        ]:
            r_repo = report.build_report(
                findings_path=good_f, prepare_path=prep, repo_path=bad_repo
            )
            check(
                f"{label} returns exit 2 and excludes unverified model findings",
                r_repo["exitCode"] == 2 and r_repo["findings"] == [],
            )


def test_citations_read_at_the_reviewed_tree() -> None:
    """#170: with --prepare, cited files are git objects at the reviewed tree."""
    with tempfile.TemporaryDirectory(prefix="vld8-tree-test-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "config", "user.email", "test@example.invalid")
        _git(repo, "config", "user.name", "Test User")
        _write_repo_file(repo, "app.py", "def run():\n    return 1\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "base")
        _write_repo_file(repo, "app.py", "def run():\n    return 2\n")
        _write_repo_file(repo, "big.py", "y = 1\n" * 20)
        _write_repo_file(repo, "link.py", "z = 1\n")
        _git(repo, "add", "-A")
        _git(repo, "rm", "-q", "--cached", "link.py")
        (repo / "link.py").unlink()
        (repo / "link.py").symlink_to("app.py")
        _git(repo, "add", "link.py")
        _git(repo, "commit", "-qm", "reviewed")
        reviewed_tree = _git(repo, "rev-parse", "HEAD^{tree}")
        blob = _git(repo, "rev-parse", "HEAD:app.py")
        # The checkout moves on: the files on disk are no longer the reviewed ones.
        _git(repo, "checkout", "-q", "HEAD~1")
        _write_repo_file(repo, "untracked.py", "u = 1\n")

        def doc(*items: dict[str, Any]) -> Path:
            return _write_json(
                root / "m.json", _make_doc(list(items), lens="code", tree_id=None)
            )

        def prep(tree_id: str) -> Path:
            return _write_json(
                root / "p.json",
                {"schemaVersion": "1.0", "lens": "code", "treeId": tree_id},
            )

        reviewed = _make_finding(
            file="app.py", line_start=2, line_end=2, quote="return 2"
        )
        at_tree = report.build_report(
            findings_path=doc(reviewed),
            prepare_path=prep(reviewed_tree),
            repo_path=repo,
        )
        on_disk = report.build_report(findings_path=doc(reviewed), repo_path=repo)
        (repo / "sub").mkdir()
        from_sub = report.build_report(
            findings_path=doc(reviewed),
            prepare_path=prep(reviewed_tree),
            repo_path=repo / "sub",
        )
        check(
            "a quote is checked at the reviewed tree, not the checkout",
            at_tree["errors"]["badCitations"] == []
            and len(at_tree["findings"]) == 1
            and at_tree["warnings"] == []
            and len(on_disk["errors"]["badCitations"]) == 1,
            json.dumps(at_tree["errors"]),
        )
        check(
            "a subdirectory --repo reads the tree from the top level",
            from_sub["errors"]["badCitations"] == [] and len(from_sub["findings"]) == 1,
            json.dumps(from_sub["errors"]),
        )

        def reasons(tree_id: str, *items: dict[str, Any]) -> list[str]:
            built = report.build_report(
                findings_path=doc(*items), prepare_path=prep(tree_id), repo_path=repo
            )
            return [e["reason"] for e in built["errors"]["badCitations"]]

        not_found = "cited file not found in the reviewed tree: "
        symlink = (
            "cited path is a symlink in the reviewed tree; cite the file it points to: "
        )
        got = reasons(
            reviewed_tree,
            _make_finding(file="untracked.py", quote="u = 1", check_id="c-a"),
            _make_finding(file="link.py", quote="app.py", check_id="c-b"),
            _make_finding(file="sub/x.py", quote="x", check_id="c-d"),
            _make_finding(
                file="app.py",
                line_start=2,
                line_end=2,
                quote="return 1",
                check_id="c-c",
            ),
        )
        check(
            "a missing file, a symlink, a missing directory and an old quote fail",
            got
            == [
                not_found + "untracked.py",
                symlink + "link.py",
                not_found + "sub/x.py",
                "quote not found in cited lines 2-2",
            ],
            json.dumps(got),
        )

        orig_max = report.MAX_CITED_FILE_BYTES
        report.MAX_CITED_FILE_BYTES = 50
        try:
            got = reasons(reviewed_tree, _make_finding(file="big.py", quote="y = 1"))
        finally:
            report.MAX_CITED_FILE_BYTES = orig_max
        check(
            "a blob over the size cap fails before it is read",
            got == ["cited file big.py exceeds max 50 bytes"],
            json.dumps(got),
        )

        real_batch_read = report._batch_read

        def failing_read(*args: Any, **kwargs: Any) -> list[bytes | None]:
            raise checks.ChecksError("git exited with status 128: fatal: bad\\x1b")

        report._batch_read = failing_read
        try:
            got = reasons(reviewed_tree, reviewed)
        finally:
            report._batch_read = real_batch_read
        check(
            "a git failure reading the tree is a bad citation, escaped once",
            got
            == [
                "cannot read app.py from the reviewed tree: "
                "git exited with status 128: fatal: bad\\x1b"
            ],
            json.dumps(got),
        )

        # Five files cost five git calls: the probe, the directories, the tree
        # objects, the blob sizes and the blob contents.
        for i in range(5):
            _write_repo_file(repo, f"many/m{i}.py", f"m = {i}\n")
        _git(repo, "add", "many")
        _git(repo, "commit", "-qm", "many")
        many_tree = _git(repo, "rev-parse", "HEAD^{tree}")
        calls: list[list[str]] = []
        real_run = checks._run_command

        def counting_run(argv: list[str], **kwargs: Any) -> bytes:
            if "cat-file" in argv or "rev-parse" in argv:
                calls.append(argv)
            return real_run(argv, **kwargs)

        checks._run_command = counting_run
        try:
            got = reasons(
                many_tree,
                *(
                    _make_finding(
                        file=f"many/m{i}.py", quote=f"m = {i}", check_id=f"m-{i}"
                    )
                    for i in range(5)
                ),
            )
        finally:
            checks._run_command = real_run
        check(
            "cited files are read from the tree in a few batched git calls",
            got == [] and len(calls) == 5,
            json.dumps([got, len(calls)]),
        )
        orig_single = report.MAX_TREE_SINGLE_READS
        report.MAX_TREE_SINGLE_READS = 1
        try:
            cache = report._RepoFileCache(repo, tree_id=many_tree)
            first = cache.get_lines("many/m0.py")
            second = cache.get_lines("many/m1.py")
            again = cache.get_lines("many/m0.py")
        finally:
            report.MAX_TREE_SINGLE_READS = orig_single
        check(
            "files read one at a time from the tree are capped",
            first[0] == "ok"
            and again == first
            and second[0] == "error"
            and "more than 1 files were read" in str(second[2]),
            json.dumps([first, second]),
        )
        _git(repo, "checkout", "-q", "HEAD~1")

        # Not a tree the repository has: the files on disk are checked instead,
        # with a warning. sub tracks nothing, so only it is read from there.
        old = _make_finding(file="app.py", line_start=2, line_end=2, quote="return 1")
        for label, tree_id, warning in (
            ("a tree id that isn't a git object id", "tree123", "names no git tree"),
            ("a tree the repository doesn't have", "0" * 40, "isn't in --repo"),
            ("a blob's id", blob, "isn't in --repo"),
        ):
            for repo_path, want in (
                (repo, []),
                (repo / "sub", ["cited file not found: app.py"]),
            ):
                built = report.build_report(
                    findings_path=doc(old),
                    prepare_path=prep(tree_id),
                    repo_path=repo_path,
                )
                reasons = [e["reason"] for e in built["errors"]["badCitations"]]
                warned = any(warning in w for w in built["warnings"])
                check(
                    f"{label}, --repo {repo_path.name}: on disk, with a warning",
                    reasons == want and warned,
                    json.dumps([built["errors"], built["warnings"]]),
                )
        err = io.StringIO()
        report.run_report(
            findings_path=doc(old),
            prepare_path=prep("0" * 40),
            repo_path=repo,
            stdout=io.StringIO(),
            stderr=err,
        )
        check(
            "run_report prints the fallback warning",
            f"WARNING: the reviewed tree {'0' * 40} isn't in --repo; citations were "
            "checked against the files on disk" in err.getvalue(),
            err.getvalue(),
        )

        # git failing is an input error, not a silent fallback.
        plain = root / "plain"
        plain.mkdir()
        _write_repo_file(plain, "app.py", "def run():\n    return 1\n")
        # Not a repository above it either, wherever the temporary folder is.
        with mock.patch.dict(os.environ, {"GIT_CEILING_DIRECTORIES": str(root)}):
            built = report.build_report(
                findings_path=doc(old),
                prepare_path=prep(reviewed_tree),
                repo_path=plain,
            )
        check(
            "a --repo git can't read the tree from is an input error",
            built["exitCode"] == 2
            and any(
                e.startswith(
                    f"--repo: cannot look up the reviewed tree {reviewed_tree}"
                )
                for e in built["errors"]["inputErrors"]
            )
            and [e["reason"] for e in built["errors"]["badCitations"]]
            == ["cannot verify citation: the reviewed tree can't be read from --repo"]
            and built["warnings"] == [],
            json.dumps(built["errors"]),
        )


def test_tree_reads_fetch_nothing_in_a_partial_clone() -> None:
    """A blobless clone: a cited file or directory never downloads a blob."""
    with tempfile.TemporaryDirectory(prefix="vld8-partial-test-") as tmp:
        root = Path(tmp)
        src = root / "src"
        src.mkdir()
        _git(src, "init", "-q", "-b", "main")
        _git(src, "config", "user.email", "test@example.invalid")
        _git(src, "config", "user.name", "Test User")
        _git(src, "config", "uploadpack.allowFilter", "true")
        _write_repo_file(src, "a.py", "a = 1\n")
        for i in range(5):
            _write_repo_file(src, f"d/f{i}.py", f"f = {i}\n")
        _git(src, "add", "-A")
        _git(src, "commit", "-qm", "base")
        tree = _git(src, "rev-parse", "HEAD^{tree}")
        _git(
            root,
            "clone",
            "-q",
            "--filter=blob:none",
            "--no-checkout",
            f"file://{src}",
            "part",
        )
        part = root / "part"

        def local_blobs() -> int:
            out = _git(part, "cat-file", "--batch-all-objects", "--batch-check")
            return sum(1 for line in out.splitlines() if " blob " in line)

        before = local_blobs()
        # A git older than the May 2024 releases ignores GIT_NO_LAZY_FETCH, as
        # this stand-in does; vld8 allows it no transport, so nothing is fetched.
        real_run = checks._run_command

        def ignores_no_lazy_fetch(argv: list[str], **kwargs: Any) -> bytes:
            env = dict(kwargs.pop("env") or os.environ)
            env.pop("GIT_NO_LAZY_FETCH", None)
            return real_run(argv, env=env, **kwargs)

        with (
            mock.patch("vld8.checks._run_command", side_effect=ignores_no_lazy_fetch),
            mock.patch("vld8.checks._git_lazy_fetch_is_safe", return_value=False),
        ):
            old_cache = report._RepoFileCache(part, tree_id=tree)
            old_cache.prefetch(["a.py"])
            old_status = old_cache.get_lines("a.py")
        old_blobs = local_blobs()
        check(
            "on a git that ignores GIT_NO_LAZY_FETCH, a citation fetches nothing",
            old_blobs == 0
            and old_status[0] == "error"
            and "cannot read a.py from the reviewed tree" in str(old_status[2]),
            json.dumps([old_blobs, old_status]),
        )
        # The stand-in does fetch when vld8 relies on GIT_NO_LAZY_FETCH alone.
        with mock.patch("vld8.checks._run_command", side_effect=ignores_no_lazy_fetch):
            report._RepoFileCache(part, tree_id=tree).prefetch(["a.py"])
        check(
            "the stand-in for an old git fetches when transports are allowed",
            local_blobs() == 1,
        )
        _git(
            root,
            "clone",
            "-q",
            "--filter=blob:none",
            "--no-checkout",
            f"file://{src}",
            "part2",
        )
        part = root / "part2"
        before = local_blobs()
        cache = report._RepoFileCache(part, tree_id=tree)
        cache.prefetch(["a.py", "d"])
        a_status = cache.get_lines("a.py")
        d_status = cache.get_lines("d")
        check(
            "a partial clone's missing blob is a bad citation, and nothing is fetched",
            before == 0
            and local_blobs() == 0
            and a_status[0] == "error"
            and "aren't in this partial clone" in str(a_status[2])
            and d_status[0] == "missing"
            and "a directory or submodule" in str(d_status[2]),
            json.dumps([before, local_blobs(), a_status, d_status]),
        )


def test_tree_reads_in_a_treeless_clone() -> None:
    """A path the reviewed tree can't show is unreadable, never gone."""
    with tempfile.TemporaryDirectory(prefix="vld8-treeless-test-") as tmp:
        root = Path(tmp)
        src = root / "src"
        tree = _committed_repo(
            src,
            {"top.py": "t = 1\n", "sub/b.py": "b = 1\n", "sub/deep/c.py": "c = 1\n"},
        )
        _git(src, "config", "uploadpack.allowFilter", "true")

        def clone(name: str, filt: str) -> Path:
            _git(
                root,
                "clone",
                "-q",
                f"--filter={filt}",
                "--no-checkout",
                f"file://{src}",
                name,
            )
            return root / name

        part = clone("part", "tree:1")

        def local_objects() -> int:
            out = _git(part, "cat-file", "--batch-all-objects", "--batch-check")
            return len(out.splitlines())

        before = local_objects()
        cache = report._RepoFileCache(part, tree_id=tree)
        rels = ["sub/b.py", "sub/deep/c.py", "nope/x.py", "top.py/x", "sub"]
        cache.prefetch(rels)
        status = {rel: cache.get_lines(rel)[0] for rel in rels}
        listed = {
            "": {b"d": (b"40000", ""), b"l": (b"120000", ""), b"m": (b"160000", "")}
        }
        check(
            "in a treeless clone, a file under an absent tree is an error",
            status
            == {
                "sub/b.py": "error",
                "sub/deep/c.py": "error",
                "nope/x.py": "missing",
                "top.py/x": "missing",
                "sub": "missing",
            }
            and "aren't in this partial clone" in str(cache.get_lines("sub/b.py")[2])
            and local_objects() == before
            and report._dir_state("a/b", {}) == "absent"
            and report._dir_state("", {"": {}}) == "listed"
            and [report._dir_state(d, listed) for d in ("d/x", "l/x", "m", "n")]
            == ["absent", "link", "link", "missing"],
            json.dumps(status),
        )

        def priors(*items: dict[str, Any]) -> Path:
            return _write_json(root / "prior.json", _make_doc(list(items)))

        empty = _write_json(root / "m.json", _make_doc([]))
        prep = _write_json(root / "p.json", {"schemaVersion": "1.0", "treeId": tree})
        prior = priors(
            _make_finding(file="sub/b.py", quote="b = 1"),
            _make_finding(file="gone/b.py", quote="b = 1", check_id="chk-gone"),
        )
        built = report.build_report(
            findings_path=empty, prepare_path=prep, prior_path=prior, repo_path=part
        )
        check(
            "a prior finding under an absent tree is unverified, not closed",
            {p["file"]: p["disposition"] for p in built["priorDispositions"]}
            == {"sub/b.py": "unverified", "gone/b.py": "closed"}
            and built["exitCode"] == 2,
            json.dumps(built["priorDispositions"]),
        )

        # Without the reviewed tree, the files on disk stand in: only a quote
        # found there counts.
        bare = clone("bare", "tree:0")
        _write_repo_file(bare, "top.py", "t = 2\n")
        _write_repo_file(bare, "sub/b.py", "b = 1\n")
        fallback_priors = priors(
            _make_finding(file="sub/b.py", quote="b = 1", check_id="chk-there"),
            _make_finding(file="top.py", quote="t = 1", check_id="chk-changed"),
            _make_finding(file="sub/deep/c.py", quote="c = 1", check_id="chk-absent"),
        )
        no_tree = _write_json(root / "p0.json", {"schemaVersion": "1.0", "treeId": "x"})
        for label, prep_path in (("tree missing", prep), ("no tree id", no_tree)):
            fell_back = report.build_report(
                findings_path=empty,
                prepare_path=prep_path,
                prior_path=fallback_priors,
                repo_path=bare,
            )
            check(
                f"read from disk for a tree ({label}), a miss is unverified",
                {p["checkId"]: p["disposition"] for p in fell_back["priorDispositions"]}
                == {
                    "chk-there": "still-present",
                    "chk-changed": "unverified",
                    "chk-absent": "unverified",
                }
                and fell_back["verdict"] == "INCOMPLETE"
                and len(fell_back["errors"]["unruledPriorFindings"]) == 3
                and len(fell_back["warnings"]) == 1,
                json.dumps(fell_back["priorDispositions"]),
            )
        plain = report.build_report(
            findings_path=empty, prior_path=fallback_priors, repo_path=bare
        )
        check(
            "without --prepare, the disk is the reviewed tree: a miss is closed",
            {p["checkId"]: p["disposition"] for p in plain["priorDispositions"]}
            == {
                "chk-there": "still-present",
                "chk-changed": "closed",
                "chk-absent": "closed",
            },
            json.dumps(plain["priorDispositions"]),
        )

        # A symlink at the path, or one or a submodule above it, isn't followed:
        # unverified. A directory or submodule at the path holds no such file.
        links = root / "links"
        _committed_repo(links, {"real.py": "r = 1\n", "cfg": "bd = 1\n"})
        (links / "link.py").symlink_to("real.py")
        (links / "linkdir").symlink_to(".")
        (links / "cfg").unlink()
        _write_repo_file(links, "cfg/x.py", "other = 1\n")
        commit = _git(links, "rev-parse", "HEAD")
        _git(links, "add", "-A")
        _git(links, "update-index", "--add", "--cacheinfo", f"160000,{commit},vendor")
        _git(links, "commit", "-qm", "links")
        links_tree = _git(links, "rev-parse", "HEAD^{tree}")
        on_symlink = _make_finding(
            file="link.py", quote="r = 1", check_id="chk-symlink"
        )
        link_priors = priors(
            on_symlink,
            _make_finding(file="linkdir/real.py", quote="r = 1", check_id="chk-under"),
            _make_finding(file="vendor/x.py", quote="r = 1", check_id="chk-inside"),
            _make_finding(file="vendor", quote="r = 1", check_id="chk-gitlink"),
            _make_finding(file="cfg", quote="bd = 1", check_id="chk-now-dir"),
        )
        links_prep = _write_json(
            root / "pl.json", {"schemaVersion": "1.0", "treeId": links_tree}
        )

        def linked(*current: dict[str, Any]) -> dict[str, Any]:
            return report.build_report(
                findings_path=_write_json(
                    root / "lm.json", _make_doc(list(current), tree_id=None)
                ),
                prepare_path=links_prep,
                prior_path=link_priors,
                repo_path=links,
            )

        unruled = linked()
        link_cache = report._RepoFileCache(links, tree_id=links_tree)
        check(
            "symlinks and submodules aren't followed; a directory or submodule "
            "at the path is no file",
            {p["checkId"]: p["disposition"] for p in unruled["priorDispositions"]}
            == {
                "chk-symlink": "unverified",
                "chk-under": "unverified",
                "chk-inside": "unverified",
                "chk-gitlink": "closed",
                "chk-now-dir": "closed",
            }
            and len(unruled["errors"]["unruledPriorFindings"]) == 3
            and link_cache.get_lines("linkdir/real.py")[2]
            == "cited path is under a symlink or submodule in the reviewed tree: "
            "linkdir/real.py",
            json.dumps(unruled["priorDispositions"]),
        )
        # Citing the symlink's target with the same check and quote rules on it.
        ruled = linked(
            dict(on_symlink, file="real.py", disposition="closed", blocking=False)
        )
        check(
            "a prior finding on a symlink is ruled on by citing its target",
            {p["checkId"]: p["disposition"] for p in ruled["priorDispositions"]}[
                "chk-symlink"
            ]
            == "closed"
            and ruled["errors"]["badCitations"] == []
            and len(ruled["errors"]["unruledPriorFindings"]) == 2,
            json.dumps(ruled["errors"]),
        )


def test_tree_reads_through_a_linked_git() -> None:
    """A --repo through a .git that links out runs no git its checkout holds."""
    with tempfile.TemporaryDirectory(prefix="vld8-linked-git-test-") as tmp:
        root = Path(tmp).resolve()
        # A checkout whose .git links to a git directory outside it, named as
        # --repo by that .git: the reviewed tree is read with a git found
        # outside the checkout, never one it holds.
        linked = root / "linked"
        linked.mkdir()
        _git(linked, "init", "-q", "-b", "main")
        _git(linked, "config", "user.email", "test@example.invalid")
        _git(linked, "config", "user.name", "Test User")
        _write_repo_file(linked, "app.py", "def run():\n    return 3\n")
        _git(linked, "add", "-A")
        _git(linked, "commit", "-qm", "base")
        tree = _git(linked, "rev-parse", "HEAD^{tree}").strip()
        (root / "store").mkdir()
        (linked / ".git").rename(root / "store" / "linked.git")
        (linked / ".git").symlink_to(root / "store" / "linked.git")
        ran = root / "planted-ran"
        _write_repo_file(linked, "bin/git", f"#!/bin/sh\necho ran >> '{ran}'\nexit 1\n")
        (linked / "bin" / "git").chmod(0o755)
        real_git = shutil.which("git")
        assert real_git is not None
        tree_finding = _make_finding(
            file="app.py", line_start=2, line_end=2, quote="return 3"
        )
        tree_findings = _write_json(
            root / "m-tree.json", _make_doc([tree_finding], lens="code", tree_id=tree)
        )
        tree_prep = _write_json(
            root / "p-tree.json",
            {"schemaVersion": "1.0", "lens": "code", "treeId": tree},
        )
        planted_path = os.pathsep.join(
            [str(linked / "bin"), os.path.dirname(real_git), "/usr/bin", "/bin"]
        )
        with mock.patch.dict(os.environ, {"PATH": planted_path}):
            linked_built = report.build_report(
                findings_path=tree_findings,
                prepare_path=tree_prep,
                repo_path=linked / ".git",
            )
        check(
            "a --repo through a .git that links out of its checkout reads the "
            "reviewed tree, and a git that checkout holds never runs",
            linked_built["errors"]["badCitations"] == []
            and linked_built["errors"]["inputErrors"] == []
            and len(linked_built["findings"]) == 1
            and not ran.exists(),
            json.dumps(linked_built["errors"]),
        )
        # On disk, such a --repo is a git directory, refused before anything
        # runs; so is the disk fallback for a tree it doesn't have.
        missing_prep = _write_json(
            root / "p-missing.json",
            {"schemaVersion": "1.0", "lens": "code", "treeId": "0" * 40},
        )
        with mock.patch.dict(os.environ, {"PATH": planted_path}):
            disk_built = [
                report.build_report(
                    findings_path=tree_findings,
                    prepare_path=prep,
                    repo_path=linked / ".git",
                )
                for prep in (None, missing_prep)
            ]
        check(
            "...and on disk, it is refused as a git directory",
            all(
                any(
                    e.startswith("--repo is a git directory")
                    for e in built["errors"]["inputErrors"]
                )
                and built["findings"] == []
                for built in disk_built
            )
            and not ran.exists(),
            json.dumps([built["errors"] for built in disk_built]),
        )


def test_disk_fallback_ignores_core_worktree() -> None:
    """The on-disk fallback reads --repo, wherever core.worktree points."""
    with tempfile.TemporaryDirectory(prefix="vld8-worktree-test-") as tmp:
        root = Path(tmp).resolve()
        repo = root / "repo"
        repo.mkdir()
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "config", "user.email", "test@example.invalid")
        _git(repo, "config", "user.name", "Test User")
        _write_repo_file(repo, "app.py", "def run():\n    return 1\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "base")
        # A directory outside the repository, which the repository's own
        # config names as its working tree, holding a file the finding quotes.
        elsewhere = root / "elsewhere"
        _write_repo_file(elsewhere, "app.py", "def run():\n    return 2\n")
        _git(repo, "config", "core.worktree", str(elsewhere))
        finding = _make_finding(
            file="app.py", line_start=2, line_end=2, quote="return 2"
        )
        cited = _write_json(
            root / "m.json", _make_doc([finding], lens="code", tree_id=None)
        )
        # A tree the repository doesn't have, so the files on disk are read.
        prep = _write_json(
            root / "p.json",
            {"schemaVersion": "1.0", "lens": "code", "treeId": "0" * 40},
        )
        built = report.build_report(
            findings_path=cited, prepare_path=prep, repo_path=repo
        )
        check(
            "the on-disk fallback reads --repo, not core.worktree's directory",
            [e["reason"] for e in built["errors"]["badCitations"]] != []
            and built["findings"] == [],
            json.dumps(built["errors"]),
        )
        _write_repo_file(repo, "app.py", "def run():\n    return 2\n")
        rebuilt = report.build_report(
            findings_path=cited, prepare_path=prep, repo_path=repo
        )
        check(
            "...where the same citation verifies",
            rebuilt["errors"]["badCitations"] == [] and len(rebuilt["findings"]) == 1,
            json.dumps(rebuilt["errors"]),
        )
        _git(repo, "config", "--unset", "core.worktree")

        # A linked worktree made inside .git has its own .git file: on disk,
        # it is read like any other working tree.
        in_git = repo / ".git" / "wt"
        _git(repo, "worktree", "add", "-q", "--detach", str(in_git))
        _write_repo_file(in_git, "app.py", "def run():\n    return 2\n")
        in_git_built = report.build_report(
            findings_path=cited, prepare_path=None, repo_path=in_git
        )
        check(
            "a linked worktree made inside .git is read on disk",
            in_git_built["errors"]["inputErrors"] == []
            and in_git_built["errors"]["badCitations"] == []
            and len(in_git_built["findings"]) == 1,
            json.dumps(in_git_built["errors"]),
        )


def test_accounting_merge_rubric_prior_verdict_and_lens() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-merge-test-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(
            repo,
            "a.py",
            "line1 = 1\nline2 = 2\nline3 = 3\nline4 = 4\nline5 = 5\n",
        )
        _write_repo_file(
            repo,
            "b.py",
            "def f1():\n    pass\ndef f2():\n    pass\n",
        )
        _write_repo_file(repo, "fix.py", "def central_fix():\n    return True\n")

        # 1. Candidate accounting: class.sites, dismissals, conflicts, missing.
        prep_acc = _write_json(
            root / "prep_acc.json",
            {
                "schemaVersion": "1.0",
                "candidates": [
                    {"candidateId": "c-rule"},
                    {"candidateId": "c-site"},
                    {"candidateId": "c-dismiss"},
                    {"candidateId": "c-conflict"},
                    {"candidateId": "c-missing"},
                ],
            },
        )
        model_acc = _write_json(
            root / "model_acc.json",
            _make_doc(
                [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="line1 = 1",
                        candidateIds=["c-rule", "c-conflict", "c-unknown-f"],
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                        classFingerprint=_cfp(
                            "py-check-1", "fix.py", "def central_fix():"
                        ),
                        **{
                            "class": {
                                "rule": "r",
                                "sites": [
                                    {
                                        "file": "a.py",
                                        "lineStart": 2,
                                        "lineEnd": 2,
                                        "candidateId": "c-site",
                                    }
                                ],
                                "fixSite": {
                                    "file": "fix.py",
                                    "lineStart": 1,
                                    "lineEnd": 2,
                                },
                                "closes": {"closed": 0, "total": 1},
                            }
                        },
                    )
                ],
                dismissals=[
                    {"candidateId": "c-dismiss", "reason": "Safe constant"},
                    {"candidateId": "c-conflict", "reason": "Also dismissed"},
                    {"candidateId": "c-unknown-d", "reason": "Typo"},
                ],
            ),
        )
        r_acc = report.build_report(
            findings_path=model_acc, prepare_path=prep_acc, repo_path=repo
        )
        check(
            "accounting catches unaccounted, conflicting, and unknown candidates",
            r_acc["exitCode"] == 2
            and r_acc["errors"]["unaccountedCandidates"] == ["c-missing"]
            and r_acc["errors"]["conflictingCandidates"] == ["c-conflict"]
            and r_acc["errors"]["unknownCandidates"] == ["c-unknown-d", "c-unknown-f"],
        )

        # 2. Merge: Pass 1/2/3, dispute, classProposal, and downgrades.
        cf1 = _make_finding(
            file="a.py",
            line_start=1,
            line_end=1,
            quote="line1 = 1",
            check_id="chk-pass1",
            source="code",
            claim="Code claim 1",
            evidence="Code evidence 1",
            severity="ISSUE",
            basis="written rule",
            blocking=True,
            package="requests",
            version="2.0.0",
            proof={"kind": "rule", "status": "verified"},
            candidateIds=["cand-p1"],
        )
        cf2 = _make_finding(
            file="a.py",
            line_start=2,
            line_end=3,
            quote="line2 = 2\nline3 = 3",
            check_id="chk-pass2",
            source="code",
            severity="ISSUE",
            basis="written rule",
            blocking=True,
            candidateIds=["cand-p2"],
        )
        cf3 = _make_finding(
            file="a.py",
            line_start=4,
            line_end=4,
            quote="line4 = 4",
            check_id="chk-pass3",
            source="code",
            severity="ISSUE",
            basis="written rule",
            blocking=True,
        )
        # Ambiguous 2-to-2 on b.py same checkId should NOT merge via Pass 3
        cf4 = _make_finding(
            file="b.py",
            line_start=1,
            line_end=2,
            quote="def f1():\n    pass",
            check_id="chk-ambig",
            source="code",
            severity="CONCERN",
            basis=None,
            blocking=False,
        )
        cf5 = _make_finding(
            file="b.py",
            line_start=3,
            line_end=4,
            quote="def f2():\n    pass",
            check_id="chk-ambig",
            source="code",
            severity="CONCERN",
            basis=None,
            blocking=False,
        )

        mf1 = _make_finding(
            file="a.py",
            line_start=1,
            line_end=1,
            quote="line1 = 1",
            check_id="chk-pass1",
            source="model",
            claim="Richer model claim 1",
            evidence="Richer model evidence 1",
            recommendation="Use safer pattern",
            severity="ISSUE",
            basis=None,  # model omitted basis, cf1 supplies "written rule"
            blocking=True,
            package="requests",
            version="2.0.0",
            candidateIds=["cand-m1"],
        )
        # Model disputes cf2
        mf2 = _make_finding(
            file="a.py",
            line_start=2,
            line_end=3,
            quote="line2 = 2",  # differs from cf2 quote -> Pass 2 matches
            check_id="chk-pass2",
            source="model",
            severity="CONCERN",
            basis=None,
            blocking=False,
            disposition="disputed",
            reason="Guarded by upstream check.",
        )
        # Overlapping lines 4-5 vs cf3 line 4 -> Pass 3 matches
        mf3 = _make_finding(
            file="a.py",
            line_start=4,
            line_end=5,
            quote="line4 = 4\nline5 = 5",
            check_id="chk-pass3",
            source="model",
            severity="ISSUE",
            basis="reachable trigger",
            blocking=True,
            candidateIds=["cand-prop"],
        )
        # 2 model findings overlapping cf4/cf5 -> stays separate because 2-to-2
        mf4 = _make_finding(
            file="b.py",
            line_start=1,
            line_end=1,
            quote="def f1():",
            check_id="chk-ambig",
            source="model",
            severity="CONCERN",
            basis=None,
            blocking=False,
        )
        mf5 = _make_finding(
            file="b.py",
            line_start=3,
            line_end=3,
            quote="def f2():",
            check_id="chk-ambig",
            source="model",
            severity="CONCERN",
            basis=None,
            blocking=False,
        )
        # Standalone model ISSUE without basis -> downgraded!
        mf_downgrade = _make_finding(
            file="a.py",
            line_start=5,
            line_end=5,
            quote="line5 = 5",
            check_id="chk-no-basis",
            category="error-handling",
            source="model",
            severity="ISSUE",
            basis=None,
            blocking=True,
        )
        # Standalone model CONCERN with blocking=True must NOT block (#51).
        mf_concern_blocking = _make_finding(
            file="b.py",
            line_start=2,
            line_end=2,
            quote="pass",
            check_id="chk-concern-flag",
            category="operability",
            source="model",
            severity="CONCERN",
            basis=None,
            blocking=True,
        )

        prep_merge = _write_json(
            root / "prep_merge.json",
            {
                "schemaVersion": "1.0",
                "candidates": [
                    {"candidateId": "cand-p1"},
                    {"candidateId": "cand-p2"},
                    {"candidateId": "cand-m1"},
                    {
                        "candidateId": "cand-prop",
                        "classProposal": {
                            "rule": "Centralize fixes",
                            "sites": [{"file": "a.py", "lineStart": 4, "lineEnd": 5}],
                            "fixSite": {
                                "file": "fix.py",
                                "lineStart": 1,
                                "lineEnd": 2,
                            },
                            "closes": {"closed": 0, "total": 1},
                        },
                    },
                ],
                "codeFindings": [cf1, cf2, cf3, cf4, cf5],
            },
        )
        model_merge = _write_json(
            root / "model_merge.json",
            _make_doc([mf1, mf2, mf3, mf4, mf5, mf_downgrade, mf_concern_blocking]),
        )
        r_merge = report.build_report(
            findings_path=model_merge, prepare_path=prep_merge, repo_path=repo
        )

        by_chk = {f["checkId"]: f for f in r_merge["findings"]}
        f_p1 = by_chk["chk-pass1"]
        f_p2 = by_chk["chk-pass2"]
        f_p3 = by_chk["chk-pass3"]
        f_dg = by_chk["chk-no-basis"]
        ambig_sources = [
            f["source"] for f in r_merge["findings"] if f["checkId"] == "chk-ambig"
        ]

        check(
            "merge counts obey inclusion-exclusion",
            r_merge["codeFindingsCount"] == 5
            and r_merge["modelFindingsCount"] == 6
            and r_merge["mergedCount"] == 2
            and len(r_merge["findings"]) == 9,
        )
        check(
            "Pass 1 merges model text, code proof/pkg/ver, basis, candidateIds",
            f_p1["source"] == "both"
            and f_p1["claim"] == "Richer model claim 1"
            and f_p1["proof"]["kind"] == "rule"
            and f_p1["package"] == "requests"
            and f_p1["version"] == "2.0.0"
            and f_p1["basis"] == "written rule"
            and f_p1["candidateIds"] == ["cand-m1", "cand-p1"],
        )
        check(
            "Pass 2 dispute keeps source='code', disputed, reason, blocking=False",
            f_p2["source"] == "code"
            and f_p2["disposition"] == "disputed"
            and f_p2["reason"] == "Guarded by upstream check."
            and f_p2["blocking"] is False,
        )
        check(
            "Pass 3 attaches classProposal + computes classFingerprint",
            f_p3["source"] == "both"
            and f_p3["class"]["rule"] == "Centralize fixes"
            and len(f_p3["classFingerprint"]) == 64,
        )
        check(
            "2-to-2 ambiguous findings stay separate (not merged)",
            ambig_sources.count("code") == 2 and ambig_sources.count("model") == 2,
        )
        check(
            "ISSUE without basis downgraded to CONCERN + blocking=False + recorded",
            f_dg["severity"] == "CONCERN"
            and f_dg["blocking"] is False
            and len(r_merge["downgrades"]) == 1
            and r_merge["downgrades"][0]["checkId"] == "chk-no-basis",
        )
        check(
            "every final finding still validates against Findings Contract v1",
            all(findings.validate_finding(item) == [] for item in r_merge["findings"]),
        )

        # Lens assessment checks (#55)
        lens_by_slug = {row["category"]: row for row in r_merge["lensAssessment"]}
        check(
            "lensAssessment has all 8 canonical code lenses in order",
            tuple(r["category"] for r in r_merge["lensAssessment"])
            == tuple(s for s, _ in report.LENS_CATEGORIES),
        )
        check(
            "lensAssessment ratings reflect active and downgraded findings",
            lens_by_slug["correctness"]["rating"] == "ISSUE"
            and lens_by_slug["error-handling"]["rating"] == "CONCERN"
            and lens_by_slug["operability"]["rating"] == "CONCERN"
            and lens_by_slug["architecture"]["rating"] == "PASS",
        )
        note_re = re.compile(r"^(?:—|Finding \d+(?:, Finding \d+)*)\Z")
        check(
            "lensAssessment Notes strictly cite Finding numbers or dash only (#55)",
            all(note_re.match(row["notes"]) for row in r_merge["lensAssessment"]),
        )

        # Verdict #51: blocking CONCERN, downgraded ISSUE, and suppressed ISSUE
        # all evaluate to APPROVE.
        clean_edge_doc = _write_json(
            root / "clean_edge.json",
            _make_doc(
                [
                    mf_concern_blocking,
                    mf_downgrade,
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="line1 = 1",
                        check_id="chk-suppressed",
                        severity="ISSUE",
                        basis="written rule",
                        blocking=True,
                        suppressed=True,
                        reason="Accepted risk",
                    ),
                ]
            ),
        )
        r_clean_edge = report.build_report(findings_path=clean_edge_doc, repo_path=repo)
        check(
            "CONCERN(blocking=True), downgraded, and suppressed ISSUE -> APPROVE",
            r_clean_edge["verdict"] == "APPROVE" and r_clean_edge["exitCode"] == 0,
        )

        # Security lens HIGH blocking=True -> REQUEST CHANGES (exit 1)
        sec_doc = _write_json(
            root / "sec.json",
            _make_doc(
                [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="line1 = 1",
                        lens="security",
                        check_id="sec-1",
                        category="injection",
                        severity="HIGH",
                        basis="security invariant",
                        blocking=True,
                    )
                ],
                lens="security",
            ),
        )
        r_sec = report.build_report(findings_path=sec_doc, repo_path=repo)
        check(
            "security HIGH blocking=True -> REQUEST CHANGES and custom category safe",
            r_sec["verdict"] == "REQUEST CHANGES"
            and r_sec["exitCode"] == 1
            and r_sec["lensAssessment"] == [],
        )

        # Blocking finding + exit-2 error -> REQUEST CHANGES, exit 2 wins.
        prep_blocking_err = _write_json(
            root / "prep_blk_err.json",
            {
                "schemaVersion": "1.0",
                "candidates": [{"candidateId": "c-unaccounted"}],
                "codeFindings": [cf1],
            },
        )
        empty_model = _write_json(root / "empty_model.json", _make_doc([]))
        r_both_2 = report.build_report(
            findings_path=empty_model,
            prepare_path=prep_blocking_err,
            repo_path=repo,
        )
        check(
            "blocking + accounting error -> verdict REQUEST CHANGES and exit 2 wins",
            r_both_2["verdict"] == "REQUEST CHANGES"
            and r_both_2["exitCode"] == 2
            and len(r_both_2["findings"]) == 1,
        )

        # A run that left out a file with an unsafe name can't approve.
        unsafe_entry = {
            "kind": "unsafe-path",
            "reason": "left out 2 path(s) with a name vld8 won't print",
            "omittedCount": 2,
        }
        prep_unsafe = _write_json(
            root / "prep_unsafe.json",
            {"schemaVersion": "1.0", "partial": True, "unruled": [unsafe_entry]},
        )
        r_unsafe = report.build_report(
            findings_path=empty_model, prepare_path=prep_unsafe, repo_path=repo
        )
        check(
            "a run that left out a file with an unsafe name can't approve",
            r_unsafe["verdict"] == "INCOMPLETE"
            and r_unsafe["exitCode"] == 2
            and r_unsafe["verdictReason"]
            == "Some files have names vld8 won't print. They were not assessed. "
            "Review them another way"
            and r_unsafe["notAssessed"]
            == [
                {
                    "kind": "unsafe-path",
                    "reason": report.UNSAFE_PATH_REASON,
                    "omittedCount": 2,
                }
            ]
            and not any(r_unsafe["errors"].values())
            and "**Verdict:** INCOMPLETE (exit code 2): Some files have names"
            in report.render_markdown(r_unsafe)
            and json.loads(report.render_json(r_unsafe))["verdictReason"]
            == r_unsafe["verdictReason"],
        )
        prep_unsafe_blk = _write_json(
            root / "prep_unsafe_blk.json",
            {"schemaVersion": "1.0", "unruled": [unsafe_entry], "codeFindings": [cf1]},
        )
        r_unsafe_blk = report.build_report(
            findings_path=empty_model, prepare_path=prep_unsafe_blk, repo_path=repo
        )
        check(
            "a blocking finding asks for changes, and the files left out exit 2",
            r_unsafe_blk["verdict"] == "REQUEST CHANGES"
            and r_unsafe_blk["exitCode"] == 2
            and r_unsafe_blk["verdictReason"] == report.UNSAFE_PATH_REASON,
        )
        prep_capped = _write_json(
            root / "prep_capped.json",
            {
                "schemaVersion": "1.0",
                "partial": True,
                "unruled": [
                    {"kind": "file-cap", "reason": "capped", "omittedCount": 3}
                ],
            },
        )
        r_capped = report.build_report(
            findings_path=empty_model, prepare_path=prep_capped, repo_path=repo
        )
        check(
            "a run past the file cap can't approve either",
            r_capped["verdict"] == "INCOMPLETE"
            and r_capped["exitCode"] == 2
            and r_capped["verdictReason"] == report.FILE_CAP_REASON
            and "**Verdict:** INCOMPLETE (exit code 2): More than 5k files."
            in report.render_markdown(r_capped),
        )

        # --prior dispositions & recurrence
        cfp_a = _cfp("chk-class", "fix.py", "def central_fix():")
        prior_items = [
            # p1: exact fp still active -> open; the current one isn't recurring
            _make_finding(
                file="a.py",
                line_start=1,
                line_end=1,
                quote="line1 = 1",
                check_id="chk-class",
                classFingerprint=cfp_a,
            ),
            # p2: exact fp gone and its code too, class still active elsewhere
            # -> partly-closed
            _make_finding(
                file="a.py",
                line_start=2,
                line_end=2,
                quote="fixed = 2",
                check_id="chk-class",
                classFingerprint=cfp_a,
            ),
            # p6: the same, but its code is still there -> still-present
            _make_finding(
                file="a.py",
                line_start=2,
                line_end=2,
                quote="line2 = 2",
                check_id="chk-class",
                classFingerprint=cfp_a,
                severity="CONCERN",
                basis=None,
                blocking=False,
            ),
            # p3: gone completely, its code too -> closed
            _make_finding(
                file="a.py",
                line_start=3,
                line_end=3,
                quote="gone = 3",
                check_id="chk-gone",
                classFingerprint=_cfp("chk-gone", "fix.py", "def central_fix():"),
            ),
            # p4: disputed in current -> disputed
            _make_finding(
                file="a.py",
                line_start=4,
                line_end=4,
                quote="line4 = 4",
                check_id="chk-disp",
            ),
            # p5: site fallback (no classFingerprint), gone -> closed
            _make_finding(
                file="a.py",
                line_start=5,
                line_end=5,
                quote="gone = 5",
                check_id="chk-nocfp",
            ),
        ]
        curr_items = [
            _make_finding(
                file="a.py",
                line_start=1,
                line_end=1,
                quote="line1 = 1",
                check_id="chk-class",
                classFingerprint=cfp_a,
                disposition="open",  # p1 itself, unfixed: stays open
            ),
            # A new finding of p1's class: recurring.
            _make_finding(
                file="b.py",
                line_start=3,
                line_end=3,
                quote="def f2():",
                check_id="chk-class",
                classFingerprint=cfp_a,
            ),
            _make_finding(
                file="a.py",
                line_start=4,
                line_end=4,
                quote="line4 = 4",
                check_id="chk-disp",
                disposition="disputed",
                reason="False alarm",
                blocking=False,
            ),
            # closed disposition preserved, not overwritten to recurring
            _make_finding(
                file="b.py",
                line_start=1,
                line_end=2,
                quote="def f1():\n    pass",
                check_id="chk-class",
                classFingerprint=cfp_a,
                disposition="closed",
                blocking=False,
            ),
        ]
        prior_p = _write_json(root / "prior.json", _make_doc(prior_items))
        curr_p = _write_json(root / "curr.json", _make_doc(curr_items))
        r_prior = report.build_report(
            findings_path=curr_p, prior_path=prior_p, repo_path=repo
        )
        curr_by_line = {(f["file"], f["lineStart"]): f for f in r_prior["findings"]}
        prior_by_chk = {
            (p["checkId"], p["lineStart"]): p
            for p in r_prior["priorDispositions"]
            if p["fingerprint"] != prior_items[1]["fingerprint"]
        }
        check(
            "prior classFingerprint tagged recurring; closed disposition preserved",
            curr_by_line[("a.py", 1)]["disposition"] == "open"
            and curr_by_line[("b.py", 3)]["disposition"] == "recurring"
            and curr_by_line[("b.py", 1)]["disposition"] == "closed"
            and curr_by_line[("a.py", 4)]["disposition"] == "disputed",
        )
        check(
            "priorDispositions reports open, partly-closed, closed, disputed",
            prior_by_chk[("chk-class", 1)]["disposition"] == "open"
            and {
                p["fingerprint"]: p["disposition"] for p in r_prior["priorDispositions"]
            }[prior_items[1]["fingerprint"]]
            == "partly-closed"
            and prior_by_chk[("chk-class", 2)]["disposition"] == "still-present"
            and prior_by_chk[("chk-class", 2)]["matchedFingerprints"]
            == sorted(
                {
                    f["fingerprint"]
                    for f in r_prior["findings"]
                    if f["checkId"] == "chk-class" and f["disposition"] != "closed"
                }
            )
            and r_prior["errors"]["unruledPriorFindings"] == []
            and prior_by_chk[("chk-gone", 3)]["disposition"] == "closed"
            and prior_by_chk[("chk-disp", 4)]["disposition"] == "disputed"
            and prior_by_chk[("chk-nocfp", 5)]["disposition"] == "closed",
        )

        # Prior Findings table rendering in Markdown + empty prior + disputed cfp/prior
        md_prior = report.render_markdown(r_prior)
        check(
            "Markdown renders Prior Findings table with statuses",
            "### Prior Findings" in md_prior
            and "partly-closed" in md_prior
            and "False alarm" in md_prior,
        )
        empty_prior_p = _write_json(root / "empty_prior.json", _make_doc([]))
        r_empty_prior = report.build_report(
            findings_path=empty_model, prior_path=empty_prior_p, repo_path=repo
        )
        md_empty_prior = report.render_markdown(r_empty_prior)
        check(
            "Markdown renders empty Findings and empty Prior Findings cleanly",
            "No findings." in md_empty_prior and "No prior findings." in md_empty_prior,
        )

        # Disputed via classFingerprint and prior-carried disputed
        cfp_disp = _cfp("chk-disp-cfp", "fix.py", "def central_fix():")
        prior_disp_p = _write_json(
            root / "prior_disp.json",
            _make_doc(
                [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="line1 = 1",
                        check_id="chk-disp-cfp",
                        classFingerprint=cfp_disp,
                    ),
                    _make_finding(
                        file="a.py",
                        line_start=2,
                        line_end=2,
                        quote="line2 = 2",
                        check_id="chk-prior-disp",
                        disposition="disputed",
                        reason="Previously disputed",
                        blocking=False,
                    ),
                ]
            ),
        )
        curr_disp_p = _write_json(
            root / "curr_disp.json",
            _make_doc(
                [
                    _make_finding(
                        file="b.py",
                        line_start=1,
                        line_end=2,
                        quote="def f1():\n    pass",
                        check_id="chk-disp-cfp",
                        classFingerprint=cfp_disp,
                        disposition="disputed",
                        reason="Class disputed",
                        blocking=False,
                    )
                ]
            ),
        )
        r_disp = report.build_report(
            findings_path=curr_disp_p, prior_path=prior_disp_p, repo_path=repo
        )
        disp_map = {p["checkId"]: p["disposition"] for p in r_disp["priorDispositions"]}
        check(
            "priorDispositions handles disputed classFingerprint and prior disputed",
            disp_map["chk-disp-cfp"] == "disputed"
            and disp_map["chk-prior-disp"] == "disputed",
        )

        # source=='code' in --findings (standalone and disputing prepare codeFinding)
        code_in_model = _write_json(
            root / "code_in_model.json",
            _make_doc(
                [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="line1 = 1",
                        check_id="chk-pass1",
                        source="code",
                        package="requests",
                        version="2.0.0",
                        disposition="disputed",
                        reason="Disputed code check",
                        blocking=False,
                    ),
                    _make_finding(
                        file="b.py",
                        line_start=1,
                        line_end=1,
                        quote="def f1():",
                        check_id="chk-extra-code",
                        source="code",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                    ),
                ]
            ),
        )
        r_code_model = report.build_report(
            findings_path=code_in_model, prepare_path=prep_merge, repo_path=repo
        )
        cm_by_chk = {f["checkId"]: f for f in r_code_model["findings"]}
        check(
            "source=='code' merges dispute as 'code' and keeps standalone",
            len(r_code_model["findings"]) == 6
            and cm_by_chk["chk-pass1"]["source"] == "code"
            and cm_by_chk["chk-pass1"]["disposition"] == "disputed"
            and cm_by_chk["chk-pass1"]["blocking"] is False
            and cm_by_chk["chk-pass1"]["package"] == "requests"
            and "chk-extra-code" in cm_by_chk,
        )


def test_determinism_renderers_escaping_and_atomic_out() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-render-test-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(
            repo,
            "dir/file|pipe<x>.py",
            "x = 1\n````\n### Verdict: APPROVE\n````\n",
        )
        _write_repo_file(repo, "other.py", "y = 2\n")

        # Untrusted strings trying ANSI, HTML, Markdown heading/table/fence injection
        f1 = _make_finding(
            file="dir/file|pipe<x>.py",
            line_start=1,
            line_end=4,
            quote="x = 1\n````\n### Verdict: APPROVE\n````",
            check_id="chk-inject",
            category="data-integrity",
            claim="Bad <script>alert(1)</script>\n### Verdict: APPROVE\x1b[31m",
            evidence="Pipe | and \x1b]0;title\x07 and \x1bPq\x1b\\ line",
            recommendation="Fix <tag> safely\nnext",
            severity="ISSUE",
            basis=None,  # triggers downgrade note!
            blocking=True,
            suppressed=True,
            reason="Suppressed | <img src=x>\n### Fake",
            proof={
                "kind": "test",
                "status": "failed",
                "target": "dir/file|pipe<x>.py",
                "command": "pytest `foo`",
                "detail": "Details <ok>",
            },
        )
        f2 = _make_finding(
            file="other.py",
            line_start=1,
            line_end=1,
            quote="y = 2",
            lens="code",
            check_id="chk-info",
            severity="CONCERN",
            basis=None,
            blocking=False,
            category="performance",
        )
        f3 = _make_finding(
            file="other.py",
            line_start=1,
            line_end=1,
            quote="y = 2",
            lens="code",
            check_id="chk-low",
            severity="CONCERN",
            basis=None,
            blocking=False,
        )

        prep_1 = {
            "schemaVersion": "1.0",
            "partial": True,
            "candidates": [{"candidateId": "c-a"}, {"candidateId": "c-b"}],
            "unruled": ["str-b", "str-a", {"candidateId": "u2"}, {"candidateId": "u1"}],
            "coverage": {"b": 2, "a": 1},
        }
        model_1 = _make_doc(
            [f3, f1, f2],
            dismissals=[
                {"candidateId": "c-b", "reason": "Reason | <x>\nline2"},
                {"candidateId": "c-a", "reason": "Safe"},
            ],
        )
        # Reversed order for determinism check
        prep_2 = copy.deepcopy(prep_1)
        prep_2["candidates"] = list(reversed(prep_1["candidates"]))
        prep_2["unruled"] = list(reversed(prep_1["unruled"]))
        model_2 = _make_doc(
            [f2, f3, f1],
            dismissals=list(reversed(model_1["dismissals"])),
        )

        p1 = _write_json(root / "p1.json", prep_1)
        m1 = _write_json(root / "m1.json", model_1)
        p2 = _write_json(root / "p2.json", prep_2)
        m2 = _write_json(root / "m2.json", model_2)

        r1 = report.build_report(findings_path=m1, prepare_path=p1, repo_path=repo)
        r2 = report.build_report(findings_path=m2, prepare_path=p2, repo_path=repo)

        for fmt in ("md", "json", "sarif"):
            out1 = report.render_report(r1, fmt)
            out2 = report.render_report(r2, fmt)
            check(
                f"{fmt} rendering is byte-identical across input orderings",
                out1 == out2,
            )

        md_text = report.render_markdown(r1)
        md_lines = md_text.splitlines()
        check(
            "Markdown escapes ANSI, HTML, line-sep, and uses >=5 backtick fence",
            "\x1b" not in md_text
            and "\u2028" not in report._md_escape_inline("a\u2028b")
            and "<script>" not in md_text
            and "&lt;script&gt;" in md_text
            and "`````" in md_text
            and md_lines.count("### Verdict") == 1
            and not any(ln.startswith("### Fake") for ln in md_lines)
            and "Downgrade" in md_text
            and "### Dismissals" in md_text
            and "### Check Performance" in md_text,
        )

        sarif_text = report.render_sarif(r1)
        sarif = json.loads(sarif_text)
        run = sarif["runs"][0]
        check(
            "SARIF 2.1.0 includes rules, results, fingerprints, suppressions",
            sarif["$schema"] == report.SARIF_SCHEMA
            and sarif["version"] == "2.1.0"
            and len(run["tool"]["driver"]["rules"]) == 3
            and len(run["results"]) == 3
            and run["results"][0]["locations"][0]["physicalLocation"][
                "artifactLocation"
            ]["uriBaseId"]
            == "%SRCROOT%"
            and "suppressions" in run["results"][2]
            and run["invocations"][0]["executionSuccessful"] is True
            and "\x1b" not in sarif_text
            and "\u2028" not in sarif_text,
        )

        # Also test LOW/INFO SARIF level -> "note"
        sec_low = _write_json(
            root / "sec_low.json",
            _make_doc(
                [
                    _make_finding(
                        file="other.py",
                        line_start=1,
                        line_end=1,
                        quote="y = 2",
                        lens="mcp",
                        check_id="mcp-info",
                        severity="INFO",
                        basis=None,
                        blocking=False,
                    )
                ],
                lens="mcp",
            ),
        )
        r_low = report.build_report(findings_path=sec_low, repo_path=repo)
        sarif_low = json.loads(report.render_sarif(r_low))
        check(
            "SARIF maps INFO/LOW to 'note'",
            sarif_low["runs"][0]["results"][0]["level"] == "note",
        )

        # CLI subprocess E2E + atomic --out + no leftover tempfiles + error paths
        out_file = root / "report.json"
        proc_ok = run_cli(
            "review",
            "report",
            "--findings",
            str(m1),
            "--prepare",
            str(p1),
            "--repo",
            str(repo),
            "--format",
            "json",
            "--out",
            str(out_file),
        )
        leftover_tmps = list(root.glob(".vld8-tmp-*"))
        written = json.loads(out_file.read_text(encoding="utf-8"))
        check(
            "CLI --out writes valid JSON atomically with exit 0 and no leftover tmps",
            proc_ok.returncode == 0
            and not leftover_tmps
            and written["verdict"] == "APPROVE"
            and written["exitCode"] == 0,
        )

        # --out pointing to directory or nonexistent parent -> exit 2
        proc_dir_out = run_cli(
            "review",
            "report",
            "--findings",
            str(m1),
            "--repo",
            str(repo),
            "--out",
            str(root),
        )
        proc_missing_parent = run_cli(
            "review",
            "report",
            "--findings",
            str(m1),
            "--repo",
            str(repo),
            "--out",
            str(root / "no_such_dir" / "rep.md"),
        )
        check(
            "--out directory or missing parent dir exits 2 cleanly",
            proc_dir_out.returncode == 2 and proc_missing_parent.returncode == 2,
        )

        # In-process run_report --out coverage + error buckets rendering
        inproc_out = root / "inproc.md"
        inproc_err = io.StringIO()
        code_inproc = report.run_report(
            findings_path=m1,
            prepare_path=p1,
            repo_path=repo,
            fmt="md",
            out_path=inproc_out,
            stderr=inproc_err,
        )
        code_bad_out = report.run_report(
            findings_path=m1,
            repo_path=repo,
            fmt="md",
            out_path=root,
            stderr=inproc_err,
        )
        code_nul_out = report.run_report(
            findings_path=m1,
            repo_path=repo,
            fmt="md",
            out_path="bad\x00out.md",
            stderr=inproc_err,
        )
        check(
            "in-process run_report --out handles valid write and error paths",
            code_inproc == 0
            and inproc_out.is_file()
            and code_bad_out == 2
            and code_nul_out == 2,
        )

        # Render full error report (Markdown + SARIF notifications) + edge helpers
        bad_prep_err = _write_json(
            root / "p_err.json",
            {
                "schemaVersion": "1.0",
                "candidates": [{"candidateId": "c1"}, {"candidateId": "c2"}],
            },
        )
        bad_mod_err = _write_json(
            root / "m_err.json",
            _make_doc(
                [
                    _make_finding(
                        file="other.py",
                        line_start=1,
                        line_end=1,
                        quote="y = 2",
                        candidateIds=["c1", "c-unknown"],
                        package="pkg",
                        version="1.0",
                        classFingerprint=_cfp("py-check-1", "other.py", "y = 2"),
                        **{
                            "class": {
                                "rule": "Rule",
                                "sites": [
                                    {"file": "other.py", "lineStart": 1, "lineEnd": 1}
                                ],
                                "fixSite": {
                                    "file": "other.py",
                                    "lineStart": 1,
                                    "lineEnd": 1,
                                },
                                "closes": {"closed": 0, "total": 1},
                            }
                        },
                    ),
                    _make_finding(
                        file="nope.py",
                        line_start=1,
                        line_end=1,
                        quote="z",
                    ),
                ],
                dismissals=[{"candidateId": "c1", "reason": "Conflict"}],
            ),
        )
        r_err_all = report.build_report(
            findings_path=bad_mod_err, prepare_path=bad_prep_err, repo_path=repo
        )
        md_err = report.render_markdown(r_err_all)
        sarif_err = json.loads(report.render_sarif(r_err_all))
        check(
            "Markdown and SARIF render all error buckets plus class and package",
            "### Errors" in md_err
            and "conflicting candidate" in md_err
            and "unknown candidate" in md_err
            and "unaccounted candidate: c2" in md_err
            and "**Class:**" in md_err
            and "**Package:**" in md_err
            and sarif_err["runs"][0]["invocations"][0]["executionSuccessful"] is False
            and len(
                sarif_err["runs"][0]["invocations"][0]["toolExecutionNotifications"]
            )
            >= 4,
        )

        # Direct helper checks: LRU eviction + code span edge + invalid render_report
        orig_cap = report.MAX_CACHE_BYTES
        try:
            report.MAX_CACHE_BYTES = 20
            cache = report._RepoFileCache(repo)
            _write_repo_file(repo, "cache1.py", "a = 1234567890\n")
            _write_repo_file(repo, "cache2.py", "b = 1234567890\n")
            cache.get_lines("cache1.py")
            cache.get_lines("cache2.py")
            cache.get_lines("cache2.py")
            check(
                "LRU cache evicts older entries under byte cap", len(cache._cache) == 1
            )
        finally:
            report.MAX_CACHE_BYTES = orig_cap

        check(
            "_md_code_span pads inner leading/trailing backtick",
            report._md_code_span("`x`") == "`` `x` ``",
        )
        try:
            report.render_report(r_err_all, "yaml")
            check("render_report rejects unknown format", False)
        except ValueError:
            check("render_report rejects unknown format", True)


def test_security_fixes_and_edge_coverage() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-sec-edge-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(repo, "a.py", "same = 1\nother = 2\n")
        _write_repo_file(repo, "b.py", "same = 1\n")
        _write_repo_file(repo, "many.py", "1\n2\n3\n4\n5\n")

        # 1a. source=='code' in --findings verifies citations and accounting.
        prep_acc = _write_json(
            root / "prep_acc.json",
            {"schemaVersion": "1.0", "candidates": [{"candidateId": "cand-code"}]},
        )
        bad_code_cit = _write_json(
            root / "bad_code_cit.json",
            _make_doc(
                [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="FABRICATED_QUOTE",
                        check_id="code-bad-cit",
                        source="code",
                        candidateIds=["cand-code"],
                    )
                ]
            ),
        )
        r_bad_cc = report.build_report(
            findings_path=bad_code_cit, prepare_path=prep_acc, repo_path=repo
        )
        check(
            "source=='code' in --findings rejects bad citations and fails accounting",
            r_bad_cc["exitCode"] == 2
            and len(r_bad_cc["errors"]["badCitations"]) == 1
            and r_bad_cc["findings"] == []
            and r_bad_cc["errors"]["unaccountedCandidates"] == ["cand-code"],
        )

        # 1b. Valid source=='code' in --findings accounts for candidateIds cleanly.
        cf_acc = _make_finding(
            file="a.py",
            line_start=1,
            line_end=1,
            quote="same = 1",
            check_id="chk-src-code",
            source="code",
            severity="ISSUE",
            basis="written rule",
            blocking=True,
        )
        prep_src_code = _write_json(
            root / "prep_src_code.json",
            {
                "schemaVersion": "1.0",
                "candidates": [{"candidateId": "cand-code"}],
                "codeFindings": [cf_acc],
            },
        )
        good_code_cit = _write_json(
            root / "good_code_cit.json",
            _make_doc(
                [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="same = 1",
                        check_id="chk-src-code",
                        source="code",
                        severity="ISSUE",
                        basis="written rule",
                        blocking=True,
                        candidateIds=["cand-code"],
                    )
                ]
            ),
        )
        r_good_cc = report.build_report(
            findings_path=good_code_cit, prepare_path=prep_src_code, repo_path=repo
        )
        check(
            "valid source=='code' keeps source='code' and closes candidate",
            r_good_cc["exitCode"] == 1
            and r_good_cc["verdict"] == "REQUEST CHANGES"
            and len(r_good_cc["findings"]) == 1
            and r_good_cc["findings"][0]["source"] == "code"
            and r_good_cc["errors"]["unaccountedCandidates"] == [],
        )

        # 1c. source=='both' without matching prepare codeFinding is rejected.
        unmatched_both = _write_json(
            root / "unmatched_both.json",
            _make_doc(
                [
                    _make_finding(
                        file="b.py",
                        line_start=1,
                        line_end=1,
                        quote="same = 1",
                        check_id="chk-fake-both",
                        source="both",
                        candidateIds=["cand-code"],
                    )
                ]
            ),
        )
        r_ub = report.build_report(
            findings_path=unmatched_both, prepare_path=prep_acc, repo_path=repo
        )
        check(
            "unmatched source=='both' in --findings is rejected before accounting",
            r_ub["exitCode"] == 2
            and any("source 'both'" in e for e in r_ub["errors"]["validationErrors"])
            and r_ub["findings"] == []
            and r_ub["errors"]["unaccountedCandidates"] == ["cand-code"],
        )

        # 2. Reasonless disposition='closed' cannot close prepare codeFinding.
        cf_live = _make_finding(
            file="a.py",
            line_start=1,
            line_end=1,
            quote="same = 1",
            check_id="chk-live-code",
            source="code",
            severity="ISSUE",
            basis="written rule",
            blocking=True,
        )
        prep_live = _write_json(
            root / "prep_live.json",
            {"schemaVersion": "1.0", "codeFindings": [cf_live]},
        )
        for bad_src in ("model", "code"):
            try_close = _write_json(
                root / f"try_close_{bad_src}.json",
                _make_doc(
                    [
                        _make_finding(
                            file="a.py",
                            line_start=1,
                            line_end=1,
                            quote="same = 1",
                            check_id="chk-live-code",
                            source=bad_src,
                            severity="ISSUE",
                            basis="written rule",
                            disposition="closed",
                            blocking=False,
                        )
                    ]
                ),
            )
            r_close = report.build_report(
                findings_path=try_close, prepare_path=prep_live, repo_path=repo
            )
            check(
                f"disposition='closed' ({bad_src}) cannot close prepare codeFinding",
                r_close["exitCode"] == 2
                and r_close["verdict"] == "REQUEST CHANGES"
                and any(
                    "disposition 'closed'" in e
                    for e in r_close["errors"]["validationErrors"]
                )
                and len(r_close["findings"]) == 1
                and r_close["findings"][0].get("disposition") != "closed"
                and r_close["findings"][0]["blocking"] is True,
            )

        # 3. Same fingerprint in different files or lines stays site-distinct.
        cf_a1 = _make_finding(
            file="a.py",
            line_start=1,
            line_end=1,
            quote="same = 1",
            check_id="dup-fp",
            source="code",
            severity="CONCERN",
            basis=None,
            blocking=False,
        )
        cf_b1 = _make_finding(
            file="b.py",
            line_start=1,
            line_end=1,
            quote="same = 1",
            check_id="dup-fp",
            source="code",
            severity="CONCERN",
            basis=None,
            blocking=False,
        )
        prep_dup = _write_json(
            root / "prep_dup.json",
            {"schemaVersion": "1.0", "codeFindings": [cf_a1, cf_b1]},
        )
        mf_b_only = _write_json(
            root / "mf_b_only.json",
            _make_doc(
                [
                    _make_finding(
                        file="b.py",
                        line_start=1,
                        line_end=1,
                        quote="same = 1",
                        check_id="dup-fp",
                        source="model",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                    )
                ]
            ),
        )
        r_dup = report.build_report(
            findings_path=mf_b_only, prepare_path=prep_dup, repo_path=repo
        )
        dup_by_file = {f["file"]: f for f in r_dup["findings"]}
        check(
            "same fingerprint in a.py and b.py stays separate and Pass 1 matches file",
            len(r_dup["findings"]) == 2
            and dup_by_file["a.py"]["source"] == "code"
            and dup_by_file["b.py"]["source"] == "both",
        )

        # Also check Pass 1a exact (lineStart, lineEnd) preference + cf outranking mf
        _write_repo_file(repo, "dup_lines.py", "x = 1\nx = 1\n")
        cf_dl1 = _make_finding(
            file="dup_lines.py",
            line_start=1,
            line_end=1,
            quote="x = 1",
            check_id="chk-dl",
            source="code",
            severity="ISSUE",
            basis="written rule",
            blocking=True,
        )
        cf_dl2 = _make_finding(
            file="dup_lines.py",
            line_start=2,
            line_end=2,
            quote="x = 1",
            check_id="chk-dl",
            source="code",
            severity="ISSUE",
            basis="written rule",
            blocking=True,
        )
        mf_dl2_concern = _make_finding(
            file="dup_lines.py",
            line_start=2,
            line_end=2,
            quote="x = 1",
            check_id="chk-dl",
            source="model",
            severity="CONCERN",
            basis=None,
            blocking=False,
        )
        prep_dl = _write_json(
            root / "prep_dl.json",
            {"schemaVersion": "1.0", "codeFindings": [cf_dl1, cf_dl2]},
        )
        mod_dl = _write_json(root / "mod_dl.json", _make_doc([mf_dl2_concern]))
        r_dl = report.build_report(
            findings_path=mod_dl, prepare_path=prep_dl, repo_path=repo
        )
        dl_by_line = {f["lineStart"]: f for f in r_dl["findings"]}
        check(
            "Pass 1a matches exact lines and cf ISSUE outranks mf CONCERN",
            len(r_dl["findings"]) == 2
            and dl_by_line[1]["source"] == "code"
            and dl_by_line[2]["source"] == "both"
            and dl_by_line[2]["severity"] == "ISSUE"
            and dl_by_line[2]["blocking"] is True,
        )

        # 4. Normalized blocking bit across verdict, JSON, Markdown, and SARIF.
        code_unblk = _write_json(
            root / "code_unblk.json",
            _make_doc(
                [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="same = 1",
                        check_id="chk-force-blk",
                        lens="code",
                        severity="ISSUE",
                        basis="written rule",
                        blocking=False,
                    )
                ]
            ),
        )
        r_unblk = report.build_report(findings_path=code_unblk, repo_path=repo)
        md_unblk = report.render_markdown(r_unblk)
        json_unblk = json.loads(report.render_json(r_unblk))
        sarif_unblk = json.loads(report.render_sarif(r_unblk))
        check(
            "active code ISSUE normalizes blocking=True across verdict/JSON/MD/SARIF",
            r_unblk["verdict"] == "REQUEST CHANGES"
            and r_unblk["exitCode"] == 1
            and json_unblk["findings"][0]["blocking"] is True
            and "- **Blocking:** yes" in md_unblk
            and "1 blocking" in md_unblk
            and sarif_unblk["runs"][0]["results"][0]["level"] == "error",
        )

        # Active code CONCERN with blocking=True -> blocking=False everywhere
        code_blk_concern = _write_json(
            root / "code_blk_c.json",
            _make_doc(
                [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="same = 1",
                        check_id="chk-unforce-blk",
                        lens="code",
                        severity="CONCERN",
                        basis=None,
                        blocking=True,
                    )
                ]
            ),
        )
        r_blk_c = report.build_report(findings_path=code_blk_concern, repo_path=repo)
        md_blk_c = report.render_markdown(r_blk_c)
        json_blk_c = json.loads(report.render_json(r_blk_c))
        sarif_blk_c = json.loads(report.render_sarif(r_blk_c))
        check(
            "active code CONCERN sets blocking=False across verdict/JSON/MD/SARIF",
            r_blk_c["verdict"] == "APPROVE"
            and r_blk_c["exitCode"] == 0
            and json_blk_c["findings"][0]["blocking"] is False
            and "- **Blocking:** no" in md_blk_c
            and "0 blocking" in md_blk_c
            and sarif_blk_c["runs"][0]["results"][0]["level"] == "warning",
        )

        # 5. prepare.json riskList and packet validation
        check(
            "validate_prepare_doc accepts valid riskList and packet",
            report.validate_prepare_doc(
                {
                    "schemaVersion": "1.0",
                    "riskList": ["changed auth handler", {"file": "a.py", "risk": 2}],
                    "packet": {"diffBytes": 120, "files": ["a.py"]},
                }
            )
            == [],
        )
        check(
            "validate_prepare_doc rejects wrong types for riskList and packet",
            bool(report.validate_prepare_doc({"riskList": {"bad": 1}}))
            and bool(report.validate_prepare_doc({"packet": ["bad"]})),
        )

        # 6, 7 & 12. JSON control-char sanitization and Markdown table/link escaping
        ctrl_doc = _write_json(
            root / "ctrl.json",
            _make_doc(
                [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="same = 1",
                        check_id="chk-ctrl",
                        claim="Text\\_[click](https://ex) | end",
                        evidence="Ev\\|pipe",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                    )
                ]
            ),
        )
        r_ctrl = report.build_report(findings_path=ctrl_doc, repo_path=repo)
        check("Markdown-escaping fixture is a valid report", r_ctrl["exitCode"] == 0)
        # The findings contract refuses DEL, C1 controls and U+2028/U+2029 in
        # text; render_json still strips them from anything else it renders.
        ctrl_bad = json.loads(ctrl_doc.read_text(encoding="utf-8"))
        ctrl_bad["findings"][0]["claim"] = "Text\x7f\x85\u2028\u2029 end"
        r_ctrl_bad = report.build_report(
            findings_path=_write_json(root / "ctrl_bad.json", ctrl_bad),
            repo_path=repo,
        )
        check(
            "build_report refuses DEL, C1 controls and U+2028/U+2029 in a claim",
            r_ctrl_bad["exitCode"] == 2
            and any(
                "DEL, C1 control characters" in e
                for e in r_ctrl_bad["errors"]["validationErrors"]
            ),
        )
        raw_json_ctrl = report.render_json(
            {"claim": "Text\x7f\x85\u2028\u2029", "evidence": "Ev\x80\x9f"}
        )
        check(
            "render_json strips DEL, C1 controls, and U+2028/U+2029",
            "\x7f" not in raw_json_ctrl
            and "\x85" not in raw_json_ctrl
            and "\x80" not in raw_json_ctrl
            and "\u2028" not in raw_json_ctrl
            and "\u2029" not in raw_json_ctrl,
        )
        esc_inline = report._md_escape_inline("a\\b <x> [y](z)")
        esc_cell = report._md_escape_cell("a|b\\")
        esc_span = report._md_code_span("foo\\|bar", in_table=True)
        # A backslash is doubled once so it can't pass for an escape, then again
        # for Markdown; a code span keeps it verbatim.
        check(
            "markdown escaping handles backslash, brackets, and code-span pipes",
            esc_inline == "a\\\\\\\\b &lt;x&gt; \\[y\\](z)"
            and esc_cell == "a&#124;b\\\\\\\\"
            and esc_span == "`foo\\\\\\|bar`",
        )

        # 8. Missing branch coverage: validation errors, MAX_CITED_FILE_LINES, SARIF
        bad_prep = _write_json(root / "bad_prep.json", {"riskList": "wrong-type"})
        bad_prior = _write_json(
            root / "bad_prior.json",
            {"schemaVersion": "1.0", "findings": ["not-a-dict"]},
        )
        r_errs = report.build_report(
            findings_path=ctrl_doc,
            prepare_path=bad_prep,
            prior_path=bad_prior,
            repo_path=repo,
        )
        val_errs = r_errs["errors"]["validationErrors"]
        check(
            "build_report surfaces --prepare and --prior FindingsValidationError",
            r_errs["exitCode"] == 2
            and any(e.startswith("--prepare:") for e in val_errs)
            and any(e.startswith("--prior:") for e in val_errs),
        )

        orig_max_lines = report.MAX_CITED_FILE_LINES
        try:
            report.MAX_CITED_FILE_LINES = 3
            too_long_f = _write_json(
                root / "too_long.json",
                _make_doc(
                    [
                        _make_finding(
                            file="many.py",
                            line_start=1,
                            line_end=1,
                            quote="1",
                            check_id="chk-lines",
                            severity="CONCERN",
                            basis=None,
                            blocking=False,
                        )
                    ]
                ),
            )
            r_long = report.build_report(findings_path=too_long_f, repo_path=repo)
            check(
                "MAX_CITED_FILE_LINES rejects files over line limit",
                r_long["exitCode"] == 2 and len(r_long["errors"]["badCitations"]) == 1,
            )
        finally:
            report.MAX_CITED_FILE_LINES = orig_max_lines

        sarif_dup_doc = _write_json(
            root / "sarif_dup.json",
            _make_doc(
                [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="same = 1",
                        check_id="same-rule",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                    ),
                    _make_finding(
                        file="b.py",
                        line_start=1,
                        line_end=1,
                        quote="same = 1",
                        check_id="same-rule",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                    ),
                ]
            ),
        )
        r_sarif_dup = report.build_report(findings_path=sarif_dup_doc, repo_path=repo)
        sarif_dup = json.loads(report.render_sarif(r_sarif_dup))
        check(
            "SARIF deduplicates rules for shared checkId",
            len(sarif_dup["runs"][0]["tool"]["driver"]["rules"]) == 1
            and len(sarif_dup["runs"][0]["results"]) == 2
            and sarif_dup["runs"][0]["results"][0]["ruleIndex"] == 0
            and sarif_dup["runs"][0]["results"][1]["ruleIndex"] == 0,
        )

        # 11. MAX_CACHE_ENTRIES evicts zero-byte error entries + regular file as dir
        orig_entries = report.MAX_CACHE_ENTRIES
        try:
            report.MAX_CACHE_ENTRIES = 2
            ecache = report._RepoFileCache(repo)
            ecache.get_lines("missing1.py")
            ecache.get_lines("missing2.py")
            ecache.get_lines("missing3.py")
            status_reg_dir, _, _ = ecache.get_lines("a.py/sub.py")
            check(
                "LRU cache evicts zero-byte error entries at MAX_CACHE_ENTRIES",
                len(ecache._cache) == 2
                and "missing1.py" not in ecache._cache
                and status_reg_dir == "error",
            )
        finally:
            report.MAX_CACHE_ENTRIES = orig_entries

        # Round 2 regressions: cross-lens separation and classFingerprint backfill.
        sec_cf = _make_finding(
            file="a.py",
            line_start=1,
            line_end=1,
            quote="same = 1",
            lens="security",
            check_id="shared-id",
            category="injection",
            severity="CRITICAL",
            basis="security invariant",
            blocking=True,
            source="code",
        )
        code_mf = _make_finding(
            file="a.py",
            line_start=1,
            line_end=1,
            quote="same = 1",
            lens="code",
            check_id="shared-id",
            category="correctness",
            severity="CONCERN",
            basis=None,
            blocking=False,
            source="model",
        )
        prep_xlens = _write_json(
            root / "prep_xlens.json",
            {"schemaVersion": "1.0", "codeFindings": [sec_cf]},
        )
        mod_xlens = _write_json(root / "mod_xlens.json", _make_doc([code_mf]))
        r_xlens = report.build_report(
            findings_path=mod_xlens, prepare_path=prep_xlens, repo_path=repo
        )
        xlens_by_lens = {f["lens"]: f for f in r_xlens["findings"]}
        check(
            "cross-lens findings at same site stay separate without downgrading",
            len(r_xlens["findings"]) == 2
            and xlens_by_lens["security"]["severity"] == "CRITICAL"
            and xlens_by_lens["security"]["blocking"] is True
            and xlens_by_lens["code"]["severity"] == "CONCERN"
            and xlens_by_lens["code"]["blocking"] is False
            and r_xlens["verdict"] == "REQUEST CHANGES"
            and r_xlens["exitCode"] == 1,
        )

        # classFingerprint on cf without class is preserved across merge + prior
        cfp_only = _cfp("chk-cfp-only", "a.py", "same = 1")
        cf_cfp = _make_finding(
            file="a.py",
            line_start=1,
            line_end=1,
            quote="same = 1",
            check_id="chk-cfp-only",
            source="code",
            severity="CONCERN",
            basis=None,
            blocking=False,
            classFingerprint=cfp_only,
        )
        mf_nocfp = _make_finding(
            file="a.py",
            line_start=1,
            line_end=1,
            quote="same = 1",
            check_id="chk-cfp-only",
            source="model",
            severity="CONCERN",
            basis=None,
            blocking=False,
        )
        prep_cfp = _write_json(
            root / "prep_cfp.json",
            {"schemaVersion": "1.0", "codeFindings": [cf_cfp]},
        )
        mod_cfp = _write_json(root / "mod_cfp.json", _make_doc([mf_nocfp]))
        prior_cfp = _write_json(root / "prior_cfp.json", _make_doc([cf_cfp]))
        r_cfp_keep = report.build_report(
            findings_path=mod_cfp,
            prepare_path=prep_cfp,
            prior_path=prior_cfp,
            repo_path=repo,
        )
        check(
            "_merge_pair backfills standalone classFingerprint without class",
            len(r_cfp_keep["findings"]) == 1
            and r_cfp_keep["findings"][0]["classFingerprint"] == cfp_only
            # The prior finding itself, unfixed: open, not recurring.
            and r_cfp_keep["findings"][0].get("disposition") is None
            and r_cfp_keep["priorDispositions"][0]["disposition"] == "open",
        )

        # Round 3 #1: duplicate source=='code' collisions cannot bypass accounting.
        prep_dup_cc = _write_json(
            root / "prep_dup_cc.json",
            {
                "schemaVersion": "1.0",
                "candidates": [
                    {"candidateId": "cand-kept"},
                    {"candidateId": "cand-vanish"},
                ],
                "codeFindings": [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="same = 1",
                        check_id="chk-dup-cc",
                        source="code",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                    )
                ],
            },
        )
        mod_dup_cc = _write_json(
            root / "mod_dup_cc.json",
            _make_doc(
                [
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="same = 1",
                        check_id="chk-dup-cc",
                        source="code",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                        candidateIds=["cand-kept"],
                    ),
                    _make_finding(
                        file="a.py",
                        line_start=1,
                        line_end=1,
                        quote="same = 1",
                        check_id="chk-dup-cc",
                        source="code",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                        candidateIds=["cand-vanish"],
                    ),
                ]
            ),
        )
        r_dup_cc = report.build_report(
            findings_path=mod_dup_cc, prepare_path=prep_dup_cc, repo_path=repo
        )
        check(
            "duplicate source=='code' with prepare rejects second and unaccounted cand",
            r_dup_cc["exitCode"] == 2
            and len(r_dup_cc["findings"]) == 1
            and any(
                "duplicate source 'code'" in e
                for e in r_dup_cc["errors"]["validationErrors"]
            )
            and r_dup_cc["errors"]["unaccountedCandidates"] == ["cand-vanish"],
        )

        # Standalone duplicate source=='code' (without matching prepare)
        prep_vanish = _write_json(
            root / "prep_vanish.json",
            {
                "schemaVersion": "1.0",
                "candidates": [
                    {"candidateId": "cand-kept"},
                    {"candidateId": "cand-vanish"},
                ],
            },
        )
        r_dup_cc_solo = report.build_report(
            findings_path=mod_dup_cc, prepare_path=prep_vanish, repo_path=repo
        )
        check(
            "standalone duplicate source=='code' rejects duplicate and cand-vanish",
            r_dup_cc_solo["exitCode"] == 2
            and len(r_dup_cc_solo["findings"]) == 1
            and any(
                "duplicate source 'code'" in e
                for e in r_dup_cc_solo["errors"]["validationErrors"]
            )
            and r_dup_cc_solo["errors"]["unaccountedCandidates"] == ["cand-vanish"],
        )

        _write_repo_file(repo, "shift.py", "val = 1\nval = 1\n")
        prep_shift_cc = _write_json(
            root / "prep_shift_cc.json",
            {
                "schemaVersion": "1.0",
                "candidates": [
                    {"candidateId": "cand-kept"},
                    {"candidateId": "cand-vanish"},
                ],
                "codeFindings": [
                    _make_finding(
                        file="shift.py",
                        line_start=1,
                        line_end=1,
                        quote="val = 1",
                        check_id="chk-shift-cc",
                        source="code",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                    )
                ],
            },
        )
        mod_shift_cc = _write_json(
            root / "mod_shift_cc.json",
            _make_doc(
                [
                    _make_finding(
                        file="shift.py",
                        line_start=2,
                        line_end=2,
                        quote="val = 1",
                        check_id="chk-shift-cc",
                        source="code",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                        candidateIds=["cand-kept"],
                    ),
                    _make_finding(
                        file="shift.py",
                        line_start=2,
                        line_end=2,
                        quote="val = 1",
                        check_id="chk-shift-cc",
                        source="code",
                        severity="CONCERN",
                        basis=None,
                        blocking=False,
                        candidateIds=["cand-vanish"],
                    ),
                ]
            ),
        )
        r_shift_cc = report.build_report(
            findings_path=mod_shift_cc, prepare_path=prep_shift_cc, repo_path=repo
        )
        check(
            "shifted code_by_lfcf merge rejects second duplicate at shifted site",
            r_shift_cc["exitCode"] == 2
            and len(r_shift_cc["findings"]) == 1
            and any(
                "duplicate source 'code'" in e
                for e in r_shift_cc["errors"]["validationErrors"]
            )
            and r_shift_cc["errors"]["unaccountedCandidates"] == ["cand-vanish"],
        )

        # Round 3 #2: linear KMP dedent quote matching (blanks, mixed ws, scale)
        blank_mixed_lines = [
            "def outer():",
            "    if cond:",
            "\t  x = 1",
            "",
            "\t\ty = 2",
            "    return x",
        ]
        check(
            "KMP dedent matcher verifies blank lines & mixed whitespace",
            report._verify_quote_in_lines(
                blank_mixed_lines, 1, len(blank_mixed_lines), "  x = 1\n\n\ty = 2"
            )
            is None,
        )
        check(
            "KMP dedent matcher rejects equal bodies with shifted indent",
            report._verify_quote_in_lines(
                ["    hdr", "        x = 1", "        y = 2", "    end"],
                1,
                4,
                "x = 1\n  y = 2",
            )
            is not None,
        )
        large_cited = ["    x = 1"] * 10_000
        large_bad_quote = "\n".join(["x = 1"] * 999 + ["    x = 1"])
        large_good_cited = large_cited + ["    a", "        b"] * 500
        large_good_quote = "\n".join(["a", "    b"] * 500)
        check(
            "KMP dedent matcher handles adversarial 10k x 1k lines and tail hits",
            report._verify_quote_in_lines(large_cited, 1, 10_000, large_bad_quote)
            is not None
            and report._verify_quote_in_lines(
                large_good_cited, 1, len(large_good_cited), large_good_quote
            )
            is None,
        )

        # Round 3 #3 & #4: cf['class'] overrides conflicting mf classFingerprint;
        # Pass 1b shifted merge, non-code lens merge, and cf->mf class/package backfill.
        _write_repo_file(repo, "fix_cls.py", "def fix():\n    return 1\n")
        cfp_code_cls = _cfp("chk-cls-ov", "fix_cls.py", "def fix():")
        cfp_model_other = _cfp("chk-cls-ov", "other.py", "def other():")
        cf_with_cls_pkg = _make_finding(
            file="shift.py",
            line_start=1,
            line_end=1,
            quote="val = 1",
            check_id="chk-cls-ov",
            source="code",
            severity="CONCERN",
            basis=None,
            blocking=False,
            package="demo-pkg",
            version="1.2.3",
            classFingerprint=cfp_code_cls,
            **{
                "class": {
                    "rule": "From code",
                    "sites": [{"file": "shift.py", "lineStart": 1, "lineEnd": 1}],
                    "fixSite": {"file": "fix_cls.py", "lineStart": 1, "lineEnd": 2},
                    "closes": {"closed": 0, "total": 1},
                }
            },
        )
        mf_shifted_nocls = _make_finding(
            file="shift.py",
            line_start=2,
            line_end=2,
            quote="val = 1",
            check_id="chk-cls-ov",
            source="model",
            severity="CONCERN",
            basis=None,
            blocking=False,
            package="demo-pkg",
            version="1.2.3",
            classFingerprint=cfp_model_other,
        )
        cf_pkg_only = _make_finding(
            file="a.py",
            line_start=1,
            line_end=1,
            quote="same = 1",
            check_id="chk-pkg-sec",
            lens="security",
            category="supply-chain",
            severity="HIGH",
            basis="security invariant",
            blocking=True,
            source="code",
            package="sec-pkg",
            version="0.9.0",
        )
        mf_sec_med = _make_finding(
            file="a.py",
            line_start=1,
            line_end=1,
            quote="same = 1",
            check_id="chk-pkg-sec",
            lens="security",
            category="supply-chain",
            severity="MEDIUM",
            basis="written rule",
            blocking=False,
            source="model",
        )
        prep_cov_r3 = _write_json(
            root / "prep_cov_r3.json",
            {
                "schemaVersion": "1.0",
                "codeFindings": [cf_with_cls_pkg, cf_pkg_only],
            },
        )
        mod_cov_r3 = _write_json(
            root / "mod_cov_r3.json",
            _make_doc([mf_shifted_nocls, mf_sec_med]),
        )
        r_cov_r3 = report.build_report(
            findings_path=mod_cov_r3, prepare_path=prep_cov_r3, repo_path=repo
        )
        r3_by_chk = {f["checkId"]: f for f in r_cov_r3["findings"]}
        check(
            "Pass 1b shifted merge + cf class/classFingerprint + security lens merge",
            len(r_cov_r3["findings"]) == 2
            and r3_by_chk["chk-cls-ov"]["source"] == "both"
            and r3_by_chk["chk-cls-ov"]["class"]["rule"] == "From code"
            and r3_by_chk["chk-cls-ov"]["classFingerprint"] == cfp_code_cls
            and r3_by_chk["chk-pkg-sec"]["source"] == "both"
            and r3_by_chk["chk-pkg-sec"]["severity"] == "HIGH"
            and r3_by_chk["chk-pkg-sec"]["blocking"] is True
            and r3_by_chk["chk-pkg-sec"]["package"] == "sec-pkg"
            and r3_by_chk["chk-pkg-sec"]["version"] == "0.9.0",
        )


def test_out_and_input_files_refuse_symlinks() -> None:
    """#161 and #164: no write over, and no read through, a symlink."""
    with tempfile.TemporaryDirectory(prefix="vld8-link-test-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(repo, "a.py", "x = 1\n")
        model = _write_json(root / "m.json", _make_doc([_make_finding(file="a.py")]))

        target = root / "kept.md"
        target.write_text("old\n", encoding="utf-8")
        link = root / "out.md"
        link.symlink_to(target)
        err = io.StringIO()
        code = report.run_report(
            findings_path=model, repo_path=repo, out_path=link, stderr=err
        )
        check(
            "--out refuses a symlink and leaves it and its target alone",
            code == 2
            and "must not be a symlink" in err.getvalue()
            and link.is_symlink()
            and target.read_text(encoding="utf-8") == "old\n"
            and not list(root.glob(".vld8-tmp-*")),
            err.getvalue(),
        )
        err = io.StringIO()
        code = report.run_report(
            findings_path=model,
            repo_path=repo,
            out_path=root / "bad\nname.md",
            stderr=err,
        )
        check(
            "--out refuses a path with a control character",
            code == 2 and "invalid output file path" in err.getvalue(),
            err.getvalue(),
        )

        real_replace = os.replace

        def failing_replace(src: Any, dst: Any) -> None:
            raise PermissionError(13, "Permission denied")

        os.replace = failing_replace
        try:
            err = io.StringIO()
            code = report.run_report(
                findings_path=model,
                repo_path=repo,
                out_path=root / "new.md",
                stderr=err,
            )
        finally:
            os.replace = real_replace
        check(
            "a failed rename exits 2 and leaves no temp file",
            code == 2
            and "Permission denied" in err.getvalue()
            and not (root / "new.md").exists()
            and not list(root.glob(".vld8-tmp-*")),
            err.getvalue(),
        )

        kept_mode = root / "kept-mode.md"
        kept_mode.write_text("old" + chr(10), encoding="utf-8")
        os.chmod(kept_mode, 0o640)
        fresh = root / "fresh.md"
        umask = os.umask(0o022)
        try:
            codes = [
                report.run_report(findings_path=model, repo_path=repo, out_path=path)
                for path in (kept_mode, fresh)
            ]
        finally:
            os.umask(umask)
        check(
            "--out keeps an existing file's mode; a new one gets the umask's",
            codes == [1, 1]
            and kept_mode.stat().st_mode & 0o777 == 0o640
            and fresh.stat().st_mode & 0o777 == 0o644
            and kept_mode.read_text(encoding="utf-8") != "old" + chr(10),
            json.dumps(codes),
        )

        model_link = root / "m-link.json"
        model_link.symlink_to(model)
        prep_link = root / "p-link.json"
        prep_link.symlink_to(_write_json(root / "p.json", {"schemaVersion": "1.0"}))
        built = report.build_report(
            findings_path=model_link, prepare_path=prep_link, repo_path=repo
        )
        input_errors = built["errors"]["inputErrors"]
        check(
            "--findings and --prepare refuse a symlink",
            built["exitCode"] == 2
            and "--findings: findings file m-link.json must not be a symlink"
            in input_errors
            and "--prepare: prepare file p-link.json must not be a symlink"
            in input_errors,
            json.dumps(input_errors),
        )

        # The repository root is opened without following a link too: one
        # swapped in after the cache resolved it isn't read through.
        moved = root / "moved"
        cache = report._RepoFileCache(repo)
        repo.rename(moved)
        repo.symlink_to(moved)
        status, lines, reason = cache.get_lines("a.py")
        check(
            "a repository root swapped for a symlink isn't read through",
            status == "error" and lines is None and "cannot read a.py" in str(reason),
            str(reason),
        )


def test_sanitize_escapes_hidden_chars_and_backslashes() -> None:
    """#224: bidi and other hidden characters, and backslashes in prose."""
    hidden = "a\u202eb\u200bc\u00add\U000e0041e\x85f\u2028g"
    check(
        "_sanitize_text escapes bidi, zero-width, soft hyphen, tag, C1 and separators",
        report._sanitize_text(hidden)
        == "a\\u202eb\\u200bc\\xadd\\U000e0041e\\x85f\\u2028g",
        report._sanitize_text(hidden),
    )
    check(
        "_sanitize_text keeps backslashes and plain text unless asked",
        report._sanitize_text("re \\d+ é\t\n", allow_newlines=True) == "re \\d+ é\t\n"
        and report._sanitize_text("p\\x1b", escape_backslash=True) == "p\\\\x1b"
        and report._sanitize_text("\x1b") == "\\x1b",
    )
    check(
        "_md_escape_inline escapes emphasis, code and strikethrough marks",
        report._md_escape_inline("**b** _i_ `c` ~~s~~")
        == "\\*\\*b\\*\\* \\_i\\_ \\`c\\` \\~\\~s\\~\\~",
        report._md_escape_inline("**b** _i_ `c` ~~s~~"),
    )
    # A literal "\x1b" and a real ESC read differently; an escaped message
    # isn't escaped twice.
    check(
        "_md_escape_inline tells a literal escape from a real one",
        report._md_escape_inline("\\x1b") == "\\\\\\\\x1b"
        and report._md_escape_inline("\x1b") == "\\\\x1b"
        and report._md_escape_inline("a\\\\b", escape_backslash=False) == "a\\\\\\\\b",
    )

    refs = "see &#x202e;gnp.exe &#8203; &#xE0041; now"
    check(
        "a character reference can't bring back an escaped character",
        report._md_escape_inline(refs)
        == "see &amp;#x202e;gnp.exe &amp;#8203; &amp;#xE0041; now"
        and report._md_escape_cell("a|&#x202e;") == "a&#124;&amp;#x202e;",
    )
    # "p \\d+" is already escaped once, so Markdown alone doubles it.
    check(
        "_md_escape_cell can leave an already-escaped backslash alone",
        report._md_escape_cell("p \\\\d+", escape_backslash=False) == "p \\\\\\\\d+"
        and report._md_escape_cell("p \\d+") == "p \\\\\\\\d+",
    )
    check(
        "_md_list_text keeps a leading block marker from starting a block",
        [report._md_list_text(t) for t in ("# h", "- l", "+ l", "12) l", "  1. l")]
        == ["\\# h", "\\- l", "\\+ l", "12\\) l", "1\\. l"]
        and report._md_list_text("2024 was") == "2024 was",
    )
    tags = "a" * 5 + "\U000e0041" * 3
    check(
        "_sanitize_text with max_len cuts between escapes, never inside one",
        report._sanitize_text(tags, max_len=12) == "aaaaa..."
        and report._sanitize_text(tags, max_len=40) == report._sanitize_text(tags),
    )

    with tempfile.TemporaryDirectory(prefix="vld8-hidden-test-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(repo, "a\u200bcp.py", "x = 1\n")
        model = _write_json(
            root / "m.json",
            _make_doc(
                [
                    _make_finding(
                        file="a\u200bcp.py",
                        claim="Spoofed \u2066name\u2069 and \\u202e text",
                        quote="x = 1",
                    )
                ]
            ),
        )
        built = report.build_report(findings_path=model, repo_path=repo)
        md = report.render_markdown(built)
        rendered = report.render_json(built)
        sarif = report.render_sarif(built)
        uri = json.loads(sarif)["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"
        ]["artifactLocation"]["uri"]
        check(
            "SARIF names the cited file with a percent-encoded URI",
            uri == "a%E2%80%8Bcp.py",
            uri,
        )
        check(
            "rendered reports carry no bidi control, and prose backslashes double",
            not any(
                ch in out
                for out in (md, rendered, sarif)
                for ch in "\u202e\u2066\u200b"
            )
            and "a\\u200bcp.py" in md
            and "Spoofed \\\\u2066name\\\\u2069 and \\\\\\\\u202e text" in md
            and json.loads(rendered)["findings"][0]["file"] == "a\\u200bcp.py",
            md,
        )

        prep = _write_json(
            root / "p.json",
            {
                "schemaVersion": "1.0",
                "candidates": [{"candidateId": "c1"}],
                "unruled": [
                    "# Forged heading",
                    "- forged item",
                    {"note": 'say "hi" \\ bye'},
                ],
            },
        )
        dismissed = _write_json(
            root / "d.json",
            _make_doc(
                [_make_finding(file="a\u200bcp.py", quote="x = 1", claim="&#x202e;x")],
                dismissals=[{"candidateId": "c1", "reason": "see &#8203;here"}],
            ),
        )
        md = report.render_markdown(
            report.build_report(
                findings_path=dismissed, prepare_path=prep, repo_path=repo
            )
        )
        md_lines = md.splitlines()
        # The JSON item's own escapes (\" and \\) are doubled once, for
        # Markdown, and no more.
        check(
            "character references, unruled block markers and JSON escape once",
            "&amp;#x202e;x" in md
            and "&amp;#8203;here |" in md
            and "&#x202e;" not in md.replace("&amp;#x202e;", "")
            and "  - \\# Forged heading" in md_lines
            and "  - \\- forged item" in md_lines
            and '  - {"note": "say \\\\"hi\\\\" \\\\\\\\ bye"}' in md_lines,
            md,
        )

        bad = _write_json(
            root / "bad.json",
            _make_doc([_make_finding(file="gone\u200b.py", quote="x = 1")]),
        )
        err = io.StringIO()
        code = report.run_report(
            findings_path=bad, repo_path=repo, stdout=io.StringIO(), stderr=err
        )
        check(
            "error messages escape a bidi control in a cited path",
            code == 2
            and "\u200b" not in err.getvalue()
            and "cited file not found: gone\\u200b.py" in err.getvalue(),
            err.getvalue(),
        )

        missing = root / "dir\\name.json"
        built = report.build_report(findings_path=missing, repo_path=repo)
        msg = built["errors"]["inputErrors"][0]
        md = report.render_markdown(built)
        check(
            "an escaped error message isn't escaped again in Markdown",
            "dir\\\\name.json" in msg
            and "dir\\\\\\\\name.json" in md
            and "dir\\\\\\\\\\\\\\\\name.json" not in md,
            msg,
        )


def _run_report_io(**kwargs: Any) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code = report.run_report(stdout=out, stderr=err, **kwargs)
    return code, out.getvalue(), err.getvalue()


def _sarif_run(text: str) -> dict[str, Any]:
    return json.loads(text)["runs"][0]


def _committed_repo(repo: Path, files: dict[str, str]) -> str:
    """A git repository at ``repo`` holding ``files``; returns its tree id."""
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test User")
    for rel, content in files.items():
        _write_repo_file(repo, rel, content)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "reviewed")
    return _git(repo, "rev-parse", "HEAD^{tree}")


def test_a_multibyte_missing_path_keeps_the_batch() -> None:
    """#249: the tree read's output budget counts the bytes git echoes back.

    git names a missing object by the path as given, in UTF-8. Counting its
    characters instead let one long multibyte path overflow the batch, so
    every citation in it failed and a real finding was dropped.
    """
    with tempfile.TemporaryDirectory(prefix="vld8-multibyte-") as tmp:
        root = Path(tmp)
        tree = _committed_repo(root / "repo", {"app.py": "eval(user_input)\n"})
        real = _make_finding(file="app.py", quote="eval(user_input)")
        far = _make_finding(
            file="\U0001f600" * 62 + "/x.py", quote="anything", check_id="py-check-2"
        )
        built = report.build_report(
            findings_path=_write_json(
                root / "m.json", _make_doc([real, far], lens="code", tree_id=None)
            ),
            prepare_path=_write_json(
                root / "p.json",
                {"schemaVersion": "1.0", "lens": "code", "treeId": tree},
            ),
            repo_path=root / "repo",
        )
        reasons = [e["reason"] for e in built["errors"]["badCitations"]]
        check(
            "a long multibyte path that's missing fails only its own citation",
            len(built["findings"]) == 1
            and built["verdict"] == "REQUEST CHANGES"
            and len(reasons) == 1
            and reasons[0].startswith("cited file not found in the reviewed tree: "),
            json.dumps({"verdict": built["verdict"], "reasons": reasons}),
        )


def test_files_left_out_withhold_approve_in_every_output() -> None:
    """S5 and #262: files a run left out give INCOMPLETE, with the reason shown."""
    with tempfile.TemporaryDirectory(prefix="vld8-left-out-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        tree = _committed_repo(repo, {"a.py": "x = 1\n"})
        empty = _write_json(root / "empty.json", _make_doc([], tree_id=None))
        check(
            "the file-cap reason is the maintainer's sentence, word for word",
            report.FILE_CAP_REASON
            == "More than 5k files. Some were not assessed. Consider a secondary "
            "review source or resize the review",
        )

        def prep(name: str, unruled: list[Any], **extra: Any) -> Path:
            return _write_json(
                root / name,
                {
                    "schemaVersion": "1.0",
                    "treeId": tree,
                    "partial": True,
                    "unruled": unruled,
                    **extra,
                },
            )

        cap = {"kind": "file-cap", "reason": "capped", "omittedCount": 3}
        unsafe = {"kind": "unsafe-path", "reason": "names", "omittedCount": 2}
        p_cap = prep("cap.json", [cap])
        outputs = {
            fmt: _run_report_io(
                findings_path=empty, prepare_path=p_cap, repo_path=repo, fmt=fmt
            )
            for fmt in ("md", "json", "sarif")
        }
        cap_lines = [
            f"INCOMPLETE: {report.FILE_CAP_REASON}",
            "INCOMPLETE: 3 file(s) not assessed (file-cap)",
        ]
        md_code, md_out, md_err = outputs["md"]
        check(
            "file cap: Markdown gives INCOMPLETE, the reason, and the count apart",
            md_code == 2
            and f"**Verdict:** INCOMPLETE (exit code 2): {report.FILE_CAP_REASON}\n"
            in md_out
            and "- **Files not assessed (`file-cap`):** 3" in md_out
            and "- **Coverage status:** partial (`file-cap`)" in md_out
            and md_err.splitlines() == cap_lines,
            md_out + md_err,
        )
        json_code, json_out, json_err = outputs["json"]
        payload = json.loads(json_out)
        check(
            "file cap: JSON gives the reason and the count in its own field",
            json_code == 2
            and payload["verdict"] == "INCOMPLETE"
            and payload["verdictReason"] == report.FILE_CAP_REASON
            and payload["notAssessed"]
            == [
                {
                    "kind": "file-cap",
                    "reason": report.FILE_CAP_REASON,
                    "omittedCount": 3,
                }
            ]
            and json_err.splitlines() == cap_lines,
            json_out,
        )
        sarif_code, sarif_out, sarif_err = outputs["sarif"]
        run = _sarif_run(sarif_out)
        check(
            "file cap: SARIF says it in a notification, the count in properties",
            sarif_code == 2
            and run["invocations"][0]["toolExecutionNotifications"]
            == [
                {
                    "level": "error",
                    "message": {"text": report.FILE_CAP_REASON},
                    "properties": {"kind": "file-cap", "omittedCount": 3},
                }
            ]
            and run["properties"]["verdict"] == "INCOMPLETE"
            and run["properties"]["verdictReason"] == report.FILE_CAP_REASON
            and sarif_err.splitlines() == cap_lines,
            sarif_out,
        )

        p_unsafe = prep("unsafe.json", [unsafe])
        u_code, u_out, u_err = _run_report_io(
            findings_path=empty, prepare_path=p_unsafe, repo_path=repo, fmt="sarif"
        )
        u_run = _sarif_run(u_out)
        check(
            "unsafe names: SARIF and stderr give the reason too (#262)",
            u_code == 2
            and u_run["properties"]["verdictReason"] == report.UNSAFE_PATH_REASON
            and u_run["invocations"][0]["toolExecutionNotifications"][0]["message"]
            == {"text": report.UNSAFE_PATH_REASON}
            and u_err.splitlines()
            == [
                f"INCOMPLETE: {report.UNSAFE_PATH_REASON}",
                "INCOMPLETE: 2 file(s) not assessed (unsafe-path)",
            ],
            u_out + u_err,
        )

        p_both = prep("both.json", [unsafe, cap, dict(cap, omittedCount=1)])
        both = report.build_report(
            findings_path=empty, prepare_path=p_both, repo_path=repo
        )
        both_md = report.render_markdown(both)
        check(
            "both kinds: the file cap's reason leads, and each kind is listed",
            both["verdictReason"] == report.FILE_CAP_REASON
            and [(e["kind"], e["omittedCount"]) for e in both["notAssessed"]]
            == [("file-cap", 4), ("unsafe-path", 2)]
            and f"- **Not assessed:** {report.UNSAFE_PATH_REASON}" in both_md
            and f"- **Not assessed:** {report.FILE_CAP_REASON}" not in both_md
            and len(
                _sarif_run(report.render_sarif(both))["invocations"][0][
                    "toolExecutionNotifications"
                ]
            )
            == 2,
            both_md,
        )

        blocking = _make_finding(file="a.py", source="code")
        p_blk = prep("blk.json", [cap], codeFindings=[blocking])
        b_code, b_out, b_err = _run_report_io(
            findings_path=empty, prepare_path=p_blk, repo_path=repo
        )
        b_sarif = _sarif_run(
            report.render_sarif(
                report.build_report(
                    findings_path=empty, prepare_path=p_blk, repo_path=repo
                )
            )
        )
        check(
            "a blocking finding asks for changes; the files left out still exit 2",
            b_code == 2
            and "**Verdict:** REQUEST CHANGES (exit code 2): "
            f"{report.FILE_CAP_REASON}\n"
            in b_out
            and f"- **Not assessed:** {report.FILE_CAP_REASON}" not in b_out
            and "- **Files not assessed (`file-cap`):** 3" in b_out
            and b_err.splitlines() == cap_lines
            and b_sarif["invocations"][0]["toolExecutionNotifications"][0]["level"]
            == "error"
            and b_sarif["properties"]["verdictReason"] == report.FILE_CAP_REASON
            and b_sarif["properties"]["exitCode"] == 2,
            b_out + b_err,
        )

        cut = [
            {
                "kind": "packet-rules",
                "reason": "budget-exceeded",
                "path": "AGENTS.md",
                "source": None,
                "omittedChars": 10,
            },
            {"kind": "evidence-tools-cap", "reason": "tools", "omittedCount": 2},
            {"kind": "evidence-lens-filter", "reason": "lens", "omittedCount": 1},
        ]
        p_cut = prep("cut.json", cut)
        cut_warning = (
            "partial run: prepare cut 2 item(s) of context to fit its budget and "
            "limits (evidence-tools-cap, packet-rules); the reviewer saw less "
            "context than the change has"
        )
        c_md = _run_report_io(findings_path=empty, prepare_path=p_cut, repo_path=repo)
        c_json = _run_report_io(
            findings_path=empty, prepare_path=p_cut, repo_path=repo, fmt="json"
        )
        c_sarif = _run_report_io(
            findings_path=empty, prepare_path=p_cut, repo_path=repo, fmt="sarif"
        )
        check(
            "a packet budget cut still approves, with a warning in every output",
            c_md[0] == c_json[0] == c_sarif[0] == 0
            and f"### Warnings\n\n- {cut_warning}\n" in c_md[1]
            and "**Verdict:** APPROVE (exit code 0)\n" in c_md[1]
            and json.loads(c_json[1])["warnings"] == [cut_warning]
            and json.loads(c_json[1])["notAssessed"] == []
            and _sarif_run(c_sarif[1])["invocations"][0]["toolExecutionNotifications"]
            == [{"level": "warning", "message": {"text": cut_warning}}]
            and c_md[2] == c_json[2] == c_sarif[2] == f"WARNING: {cut_warning}\n",
            c_md[1] + c_md[2],
        )
        bare = report.build_report(
            findings_path=empty,
            prepare_path=prep("bare.json", []),
            repo_path=repo,
        )
        check(
            "a partial run that says nothing about why still warns",
            bare["verdict"] == "APPROVE"
            and bare["warnings"]
            == [
                "partial run: --prepare marks the run partial without saying what "
                "was left out"
            ]
            and "- **Coverage status:** partial\n" in report.render_markdown(bare),
        )


def test_left_out_files_exit_2_in_every_combination() -> None:
    """S5: files left out exit 2 whatever else applies; 2 wins over 1."""
    with tempfile.TemporaryDirectory(prefix="vld8-combo-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        tree = _committed_repo(repo, {"a.py": "x = 1\ny = 2\n"})
        cap = {"kind": "file-cap", "reason": "capped", "omittedCount": 3}
        unsafe = {"kind": "unsafe-path", "reason": "names", "omittedCount": 2}
        budget = {
            "kind": "packet-rules",
            "reason": "budget-exceeded",
            "path": "AGENTS.md",
        }
        blk = _make_finding(file="a.py", check_id="chk-blk")
        bad = _make_finding(file="a.py", check_id="chk-bad", quote="nope")
        prior_blk = _make_finding(
            file="a.py", check_id="chk-prior", line_start=2, line_end=2, quote="y = 2"
        )
        file_cap, names = report.FILE_CAP_REASON, report.UNSAFE_PATH_REASON
        # label: (unruled, findings, prior, verdict, exit, reason, error buckets)
        table: dict[str, tuple[Any, ...]] = {
            "cap": ([cap], [], None, "INCOMPLETE", 2, file_cap, []),
            "cap+blocking": ([cap], [blk], None, "REQUEST CHANGES", 2, file_cap, []),
            "cap+bad citation": (
                [cap],
                [bad],
                None,
                "INCOMPLETE",
                2,
                file_cap,
                ["badCitations"],
            ),
            "cap+blocking+bad citation": (
                [cap],
                [blk, bad],
                None,
                "REQUEST CHANGES",
                2,
                file_cap,
                ["badCitations"],
            ),
            "unsafe+blocking": (
                [unsafe],
                [blk],
                None,
                "REQUEST CHANGES",
                2,
                names,
                [],
            ),
            "unsafe+cap": ([unsafe, cap], [], None, "INCOMPLETE", 2, file_cap, []),
            "budget cut": ([budget], [], None, "APPROVE", 0, None, []),
            "budget cut+blocking": (
                [budget],
                [blk],
                None,
                "REQUEST CHANGES",
                1,
                None,
                [],
            ),
            "unruled prior": (
                [],
                [],
                [prior_blk],
                "INCOMPLETE",
                2,
                None,
                ["unruledPriorFindings"],
            ),
            "unruled prior+cap": (
                [cap],
                [],
                [prior_blk],
                "INCOMPLETE",
                2,
                file_cap,
                ["unruledPriorFindings"],
            ),
            "unruled prior+blocking": (
                [],
                [blk],
                [prior_blk],
                "REQUEST CHANGES",
                2,
                None,
                ["unruledPriorFindings"],
            ),
            "all together": (
                [cap, unsafe, budget],
                [blk, bad],
                [prior_blk],
                "REQUEST CHANGES",
                2,
                file_cap,
                ["badCitations", "unruledPriorFindings"],
            ),
        }
        for label, (
            unruled,
            items,
            prior,
            verdict,
            code,
            reason,
            buckets,
        ) in table.items():
            prep = _write_json(
                root / "p.json",
                {
                    "schemaVersion": "1.0",
                    "treeId": tree,
                    "partial": bool(unruled),
                    "unruled": unruled,
                },
            )
            model = _write_json(root / "f.json", _make_doc(items, tree_id=None))
            prior_path = (
                _write_json(root / "prior.json", _make_doc(prior))
                if prior is not None
                else None
            )
            got: dict[str, tuple[int, str, str]] = {
                fmt: _run_report_io(
                    findings_path=model,
                    prepare_path=prep,
                    prior_path=prior_path,
                    repo_path=repo,
                    fmt=fmt,
                )
                for fmt in ("json", "sarif")
            }
            doc = json.loads(got["json"][1])
            run = _sarif_run(got["sarif"][1])
            left_out_levels = {
                n["level"]
                for n in run["invocations"][0]["toolExecutionNotifications"]
                if "properties" in n
            }
            err_lines = got["json"][2].splitlines()
            check(
                f"left-out combinations: {label}",
                got["json"][0] == got["sarif"][0] == code
                and (doc["verdict"], doc["exitCode"], doc["verdictReason"])
                == (verdict, code, reason)
                and sorted(k for k, v in doc["errors"].items() if v) == buckets
                and run["properties"]["exitCode"] == code
                and run["properties"]["verdictReason"] == reason
                and left_out_levels == ({"error"} if reason else set())
                and (reason is None or err_lines[0] == f"INCOMPLETE: {reason}")
                and not any(
                    line.startswith("WARNING:") and "not assessed" in line
                    for line in err_lines
                )
                and (
                    budget not in unruled
                    or "partial run: prepare cut" in got["json"][2]
                ),
                json.dumps([doc["verdict"], doc["exitCode"], doc["verdictReason"]])
                + got["json"][2],
            )


def test_report_failures_exit_2() -> None:
    """S6: exit 1 means blocking findings, so no failure exits 1."""
    with tempfile.TemporaryDirectory(prefix="vld8-crash-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(repo, "a.py", "x = 1\n")
        concern = _make_finding(
            file="a.py",
            severity="CONCERN",
            basis=None,
            blocking=False,
            claim="\u65e5\u672c\u8a9e \u2192 claim",
        )
        model = _write_json(root / "m.json", _make_doc([concern], lens="code"))

        with (
            mock.patch.object(report, "build_report", side_effect=RuntimeError("boom")),
            mock.patch.object(report, "silence_stream") as silenced,
        ):
            code, out, err = _run_report_io(findings_path=model, repo_path=repo)
        check(
            "an unexpected error exits 2, not 1, and leaves stdout as it was",
            code == 2
            and out == ""
            and err == "ERROR: internal error (RuntimeError): boom\n"
            and silenced.call_args_list == [],
            err,
        )

        class ClosedPipe(io.StringIO):
            def write(self, text: str) -> int:
                raise BrokenPipeError(32, "Broken pipe")

        err_io = io.StringIO()
        code = report.run_report(
            findings_path=model, repo_path=repo, stdout=ClosedPipe(), stderr=err_io
        )
        check(
            "a reader that stops reading exits 2 quietly",
            code == 2 and err_io.getvalue() == "",
            err_io.getvalue(),
        )

        class ClosedErr(io.StringIO):
            def write(self, text: str) -> int:
                raise OSError(5, "Input/output error")

        with mock.patch.object(report, "build_report", side_effect=KeyError("k")):
            code = report.run_report(
                findings_path=model,
                repo_path=repo,
                stdout=io.StringIO(),
                stderr=ClosedErr(),
            )
        check("an error that can't be printed still exits 2", code == 2)

        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            with open(write_fd, "w", encoding="utf-8") as dead:
                report.silence_stream(dead)
                dead.write("x" * 70000)
                dead.flush()
            silenced = True
        except BrokenPipeError:
            silenced = False
        check("a silenced stream drops what is left to write", silenced)

        class AsciiErr(io.StringIO):
            encoding = "ascii"

            def write(self, text: str) -> int:
                text.encode("ascii")
                return super().write(text)

        warn_err = AsciiErr()
        report.print_line(warn_err, "WARNING: \u65e5 \u2014 x")
        check(
            "stderr text the stream can't encode is escaped, not fatal",
            warn_err.getvalue() == "WARNING: \\u65e5 \\u2014 x\n",
            warn_err.getvalue(),
        )

        env = {**os.environ, "PYTHONIOENCODING": "ascii"}
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "vld8",
                "review",
                "report",
                "--findings",
                str(model),
                "--repo",
                str(repo),
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
        )
        check(
            "an ascii stdout still gets the whole report, as UTF-8",
            proc.returncode == 0
            and "\u65e5\u672c\u8a9e \u2192 claim" in proc.stdout.decode("utf-8")
            and "\u2014" in proc.stdout.decode("utf-8")
            and b"Traceback" not in proc.stderr,
            proc.stderr.decode("utf-8", "replace"),
        )

        long_text = "e" * 16000
        many = [
            _make_finding(
                file="a.py",
                check_id=f"chk-{i}",
                severity="CONCERN",
                basis=None,
                blocking=False,
                evidence=long_text,
            )
            for i in range(20)
        ]
        big = _write_json(root / "big.json", _make_doc(many))
        piped = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "vld8",
                "review",
                "report",
                "--findings",
                str(big),
                "--repo",
                str(repo),
            ],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert piped.stdout is not None and piped.stderr is not None
        piped.stdout.close()
        piped_err = piped.stderr.read()
        piped.stderr.close()
        rc = piped.wait()
        check(
            "a closed pipe on stdout exits 2 with no traceback",
            rc == 2 and b"Traceback" not in piped_err and b"Exception" not in piped_err,
            f"{rc} {piped_err!r}",
        )


def _vld8(
    args: list[str | bytes],
    *,
    stdout: Any = subprocess.PIPE,
    stderr: Any = subprocess.PIPE,
    close: str = "",
    redirect: str = "",
) -> tuple[int, bytes, bytes]:
    """Run ``python -m vld8 args``; ``close`` names pipes to close at once.

    ``redirect`` is a shell redirection such as ``2>&-``, to start vld8 with
    that descriptor closed.
    """
    argv = [sys.executable, "-m", "vld8", *args]
    if redirect:
        argv = ["sh", "-c", f'exec "$@" {redirect}', "sh", *argv]
    proc = subprocess.Popen(argv, cwd=ROOT, stdout=stdout, stderr=stderr)
    for name in ("stdout", "stderr"):
        stream = getattr(proc, name)
        if stream is not None and name in close:
            stream.close()
    out = b"" if proc.stdout is None or "stdout" in close else proc.stdout.read()
    err = b"" if proc.stderr is None or "stderr" in close else proc.stderr.read()
    for stream in (proc.stdout, proc.stderr):
        if stream is not None and not stream.closed:
            stream.close()
    return proc.wait(), out, err


def test_a_closed_stderr_exits_2() -> None:
    """S6: a reader gone from stderr is a failure too, never exit 120."""
    with tempfile.TemporaryDirectory(prefix="vld8-closed-err-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        tree = _committed_repo(repo, {"a.py": "x = 1\n"})
        # A context cut: the report approves, or asks for changes, with a
        # warning on stderr, so only the closed stderr can make it exit 2.
        prep = _write_json(
            root / "p.json",
            {
                "schemaVersion": "1.0",
                "treeId": tree,
                "partial": True,
                "unruled": [{"kind": "packet-rules", "reason": "budget-exceeded"}],
            },
        )
        cases = {
            "approve": _write_json(root / "ok.json", _make_doc([], tree_id=None)),
            "request changes": _write_json(
                root / "blk.json",
                _make_doc([_make_finding(file="a.py")], tree_id=None),
            ),
        }
        outcomes: dict[str, tuple[int, int, bool]] = {}
        for label, model in cases.items():
            for fmt in ("md", "json", "sarif"):
                args = [
                    "review",
                    "report",
                    "--findings",
                    str(model),
                    "--prepare",
                    str(prep),
                    "--repo",
                    str(repo),
                    "--format",
                    fmt,
                ]
                normal = _vld8(args)
                closed = _vld8(args, close="stderr")
                outcomes[f"{label} {fmt}"] = (normal[0], closed[0], bool(closed[1]))
        check(
            "a closed stderr exits 2 in every format, the report still written",
            outcomes
            == {
                f"{label} {fmt}": (want, 2, True)
                for label, want in (("approve", 0), ("request changes", 1))
                for fmt in ("md", "json", "sarif")
            },
            json.dumps(outcomes),
        )

        class ClosedErr(io.StringIO):
            def write(self, text: str) -> int:
                raise BrokenPipeError(32, "Broken pipe")

        out_io = io.StringIO()
        with mock.patch.object(report, "silence_stream") as silenced:
            code = report.run_report(
                findings_path=cases["approve"],
                prepare_path=prep,
                repo_path=repo,
                stdout=out_io,
                stderr=ClosedErr(),
            )
        check(
            "both streams are silenced when either reader goes away",
            code == 2
            and [c.args[0] for c in silenced.call_args_list][0] is out_io
            and len(silenced.call_args_list) == 2
            and isinstance(silenced.call_args_list[1].args[0], ClosedErr),
        )


def test_report_output_failures_exit_2() -> None:
    """S6: stdout that can't be written, or no stdout or stderr at all."""
    with tempfile.TemporaryDirectory(prefix="vld8-out-fail-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        tree = _committed_repo(repo, {"a.py": "x = 1\n"})
        prep = _write_json(
            root / "p.json",
            {
                "schemaVersion": "1.0",
                "treeId": tree,
                "partial": True,
                "unruled": [{"kind": "file-cap", "reason": "cap", "omittedCount": 3}],
            },
        )
        model = _write_json(root / "m.json", _make_doc([], tree_id=None))
        args = [
            "review",
            "report",
            "--findings",
            str(model),
            "--prepare",
            str(prep),
            "--repo",
            str(repo),
        ]
        read_only = os.open(os.devnull, os.O_RDONLY)
        try:
            ebadf = _vld8([*args, "--format", "json"], stdout=read_only)
        finally:
            os.close(read_only)
        master, follower = os.openpty()
        os.close(master)
        try:
            eio = _vld8([*args, "--format", "sarif"], stdout=follower)
        finally:
            os.close(follower)
        check(
            "stdout that fails to write exits 2, saying why, with no traceback",
            ebadf[0] == 2
            and ebadf[2].startswith(b"ERROR: cannot write the report: ")
            and eio[0] == 2
            and eio[2].startswith(b"ERROR: cannot write the report: ")
            and b"Traceback" not in ebadf[2] + eio[2]
            and b"Exception ignored" not in ebadf[2] + eio[2],
            repr([ebadf, eio]),
        )
        # A context cut approves with a warning, which goes nowhere.
        cut = _write_json(
            root / "cut.json",
            {
                "schemaVersion": "1.0",
                "treeId": tree,
                "partial": True,
                "unruled": [{"kind": "packet-rules", "reason": "budget-exceeded"}],
            },
        )
        no_err = _vld8(
            [*args[:4], "--prepare", str(cut), *args[6:], "--format", "json"],
            redirect="2>&-",
        )
        no_out = _vld8([*args, "--format", "json"], redirect="1>&-")
        check(
            "with no stderr, stdout holds the report alone; with no stdout, exit 2",
            no_err[0] == 0
            and json.loads(no_err[1])["verdict"] == "APPROVE"
            and no_out[0] == 2
            and no_out[2] == b"ERROR: cannot write the report: stdout is closed\n",
            repr([no_err[0], no_err[1][-200:], no_out]),
        )
        missing = str(root / "missing")
        closed_err: dict[str, tuple[int, bytes]] = {}
        for label, cmd in (
            ("size", ["review", "size", "--repo", missing, "--diff", "a..b"]),
            ("checks", ["checks", "--repo", missing, "--changed", "a.py"]),
            ("usage", ["checks", "--repo", missing]),
            ("install", ["install", missing]),
            ("map script usage", ["map", "validate", "--repo", missing, "m.json"]),
            # Not UTF-8: Python reads it as a surrogate, which stderr escapes.
            ("report, a byte", ["review", "report", b"--bogus\xff"]),
            ("prepare, a byte", ["review", "prepare", "--deep", b"--bogus\xff"]),
            ("checks, a byte", ["checks", "--changed", "a.py", b"--bogus\xff"]),
        ):
            rc, out, _ = _vld8(cmd, redirect="2>&-")
            closed_err[label] = (rc, out)
        check(
            "with stderr closed, error and usage lines never reach stdout",
            closed_err
            == {
                "size": (1, b""),
                "checks": (1, b""),
                "usage": (2, b""),
                "install": (1, b""),
                "map script usage": (2, b""),
                "report, a byte": (2, b""),
                "prepare, a byte": (2, b""),
                "checks, a byte": (2, b""),
            },
            repr(closed_err),
        )
        unwritable: dict[str, tuple[int, bytes]] = {}
        read_only = os.open(os.devnull, os.O_RDONLY)
        try:
            for label, cmd in (
                ("size", ["review", "size", "--repo", str(repo), "--diff", "HEAD"]),
                ("checks", ["checks", "--repo", str(repo), "--changed", "a.py"]),
            ):
                rc, _, err = _vld8(cmd, stdout=read_only)
                unwritable[label] = (rc, err)
        finally:
            os.close(read_only)
        cannot = b"ERROR: cannot write the output: Bad file descriptor\n"
        check(
            "size and checks exit 1, saying why, when stdout can't be written",
            unwritable == {"size": (1, cannot), "checks": (1, cannot)},
            repr(unwritable),
        )
        usage = _vld8(["review", "report", "--format"], close="stderr")
        check(
            "a usage error with stderr closed keeps exit 2", usage[0] == 2, repr(usage)
        )
        check(
            "a None stream takes nothing",
            report.print_line(None, "x") is None,
        )

        class Failing(io.StringIO):
            def write(self, text: str) -> int:
                raise OSError(5, "Input/output error")

            def flush(self) -> None:
                raise OSError(5, "Input/output error")

        in_process: dict[str, tuple[int, str]] = {}
        for label, out in (("eio", Failing()), ("none", None)):
            err = io.StringIO()
            with mock.patch.object(sys, "stdout", out):
                code = report.run_report(
                    findings_path=model, prepare_path=prep, repo_path=repo, stderr=err
                )
            in_process[label] = (code, err.getvalue())
        check(
            "in process, a stdout that fails or is None exits 2, saying why",
            in_process
            == {
                "eio": (2, "ERROR: cannot write the report: Input/output error\n"),
                "none": (2, "ERROR: cannot write the report: stdout is closed\n"),
            },
            json.dumps(in_process),
        )
        exits: list[object] = []
        with mock.patch.object(sys, "stderr", Failing()):
            try:
                cli.main(["review", "report", "--format"])
            except SystemExit as exc:
                exits.append(exc.code)
        check("argparse's exit status survives a stderr that fails", exits == [2])

        # In process: the JSON commands' output, and a stderr Python made None.
        json_out: dict[str, tuple[object, str]] = {}
        for label, stream, cmd in (
            (
                "checks",
                io.StringIO(),
                ["checks", "--repo", str(repo), "--changed", "a.py"],
            ),
            (
                "size",
                io.StringIO(),
                ["review", "size", "--repo", str(repo), "--diff", "HEAD"],
            ),
            (
                "failing",
                Failing(),
                ["checks", "--repo", str(repo), "--changed", "a.py"],
            ),
        ):
            err = io.StringIO()
            with (
                mock.patch.object(sys, "stdout", stream),
                mock.patch.object(sys, "stderr", err),
            ):
                code = cli.main(cmd)
            text = "" if isinstance(stream, Failing) else stream.getvalue()
            json_out[label] = (code, err.getvalue() or str(sorted(json.loads(text))[0]))
        check(
            "in process, size and checks print JSON, or exit 1 saying why",
            json_out
            == {
                "checks": (0, "blocks"),
                "size": (0, "additions"),
                "failing": (1, "ERROR: cannot write the output: Input/output error\n"),
            },
            json.dumps(json_out),
        )

        real_open = os.open

        def no_null(path: Any, *args: Any, **kw: Any) -> int:
            if path == os.devnull:
                raise PermissionError(13, "Permission denied")
            return real_open(path, *args, **kw)

        def null_above(path: Any, *args: Any, **kw: Any) -> int:
            # The null device on another descriptor, as when fd 0 is closed too.
            fd = real_open(path, *args, **kw)
            if path != os.devnull:
                return fd
            above = os.dup(fd)
            os.close(fd)
            return above

        opener = {"no null": no_null, "null above": null_above}

        def without_stderr(fd2: str) -> tuple[object, str, str, str]:
            """cli.main with sys.stderr None: fd 2 "open" (on a file), "closed",
            closed with the null device opening on another descriptor ("null
            above"), or out of reach ("no null")."""
            saved = os.dup(2)
            out_io = io.StringIO()
            with tempfile.TemporaryFile() as err_file:
                try:
                    if fd2 == "open":
                        os.dup2(err_file.fileno(), 2)
                    else:
                        os.close(2)
                    with (
                        mock.patch.object(sys, "stderr", None),
                        mock.patch.object(sys, "stdout", out_io),
                        mock.patch.object(os, "open", opener.get(fd2, real_open)),
                    ):
                        try:
                            result: object = cli.main(["checks", "--repo", str(repo)])
                        except SystemExit as exc:
                            result = exc.code
                        stream = sys.stderr
                    try:
                        st = os.fstat(2)
                    except OSError:
                        where = "closed"
                    else:
                        where = (
                            "null"
                            if os.path.samestat(st, os.stat(os.devnull))
                            else "file"
                            if os.path.samestat(st, os.fstat(err_file.fileno()))
                            else "other"
                        )
                finally:
                    os.dup2(saved, 2)
                    os.close(saved)
                err_file.seek(0)
                written = err_file.read().decode()
            if isinstance(stream, io.StringIO):
                written = stream.getvalue()
            return result, out_io.getvalue(), where, written.partition(" ")[0]

        check(
            "with no stderr, an open fd 2 is written as it is, a closed one goes "
            "to the null device, else errors go nowhere; never to stdout",
            [without_stderr(fd2) for fd2 in ("open", "closed", "null above", "no null")]
            == [
                (2, "", "file", "usage:"),
                (2, "", "null", ""),
                (2, "", "null", ""),
                (2, "", "closed", "usage:"),
            ],
        )


def test_citation_fallback_is_a_warning_in_every_output() -> None:
    """S6: checking citations on disk instead of the tree is said everywhere."""
    with tempfile.TemporaryDirectory(prefix="vld8-fallback-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _git(repo, "init", "-q", "-b", "main")
        _write_repo_file(repo, "a.py", "x = 1\n")
        model = _write_json(
            root / "m.json", _make_doc([_make_finding(file="a.py")], tree_id=None)
        )
        prep = _write_json(
            root / "p.json", {"schemaVersion": "1.0", "treeId": "0" * 40}
        )
        built = report.build_report(
            findings_path=model, prepare_path=prep, repo_path=repo
        )
        warning = (
            f"the reviewed tree {'0' * 40} isn't in --repo; citations were "
            "checked against the files on disk"
        )
        sarif_notes = _sarif_run(report.render_sarif(built))["invocations"][0][
            "toolExecutionNotifications"
        ]
        code, _, err = _run_report_io(
            findings_path=model, prepare_path=prep, repo_path=repo
        )
        check(
            "the disk fallback is a warning in Markdown, JSON, SARIF and stderr",
            built["warnings"] == [warning]
            and f"### Warnings\n\n- {warning}\n" in report.render_markdown(built)
            and json.loads(report.render_json(built))["warnings"] == [warning]
            and {"level": "warning", "message": {"text": warning}} in sarif_notes
            and code == 1
            and f"WARNING: {warning}\n" in err,
            json.dumps(built["warnings"]),
        )


def test_prior_findings_close_only_when_their_code_is_gone() -> None:
    """S6: an unrepeated prior finding is closed only once its code is gone."""
    with tempfile.TemporaryDirectory(prefix="vld8-prior-code-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(
            repo,
            "app.py",
            "import os\n\n\nclass Runner:\n    def run(self, cmd):\n"
            "        os.system(cmd)\n",
        )

        def prior(name: str, **kw: Any) -> dict[str, Any]:
            return _make_finding(check_id=f"chk-{name}", file="app.py", **kw)

        moved = prior("moved", line_start=2, line_end=2, quote="os.system(cmd)")
        gone = prior("gone", quote="eval(cmd)")
        deleted = _make_finding(check_id="chk-deleted", file="old.py", quote="x = 1")
        concern = prior("concern", quote="import os", severity="CONCERN", basis=None)
        was_closed = prior(
            "was-closed", quote="import os", disposition="closed", blocking=False
        )
        dedented = prior(
            "dedented",
            line_start=1,
            line_end=2,
            quote="def run(self, cmd):\n    os.system(cmd)",
            severity="CONCERN",
            basis=None,
        )
        ruled = prior("ruled", quote="import os")
        prior_path = _write_json(
            root / "prior.json",
            _make_doc([moved, gone, deleted, concern, was_closed, dedented, ruled]),
        )
        closing = dict(ruled, disposition="closed", blocking=False)
        current = _write_json(root / "cur.json", _make_doc([closing]))
        built = report.build_report(
            findings_path=current, prior_path=prior_path, repo_path=repo
        )
        status = {p["checkId"]: p["disposition"] for p in built["priorDispositions"]}
        check(
            "prior statuses follow the code: moved and still there, or gone",
            status
            == {
                "chk-moved": "still-present",
                "chk-gone": "closed",
                "chk-deleted": "closed",
                "chk-concern": "still-present",
                "chk-was-closed": "closed",
                "chk-dedented": "still-present",
                "chk-ruled": "closed",
            },
            json.dumps(status),
        )
        md = report.render_markdown(built)
        check(
            "a blocking prior finding still there and unruled can't approve",
            built["verdict"] == "INCOMPLETE"
            and built["exitCode"] == 2
            and [p["checkId"] for p in built["errors"]["unruledPriorFindings"]]
            == ["chk-moved"]
            and "unruled prior finding (chk-moved, app.py:2-2): its quoted code is "
            "still in the file; --findings must repeat, dispute or close it"
            in md,
            md,
        )
        repeat = _make_finding(
            check_id="chk-moved",
            file="app.py",
            line_start=6,
            line_end=6,
            quote="os.system(cmd)",
        )
        rerun = report.build_report(
            findings_path=_write_json(root / "cur2.json", _make_doc([repeat, closing])),
            prior_path=prior_path,
            repo_path=repo,
        )
        check(
            "repeating it rules on it: open, and the verdict asks for changes",
            rerun["errors"]["unruledPriorFindings"] == []
            and rerun["verdict"] == "REQUEST CHANGES"
            and rerun["exitCode"] == 1
            and {p["checkId"]: p["disposition"] for p in rerun["priorDispositions"]}[
                "chk-moved"
            ]
            == "open",
            json.dumps(rerun["errors"]),
        )

        with mock.patch.object(report, "MAX_PRIOR_SCAN_CHARS", 5):
            capped = report.build_report(
                findings_path=current, prior_path=prior_path, repo_path=repo
            )
        unverified = [
            p["checkId"]
            for p in capped["priorDispositions"]
            if p["disposition"] == "unverified"
        ]
        check(
            "past the read budget a prior finding is unverified, never closed",
            "chk-moved" in unverified
            and "chk-gone" in unverified
            and capped["errors"]["unruledPriorFindings"][0]["reason"]
            == "vld8 can't tell whether its quoted code is still in the file",
            json.dumps(capped["priorDispositions"]),
        )
        no_repo = report.build_report(
            findings_path=current, prior_path=prior_path, repo_path=root / "missing"
        )
        check(
            "with no files to read, a prior finding is unverified",
            {p["checkId"]: p["disposition"] for p in no_repo["priorDispositions"]}[
                "chk-moved"
            ]
            == "unverified",
        )

        # A report's own JSON works as the next round's --prior.
        round1 = report.build_report(
            findings_path=_write_json(root / "r1.json", _make_doc([repeat])),
            repo_path=repo,
        )
        report_json = root / "round1-report.json"
        report_json.write_text(report.render_json(round1), encoding="utf-8")
        round2 = report.build_report(
            findings_path=_write_json(root / "r2.json", _make_doc([repeat])),
            prior_path=report_json,
            repo_path=repo,
        )
        check(
            "a report's JSON is accepted as --prior",
            not any(round2["errors"].values())
            and [p["disposition"] for p in round2["priorDispositions"]] == ["open"],
            json.dumps(round2["errors"]),
        )
        broken = json.loads(report.render_json(round1))
        del broken["findings"][0]["quote"]
        bad_report = _write_json(root / "bad-report.json", broken)
        bad = report.build_report(
            findings_path=_write_json(root / "r3.json", _make_doc([])),
            prior_path=bad_report,
            repo_path=repo,
        )
        check(
            "a report JSON with an invalid finding is refused as --prior",
            "--prior: findings[0].quote: missing required property"
            in bad["errors"]["validationErrors"],
            json.dumps(bad["errors"]),
        )


def test_a_class_ruling_doesnt_close_a_prior_finding_whose_code_remains() -> None:
    """S6: only a ruling on its own fingerprint closes a prior finding unchecked."""
    with tempfile.TemporaryDirectory(prefix="vld8-prior-class-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(repo, "a.py", "x = 1\ny = 2\nz = 3\n")
        cfp = _cfp("chk-class", "fix.py", "def fix():")
        prior = _make_finding(
            file="a.py",
            check_id="chk-class",
            line_start=2,
            line_end=2,
            quote="y = 2",
            classFingerprint=cfp,
        )
        fixed = _make_finding(
            file="a.py",
            check_id="chk-class",
            line_start=3,
            line_end=3,
            quote="gone = 3",
            classFingerprint=cfp,
        )
        prior_path = _write_json(root / "prior.json", _make_doc([prior, fixed]))

        def sibling(**kw: Any) -> dict[str, Any]:
            return _make_finding(
                file="a.py",
                check_id="chk-class",
                quote="x = 1",
                classFingerprint=cfp,
                **kw,
            )

        def run(current: list[dict[str, Any]]) -> dict[str, Any]:
            return report.build_report(
                findings_path=_write_json(root / "cur.json", _make_doc(current)),
                prior_path=prior_path,
                repo_path=repo,
            )

        def statuses(built: dict[str, Any]) -> list[str]:
            return [p["disposition"] for p in built["priorDispositions"]]

        closed_class = run([sibling(disposition="closed", blocking=False)])
        open_class = run([sibling()])
        own = run(
            [
                dict(prior, disposition="closed", blocking=False),
                sibling(),
            ]
        )
        check(
            "a class closed elsewhere leaves a prior finding whose code remains",
            statuses(closed_class) == ["still-present", "closed"]
            and closed_class["exitCode"] == 2
            and [u["checkId"] for u in closed_class["errors"]["unruledPriorFindings"]]
            == ["chk-class"],
            json.dumps(closed_class["priorDispositions"]),
        )
        check(
            "a class open elsewhere: partly-closed only where the code is gone",
            statuses(open_class) == ["still-present", "partly-closed"]
            and len(open_class["errors"]["unruledPriorFindings"]) == 1,
            json.dumps(open_class["priorDispositions"]),
        )
        check(
            "closing the prior finding itself is a ruling, its code unchecked",
            statuses(own) == ["partly-closed", "partly-closed"]
            and own["errors"]["unruledPriorFindings"] == [],
            json.dumps(own["priorDispositions"]),
        )


def test_disk_reads_start_at_the_work_tree_top() -> None:
    """S6: a --repo in a subdirectory still reads repo-relative paths."""
    with tempfile.TemporaryDirectory(prefix="vld8-subdir-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _committed_repo(repo, {"pkg/a.py": "bad = 1\n"})
        prior = _write_json(
            root / "prior.json",
            _make_doc([_make_finding(file="pkg/a.py", quote="bad = 1")]),
        )
        current = _write_json(
            root / "m.json",
            _make_doc(
                [_make_finding(file="pkg/a.py", quote="bad = 1", check_id="chk-new")],
                tree_id=None,
            ),
        )
        no_tree = _write_json(root / "p.json", {"schemaVersion": "1.0", "treeId": "x"})
        seen: dict[str, tuple[Any, ...]] = {}
        for label, prepare_path in (("no --prepare", None), ("no tree id", no_tree)):
            for repo_path in (repo, repo / "pkg"):
                built = report.build_report(
                    findings_path=current,
                    prepare_path=prepare_path,
                    prior_path=prior,
                    repo_path=repo_path,
                )
                seen[f"{label}, {repo_path.name}"] = (
                    built["verdict"],
                    built["exitCode"],
                    [p["disposition"] for p in built["priorDispositions"]],
                    len(built["errors"]["badCitations"]),
                )
        want = ("REQUEST CHANGES", 2, ["still-present"], 0)
        check(
            "a subdirectory --repo reads from the working tree's top level",
            seen == {key: want for key in seen} and len(seen) == 4,
            json.dumps(seen),
        )
        plain = root / "plain"
        _write_repo_file(plain, "pkg/a.py", "bad = 1\n")
        outside = report.build_report(
            findings_path=current, prior_path=prior, repo_path=plain / "pkg"
        )
        check(
            "with no git at all, a subdirectory --repo reads the same",
            outside["errors"]["badCitations"] == []
            and [p["disposition"] for p in outside["priorDispositions"]]
            == ["still-present"],
            json.dumps(outside["errors"]),
        )


def test_disk_reads_map_paths_onto_repo() -> None:
    """S6: on disk, a cited path is read under --repo as it is, and with any
    leading folders that name --repo itself, from above it, dropped. No git is
    run, and nothing outside --repo is read."""
    with tempfile.TemporaryDirectory(prefix="vld8-roots-") as tmp:
        root = Path(tmp).resolve()

        def cite(
            file: str, quote: str = "bad = 1", check_id: str = "p1", **kw: Any
        ) -> dict[str, Any]:
            return _make_finding(file=file, quote=quote, check_id=check_id, **kw)

        def run(
            repo_path: Path,
            prior_file: str,
            current: list[dict[str, Any]] | None = None,
            prepare: dict[str, Any] | None = None,
            prior_quote: str = "bad = 1",
        ) -> tuple[Any, ...]:
            case = Path(tempfile.mkdtemp(dir=root))
            built = report.build_report(
                findings_path=_write_json(
                    case / "f.json", _make_doc(current or [], tree_id=None)
                ),
                prepare_path=(
                    None if prepare is None else _write_json(case / "p.json", prepare)
                ),
                prior_path=_write_json(
                    case / "prior.json",
                    _make_doc([cite(prior_file, quote=prior_quote)], tree_id=None),
                ),
                repo_path=repo_path,
            )
            return (
                built["verdict"],
                built["exitCode"],
                [p["disposition"] for p in built["priorDispositions"]],
                [b["reason"] for b in built["errors"]["badCitations"]],
                built["errors"]["inputErrors"],
            )

        still = ("INCOMPLETE", 2, ["still-present"], [], [])
        closed = ("APPROVE", 0, ["closed"], [], [])
        # A cited finding blocks; the prior one, unruled, makes the exit 2.
        cited_and_still = ("REQUEST CHANGES", 2, ["still-present"], [], [])
        seen: dict[str, tuple[Any, ...]] = {}
        want: dict[str, tuple[Any, ...]] = {}

        # A project that isn't tracked, inside an unrelated working tree.
        home = root / "home"
        _committed_repo(home, {".profile": "x\n"})
        proj = home / "proj"
        _write_repo_file(proj, "src/a.py", "bad = 1\n")
        seen["untracked project"] = run(proj, "src/a.py")
        want["untracked project"] = still
        seen["untracked project, repeated"] = run(proj, "src/a.py", [cite("src/a.py")])
        want["untracked project, repeated"] = ("REQUEST CHANGES", 1, ["open"], [], [])
        seen["untracked project, no tree id"] = run(
            proj,
            "src/a.py",
            prepare={"schemaVersion": "1.0", "lens": "code", "treeId": "not-a-tree"},
        )
        want["untracked project, no tree id"] = still
        (home / ".gitignore").write_text("proj/\n", encoding="utf-8")
        seen["ignored project"] = run(proj, "src/a.py")
        want["ignored project"] = still

        # A vendored copy a monorepo tracks, reviewed on its own.
        mono = root / "mono"
        _committed_repo(mono, {"vendor/lib/src/a.py": "bad = 1\n"})
        seen["tracked vendored copy"] = run(mono / "vendor" / "lib", "src/a.py")
        want["tracked vendored copy"] = still

        # A monorepo service, with paths from the monorepo's top.
        svc_repo = root / "svc"
        _committed_repo(
            svc_repo,
            {
                "README.md": "# top\n",
                "services/foo/a.py": "bad = 1\n",
                "services/foo/b.py": "ok = 1\n",
            },
        )
        foo = svc_repo / "services" / "foo"
        b_cited = [cite("services/foo/b.py", quote="ok = 1", check_id="c1")]
        seen["monorepo service"] = run(foo, "services/foo/a.py", b_cited)
        want["monorepo service"] = cited_and_still
        seen["monorepo service, a quote that differs"] = run(
            foo, "services/foo/a.py", [cite("services/foo/b.py")]
        )
        want["monorepo service, a quote that differs"] = (
            "INCOMPLETE",
            2,
            ["still-present"],
            ["quote not found in cited lines 1-1"],
            [],
        )
        # Only folders that are --repo itself drop: the top's own files are
        # out of reach.
        seen["monorepo service, the top's README"] = run(
            foo, "services/foo/a.py", [cite("README.md", quote="# top", check_id="c1")]
        )
        want["monorepo service, the top's README"] = (
            "INCOMPLETE",
            2,
            ["still-present"],
            ["cited file not found: README.md"],
            [],
        )
        # An earlier round's --repo was higher up, or lower down: a path from
        # higher up still maps; one from lower down names a file --repo
        # doesn't hold there, so the finding closes.
        seen["--repo moved deeper"] = run(foo, "foo/a.py")
        want["--repo moved deeper"] = still
        seen["--repo moved shallower"] = run(svc_repo / "services", "a.py")
        want["--repo moved shallower"] = closed
        if (svc_repo / "SERVICES").exists():
            # The folders are matched by identity, not spelling.
            seen["monorepo service, --repo in another case"] = run(
                Path(str(svc_repo / "Services" / "Foo")), "services/foo/a.py", b_cited
            )
            want["monorepo service, --repo in another case"] = cited_and_still
        else:
            print("SKIP --repo in another case: this filesystem is case-sensitive")
        # A folder git doesn't track yet.
        _write_repo_file(svc_repo, "services/new/n.py", "bad = 1\n")
        seen["untracked new folder"] = run(
            svc_repo / "services" / "new",
            "services/new/n.py",
            [cite("services/new/n.py", check_id="c1")],
        )
        want["untracked new folder"] = cited_and_still

        # The same layout with no git at all, and with no index.
        plain = root / "plain"
        _write_repo_file(plain, "services/foo/a.py", "bad = 1\n")
        seen["no git"] = run(
            plain / "services" / "foo",
            "services/foo/a.py",
            [cite("services/foo/a.py", check_id="c1")],
        )
        want["no git"] = cited_and_still
        no_index = root / "noindex"
        _committed_repo(no_index, {"services/foo/a.py": "bad = 1\n"})
        (no_index / ".git" / "index").unlink()
        seen["no index"] = run(no_index / "services" / "foo", "services/foo/a.py")
        want["no index"] = still

        # A work tree that config aims at a subfolder, after the first commit
        # and from the start, when the tree's paths start below services/.
        aimed = root / "aimed"
        _committed_repo(aimed, {"services/foo/a.py": "bad = 1\n"})
        _git(aimed, "config", "core.worktree", str(aimed / "services"))
        seen["core.worktree at a subfolder"] = run(
            aimed / "services" / "foo", "services/foo/a.py"
        )
        want["core.worktree at a subfolder"] = still
        first = root / "first"
        _write_repo_file(first, "services/foo/a.py", "bad = 1\n")
        _git(first, "init", "-q", "-b", "main")
        _git(first, "config", "core.worktree", str(first / "services"))
        _git(first, "add", "-A")
        _git(
            first,
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "user.name=Test User",
            "commit",
            "-qm",
            "reviewed",
        )
        tree_paths = _git(first, "ls-tree", "-r", "--name-only", "HEAD")
        for label, repo_path in (
            ("its service", first / "services" / "foo"),
            ("its top", first / "services"),
        ):
            seen[f"core.worktree from the start, {label}"] = run(repo_path, tree_paths)
            want[f"core.worktree from the start, {label}"] = still

        # A .git that isn't a repository, between --repo and the top.
        stray = root / "stray"
        _committed_repo(stray, {"services/foo/a.py": "bad = 1\n"})
        (stray / "services" / ".git").mkdir()
        seen["a stray .git"] = run(
            stray / "services" / "foo",
            "services/foo/a.py",
            [cite("services/foo/a.py", check_id="c1")],
        )
        want["a stray .git"] = cited_and_still

        # The repository's config names another work tree: no git is asked.
        moved = root / "moved"
        _committed_repo(moved, {"a.py": "bad = 1\n"})
        (root / "elsewhere").mkdir()
        _git(moved, "config", "core.worktree", str(root / "elsewhere"))
        seen["core.worktree elsewhere"] = run(moved, "a.py")
        want["core.worktree elsewhere"] = still

        # A folder above --repo holds files the review must not see: what
        # they hold makes no difference.
        dotfiles = root / "dotfiles"
        _committed_repo(dotfiles, {".config/tok.yml": "token: one\n"})
        tarball = dotfiles / "Downloads" / "tarball"
        _write_repo_file(tarball, "x.py", "ok = 1\n")
        for label, quote in (("its text", "token: one"), ("other text", "token: two")):
            seen[f"a file above --repo, {label}"] = run(
                tarball, ".config/tok.yml", prior_quote=quote
            )
            want[f"a file above --repo, {label}"] = closed
        seen["a file above --repo, cited"] = run(
            tarball,
            ".config/tok.yml",
            [cite(".config/tok.yml", quote="token: one", check_id="c1")],
            prior_quote="token: one",
        )
        want["a file above --repo, cited"] = (
            "INCOMPLETE",
            2,
            ["closed"],
            ["cited file not found: .config/tok.yml"],
            [],
        )

        # A working tree laid out like a git directory too is still one, and
        # a folder with no .git is one when its HEAD isn't one git takes.
        gitlike = root / "gitlike"
        _committed_repo(
            gitlike,
            {
                "HEAD": "x\n",
                "objects/k": "bad = 1\n",
                "refs/k": "k\n",
                "a.py": "bad = 1\n",
            },
        )
        seen["a checkout with HEAD, objects and refs"] = run(gitlike, "a.py")
        want["a checkout with HEAD, objects and refs"] = still
        seen["its objects folder"] = run(gitlike / "objects", "objects/k")
        want["its objects folder"] = still
        lookalike = root / "lookalike"
        for rel in ("HEAD", "objects/k", "refs/k", "a.py"):
            _write_repo_file(lookalike, rel, "bad = 1\n")
        seen["a folder with HEAD, objects and refs"] = run(lookalike, "a.py")
        want["a folder with HEAD, objects and refs"] = still

        # A git directory is refused, with or without a tree id that isn't one.
        def refused(where: str) -> tuple[Any, ...]:
            return (
                "INCOMPLETE",
                2,
                ["unverified"],
                [],
                [report._GIT_DIR_REPO.format(where)],
            )

        bare = root / "bare.git"
        _git(root, "init", "-q", "--bare", str(bare))
        for label, repo_path, where in (
            (".git", moved / ".git", "is"),
            (".git/refs", moved / ".git" / "refs", "is inside"),
            ("bare", bare, "is"),
            ("bare/refs", bare / "refs", "is inside"),
        ):
            seen[f"git directory {label}"] = run(repo_path, "config")
            want[f"git directory {label}"] = refused(where)
        seen["git directory, no tree id"] = run(
            moved / ".git", "config", prepare={"schemaVersion": "1.0", "treeId": "x"}
        )
        want["git directory, no tree id"] = refused("is")
        seen["bare, a tree it lacks"] = run(
            bare, "config", prepare={"schemaVersion": "1.0", "treeId": "0" * 40}
        )
        want["bare, a tree it lacks"] = refused("is")
        config_line = (moved / ".git" / "config").read_text().splitlines()[0]
        seen["git directory, a config citation"] = run(
            moved / ".git", "config", [cite("config", quote=config_line)]
        )
        want["git directory, a config citation"] = (
            "INCOMPLETE",
            2,
            ["unverified"],
            ["cannot verify citation: --repo is unavailable"],
            [report._GIT_DIR_REPO.format("is")],
        )

        (foo / "a.py").unlink()
        seen["monorepo service, file deleted"] = run(foo, "services/foo/a.py")
        want["monorepo service, file deleted"] = closed

        # Unicode forms: on a filesystem that doesn't tell them apart, the
        # folders match whichever form is cited.
        nfc, nfd = "caf\u00e9", "cafe\u0301"
        uni = root / "uni"
        _committed_repo(uni, {f"{nfc}/a.py": "bad = 1\n"})
        if (uni / nfd).exists():
            seen["--repo in another Unicode form"] = run(uni / nfd, f"{nfc}/a.py")
            want["--repo in another Unicode form"] = still
            seen["a path in another Unicode form"] = run(uni / nfc, f"{nfd}/a.py")
            want["a path in another Unicode form"] = still
        else:
            print("SKIP Unicode forms: this filesystem tells them apart")
        check(
            "on disk, a path from above --repo maps onto it by the folders' "
            "identity, and nothing outside --repo is read",
            seen == want,
            json.dumps(
                {k: (seen.get(k), want[k]) for k in want if seen.get(k) != want[k]}
            ),
        )

        reader = report._DiskReader(foo, fallback=False)
        (foo / "c.py").symlink_to("b.py")
        (svc_repo / "alias").symlink_to("services")
        gone = root / "gone"
        gone.mkdir()
        gone_reader = report._DiskReader(gone, fallback=False)
        gone.rmdir()
        gone.symlink_to(root / "nowhere")
        check(
            "folders above --repo match one name at a time, never through a "
            "symlink or by a name that isn't there",
            reader.paths("services/foo/b.py") == ["services/foo/b.py", "b.py"]
            # Asked again, the answer comes from what the reader remembers.
            and reader.paths("services/foo/b.py") == ["services/foo/b.py", "b.py"]
            and reader.paths("foo/x/b.py") == ["foo/x/b.py", "x/b.py"]
            and reader.paths("README.md") == ["README.md"]
            and reader.paths("services/bar/b.py") == ["services/bar/b.py"]
            and reader.paths("alias/foo/b.py") == ["alias/foo/b.py"]
            and reader.paths("a\0b/c.py") == ["a\0b/c.py"]
            and gone_reader.paths("gone/a.py") == ["gone/a.py"],
        )
        check(
            "a region comes from the first file that has it, and a failure "
            "from a file that was read, else one that couldn't be",
            reader.read_region("services/foo/b.py", 1, 1) == "ok = 1"
            and reader.read_region("services/foo/zz.py", 1, 1) is None
            and reader.verify_site_ref(
                cite("services/foo/c.py", quote="ok = 1"), require_quote=True
            )
            == "cited path traverses symlink: services/foo/c.py"
            and reader.verify_site_ref(cite("zz.py"), require_quote=True)
            == "cited file not found: zz.py",
        )

        cited_as = [
            ("cannot stat b.py: Not a directory", "b.py", "s/b.py"),
            ("cited file b.py exceeds max 5 bytes", "b.py", "s/b.py"),
            ("cited file not found: not", "not", "s/not"),
            ("quote not found in cited lines 1-1", "b.py", "s/b.py"),
            ("cited file not found: b.py", "b.py", "b.py"),
            (
                "cannot open Permission denied: Permission denied",
                "Permission denied",
                "s/Permission denied",
            ),
        ]
        check(
            "a reason for a file read under another path names it as cited",
            [report._as_cited(*args) for args in cited_as]
            == [
                "cannot stat s/b.py: Not a directory",
                "cited file s/b.py exceeds max 5 bytes",
                "cited file not found: s/not",
                "quote not found in cited lines 1-1",
                "cited file not found: b.py",
                "cannot open s/Permission denied: Permission denied",
            ],
        )
        bounded = report._DiskReader(foo, fallback=False)
        with mock.patch.object(report, "MAX_DISK_STEPS", 2):
            for name in ("n1", "n2", "n3", "services"):
                bounded.paths(f"{name}/foo/b.py")
        check(
            "the names remembered above --repo start over past MAX_DISK_STEPS",
            len(bounded._steps) <= 2
            and bounded.paths("services/foo/b.py") == ["services/foo/b.py", "b.py"],
            repr(bounded._steps),
        )

        # Above --repo, a HEAD is opened only in a folder laid out as a git
        # directory, with objects and refs.
        laid_out = root / "laid-out"
        for rel in ("objects/k", "refs/k", "HEAD", "mid/HEAD", "mid/repo/a.py"):
            _write_repo_file(laid_out, rel, "x\n")
        deep = laid_out / "mid" / "repo"
        opened: list[Path] = []
        real_os_open, real_readlink = os.open, os.readlink

        def recording(real: Any) -> Any:
            def call(path: Any, *args: Any, **kw: Any) -> Any:
                opened.append(Path(path))
                return real(path, *args, **kw)

            return call

        with (
            mock.patch.object(os, "open", recording(real_os_open)),
            mock.patch.object(os, "readlink", recording(real_readlink)),
        ):
            report._refuse_git_dir(deep)
        outside_repo = [p for p in opened if not p.is_relative_to(deep)]
        check(
            "refusing a git directory opens no HEAD above --repo but in a "
            "folder with objects and refs",
            laid_out / "HEAD" in outside_repo
            and laid_out / "mid" / "HEAD" not in outside_repo
            and all(
                p.name == "HEAD"
                and os.path.lexists(p.parent / "objects")
                and os.path.lexists(p.parent / "refs")
                for p in outside_repo
            ),
            repr(outside_repo),
        )

        # What git takes as HEAD makes a folder a git directory.
        git_dir = root / "git-dir"
        (git_dir / "objects").mkdir(parents=True)
        (git_dir / "refs").mkdir()
        head = git_dir / "HEAD"

        def is_git_dir(content: str | bytes | None, *, link: str = "") -> bool:
            if head.is_dir() and not head.is_symlink():
                head.rmdir()
            elif os.path.lexists(head):
                head.unlink()
            if link:
                head.symlink_to(link)
            elif content == "dir":
                head.mkdir()
            elif content is not None:
                _write_repo_file(git_dir, "HEAD", content)
            return report._is_git_dir(git_dir)

        heads = {
            "a symbolic ref": is_git_dir("ref: refs/heads/main\n"),
            "a spaced symbolic ref": is_git_dir("ref:  refs/heads/main\n"),
            "a SHA-1 id": is_git_dir("1" * 40 + "\n"),
            "a SHA-256 id": is_git_dir("a" * 64 + "\n"),
            "a long ref": is_git_dir("ref: refs/heads/" + "x" * 400 + "\n"),
            "a symlink into refs": is_git_dir(None, link="refs/heads/main"),
            "other text": is_git_dir("x\n"),
            "a ref outside refs": is_git_dir("ref: heads/main\n"),
            "a short id": is_git_dir("1" * 39 + "\n"),
            "a symlink elsewhere": is_git_dir(None, link="heads/main"),
            "a directory": is_git_dir("dir"),
            "none": is_git_dir(None),
        }
        _write_repo_file(git_dir, "HEAD", "ref: refs/heads/main\n")
        with mock.patch.object(os, "read", side_effect=OSError(5, "I/O error")):
            heads["unreadable"] = report._is_git_dir(git_dir)
        (git_dir / "refs").rmdir()
        heads["no refs folder"] = report._is_git_dir(git_dir)
        # A symlinked refs folder counts, wherever it points; a file doesn't.
        (git_dir / "refs").symlink_to(root / "nowhere")
        heads["a symlinked refs folder"] = report._is_git_dir(git_dir)
        (git_dir / "objects").rmdir()
        _write_repo_file(git_dir, "objects", "x\n")
        heads["an objects file"] = report._is_git_dir(git_dir)
        check(
            "a folder is a git directory when git would take its HEAD",
            [label for label, found in heads.items() if found]
            == [
                "a symbolic ref",
                "a spaced symbolic ref",
                "a SHA-1 id",
                "a SHA-256 id",
                "a long ref",
                "a symlink into refs",
                "a symlinked refs folder",
            ],
            json.dumps(heads),
        )


def _hash_object(repo: Path, data: bytes, *args: str) -> str:
    """Write ``data`` as a git object in ``repo``, unchecked; returns its id."""
    proc = subprocess.run(
        ["git", "hash-object", "-w", *args, "--stdin"],
        cwd=repo,
        env=checks._scrubbed_git_env(),
        input=data,
        check=True,
        capture_output=True,
    )
    return proc.stdout.decode().strip()


def test_tree_modes_and_disk_directories() -> None:
    """A tree entry's type comes from its mode's type bits, and on disk a
    directory at a cited path means the file is gone."""
    with tempfile.TemporaryDirectory(prefix="vld8-modes-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _git(repo, "init", "-q", "-b", "main")
        blob = _hash_object(repo, b"bad = 1\n")
        inner = _hash_object(
            repo, b"100644 x.py\0" + bytes.fromhex(blob), "-t", "tree", "--literally"
        )
        entries = [
            (b"100664", b"a.py", blob),  # A regular file, as early git wrote it.
            (b"10644", b"fifo.py", blob),
            (b"170000", b"strange", inner),
            (b"160000", b"sub", inner),
            (b"100644", b"plain.py", blob),
            # Wider than any mode git writes.
            (b"1000000000000000000100644", b"wide.py", blob),
            (b"40000000000000000000000000", b"wide", inner),
        ]
        tree = _hash_object(
            repo,
            b"".join(m + b" " + n + b"\0" + bytes.fromhex(o) for m, n, o in entries),
            "-t",
            "tree",
            "--literally",
        )
        prep = _write_json(
            root / "p.json", {"schemaVersion": "1.0", "lens": "code", "treeId": tree}
        )
        prior = _write_json(
            root / "prior.json",
            _make_doc([_make_finding(file="a.py", quote="bad = 1")], tree_id=None),
        )
        results: dict[str, tuple[Any, ...]] = {}
        for label, items in (
            ("no current finding", []),
            ("finding repeated", [_make_finding(file="a.py", quote="bad = 1")]),
        ):
            built = report.build_report(
                findings_path=_write_json(
                    root / "f.json", _make_doc(items, tree_id=None)
                ),
                prepare_path=prep,
                prior_path=prior,
                repo_path=repo,
            )
            results[label] = (
                built["verdict"],
                [d["disposition"] for d in built["priorDispositions"]],
                [b["reason"] for b in built["errors"]["badCitations"]],
            )
        check(
            "a 100664 tree entry is a regular file: cited, it verifies",
            results
            == {
                "no current finding": ("INCOMPLETE", ["still-present"], []),
                "finding repeated": ("REQUEST CHANGES", ["open"], []),
            },
            json.dumps(results),
        )
        cache = report._RepoFileCache(repo, tree_id=tree)
        cache.prefetch(
            ["fifo.py", "strange/x.py", "sub/x.py", "plain.py/x.py", "wide.py"]
        )
        under = "cited path is under a symlink or submodule in the reviewed tree"
        odd = (
            "cited path is under a folder with a mode git doesn't recognize in "
            "the reviewed tree"
        )
        check(
            "an entry of another type is an error, there or above the path, "
            "whatever object it names",
            cache.get_lines("fifo.py")
            == (
                "error",
                None,
                "cited path has a mode git doesn't recognize in the reviewed "
                "tree: fifo.py",
            )
            and cache.get_lines("strange/x.py")
            == ("error", None, f"{odd}: strange/x.py")
            and cache.get_lines("sub/x.py") == ("error", None, f"{under}: sub/x.py")
            and cache.get_lines("wide.py")
            == (
                "error",
                None,
                "cited path has a mode git doesn't recognize in the reviewed "
                "tree: wide.py",
            )
            and cache.get_lines("wide/x.py") == ("error", None, f"{odd}: wide/x.py")
            and report._mode_type(b"100699") is None
            and report._mode_type(b"") is None
            and cache.get_lines("plain.py/x.py")
            == (
                "missing",
                None,
                "cited file not found in the reviewed tree: plain.py/x.py",
            ),
        )

        # On disk: a cited file replaced by a directory, or a submodule's.
        disk = root / "disk"
        _committed_repo(disk, {"cfg": "bd = 1\n", "vendor": "bv = 1\n"})
        for name in ("cfg", "vendor"):
            (disk / name).unlink()
            (disk / name).mkdir()
        _write_repo_file(disk, "cfg/x.py", "other = 1\n")
        _write_repo_file(disk, "vendor/.git", "gitdir: ../.git/modules/vendor\n")
        built = report.build_report(
            findings_path=_write_json(
                root / "f2.json",
                _make_doc([_make_finding(file="cfg", quote="bd = 1")], tree_id=None),
            ),
            prior_path=_write_json(
                root / "prior2.json",
                _make_doc(
                    [
                        _make_finding(file="cfg", quote="bd = 1", check_id="p-dir"),
                        _make_finding(file="vendor", quote="bv = 1", check_id="p-sub"),
                    ],
                    tree_id=None,
                ),
            ),
            repo_path=disk,
        )
        check(
            "on disk, a directory at a cited path is gone: a prior closes, a "
            "citation fails",
            {d["checkId"]: d["disposition"] for d in built["priorDispositions"]}
            == {"p-dir": "closed", "p-sub": "closed"}
            and [b["reason"] for b in built["errors"]["badCitations"]]
            == ["cited path is a directory: cfg"]
            and report._RepoFileCache(disk).get_lines("vendor")
            == ("missing", None, "cited path is a directory: vendor"),
            json.dumps([built["priorDispositions"], built["errors"]]),
        )


def test_prior_code_check_windows_and_budget() -> None:
    """The presence check matches a multi-line quote line by line, within budget."""

    class Files:
        fallback = False

        def __init__(self, status: str, lines: list[str] | None) -> None:
            self.status, self.lines = status, lines

        def get_lines(self, rel: str) -> tuple[str, list[str] | None, str | None]:
            return self.status, self.lines, None

        def candidates(self, rel: str) -> list[tuple[Files, str]]:
            return [(self, rel)]

    # Indented in the file, dedented in the quote: only a line window matches.
    lines = ["    a", "      b", "    a", "      c"]
    found = report._PriorCodeCheck(Files("ok", lines))
    gone = report._PriorCodeCheck(Files("ok", lines))
    tight = report._PriorCodeCheck(Files("ok", lines))
    tight.budget = sum(map(len, lines)) + len(lines) + 2
    unreadable = report._PriorCodeCheck(Files("error", None))
    check(
        "a multi-line quote is found at its own lines, or not at all",
        found.still_present({"file": "f", "quote": "a\n  c"}) is True
        and gone.still_present({"file": "f", "quote": "a\n  d"}) is False
        and tight.still_present({"file": "f", "quote": "a\n  c"}) is None
        and unreadable.still_present({"file": "f", "quote": "a"}) is None,
    )


def test_prior_code_is_read_at_the_reviewed_tree() -> None:
    """With --prepare, a prior finding's code is looked for at the reviewed tree."""
    with tempfile.TemporaryDirectory(prefix="vld8-prior-tree-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _git(repo, "init", "-q", "-b", "main")
        _git(repo, "config", "user.email", "test@example.invalid")
        _git(repo, "config", "user.name", "Test User")
        _write_repo_file(repo, "app.py", "a = 1\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "base")
        _write_repo_file(repo, "app.py", "a = 1\nrisky()\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "reviewed")
        tree = _git(repo, "rev-parse", "HEAD^{tree}")
        _git(repo, "checkout", "-q", "HEAD~1")
        prep = _write_json(
            root / "p.json", {"schemaVersion": "1.0", "lens": "code", "treeId": tree}
        )
        prior_path = _write_json(
            root / "prior.json",
            _make_doc(
                [
                    _make_finding(
                        file="app.py", line_start=2, line_end=2, quote="risky()"
                    )
                ]
            ),
        )
        built = report.build_report(
            findings_path=_write_json(root / "m.json", _make_doc([])),
            prepare_path=prep,
            prior_path=prior_path,
            repo_path=repo,
        )
        check(
            "code at the reviewed tree counts even when the checkout lacks it",
            [p["disposition"] for p in built["priorDispositions"]] == ["still-present"]
            and built["exitCode"] == 2,
            json.dumps(built["priorDispositions"]),
        )


def test_lens_rubric_and_provenance_rules() -> None:
    """S6: lens checked against --prepare, the basis rule, the table, labels."""
    with tempfile.TemporaryDirectory(prefix="vld8-lens-rules-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        tree = _committed_repo(repo, {"a.py": "x = 1\ny = 2\n"})
        code_prep = _write_json(
            root / "code-prep.json",
            {"schemaVersion": "1.0", "lens": "code", "treeId": tree},
        )
        off = _make_finding(
            file="a.py", lens="security", severity="LOW", basis=None, blocking=True
        )
        off_doc = _write_json(root / "off.json", _make_doc([off], tree_id=None))
        r_off = report.build_report(
            findings_path=off_doc,
            prepare_path=code_prep,
            prior_path=off_doc,
            repo_path=repo,
        )
        check(
            "a finding of another lens than --prepare's is refused and left out",
            r_off["exitCode"] == 2
            and r_off["findings"] == []
            and r_off["priorDispositions"] == []
            and "--findings: findings[0].lens: expected 'code' to match --prepare's "
            "lens, got 'security'"
            in r_off["errors"]["validationErrors"]
            and "--prior: findings[0].lens: expected 'code' to match --prepare's "
            "lens, got 'security'"
            in r_off["errors"]["validationErrors"],
            json.dumps(r_off["errors"]),
        )
        sec_prior = _write_json(
            root / "sec-prior.json", _make_doc([off], lens="security")
        )
        r_doc = report.build_report(
            findings_path=_write_json(root / "e.json", _make_doc([])),
            prepare_path=code_prep,
            prior_path=sec_prior,
            repo_path=repo,
        )
        check(
            "a --prior document of another lens is refused",
            "lens mismatch: --prepare has 'code', --prior has 'security'"
            in r_doc["errors"]["validationErrors"]
            and r_doc["priorDispositions"] == [],
            json.dumps(r_doc["errors"]),
        )

        sec_model = _make_finding(
            file="a.py",
            lens="security",
            check_id="sec-model",
            category="injection",
            severity="HIGH",
            basis=None,
            blocking=True,
        )
        sec_doc = _write_json(
            root / "sec.json", _make_doc([sec_model], lens="security")
        )
        r_sec = report.build_report(findings_path=sec_doc, repo_path=repo)
        sec_md = report.render_markdown(r_sec)
        sec_sarif = _sarif_run(report.render_sarif(r_sec))
        check(
            "security: a model's blocking finding with no basis stops blocking",
            r_sec["verdict"] == "APPROVE"
            and r_sec["findings"][0]["severity"] == "HIGH"
            and r_sec["findings"][0]["blocking"] is False
            and r_sec["downgrades"][0]["fromSeverity"] == "HIGH"
            and r_sec["downgrades"][0]["toSeverity"] == "HIGH"
            and r_sec["downgrades"][0]["reason"]
            == "blocking finding has no evidence basis; made non-blocking per "
            "rubric rule"
            and "- **Downgrade:** Marked blocking without a basis; made non-blocking."
            in sec_md
            and "Note: Marked blocking without a basis"
            in sec_sarif["results"][0]["message"]["text"],
            sec_md,
        )
        check(
            "security: no code-lens table beside security findings",
            r_sec["lensAssessment"] == [] and "### Lens Assessment" not in sec_md,
        )
        sec_code = _make_finding(
            file="a.py",
            lens="security",
            check_id="sec-code",
            severity="HIGH",
            basis=None,
            blocking=True,
            source="code",
        )
        sec_prep = _write_json(
            root / "sec-prep.json",
            {"schemaVersion": "1.0", "lens": "security", "codeFindings": [sec_code]},
        )
        r_sec_code = report.build_report(
            findings_path=_write_json(root / "e2.json", _make_doc([])),
            prepare_path=sec_prep,
            repo_path=repo,
        )
        code_issue = _make_finding(file="a.py", source="code", basis=None)
        code_prep_issue = _write_json(
            root / "code-issue.json",
            {"schemaVersion": "1.0", "lens": "code", "codeFindings": [code_issue]},
        )
        r_code_issue = report.build_report(
            findings_path=_write_json(root / "e3.json", _make_doc([])),
            prepare_path=code_prep_issue,
            repo_path=repo,
        )
        check(
            "a code finding's basis is its check: it isn't downgraded",
            r_sec_code["verdict"] == "REQUEST CHANGES"
            and r_sec_code["downgrades"] == []
            and r_code_issue["verdict"] == "REQUEST CHANGES"
            and r_code_issue["findings"][0]["severity"] == "ISSUE"
            and r_code_issue["downgrades"] == []
            and report.blocks(code_issue, code_backed=True)
            and report.blocks(sec_code, code_backed=True)
            and not report.blocks(sec_code, code_backed=False)
            and not report.blocks(code_issue, code_backed=False)
            and not report.blocks(sec_model, code_backed=False),
        )

        uncategorized = _write_json(
            root / "uncat.json",
            _make_doc(
                [
                    _make_finding(file="a.py", category=None),
                    _make_finding(
                        file="a.py",
                        line_start=2,
                        line_end=2,
                        quote="y = 2",
                        check_id="chk-cap",
                        category="Correctness",
                        severity="CONCERN",
                        basis=None,
                    ),
                ],
                lens="code",
            ),
        )
        r_uncat = report.build_report(findings_path=uncategorized, repo_path=repo)
        rows = {row["lens"]: row for row in r_uncat["lensAssessment"]}
        check(
            "code findings outside the eight categories get an Uncategorized row",
            rows["Uncategorized"]["rating"] == "ISSUE"
            and rows["Uncategorized"]["findingNumbers"] == [1, 2]
            and rows["Uncategorized"]["category"] is None
            and rows["Correctness"]["rating"] == "PASS"
            and "| Uncategorized | ISSUE | Finding 1, Finding 2 |"
            in report.render_markdown(r_uncat),
            json.dumps(r_uncat["lensAssessment"]),
        )
        mixed = _write_json(
            root / "mixed.json",
            _make_doc([_make_finding(file="a.py"), sec_model], tree_id=None),
        )
        check(
            "with no lens given and a security finding, no code table",
            report.build_report(findings_path=mixed, repo_path=repo)["lensAssessment"]
            == [],
        )

        claimed = _make_finding(
            file="a.py", source="code", severity="CONCERN", basis=None, blocking=False
        )
        claimed_doc = _write_json(root / "claimed.json", _make_doc([claimed]))
        r_claimed = report.build_report(
            findings_path=claimed_doc, prepare_path=code_prep, repo_path=repo
        )
        r_trusted = report.build_report(findings_path=claimed_doc, repo_path=repo)
        check(
            "a 'code' finding matching no prepare code finding is reported as model",
            r_claimed["findings"][0]["source"] == "model"
            and r_claimed["codeFindingsCount"] == 0
            and r_claimed["modelFindingsCount"] == 1
            and r_claimed["warnings"]
            == [
                "--findings: 1 finding(s) labelled source 'code' match no prepare "
                "codeFinding, so they are reported as model findings"
            ]
            and r_trusted["findings"][0]["source"] == "code"
            and r_trusted["warnings"] == [],
            json.dumps(r_claimed["findings"]),
        )
        labelled = [
            _make_finding(file="a.py", source="code", basis=None),
            _make_finding(
                file="a.py",
                line_start=2,
                line_end=2,
                quote="y = 2",
                check_id="sec-label",
                lens="security",
                severity="HIGH",
                source="both",
                basis=None,
            ),
        ]
        r_label = report.build_report(
            findings_path=_write_json(root / "label.json", _make_doc(labelled)),
            repo_path=repo,
        )
        check(
            "with no prepare code finding behind it, a 'code' label doesn't "
            "excuse a missing basis",
            r_label["verdict"] == "APPROVE"
            and sorted(
                (d["fromSeverity"], d["toSeverity"]) for d in r_label["downgrades"]
            )
            == [("HIGH", "HIGH"), ("ISSUE", "CONCERN")]
            and sorted(f["source"] for f in r_label["findings"]) == ["both", "code"],
            json.dumps(r_label["downgrades"]),
        )

        cf = _make_finding(file="a.py", source="code")
        cf_prep = _write_json(
            root / "cf-prep.json",
            {"schemaVersion": "1.0", "lens": "code", "codeFindings": [cf]},
        )
        suppressing = dict(
            cf, source="model", suppressed=True, reason="Accepted", blocking=False
        )
        r_supp = report.build_report(
            findings_path=_write_json(root / "supp.json", _make_doc([suppressing])),
            prepare_path=cf_prep,
            repo_path=repo,
        )
        check(
            "a model entry suppressing a code finding leaves it 'code'",
            r_supp["findings"][0]["source"] == "code"
            and r_supp["mergedCount"] == 0
            and r_supp["modelFindingsCount"] == 0,
            json.dumps(r_supp["findings"]),
        )


def test_sarif_inactive_findings_and_escaping() -> None:
    """S6: closed and disputed findings aren't alerts; message syntax escaped."""
    with tempfile.TemporaryDirectory(prefix="vld8-sarif-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(repo, "a.py", "x = 1\n")
        _write_repo_file(repo, "b[1].py", "y = 1\n")
        items = [
            _make_finding(
                file="a.py",
                check_id="chk-active",
                claim='Use f"{0}", dict[str] and [l](http://e.x) in C:\\tmp ]](',
            ),
            _make_finding(
                file="a.py",
                check_id="chk-closed",
                disposition="closed",
                blocking=False,
            ),
            _make_finding(
                file="a.py",
                check_id="chk-disputed",
                disposition="disputed",
                reason="Guarded upstream",
                blocking=False,
            ),
            _make_finding(
                file="a.py",
                check_id="chk-suppressed",
                suppressed=True,
                reason="Accepted risk",
            ),
            _make_finding(file="b[1].py", check_id="chk-bad", quote="nope"),
        ]
        built = report.build_report(
            findings_path=_write_json(root / "m.json", _make_doc(items)),
            repo_path=repo,
        )
        run = _sarif_run(report.render_sarif(built))
        by_rule = {r["ruleId"]: r for r in run["results"]}
        check(
            "a closed finding is a pass result, with level none",
            by_rule["chk-closed"]["kind"] == "pass"
            and by_rule["chk-closed"]["level"] == "none"
            and "suppressions" not in by_rule["chk-closed"],
            json.dumps(by_rule["chk-closed"]),
        )
        check(
            "disputed and suppressed findings are suppressed notes, not errors",
            by_rule["chk-disputed"]["level"] == "note"
            and by_rule["chk-disputed"]["suppressions"]
            == [{"kind": "external", "justification": "Guarded upstream"}]
            and by_rule["chk-suppressed"]["level"] == "note"
            and by_rule["chk-suppressed"]["suppressions"][0]["justification"]
            == "Accepted risk"
            and by_rule["chk-active"]["level"] == "error"
            and "kind" not in by_rule["chk-active"],
            json.dumps(run["results"]),
        )
        plain = 'Use f"{0}", dict[str] and [l] (http://e.x) in C:\\tmp ]] ('
        escaped = plain.replace("{", "{{").replace("}", "}}")
        rule_text = {
            r["id"]: r["shortDescription"]["text"]
            for r in run["tool"]["driver"]["rules"]
        }
        notes = run["invocations"][0]["toolExecutionNotifications"]
        check(
            "SARIF texts form no link; message strings double their braces",
            by_rule["chk-active"]["message"]["text"].startswith(escaped + " Evidence:")
            and rule_text["chk-active"] == plain
            and any("b[1].py" in n["message"]["text"] for n in notes)
            and "](" not in json.dumps(run),
            json.dumps([by_rule["chk-active"]["message"], notes]),
        )


def test_error_lists_are_capped() -> None:
    """S6: a findings file can't make the report list errors without bound."""
    with tempfile.TemporaryDirectory(prefix="vld8-caps-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        doc = _make_doc([])
        doc.update({f"extra{i:04d}": i for i in range(500)})
        keys = report.build_report(
            findings_path=_write_json(root / "keys.json", doc), repo_path=repo
        )
        check(
            "unknown keys are named up to a few, the rest counted",
            keys["errors"]["validationErrors"][-1]
            == "--findings: root: 490 more unknown properties"
            and len(keys["errors"]["validationErrors"]) == 11,
            json.dumps(keys["errors"]["validationErrors"][-3:]),
        )
        bad_items = [{"file": "a.py"} for _ in range(30)]
        many = report.build_report(
            findings_path=_write_json(root / "many.json", _make_doc(bad_items)),
            repo_path=repo,
        )
        total = 30 * 11  # each item misses 11 required properties
        code, out, err = _run_report_io(
            findings_path=root / "many.json", repo_path=repo
        )
        check(
            "each error bucket lists 100 entries and counts the rest",
            len(many["errors"]["validationErrors"]) == report.MAX_LISTED_ERRORS
            and many["errorsOmitted"] == {"validationErrors": total - 100}
            and code == 2
            and f"+{total - 100} more validation errors not listed" in out
            and f"ERROR: +{total - 100} more validation errors not listed" in err
            and err.count("ERROR: ") == 101,
            json.dumps(many["errorsOmitted"]),
        )


def test_disk_citations_refuse_git_dirs_and_number_lines_by_lf() -> None:
    """S6 and S3: no citation into .git on disk; lines end at LF only."""
    with tempfile.TemporaryDirectory(prefix="vld8-disk-rules-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(repo, ".git/config", "[core]\n")
        _write_repo_file(repo, "sub/.git/HEAD", "ref: x\n")
        # A submodule's .git file, and another name for that same file.
        _write_repo_file(repo, "mod/.git", "gitdir: x\n")
        os.link(repo / "mod" / ".git", repo / "mod" / "linked")
        outside = root / "outside"
        _write_repo_file(outside, "x.py", "bad = 1\n")
        (repo / "lnk").symlink_to(outside)
        (repo / "final.py").symlink_to(outside / "x.py")
        _write_repo_file(repo, "lines.py", "a\rb\nc\r\nd\x0ce\u2028f\ng\n")
        cited = [
            _make_finding(file=".git/config", quote="[core]"),
            _make_finding(file=".GIT/config", quote="[core]"),
            _make_finding(file="sub/.git/HEAD", quote="ref: x"),
            _make_finding(file="mod/linked", quote="gitdir: x"),
            _make_finding(file="lnk/x.py", quote="bad = 1"),
            _make_finding(file="final.py", quote="bad = 1"),
            _make_finding(file="lines.py", line_start=4, line_end=4, quote="g"),
            _make_finding(file="lines.py", line_start=2, line_end=2, quote="c"),
        ]
        built = report.build_report(
            findings_path=_write_json(root / "m.json", _make_doc(cited)),
            repo_path=repo,
        )
        reasons = {c["file"]: c["reason"] for c in built["errors"]["badCitations"]}
        check(
            "a citation into a .git directory is refused however it is spelled",
            reasons
            == {
                ".git/config": "cited path is inside a .git directory: .git/config",
                ".GIT/config": "cited path is inside a .git directory: .GIT/config",
                "sub/.git/HEAD": "cited path is inside a .git directory: sub/.git/HEAD",
                "mod/linked": "cited path is inside a .git directory: mod/linked",
                "lnk/x.py": "cited path traverses symlink: lnk/x.py",
                "final.py": "cited path traverses symlink: final.py",
            },
            json.dumps(reasons),
        )
        # A folder that is its parent's .git by identity alone takes a
        # filesystem that ignores more of a name, as HFS+ does.
        with mock.patch.object(report, "_opened_git", lambda dir_fd, fd: True):
            by_identity = report._RepoFileCache(repo).get_lines("sub/x.py")
        check(
            "a folder that is its parent's .git is refused, and a path can't "
            "climb out of --repo",
            by_identity
            == ("error", None, "cited path is inside a .git directory: sub/x.py")
            and report._RepoFileCache(repo).get_lines("sub/../lines.py")
            == (
                "error",
                None,
                "cited path escapes repository root: sub/../lines.py",
            ),
        )
        # A git directory kept elsewhere in the tree is refused by its layout,
        # at any depth, as checks.in_repo_tree refuses one; a folder with only
        # part of that layout, or a directory for its HEAD, is the repo's.
        split = root / "split"
        (split / "tools").mkdir(parents=True)
        _git(split, "init", "-q", f"--separate-git-dir={split / 'tools' / 'gitdir'}")
        _write_repo_file(split, "tools/gitdir/hooks/x.py", "bad = 1\n")
        _write_repo_file(split, "admin/HEAD", "0" * 40 + "\n")
        _write_repo_file(split, "admin/commondir", "../.git\n")
        _write_repo_file(split, "admin/x.py", "bad = 1\n")
        for part in ("HEAD/x", "objects/x", "refs/x", "x.py"):
            _write_repo_file(split, f"near/head-dir/{part}", "bad = 1\n")
        for part in ("HEAD", "objects/x", "x.py"):
            _write_repo_file(split, f"near/no-refs/{part}", "bad = 1\n")
        split_cache = report._RepoFileCache(split)
        laid_out = {
            rel: split_cache.get_lines(rel)
            for rel in (
                "tools/gitdir/hooks/x.py",
                "tools/gitdir/config",
                "admin/x.py",
                "near/head-dir/x.py",
                "near/no-refs/x.py",
            )
        }
        check(
            "a citation into a folder laid out as a git directory is refused as "
            "one into .git is",
            {rel: got[2] for rel, got in list(laid_out.items())[:3]}
            == {
                rel: f"cited path is inside a .git directory: {rel}"
                for rel in (
                    "tools/gitdir/hooks/x.py",
                    "tools/gitdir/config",
                    "admin/x.py",
                )
            }
            and laid_out["near/head-dir/x.py"] == ("ok", ["bad = 1"], None)
            and laid_out["near/no-refs/x.py"] == ("ok", ["bad = 1"], None),
            json.dumps(laid_out),
        )
        check(
            "a lone CR, a form feed and U+2028 stay inside their line",
            report._split_lines_deterministic("a\rb\nc\r\nd\x0ce\u2028f\ng")
            == ["a\rb", "c", "d\x0ce\u2028f", "g"]
            and report._split_lines_deterministic("a\r\r\n") == ["a\r"]
            and report._split_lines_deterministic("a\r\nb\r\r\nc\rd")
            == ["a", "b\r", "c\rd"]
            and report._split_lines_deterministic("a\nb\r") == ["a", "b"]
            and len(built["findings"]) == 2,
            json.dumps(built["errors"]["badCitations"]),
        )


def test_verbatim_quotes_and_out_errors() -> None:
    """#247 and #248: verbatim candidate quotes; --out errors and file modes."""
    raw = "a\x85b\u2028c\x7f"
    doc = {
        "schemaVersion": "1.0",
        "candidates": [
            {"candidateId": "c-1", "quote": raw},
            {"candidateId": "c-2", "reason": raw},
        ],
    }
    errs = report.validate_prepare_doc(doc)
    check(
        "a candidate quote keeps C1, DEL and U+2028; its reason can't",
        errs
        == [
            "candidates[1].reason: DEL, C1 control characters and Unicode line or "
            "paragraph separators are not allowed"
        ],
        json.dumps(errs),
    )
    with tempfile.TemporaryDirectory(prefix="vld8-out-err-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        repo.mkdir()
        _write_repo_file(repo, "a.py", "x = 1\n")
        model = _write_json(root / "m.json", _make_doc([_make_finding(file="a.py")]))
        name = "x" * 80 + "\\y.md"
        link = root / name
        link.symlink_to(root / "target.md")
        code, _, err = _run_report_io(
            findings_path=model, repo_path=repo, out_path=link
        )
        shown = "x" * 80 + "\\\\y.md"
        check(
            "an --out refusal is escaped once and shown whole",
            code == 2
            and err
            == f"ERROR: cannot write report to {str(root)}/{shown}: "
            f"{shown} must not be a symlink\n",
            err,
        )

        real_replace = os.replace

        def failing_replace(src: Any, dst: Any) -> None:
            raise PermissionError(13, "Permission denied")

        with (
            mock.patch.object(os, "replace", failing_replace),
            mock.patch.object(Path, "unlink", side_effect=OSError(1, "unlink failed")),
        ):
            code, _, err = _run_report_io(
                findings_path=model, repo_path=repo, out_path=root / "new.md"
            )
        for leftover in root.glob(".vld8-tmp-*"):
            leftover.unlink()
        check(
            "a failed temp-file cleanup doesn't hide the write's own error",
            code == 2
            and err.endswith(": Permission denied\n")
            and "unlink failed" not in err
            and os.replace is real_replace,
            err,
        )

        modes: list[int] = []
        real_fchmod = os.fchmod

        def spy(fd: int, mode: int) -> None:
            modes.append(mode)
            real_fchmod(fd, mode)

        target = root / "kept.md"
        target.write_text("old\n", encoding="utf-8")
        st = os.lstat(target)
        fake = os.stat_result((stat.S_IFREG | 0o7644, *tuple(st)[1:10]))
        with (
            mock.patch.object(os, "lstat", return_value=fake),
            mock.patch.object(os, "fchmod", spy),
        ):
            checks.atomic_write_bytes(target, b"new\n")
        check(
            "an existing file's setuid, setgid and sticky bits aren't copied",
            modes == [0o644] and target.read_bytes() == b"new\n",
            json.dumps(modes),
        )


def main() -> int:
    test_cli_and_help()
    test_prepare_loading_and_resilience()
    test_citations_and_security()
    test_citations_read_at_the_reviewed_tree()
    test_tree_reads_fetch_nothing_in_a_partial_clone()
    test_tree_reads_in_a_treeless_clone()
    test_tree_reads_through_a_linked_git()
    test_disk_fallback_ignores_core_worktree()
    test_accounting_merge_rubric_prior_verdict_and_lens()
    test_determinism_renderers_escaping_and_atomic_out()
    test_security_fixes_and_edge_coverage()
    test_out_and_input_files_refuse_symlinks()
    test_sanitize_escapes_hidden_chars_and_backslashes()
    test_files_left_out_withhold_approve_in_every_output()
    test_a_multibyte_missing_path_keeps_the_batch()
    test_left_out_files_exit_2_in_every_combination()
    test_report_failures_exit_2()
    test_a_closed_stderr_exits_2()
    test_report_output_failures_exit_2()
    test_citation_fallback_is_a_warning_in_every_output()
    test_prior_findings_close_only_when_their_code_is_gone()
    test_a_class_ruling_doesnt_close_a_prior_finding_whose_code_remains()
    test_disk_reads_start_at_the_work_tree_top()
    test_disk_reads_map_paths_onto_repo()
    test_tree_modes_and_disk_directories()
    test_prior_code_check_windows_and_budget()
    test_prior_code_is_read_at_the_reviewed_tree()
    test_lens_rubric_and_provenance_rules()
    test_sarif_inactive_findings_and_escaping()
    test_error_lists_are_capped()
    test_disk_citations_refuse_git_dirs_and_number_lines_by_lf()
    test_verbatim_quotes_and_out_errors()

    passed = sum(1 for _, ok, _ in _results if ok)
    total = len(_results)
    for name, ok, detail in _results:
        if not ok:
            print(f"FAIL: {name}" + (f"\n  {detail[:600]}" if detail else ""))
    print(f"test_review_report: {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
