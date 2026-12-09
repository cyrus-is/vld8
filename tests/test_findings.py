#!/usr/bin/env python3
"""Tests for Findings Contract v1 schema, validator, and fingerprints.

Dependency-free (no pytest): run from the repo root with

    python tests/test_findings.py
"""

import copy
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vld8 import findings, paths  # noqa: E402

_results: list[tuple[str, bool]] = []


def check(name: str, cond: object) -> None:
    _results.append((name, bool(cond)))


def _valid_fp(char: str = "a") -> str:
    return char * 64


def _minimal_finding(**overrides: object) -> dict[str, object]:
    item: dict[str, object] = {
        "file": "vld8/cli.py",
        "lineStart": 10,
        "lineEnd": 12,
        "quote": "return subprocess.run(cmd).returncode",
        "lens": "code",
        "checkId": "py-subprocess-check",
        "claim": "Return code should be checked explicitly.",
        "evidence": "Caller ignores exit code when running helper.",
        "severity": "CONCERN",
        "blocking": False,
        "source": "model",
        "fingerprint": _valid_fp("a"),
    }
    item.update(overrides)
    return item


def _minimal_doc(
    findings_list: list[dict[str, object]] | None = None, **overrides: object
) -> dict[str, object]:
    doc: dict[str, object] = {
        "schemaVersion": "1.0",
        "findings": [_minimal_finding()] if findings_list is None else findings_list,
    }
    doc.update(overrides)
    return doc


def _expect_invalid(name: str, doc: object, needle: str = "") -> None:
    errors = findings.validate_findings_doc(doc)
    ok = bool(errors) and (not needle or any(needle in err for err in errors))
    check(name, ok)


def test_schema_and_parity() -> None:
    check("findings schema path exists", paths.FINDINGS_SCHEMA.is_file())
    check("no missing toolkit assets", paths.missing_assets() == [])
    check(
        "schema_path helper matches paths.FINDINGS_SCHEMA",
        findings.schema_path() == paths.FINDINGS_SCHEMA,
    )

    schema = findings.load_schema()
    check(
        "schema root declares Draft 2020-12",
        schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema",
    )
    check(
        "schemaVersion const matches SCHEMA_VERSION",
        schema["properties"]["schemaVersion"]["const"] == findings.SCHEMA_VERSION,
    )
    schema["title"] = "mutated"
    check(
        "mutating returned schema does not mutate cache",
        findings.load_schema()["title"] == "vld8 Findings Contract v1",
    )

    defs = schema["$defs"]
    check(
        "lens enum matches VALID_LENSES",
        set(defs["lens"]["enum"]) == findings.VALID_LENSES,
    )
    check(
        "basis enum matches VALID_BASES",
        set(defs["basis"]["enum"]) == findings.VALID_BASES,
    )
    check(
        "source enum matches VALID_SOURCES",
        set(defs["source"]["enum"]) == findings.VALID_SOURCES,
    )
    check(
        "disposition enum matches VALID_DISPOSITIONS",
        set(defs["disposition"]["enum"]) == findings.VALID_DISPOSITIONS,
    )
    check(
        "proof.kind matches VALID_PROOF_KINDS",
        set(defs["proof"]["properties"]["kind"]["enum"]) == findings.VALID_PROOF_KINDS,
    )
    check(
        "proof.status matches VALID_PROOF_STATUSES",
        set(defs["proof"]["properties"]["status"]["enum"])
        == findings.VALID_PROOF_STATUSES,
    )
    check(
        "finding.severity matches VALID_SEVERITIES",
        set(defs["finding"]["properties"]["severity"]["enum"])
        == findings.VALID_SEVERITIES,
    )
    check(
        "SECURITY_SEVERITIES and CODE_SEVERITIES partition VALID_SEVERITIES",
        findings.CODE_SEVERITIES.isdisjoint(findings.SECURITY_SEVERITIES)
        and (findings.CODE_SEVERITIES | findings.SECURITY_SEVERITIES)
        == findings.VALID_SEVERITIES,
    )
    check(
        "CODE_CATEGORIES contains the 8 code-lens evaluation categories",
        len(findings.CODE_CATEGORIES) == 8
        and {"production-reliability", "correctness", "security-invariant"}
        & findings.CODE_CATEGORIES
        == {"production-reliability", "correctness"},
    )
    finding_all_of = defs["finding"]["allOf"]
    expected_lens_sevs = {
        "code": findings.CODE_SEVERITIES,
        "security": findings.SECURITY_SEVERITIES,
        "mcp": findings.SECURITY_SEVERITIES,
    }
    lens_sev_rules = {
        rule["if"]["properties"]["lens"]["const"]: set(
            rule["then"]["properties"]["severity"]["enum"]
        )
        for rule in finding_all_of
        if rule.get("if", {}).get("required") == ["lens"]
        and "severity" in rule.get("then", {}).get("properties", {})
    }
    check(
        "finding allOf lens severity rules match constants",
        set(lens_sev_rules) == findings.VALID_LENSES
        and lens_sev_rules == expected_lens_sevs,
    )
    check(
        "schema maxItems findings matches constant",
        schema["properties"]["findings"]["maxItems"] == findings.MAX_FINDINGS_COUNT,
    )
    check(
        "schema maxItems dismissals matches constant",
        schema["properties"]["dismissals"]["maxItems"] == findings.MAX_DISMISSALS_COUNT,
    )
    check(
        "schema maxItems class sites matches constant",
        defs["findingClass"]["properties"]["sites"]["maxItems"]
        == findings.MAX_CLASS_SITES,
    )
    check(
        "schema maxItems candidateIds matches constant",
        defs["finding"]["properties"]["candidateIds"]["maxItems"]
        == findings.MAX_CANDIDATE_IDS,
    )
    check(
        "schema text maxLength parity matches constants",
        defs["nonBlankText"]["maxLength"] == findings.MAX_SHORT_TEXT_LENGTH
        and defs["nonBlankLongText"]["maxLength"] == findings.MAX_LONG_TEXT_LENGTH
        and defs["nonBlankLine"]["maxLength"] == findings.MAX_LINE_LENGTH
        and defs["repoRelativePath"]["maxLength"] == findings.MAX_PATH_LENGTH
        and defs["identifier"]["maxLength"] == findings.MAX_IDENTIFIER_LENGTH
        and defs["treeId"]["maxLength"] == findings.MAX_IDENTIFIER_LENGTH
        and defs["quoteText"]["maxLength"] == findings.MAX_LONG_TEXT_LENGTH
        and defs["finding"]["properties"]["quote"]["$ref"] == "#/$defs/quoteText"
        and defs["finding"]["properties"]["evidence"]["$ref"]
        == "#/$defs/nonBlankLongText"
        and defs["siteRef"]["properties"]["quote"]["anyOf"][1]["$ref"]
        == "#/$defs/quoteText",
    )

    root_all_of = schema["allOf"]
    ruled_lenses = {rule["if"]["properties"]["lens"]["const"] for rule in root_all_of}
    check(
        "root allOf lens rules match VALID_LENSES",
        len(root_all_of) == len(findings.VALID_LENSES)
        and ruled_lenses == findings.VALID_LENSES
        and all(
            rule["if"]["properties"]["lens"]["const"]
            == rule["then"]["properties"]["findings"]["items"]["properties"]["lens"][
                "const"
            ]
            for rule in root_all_of
        ),
    )

    closes = defs["findingClass"]["properties"]["closes"]
    check(
        "schema property sets and additionalProperties match constants",
        set(schema["properties"]) == findings._DOC_KEYS
        and schema.get("additionalProperties") is False
        and set(defs["finding"]["properties"]) == findings._FINDING_KEYS
        and defs["finding"].get("additionalProperties") is False
        and frozenset(findings._FINDING_REQUIRED_KEYS).isdisjoint(
            findings._FINDING_OPTIONAL_KEYS
        )
        and len(findings._FINDING_REQUIRED_KEYS)
        == len(set(findings._FINDING_REQUIRED_KEYS))
        and set(defs["proof"]["properties"]) == findings._PROOF_KEYS
        and defs["proof"].get("additionalProperties") is False
        and set(defs["siteRef"]["properties"]) == findings._SITE_KEYS
        and defs["siteRef"].get("additionalProperties") is False
        and set(defs["findingClass"]["properties"]) == findings._CLASS_KEYS
        and defs["findingClass"].get("additionalProperties") is False
        and set(closes["properties"]) == findings._CLOSES_KEYS
        and closes.get("additionalProperties") is False
        and set(defs["dismissal"]["properties"]) == findings._DISMISSAL_KEYS
        and defs["dismissal"].get("additionalProperties") is False,
    )
    check(
        "schema required keys match constants across all object defs",
        set(schema["required"]) == {"schemaVersion", "findings"}
        and set(defs["finding"]["required"]) == set(findings._FINDING_REQUIRED_KEYS)
        and set(defs["proof"]["required"]) == {"kind", "status"}
        and set(defs["siteRef"]["required"]) == {"file", "lineStart", "lineEnd"}
        and set(defs["findingClass"]["required"])
        == {"rule", "sites", "fixSite", "closes"}
        and set(closes["required"]) == {"closed", "total"}
        and set(defs["dismissal"]["required"]) == {"candidateId", "reason"},
    )
    version_pkg_rules = [
        rule
        for rule in finding_all_of
        if rule.get("if", {}).get("required") == ["version"]
    ]
    finding_props = defs["finding"]["properties"]
    check(
        "schema category, package, version, and sha256Hex limits match constants",
        finding_props["category"]["anyOf"][1]["maxLength"]
        == findings.MAX_CATEGORY_LENGTH
        and finding_props["package"]["anyOf"][1]["maxLength"]
        == findings.MAX_PACKAGE_LENGTH
        and len(version_pkg_rules) == 1
        and version_pkg_rules[0]["then"]["properties"]["package"]["maxLength"]
        == findings.MAX_PACKAGE_LENGTH
        and finding_props["version"]["anyOf"][1]["maxLength"]
        == findings.MAX_VERSION_LENGTH
        and defs["sha256Hex"]["minLength"] == 64
        and defs["sha256Hex"]["maxLength"] == 64,
    )

    # Regex parity between schema patterns and Python validator without re.ASCII
    # (matching jsonschema's default Python `re` compilation).
    path_re = re.compile(defs["repoRelativePath"]["pattern"])
    id_re = re.compile(defs["identifier"]["pattern"])
    tree_re = re.compile(defs["treeId"]["pattern"])
    sha_re = re.compile(defs["sha256Hex"]["pattern"])
    line_re = re.compile(defs["nonBlankLine"]["pattern"])
    text_re = re.compile(defs["nonBlankText"]["pattern"])
    long_text_re = re.compile(defs["nonBlankLongText"]["pattern"])
    for sample, expected in [
        ("vld8/cli.py", True),
        (".github/workflows/test.yml", True),
        ("..hidden/file.py", True),
        (".hidden", True),
        ("", False),
        ("/abs/path.py", False),
        ("dir/", False),
        ("a//b.py", False),
        ("../escape.py", False),
        ("a/../b.py", False),
        ("./a.py", False),
        ("a/./b.py", False),
        (".", False),
        ("..", False),
        ("a\\b.py", False),
        ("C:a.py", False),
        ("C:/a.py", False),
        ("a\x00b.py", False),
        ("a\nb.py", False),
        ("a.py\n", False),
        ("a\x1bb.py", False),
        ("a\x9bb.py", False),
        ("a\u2028b.py", False),
        ("a\ud800b.py", False),
        ("a\udfffb.py", False),
        ("caf\u00e9/\u4e16\u754c.py", True),
        ("smile\U0001f600.py", True),
        ("a\u202eyp.exe", False),
        ("a\u2066b.py", False),
        ("a\u200eb.py", False),
        ("a\u061cb.py", False),
        ("a\U000e0041b.py", False),
        ("a\U000e007fb.py", False),
        ("a\u2029b.py", False),
        # Real names keep joiners, variation selectors and other format
        # characters: an emoji, a Persian word with a ZWNJ.
        ("notes \u2764\ufe0f.md", True),
        ("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645.txt", True),
        ("a\u200bb.py", True),
        ("a\u200db.py", True),
        ("a\u00adb.py", True),
        ("a\ufeffb.py", True),
        ("a\U000e0100b.py", True),
        ("a\U0001d173b.py", True),
    ]:
        errs: list[str] = []
        py_ok = findings._validate_repo_relative_path(sample, "p", errs)
        re_ok = path_re.match(sample) is not None
        check(f"path parity ({sample!r})", py_ok == expected and re_ok == expected)

    # Across every code point, the schema's path pattern and the validator
    # refuse the same characters: controls, surrogates, bidi controls and tag
    # characters, besides "/" and "\\".
    path_mismatch = []
    for cp in range(0x110000):
        ch = chr(cp)
        refused = (
            findings._has_control_char(ch)
            or findings._has_surrogate(ch)
            or findings.is_refused_path_char(ch)
            or ch in "/\\"
        )
        re_ok = path_re.match("ab" + ch) is not None
        if re_ok == refused or re_ok != findings._validate_repo_relative_path(
            "ab" + ch, "p", []
        ):
            path_mismatch.append(cp)
    check("path pattern and validator agree on every code point", not path_mismatch)
    bidi_errs: list[str] = []
    findings._validate_repo_relative_path("src/a\u202eb.py", "p", bidi_errs)
    check(
        "path validator names bidi controls and tag characters",
        len(bidi_errs) == 1 and "bidi controls and tag characters" in bidi_errs[0],
    )

    for sample, expected in [
        ("py-sec-01", True),
        ("CWE-78:cmd_exec/v1.0", True),
        ("", False),
        ("-leading-dash", False),
        ("has space", False),
        ("²superscript", False),
        ("id\nline2", False),
        ("py-sec-01\n", False),
    ]:
        errs = []
        py_ok = findings._validate_identifier(sample, "id", errs)
        re_ok = id_re.match(sample) is not None
        check(
            f"identifier parity ({sample!r})", py_ok == expected and re_ok == expected
        )

    for sample, expected in [
        ("abc123def456", True),
        ("tree_2026.11-v1", True),
        ("", False),
        ("a/b", False),
        ("a/../../outside", False),
        ("a..b", False),
        ("..", False),
        (".dot", False),
        ("-dash", False),
        ("tree:1", False),
        ("abc123\n", False),
        ("²abc", False),
    ]:
        errs = []
        py_ok = findings._validate_tree_id(sample, "treeId", errs)
        re_ok = tree_re.match(sample) is not None
        check(f"treeId parity ({sample!r})", py_ok == expected and re_ok == expected)

    for sample, expected in [
        (_valid_fp("0"), True),
        (_valid_fp("f"), True),
        (_valid_fp("A"), False),
        ("a" * 63, False),
        ("a" * 65, False),
        ("²" * 64, False),
        ("a" * 63 + "g", False),
        ("a" * 64 + "\n", False),
    ]:
        errs = []
        py_ok = findings._validate_sha256(sample, "fp", errs)
        re_ok = sha_re.match(sample) is not None
        check(
            f"sha256 parity ({sample[:8]!r} len={len(sample)})",
            py_ok == expected and re_ok == expected,
        )

    for sample, expected in [
        ("correctness", True),
        ("  pyyaml  ", True),
        ("", False),
        ("   \t ", False),
        ("cat\n", False),
        ("cat\nnext", False),
        ("cat\x00x", False),
        ("cat\x1bx", False),
        ("cat\x85x", False),
        ("cat\x9bx", False),
        ("cat\u2028x", False),
        ("cat\u2029x", False),
        ("cat\ud800x", False),
        ("cat\udfffx", False),
    ]:
        errs = []
        py_ok = findings._validate_non_blank_line(sample, "line", errs)
        re_ok = line_re.match(sample) is not None
        check(
            f"nonBlankLine parity ({sample!r})", py_ok == expected and re_ok == expected
        )

    for sample, expected in [
        ("ok", True),
        ("multi\nline\ntext", True),
        ("héllo — 世界", True),
        ("\\ud800", True),
        ("ud80f", True),
        ("", False),
        ("   \n\t ", False),
        ("a\x00b", False),
        ("a\ud800b", False),
        ("a\ud800\n", False),
        ("a\n\ud800", False),
        ("\ud800", False),
        ("a\udfff", False),
        ("tab\tand\r\nCRLF", True),
        ("a\x7fb", False),
        ("a\x80b", False),
        ("a\x85b", False),
        ("\x85leading NEL", False),
        ("a\x9fb", False),
        ("a\u2028b", False),
        ("\u2029", False),
        ("a\n\u2029", False),
    ]:
        short_errs: list[str] = []
        long_errs: list[str] = []
        py_short_ok = findings._validate_non_blank_text(sample, "text", short_errs)
        py_long_ok = findings._validate_non_blank_text(
            sample, "longText", long_errs, max_len=findings.MAX_LONG_TEXT_LENGTH
        )
        re_short_ok = text_re.match(sample) is not None
        re_long_ok = long_text_re.match(sample) is not None
        check(
            f"nonBlankText/LongText parity ({sample!r})",
            py_short_ok == expected
            and py_long_ok == expected
            and re_short_ok == expected
            and re_long_ok == expected,
        )
    quote_re = re.compile(defs["quoteText"]["pattern"])
    verbatim = "x = '\x7f\x85\u2028'\n\x9b"
    check(
        "a quote keeps DEL, C1 controls and U+2028, as the cited line holds them",
        findings.validate_finding(_minimal_finding(quote=verbatim)) == []
        and quote_re.match(verbatim) is not None
        and not long_text_re.match(verbatim)
        and quote_re.match("  \n ") is None
        and quote_re.match("a\x00b") is None,
    )
    site = {"file": "a.py", "lineStart": 1, "lineEnd": 1, "quote": verbatim}
    cls = {
        "rule": "One guard",
        "sites": [site],
        "fixSite": dict(site, file="fix.py"),
        "closes": {"closed": 0, "total": 1},
    }
    with_class = _minimal_finding(classFingerprint=_valid_fp("b"))
    with_class["class"] = cls
    bad_rule = dict(with_class, **{"class": dict(cls, rule="One\x85guard")})
    check(
        "class site and fixSite quotes keep DEL, C1 and U+2028; the rule can't",
        findings.validate_finding(with_class) == []
        and findings.validate_finding(bad_rule)
        == [
            "finding.class.rule: DEL, C1 control characters and Unicode line or "
            "paragraph separators are not allowed"
        ],
    )
    text_errs = findings.validate_finding(_minimal_finding(claim="fine\x9b31m"))
    check(
        "a C1 control in a claim names the rule",
        len(text_errs) == 1
        and text_errs[0].startswith("finding.claim: DEL, C1 control characters"),
    )


def test_valid_documents() -> None:
    empty_doc = _minimal_doc([])
    snapshot = copy.deepcopy(empty_doc)
    check(
        "empty findings doc validates", findings.validate_findings_doc(empty_doc) == []
    )
    check("validator does not mutate input", empty_doc == snapshot)

    code_issue = _minimal_finding(
        severity="ISSUE",
        basis="written rule",
        blocking=True,
        category="error-handling",
        recommendation="Propagate non-zero return codes to caller.",
    )
    code_issue_no_basis = _minimal_finding(severity="ISSUE", basis=None, blocking=False)
    check(
        "code ISSUE without basis still parses under contract v1",
        findings.validate_findings_doc(_minimal_doc([code_issue_no_basis])) == [],
    )
    long_doc = _minimal_doc(
        [
            _minimal_finding(
                quote="q" * 5000,
                evidence="e" * 5000,
                **{
                    "classFingerprint": _valid_fp("d"),
                    "class": {
                        "rule": "Long quote must fit 16384 budget.",
                        "sites": [
                            {
                                "file": "vld8/cli.py",
                                "lineStart": 1,
                                "lineEnd": 1,
                                "quote": "s" * 5000,
                            }
                        ],
                        "fixSite": {
                            "file": "vld8/cli.py",
                            "lineStart": 1,
                            "lineEnd": 1,
                        },
                        "closes": {"closed": 0, "total": 1},
                    },
                },
            )
        ]
    )
    check(
        "5,000-char quote and evidence within 16,384 limit validate",
        findings.validate_findings_doc(long_doc) == [],
    )

    fp = findings.compute_fingerprint(
        "sec-cmd-inj", "subprocess.run(user_cmd, shell=True)"
    )
    cfp = findings.compute_class_fingerprint(
        "sec-cmd-inj",
        "vld8/runner.py",
        "def run_safe(argv):\n    return subprocess.run(argv)",
    )
    full_security = {
        "file": "vld8/cli.py",
        "lineStart": 27,
        "lineEnd": 27,
        "quote": "subprocess.run([sys.executable, str(script), *args])",
        "lens": "security",
        "checkId": "sec-cmd-inj",
        "category": "injection",
        "claim": "Untrusted shell argument could be interpreted as command.",
        "evidence": "Value flows from input parameter directly into shell invocation.",
        "severity": "HIGH",
        "basis": "security invariant",
        "blocking": True,
        "source": "both",
        "proof": {
            "kind": "test",
            "status": "verified",
            "detail": "Regression test reproduces shell expansion.",
            "command": "python tests/test_findings.py",
            "target": "vld8/cli.py",
        },
        "class": {
            "rule": "Never invoke shells with untrusted strings.",
            "sites": [
                {
                    "file": "vld8/cli.py",
                    "lineStart": 27,
                    "lineEnd": 27,
                    "quote": "subprocess.run(...)",
                    "candidateId": "cand-1",
                },
                {
                    "file": "vld8/installer.py",
                    "lineStart": 146,
                    "lineEnd": 146,
                    "candidateId": "cand-2",
                },
            ],
            "fixSite": {
                "file": "vld8/runner.py",
                "lineStart": 12,
                "lineEnd": 18,
                "quote": "def run_safe(argv):",
            },
            "closes": {"closed": 0, "total": 2},
        },
        "classFingerprint": cfp,
        "disposition": "recurring",
        "suppressed": True,
        "reason": "Accepted in test sandbox only; guarded upstream.",
        "package": "pyyaml",
        "version": "6.0.3",
        "candidateIds": ["cand-1", "cand-2"],
        "recommendation": "Use a single vetted runner helper with list arguments.",
        "fingerprint": fp,
    }
    full_doc = {
        "schemaVersion": "1.0",
        "lens": None,
        "treeId": "abc123def456",
        "findings": [code_issue, full_security],
        "dismissals": [
            {"candidateId": "cand-3", "reason": "Called only on static constant list."}
        ],
    }
    check(
        "full multi-lens document with dismissals validates",
        findings.validate_findings_doc(full_doc) == [],
    )

    mcp_doc = _minimal_doc(
        [
            _minimal_finding(
                lens="mcp",
                severity="CRITICAL",
                blocking=True,
                disposition="disputed",
                reason="False positive on benign token limit.",
            )
        ],
        lens="mcp",
    )
    check(
        "scoped mcp document with CRITICAL and disputed reason validates",
        findings.validate_findings_doc(mcp_doc) == [],
    )

    try:
        from jsonschema import Draft202012Validator
    except ImportError:
        Draft202012Validator = None  # optional dev-only cross-check

    if Draft202012Validator is not None:
        Draft202012Validator.check_schema(findings.load_schema())
        validator = Draft202012Validator(findings.load_schema())
        for sample_doc, label in [
            (empty_doc, "empty_doc"),
            (long_doc, "long_doc"),
            (full_doc, "full_doc"),
            (mcp_doc, "mcp_doc"),
        ]:
            check(
                f"jsonschema accepts {label}",
                list(validator.iter_errors(sample_doc)) == [],
            )
        trailing_nl = _minimal_doc([_minimal_finding(file="a.py\n")])
        check(
            "jsonschema rejects trailing newline in path",
            bool(list(validator.iter_errors(trailing_nl))),
        )
        lens_mismatch = _minimal_doc([_minimal_finding(lens="code")], lens="security")
        check(
            "jsonschema enforces root.lens match via allOf",
            bool(list(validator.iter_errors(lens_mismatch))),
        )
        sec_issue = _minimal_doc(
            [_minimal_finding(lens="security", severity="ISSUE")], lens="security"
        )
        check(
            "jsonschema rejects ISSUE under security lens",
            bool(list(validator.iter_errors(sec_issue))),
        )
        mcp_concern = _minimal_doc(
            [_minimal_finding(lens="mcp", severity="CONCERN")], lens="mcp"
        )
        check(
            "jsonschema rejects CONCERN under mcp lens",
            bool(list(validator.iter_errors(mcp_concern))),
        )
        surrogate_claim = _minimal_doc([_minimal_finding(claim="bad\ud800")])
        check(
            "jsonschema rejects unpaired surrogate in claim",
            bool(list(validator.iter_errors(surrogate_claim))),
        )


def test_invalid_documents_and_edge_cases() -> None:
    _expect_invalid(
        "non-dict root rejected", ["not", "an", "object"], "expected JSON object"
    )
    _expect_invalid("missing schemaVersion rejected", {"findings": []}, "schemaVersion")
    _expect_invalid(
        "wrong schemaVersion rejected",
        {"schemaVersion": "2.0", "findings": []},
        "schemaVersion",
    )
    _expect_invalid(
        "unknown root key rejected", _minimal_doc([], extraKey=1), "extraKey"
    )
    _expect_invalid("missing findings rejected", {"schemaVersion": "1.0"}, "findings")
    _expect_invalid(
        "findings non-list rejected",
        {"schemaVersion": "1.0", "findings": {}},
        "expected array",
    )
    _expect_invalid(
        "findings over MAX_FINDINGS_COUNT rejected",
        {"schemaVersion": "1.0", "findings": [{}] * (findings.MAX_FINDINGS_COUNT + 1)},
        "exceeds max",
    )
    _expect_invalid(
        "dismissals non-list rejected", _minimal_doc([], dismissals="bad"), "dismissals"
    )
    _expect_invalid(
        "dismissals over MAX_DISMISSALS_COUNT rejected",
        _minimal_doc([], dismissals=[{}] * (findings.MAX_DISMISSALS_COUNT + 1)),
        "exceeds max",
    )
    _expect_invalid(
        "duplicate dismissal candidateId rejected",
        _minimal_doc(
            [],
            dismissals=[
                {"candidateId": "c1", "reason": "ok"},
                {"candidateId": "c1", "reason": "again"},
            ],
        ),
        "duplicate dismissal",
    )
    _expect_invalid(
        "dismissal non-dict and unknown key rejected",
        _minimal_doc(
            [], dismissals=[{"candidateId": "c1", "reason": "ok", "extra": 1}]
        ),
        "extra",
    )
    _expect_invalid(
        "dismissal missing fields rejected",
        _minimal_doc([], dismissals=[{}]),
        "missing required",
    )
    _expect_invalid(
        "non-dict dismissal rejected",
        _minimal_doc([], dismissals=[123]),
        "expected object",
    )

    _expect_invalid(
        "non-dict finding rejected", _minimal_doc(["bad"]), "expected object"
    )
    _expect_invalid(
        "snake_case key rejected (line_start)",
        _minimal_doc([_minimal_finding(line_start=1)]),
        "unknown property",
    )
    _expect_invalid(
        "missing required quote rejected",
        _minimal_doc([{k: v for k, v in _minimal_finding().items() if k != "quote"}]),
        "quote",
    )

    # Unhashable / wrong types (must not raise TypeError)
    _expect_invalid(
        "unhashable list lens rejected",
        _minimal_doc([_minimal_finding(lens=["code"])]),
        "expected string",
    )
    _expect_invalid(
        "unhashable dict severity rejected",
        _minimal_doc([_minimal_finding(severity={"ISSUE": 1})]),
        "expected string",
    )
    _expect_invalid(
        "unhashable list basis rejected",
        _minimal_doc([_minimal_finding(basis=["written rule"])]),
        "expected string",
    )
    _expect_invalid(
        "unhashable list source rejected",
        _minimal_doc([_minimal_finding(source={"code": True})]),
        "expected string",
    )
    _expect_invalid(
        "unhashable dict disposition rejected",
        _minimal_doc([_minimal_finding(disposition=["open"])]),
        "expected string",
    )

    # Bool-as-int and int-as-bool traps
    _expect_invalid(
        "bool lineStart rejected",
        _minimal_doc([_minimal_finding(lineStart=True)]),
        "lineStart",
    )
    _expect_invalid(
        "bool lineEnd rejected",
        _minimal_doc([_minimal_finding(lineEnd=False)]),
        "lineEnd",
    )
    _expect_invalid(
        "zero lineStart rejected",
        _minimal_doc([_minimal_finding(lineStart=0)]),
        "lineStart",
    )
    _expect_invalid(
        "lineEnd < lineStart rejected",
        _minimal_doc([_minimal_finding(lineStart=5, lineEnd=4)]),
        "lineEnd",
    )
    _expect_invalid(
        "int blocking=1 rejected",
        _minimal_doc([_minimal_finding(blocking=1)]),
        "blocking",
    )
    _expect_invalid(
        "int suppressed=1 rejected",
        _minimal_doc([_minimal_finding(suppressed=1)]),
        "suppressed",
    )

    # Path containment
    for bad_path in [
        "/etc/passwd",
        "../secret.py",
        "a/../b.py",
        "a//b.py",
        "a/",
        "a\\b.py",
        "C:a.py",
        "a\x00b.py",
        "a\x1bb.py",
        "a" * 1025,
    ]:
        _expect_invalid(
            f"unsafe finding file rejected ({bad_path[:12]!r})",
            _minimal_doc([_minimal_finding(file=bad_path)]),
            ".file",
        )

    # Per-lens severity constraints and cross-field rules
    _expect_invalid(
        "code lens rejects CRITICAL",
        _minimal_doc([_minimal_finding(lens="code", severity="CRITICAL")]),
        "severity",
    )
    _expect_invalid(
        "security lens rejects ISSUE",
        _minimal_doc([_minimal_finding(lens="security", severity="ISSUE")]),
        "severity",
    )
    _expect_invalid(
        "security lens rejects CONCERN",
        _minimal_doc([_minimal_finding(lens="security", severity="CONCERN")]),
        "severity",
    )
    _expect_invalid(
        "mcp lens rejects ISSUE",
        _minimal_doc([_minimal_finding(lens="mcp", severity="ISSUE")]),
        "severity",
    )
    _expect_invalid(
        "mcp lens rejects CONCERN",
        _minimal_doc([_minimal_finding(lens="mcp", severity="CONCERN")]),
        "severity",
    )
    _expect_invalid(
        "document lens mismatch rejected",
        _minimal_doc([_minimal_finding(lens="code")], lens="security"),
        "document lens",
    )
    _expect_invalid(
        "suppressed without reason rejected",
        _minimal_doc([_minimal_finding(suppressed=True)]),
        "reason",
    )
    _expect_invalid(
        "suppressed with null reason rejected",
        _minimal_doc([_minimal_finding(suppressed=True, reason=None)]),
        "reason",
    )
    _expect_invalid(
        "suppressed with blank reason rejected",
        _minimal_doc([_minimal_finding(suppressed=True, reason="   \n ")]),
        "reason",
    )
    _expect_invalid(
        "disputed without reason rejected",
        _minimal_doc([_minimal_finding(disposition="disputed")]),
        "reason",
    )
    _expect_invalid(
        "class without classFingerprint rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    **{
                        "class": {
                            "rule": "r",
                            "sites": [{"file": "a.py", "lineStart": 1, "lineEnd": 1}],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": 1, "total": 1},
                        }
                    }
                )
            ]
        ),
        "classFingerprint",
    )
    _expect_invalid(
        "class with null classFingerprint rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    **{
                        "class": {
                            "rule": "r",
                            "sites": [{"file": "a.py", "lineStart": 1, "lineEnd": 1}],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": 1, "total": 1},
                        },
                        "classFingerprint": None,
                    }
                )
            ]
        ),
        "classFingerprint",
    )
    _expect_invalid(
        "version without package rejected",
        _minimal_doc([_minimal_finding(version="1.2.3")]),
        "package",
    )

    # Class & proof & candidateIds edge cases
    _expect_invalid(
        "empty class.sites rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    **{
                        "classFingerprint": _valid_fp("b"),
                        "class": {
                            "rule": "r",
                            "sites": [],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": 0, "total": 1},
                        },
                    }
                )
            ]
        ),
        "sites",
    )
    _expect_invalid(
        "oversized class.sites rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    **{
                        "classFingerprint": _valid_fp("b"),
                        "class": {
                            "rule": "r",
                            "sites": [{"file": "a.py", "lineStart": 1, "lineEnd": 1}]
                            * (findings.MAX_CLASS_SITES + 1),
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": 0, "total": 1},
                        },
                    }
                )
            ]
        ),
        "exceeds max",
    )
    _expect_invalid(
        "fixSite lineEnd < lineStart rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    **{
                        "classFingerprint": _valid_fp("b"),
                        "class": {
                            "rule": "r",
                            "sites": [{"file": "a.py", "lineStart": 1, "lineEnd": 1}],
                            "fixSite": {"file": "a.py", "lineStart": 2, "lineEnd": 1},
                            "closes": {"closed": 0, "total": 1},
                        },
                    }
                )
            ]
        ),
        "class.fixSite.lineEnd: 1 must be >= lineStart (2)",
    )
    _expect_invalid(
        "closes.closed bool rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    **{
                        "classFingerprint": _valid_fp("b"),
                        "class": {
                            "rule": "r",
                            "sites": [{"file": "a.py", "lineStart": 1, "lineEnd": 1}],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": True, "total": 1},
                        },
                    }
                )
            ]
        ),
        "closes.closed: expected integer >= 0",
    )
    _expect_invalid(
        "closes.closed 2 > total 1 rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    **{
                        "classFingerprint": _valid_fp("b"),
                        "class": {
                            "rule": "r",
                            "sites": [{"file": "a.py", "lineStart": 1, "lineEnd": 1}],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": 2, "total": 1},
                        },
                    }
                )
            ]
        ),
        "must be <= total",
    )
    _expect_invalid(
        "unsafe fixSite path rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    **{
                        "classFingerprint": _valid_fp("b"),
                        "class": {
                            "rule": "r",
                            "sites": [
                                {"file": "src/a.py", "lineStart": 1, "lineEnd": 1}
                            ],
                            "fixSite": {
                                "file": "/bad.py",
                                "lineStart": 1,
                                "lineEnd": 1,
                            },
                            "closes": {"closed": 0, "total": 1},
                        },
                    }
                )
            ]
        ),
        "fixSite.file",
    )
    _expect_invalid(
        "unsafe class site path rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    **{
                        "classFingerprint": _valid_fp("b"),
                        "class": {
                            "rule": "r",
                            "sites": [
                                {"file": "../bad.py", "lineStart": 1, "lineEnd": 1}
                            ],
                            "fixSite": {
                                "file": "src/fix.py",
                                "lineStart": 1,
                                "lineEnd": 1,
                            },
                            "closes": {"closed": 0, "total": 1},
                        },
                    }
                )
            ]
        ),
        "class.sites[0].file",
    )
    for bad_proof, needle, label in [
        ({"kind": "magic", "status": "verified"}, "proof.kind", "bad proof.kind"),
        ({"kind": "test", "status": "unknown"}, "proof.status", "bad proof.status"),
        (
            {"kind": "test", "status": "verified", "command": "echo hi\nwhoami"},
            "proof.command",
            "multiline proof.command",
        ),
        (
            {"kind": "test", "status": "verified", "target": "x\x00y"},
            "proof.target",
            "NUL proof.target",
        ),
        (
            {"kind": "test", "status": "verified", "detail": " "},
            "proof.detail",
            "blank proof.detail",
        ),
    ]:
        _expect_invalid(
            f"proof rejects {label}",
            _minimal_doc([_minimal_finding(proof=bad_proof)]),
            needle,
        )
    _expect_invalid(
        "duplicate candidateIds rejected",
        _minimal_doc([_minimal_finding(candidateIds=["c1", "c1"])]),
        "duplicate candidateId",
    )
    _expect_invalid(
        "candidateIds non-list rejected",
        _minimal_doc([_minimal_finding(candidateIds="c1")]),
        "expected array",
    )
    _expect_invalid(
        "candidateIds over MAX_CANDIDATE_IDS rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    candidateIds=[
                        f"c-{i}" for i in range(findings.MAX_CANDIDATE_IDS + 1)
                    ]
                )
            ]
        ),
        "exceeds max",
    )
    for overrides, needle, label in [
        ({"file": 123}, "findings[0].file: expected string", "non-string file"),
        (
            {"checkId": 456},
            "findings[0].checkId: expected string",
            "non-string checkId",
        ),
        (
            {"fingerprint": 789},
            "findings[0].fingerprint: expected string",
            "non-string fingerprint",
        ),
        (
            {"category": 123},
            "findings[0].category: expected string",
            "non-string category",
        ),
        (
            {"recommendation": 999},
            "findings[0].recommendation: expected string",
            "non-string recommendation",
        ),
        ({"claim": "x\x00y"}, "findings[0].claim: NUL byte", "NUL in claim"),
        (
            {"evidence": "e" * (findings.MAX_LONG_TEXT_LENGTH + 1)},
            "findings[0].evidence: length",
            "oversized evidence",
        ),
        (
            {"package": "p" * (findings.MAX_PACKAGE_LENGTH + 1)},
            "findings[0].package: length",
            "oversized package",
        ),
        (
            {"file": "a\ud800b.py"},
            "findings[0].file: unpaired UTF-16 surrogates",
            "surrogate in file",
        ),
        (
            {"category": "cat\ud800"},
            "findings[0].category: unpaired UTF-16 surrogates",
            "surrogate in category",
        ),
        (
            {"quote": "q\ud800"},
            "findings[0].quote: unpaired UTF-16 surrogates",
            "surrogate in quote",
        ),
        (
            {"category": "cat\x9b"},
            "findings[0].category: control characters",
            "C1 control in category",
        ),
        (
            {"file": "a\u2028b.py"},
            "findings[0].file: control characters",
            "U+2028 in file",
        ),
    ]:
        _expect_invalid(
            f"finding rejects {label}",
            _minimal_doc([_minimal_finding(**overrides)]),
            needle,
        )
    _expect_invalid(
        "siteRef missing required file rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    classFingerprint=_valid_fp("c"),
                    **{
                        "class": {
                            "rule": "r",
                            "sites": [{"lineStart": 1, "lineEnd": 1}],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": 0, "total": 1},
                        }
                    },
                )
            ]
        ),
        "class.sites[0].file: missing required property",
    )
    _expect_invalid(
        "class missing required rule rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    classFingerprint=_valid_fp("c"),
                    **{
                        "class": {
                            "sites": [{"file": "a.py", "lineStart": 1, "lineEnd": 1}],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": 0, "total": 1},
                        }
                    },
                )
            ]
        ),
        "class.rule: missing required property",
    )
    _expect_invalid(
        "closes missing required closed rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    classFingerprint=_valid_fp("c"),
                    **{
                        "class": {
                            "rule": "r",
                            "sites": [{"file": "a.py", "lineStart": 1, "lineEnd": 1}],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"total": 1},
                        }
                    },
                )
            ]
        ),
        "class.closes.closed: missing required property",
    )
    _expect_invalid(
        "non-dict proof rejected",
        _minimal_doc([_minimal_finding(proof="bad")]),
        "proof: expected object",
    )
    _expect_invalid(
        "empty proof missing kind and status rejected",
        _minimal_doc([_minimal_finding(proof={})]),
        "proof.kind: missing required property",
    )
    _expect_invalid(
        "non-dict class rejected",
        _minimal_doc(
            [_minimal_finding(classFingerprint=_valid_fp("c"), **{"class": "bad"})]
        ),
        "class: expected object",
    )
    _expect_invalid(
        "non-list class.sites rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    classFingerprint=_valid_fp("c"),
                    **{
                        "class": {
                            "rule": "r",
                            "sites": "not-list",
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": 0, "total": 1},
                        }
                    },
                )
            ]
        ),
        "class.sites: expected array",
    )
    _expect_invalid(
        "non-dict class.closes rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    classFingerprint=_valid_fp("c"),
                    **{
                        "class": {
                            "rule": "r",
                            "sites": [{"file": "a.py", "lineStart": 1, "lineEnd": 1}],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": "not-dict",
                        }
                    },
                )
            ]
        ),
        "class.closes: expected object",
    )
    _expect_invalid(
        "non-dict siteRef in class.sites rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    classFingerprint=_valid_fp("c"),
                    **{
                        "class": {
                            "rule": "r",
                            "sites": ["not-site"],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": 0, "total": 1},
                        }
                    },
                )
            ]
        ),
        "class.sites[0]: expected object",
    )
    _expect_invalid(
        "non-dict class.fixSite rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    classFingerprint=_valid_fp("c"),
                    **{
                        "class": {
                            "rule": "r",
                            "sites": [{"file": "a.py", "lineStart": 1, "lineEnd": 1}],
                            "fixSite": "not-site",
                            "closes": {"closed": 0, "total": 1},
                        }
                    },
                )
            ]
        ),
        "class.fixSite: expected object",
    )
    _expect_invalid(
        "invalid closes.total=0 rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    classFingerprint=_valid_fp("c"),
                    **{
                        "class": {
                            "rule": "r",
                            "sites": [{"file": "a.py", "lineStart": 1, "lineEnd": 1}],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": 0, "total": 0},
                        }
                    },
                )
            ]
        ),
        "class.closes.total: expected integer >= 1",
    )
    _expect_invalid(
        "closes.total smaller than len(sites) rejected",
        _minimal_doc(
            [
                _minimal_finding(
                    classFingerprint=_valid_fp("c"),
                    **{
                        "class": {
                            "rule": "r",
                            "sites": [
                                {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                                {"file": "b.py", "lineStart": 2, "lineEnd": 2},
                            ],
                            "fixSite": {"file": "a.py", "lineStart": 1, "lineEnd": 1},
                            "closes": {"closed": 0, "total": 1},
                        }
                    },
                )
            ]
        ),
        "must be >= len(sites)",
    )
    _expect_invalid(
        "non-string treeId rejected",
        _minimal_doc([], treeId=123),
        "treeId: expected string",
    )
    stripped_label = findings._safe_label("\x1b[31m\x1b[0m" * 60 + "z" * 20)
    check(
        "safe_label bounds length after ANSI stripping",
        len(stripped_label) <= 64
        and stripped_label.endswith("...")
        and "\x1b" not in stripped_label,
    )
    try:
        findings.load_findings_file("bad\x00.json")
        check("load_findings_file rejects embedded NUL path as FindingsError", False)
    except findings.FindingsError as exc:
        check(
            "load_findings_file rejects embedded NUL path as FindingsError",
            "\x00" not in str(exc),
        )
    try:
        findings.load_findings_file("x" * 500)
        check("load_findings_file bounds long path in FindingsError", False)
    except findings.FindingsError as exc:
        check(
            "load_findings_file bounds long path in FindingsError",
            len(str(exc)) < 200,
        )

    # ANSI/control characters in untrusted fields must be escaped in error output.
    ansi_errs = findings.validate_finding(
        _minimal_finding(
            severity="\x1b[31mFAKE\x1b[0m\x00" + ("x" * 300),
            **{"bad\x1bkey": 1},
        )
    )
    joined = "\n".join(ansi_errs)
    check(
        "ANSI escape stripped/escaped in validation errors",
        "\x1b" not in joined and "\x00" not in joined,
    )
    check(
        "safe_label truncates long strings cleanly and bounds container repr",
        findings._safe_label("y" * 2000).endswith("...")
        and len(findings._safe_label(list(range(500)))) <= 64,
    )
    # 59 characters, then an escape that crosses the 61-character cut.
    cut = [findings._safe_label("y" * 59 + c * 10) for c in ("\x07", "\u202e")]
    check(
        "safe_label truncates before an escape, never through one",
        cut == ["y" * 59 + "...", "y" * 59 + "..."]
        and findings._safe_label("y" * 57 + "\x07" * 10) == "y" * 57 + "\\x07..."
        and findings._safe_label("y" * 63) == "y" * 63,
    )
    _expect_invalid(
        "treeId path traversal rejected",
        _minimal_doc([], treeId="a/../../outside"),
        "treeId",
    )
    try:
        findings.load_findings_file("missing-\x1b[31mfile.json")
        check("load_findings_file escapes control chars in filename errors", False)
    except findings.FindingsError as exc:
        check(
            "load_findings_file escapes control chars in filename errors",
            "\x1b" not in str(exc),
        )
    check(
        "direct validate_finding rejects non-dict",
        "expected object" in findings.validate_finding("bad")[0],
    )


def test_file_loading() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-findings-test-") as tmp:
        root = Path(tmp)

        valid_path = root / "valid.json"
        doc = _minimal_doc([_minimal_finding()])
        valid_path.write_text(json.dumps(doc), encoding="utf-8")
        check(
            "load_findings_file parses and validates valid file",
            findings.load_findings_file(valid_path) == doc,
        )

        invalid_doc_path = root / "invalid_doc.json"
        invalid_doc_path.write_text(
            json.dumps({"schemaVersion": "1.0", "findings": [{}]}), encoding="utf-8"
        )
        try:
            findings.load_findings_file(invalid_doc_path)
            check("load_findings_file raises FindingsValidationError", False)
        except findings.FindingsValidationError as exc:
            check(
                "load_findings_file raises FindingsValidationError with errors",
                len(exc.errors) >= 1,
            )
        raw = findings.load_findings_file(invalid_doc_path, validate=False)
        check(
            "load_findings_file(validate=False) returns raw dict",
            raw["schemaVersion"] == "1.0",
        )

        for name, content in [
            ("bad_json.json", "{not valid json"),
            (
                "dup_keys.json",
                '{"schemaVersion":"1.0","schemaVersion":"2.0","findings":[]}',
            ),
            ("nan.json", '{"schemaVersion":"1.0","findings":[],"x":NaN}'),
            ("root_list.json", "[]"),
            ("deep.json", ("[" * 5000) + ("]" * 5000)),
        ]:
            p = root / name
            p.write_text(content, encoding="utf-8")
            try:
                findings.load_findings_file(p)
                check(f"rejects {name}", False)
            except findings.FindingsError:
                check(f"rejects {name}", True)

        bad_utf8 = root / "bad_utf8.json"
        bad_utf8.write_bytes(b"\xff\xfe")
        try:
            findings.load_findings_file(bad_utf8)
            check("rejects invalid UTF-8", False)
        except findings.FindingsError:
            check("rejects invalid UTF-8", True)

        big = root / "big.json"
        big.write_text(json.dumps(doc), encoding="utf-8")
        try:
            findings.load_findings_file(big, max_bytes=32)
            check("rejects oversized file", False)
        except findings.FindingsError:
            check("rejects oversized file", True)

        for target_arg, label in [
            (root / "missing.json", "missing file"),
            (root, "directory path"),
        ]:
            try:
                findings.load_findings_file(target_arg)
                check(f"rejects {label}", False)
            except findings.FindingsError:
                check(f"rejects {label}", True)

        for bad_opt, label in [
            (0, "max_bytes=0"),
            (True, "max_bytes=True"),
        ]:
            try:
                findings.load_findings_file(valid_path, max_bytes=bad_opt)  # type: ignore[arg-type]
                check(f"rejects {label}", False)
            except ValueError:
                check(f"rejects {label}", True)
        try:
            findings.load_findings_file(valid_path, validate="yes")  # type: ignore[arg-type]
            check("rejects validate='yes'", False)
        except ValueError:
            check("rejects validate='yes'", True)

        bidi = "".join(
            chr(c)
            for c in (
                *range(0x202A, 0x202F),
                *range(0x2066, 0x206A),
                0x200E,
                0x200F,
                0x061C,
            )
        )
        bidi_out = findings._safe_label(f"x{bidi}y", max_len=240)
        check(
            "_safe_label escapes bidi embeddings, overrides, isolates and marks",
            bidi_out == "x" + "".join(f"\\u{ord(ch):04x}" for ch in bidi) + "y"
            and not any(ch in bidi_out for ch in bidi),
        )

        # A literal "\u2028" in the input must not look like an escaped separator.
        check(
            "_safe_label escapes a backslash in a string",
            findings._safe_label("a\\u2028b") == "a\\\\u2028b"
            and findings._safe_label("a\\u2028b") != findings._safe_label("a\u2028b"),
        )
        check(
            "_safe_label(escape_backslash=False) keeps backslashes, escapes controls",
            findings._safe_label("a\\\\b\x07\u202e", escape_backslash=False)
            == "a\\\\b\\x07\\u202e",
        )
        check(
            "_safe_label leaves a repr's escaped backslash as the repr wrote it",
            findings._safe_label(["a\\b"]) == repr(["a\\b"]),
        )

        safe_out = findings._safe_label("a\ud800b\udfffc\u2028d\u2029e")
        safe_out.encode("utf-8")
        check(
            "_safe_label escapes surrogates and Unicode line/paragraph separators",
            all(tag in safe_out for tag in ("\\ud800", "\\udfff", "\\u2028", "\\u2029"))
            and "\ud800" not in safe_out
            and "\udfff" not in safe_out
            and "\u2028" not in safe_out
            and "\u2029" not in safe_out,
        )

        # Every other invisible character is escaped too: zero-width and word
        # joiners, the BOM, the soft hyphen, variation selectors and tags.
        invisible = {
            "\u200b": "\\u200b",
            "\u200d": "\\u200d",
            "\u2060": "\\u2060",
            "\u2064": "\\u2064",
            "\ufeff": "\\ufeff",
            "\u00ad": "\\xad",
            "\ufe0f": "\\ufe0f",
            "\U000e0041": "\\U000e0041",
            "\U0001d173": "\\U0001d173",
        }
        for ch, tag in invisible.items():
            check(
                f"_safe_label escapes U+{ord(ch):04X}",
                findings._safe_label(f"a{ch}b") == f"a{tag}b"
                and findings._safe_label(f"a{ch}b", escape_backslash=False)
                == f"a{tag}b",
            )
        every_hidden = "".join(
            chr(cp) for lo, hi in findings.IGNORABLE_RANGES for cp in (lo, hi)
        ) + "".join(
            chr(cp)
            for cp in (0x0600, 0x06DD, 0x110BD, 0x13430, 0xFFF9, 0xE0001, 0xE007F)
        )
        hidden_out = findings._safe_label(every_hidden, max_len=4096)
        check(
            "_safe_label leaves no hidden character unescaped",
            all(findings.is_hidden_char(ch) for ch in every_hidden)
            and not any(findings.is_hidden_char(ch) for ch in hidden_out),
        )
        check(
            "_safe_label keeps visible non-ASCII text",
            findings._safe_label("caf\u00e9 \u4e16\u754c \U0001f600")
            == "caf\u00e9 \u4e16\u754c \U0001f600",
        )
        # DCS, SOS, PM and APC strings and two-character escapes are stripped,
        # as report.py strips them.
        check(
            "_safe_label strips DCS, SOS, PM, APC and two-character escapes",
            findings._safe_label("a\x1bPq#0;2\x1b\\b") == "a b"
            and findings._safe_label("a\x1bXsos\x1b\\b") == "a b"
            and findings._safe_label("a\x1b^pm\x1b\\b") == "a b"
            and findings._safe_label("a\x1b_Gf=1\x1b\\b") == "a b"
            and findings._safe_label("a\x1bMb\x1b7c") == "a b\\x1b7c"
            and findings._safe_label("a\x1bPno terminator") == "a no terminator",
        )

        surrogate_key_file = root / "surrogate_key.json"
        surrogate_key_file.write_text(
            '{"schemaVersion":"1.0","findings":[],"bad\\ud800":1}',
            encoding="utf-8",
        )
        try:
            findings.load_findings_file(surrogate_key_file)
            check("rejects surrogate unknown key cleanly", False)
        except findings.FindingsValidationError as exc:
            msg = str(exc)
            msg.encode("utf-8")
            check(
                "surrogate unknown key error is UTF-8 safe and escaped",
                "\\ud800" in msg and "\ud800" not in msg,
            )

        dup_surrogate_file = root / "dup_surrogate.json"
        dup_surrogate_file.write_text(
            '{"schemaVersion":"1.0","findings":[],"k\\ud800":1,"k\\ud800":2}',
            encoding="utf-8",
        )
        try:
            findings.load_findings_file(dup_surrogate_file)
            check("rejects duplicate surrogate key cleanly", False)
        except findings.FindingsError as exc:
            msg = str(exc)
            msg.encode("utf-8")
            check(
                "duplicate surrogate key error is UTF-8 safe and escaped",
                "\\ud800" in msg and "\ud800" not in msg,
            )

        for sep, tag, label in [
            ("\u2028", "\\u2028", "U+2028"),
            ("\u2029", "\\u2029", "U+2029"),
        ]:
            errs = findings.validate_findings_doc(
                {"schemaVersion": "1.0", "findings": [], f"bad{sep}key": 1}
            )
            check(
                f"unknown key error escapes {label}",
                len(errs) == 1 and tag in errs[0] and sep not in errs[0],
            )


def test_fingerprints() -> None:
    check(
        "normalize_code_region handles CRLF/CR, spaces, blank lines, and dedent",
        findings.normalize_code_region("\r\n    x = 1   \r\n        y = 2\t\n\n")
        == "x = 1\n    y = 2",
    )
    check(
        "normalize_code_region trims many leading blank lines in linear time",
        findings.normalize_code_region(("\n" * 50_000) + "  x = 1\n" + ("\n" * 50_000))
        == "x = 1",
    )
    check(
        "compute_fingerprint handles non-ASCII UTF-8 code regions",
        len(findings.compute_fingerprint("py-i18n", 'msg = "héllo — 世界"')) == 64,
    )
    check(
        "normalize_code_region returns empty string for blank input",
        findings.normalize_code_region("  \n\t\r\n") == "",
    )

    fp1 = findings.compute_fingerprint("py-sql", "    cursor.execute(q)\n")
    fp2 = findings.compute_fingerprint("py-sql", "\r\n  cursor.execute(q)  \r\n")
    check(
        "fingerprint is 64-char lowercase hex and whitespace/CRLF stable",
        len(fp1) == 64 and fp1 == fp2 and fp1.islower(),
    )

    fp_indented = findings.compute_fingerprint(
        "py-sql", "if ok:\n    cursor.execute(q)"
    )
    fp_indented_more = findings.compute_fingerprint(
        "py-sql", "if ok:\n        cursor.execute(q)"
    )
    check(
        "fingerprint distinguishes relative indentation changes",
        fp_indented != fp_indented_more,
    )

    fp_pkg1 = findings.compute_fingerprint(
        "cve-1", "pyyaml", package="pyyaml", version="6.0.3"
    )
    fp_pkg2 = findings.compute_fingerprint(
        "cve-1", "pyyaml", package="pyyaml", version="6.0.4"
    )
    fp_pkg_only = findings.compute_fingerprint("cve-1", "pyyaml", package="pyyaml")
    fp_no_pkg = findings.compute_fingerprint("cve-1", "pyyaml")
    check(
        "fingerprint distinguishes package and version",
        len({fp_pkg1, fp_pkg2, fp_pkg_only, fp_no_pkg}) == 4,
    )

    # Field boundary collisions must not collide.
    check(
        "canonical JSON encoding prevents boundary collisions",
        findings.compute_fingerprint("a:b", "c")
        != findings.compute_fingerprint("a", "b:c"),
    )

    cfp1 = findings.compute_class_fingerprint(
        "py-sql", "vld8/db.py", "    def query(sql):\n        pass\n"
    )
    cfp2 = findings.compute_class_fingerprint(
        "py-sql", "vld8/db.py", "def query(sql):\r\n    pass\r\n"
    )
    cfp_other_file = findings.compute_class_fingerprint(
        "py-sql", "vld8/other.py", "def query(sql):\n    pass"
    )
    check(
        "classFingerprint is deterministic and bound to fixSite file",
        cfp1 == cfp2 and cfp1 != cfp_other_file,
    )
    check(
        "finding and class fingerprints are domain separated",
        findings.compute_fingerprint("py-sql", "def query(): pass")
        != findings.compute_class_fingerprint(
            "py-sql", "vld8/db.py", "def query(): pass"
        ),
    )

    for fn, args, label in [
        (findings.normalize_code_region, (123,), "non-string region"),
        (findings.normalize_code_region, ("abc\x00def",), "NUL in region"),
        (findings.normalize_code_region, ("abc\ud800def",), "surrogate in region"),
        (
            findings.compute_fingerprint,
            ("ok-id", "x\ud800"),
            "surrogate in compute_fingerprint",
        ),
        (
            findings.compute_class_fingerprint,
            ("ok-id", "a.py", "x\ud800"),
            "surrogate in compute_class_fingerprint",
        ),
        (findings.compute_fingerprint, ("bad id", "x = 1"), "invalid check_id"),
        (findings.compute_fingerprint, ("ok-id", "   \n"), "empty normalized region"),
    ]:
        try:
            fn(*args)
            check(f"fingerprint raises ValueError on {label}", False)
        except ValueError:
            check(f"fingerprint raises ValueError on {label}", True)

    for kwargs, label in [
        ({"version": "1.0"}, "version without package"),
        ({"package": "  "}, "blank package"),
        ({"package": "bad\nline"}, "multiline package"),
        ({"package": "pyyaml", "version": "  "}, "blank version"),
    ]:
        try:
            findings.compute_fingerprint("ok-id", "x = 1", **kwargs)  # type: ignore[arg-type]
            check(f"compute_fingerprint raises ValueError on {label}", False)
        except ValueError:
            check(f"compute_fingerprint raises ValueError on {label}", True)

    for args, label in [
        (("ok-id", "../escape.py", "x = 1"), "unsafe fixSite file"),
        (("bad id", "a.py", "x = 1"), "invalid check_id in class fingerprint"),
        (("ok-id", "a.py", "   \n"), "empty fixSite region"),
    ]:
        try:
            findings.compute_class_fingerprint(*args)
            check(f"compute_class_fingerprint rejects {label}", False)
        except ValueError:
            check(f"compute_class_fingerprint rejects {label}", True)


def test_unknown_keys_are_capped() -> None:
    doc = _minimal_doc()
    doc.update({f"k{i:02d}": i for i in range(25)})
    errors = findings.validate_findings_doc(doc)
    check(
        "unknown keys: the first few by name, then a count of the rest",
        errors
        == [f"root.k{i:02d}: unknown property" for i in range(10)]
        + ["root: 15 more unknown properties"],
    )
    few = _minimal_doc()
    few.update({"zz": 1, "aa": 2})
    check(
        "a few unknown keys are each named, in order",
        findings.validate_findings_doc(few)
        == ["root.aa: unknown property", "root.zz: unknown property"],
    )


def main() -> int:
    test_schema_and_parity()
    test_valid_documents()
    test_invalid_documents_and_edge_cases()
    test_file_loading()
    test_fingerprints()
    test_unknown_keys_are_capped()

    passed = sum(1 for _, ok in _results if ok)
    total = len(_results)
    for name, ok in _results:
        if not ok:
            print(f"FAIL: {name}")
    print(f"test_findings: {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
