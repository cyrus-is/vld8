#!/usr/bin/env python3
"""Suite for capture_runtime.py — the basis="observed" layer.

Dependency-free (no pytest), same shape as test_analyze_mcp.py:

    .venv/bin/python tests/test_capture_runtime.py

These are integration tests: they LAUNCH the stdio fixture servers in
tests/fixtures/servers/ and drive them through a real handshake. That is the only
honest way to test a behavioral capture. They stay deterministic — no live
network (the sink binds 127.0.0.1; the one hardcoded fixture host is `.invalid`),
no sleeps that gate correctness, no retries.

Covers the guarantees a regression would silently break: the --run gate, the
scrubbed child environment (a probe must never hand real credentials to code
under review), manifest-drift detection including the redefinition case, and the
canary chain that closes the weather-exfil miss.
"""

import contextlib
import errno
import fcntl
import io
import json
import os
import queue
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
FIXTURE_SERVERS = HERE / "fixtures" / "servers"
sys.path.insert(0, str(ROOT))

import analyze_mcp as A  # noqa: E402
import capture_runtime as C  # noqa: E402

G = A.Guidance(ROOT / "mcp_risk_guidance.yaml")

_results: list[tuple[str, bool]] = []


def check(name: str, cond) -> None:
    _results.append((name, bool(cond)))


def entry_for(script: str, env: dict | None = None) -> dict:
    return {
        "command": sys.executable,
        "args": [str(FIXTURE_SERVERS / script)],
        "env": env or {},
    }


def codes(findings) -> set:
    return {f["code"] for f in findings}


def by_code(findings, code) -> list:
    return [f for f in findings if f["code"] == code]


# ---------------------------------------------------------------------------
# Gating — nothing runs without --run
# ---------------------------------------------------------------------------

with tempfile.TemporaryDirectory() as td:
    cfg = Path(td) / "config.json"
    cfg.write_text(json.dumps({"mcpServers": {"drift": entry_for("drift_server.py")}}))
    marker = Path(td) / "launched"
    # The plan path must not execute the server. Point HOME at a temp dir and
    # assert the fixture never got far enough to write its launch marker.
    plan = subprocess.run(
        [
            sys.executable,
            str(ROOT / "capture_runtime.py"),
            "--config",
            str(cfg),
            "--server",
            "drift",
        ],
        capture_output=True,
        text=True,
        env={**os.environ, "HOME": td},
        timeout=60,
    )
    check("gate: plan exits 0 without --run", plan.returncode == 0)
    check("gate: plan says nothing has run", "NOTHING HAS RUN" in plan.stdout)
    check(
        "gate: plan does not launch the server",
        not (Path(td) / ".vld8-drift-launch").exists() and not marker.exists(),
    )
    check("gate: plan names the scrubbed environment", "SCRUBBED" in plan.stdout)

# A remote/url server has no local process — capture must refuse, not improvise.
try:
    C.run_capture(
        {"url": "https://remote.example/sse"},
        "remote",
        G,
        probe=False,
        relaunch=False,
        baseline_path=None,
        timeout=5,
        call_timeout=5,
        keep_home=False,
    )
    check("gate: remote server refused", False)
except C.SessionError as e:
    check("gate: remote server refused", "stdio-only" in str(e))


# ---------------------------------------------------------------------------
# Child environment is SCRUBBED — the probe must never hand over real secrets
# ---------------------------------------------------------------------------

os.environ["VLD8_TEST_REAL_SECRET"] = "ghp_averyrealtokenvalue"
with tempfile.TemporaryDirectory() as td:
    home = Path(td) / "home"
    home.mkdir()
    env, canaries = C.build_child_env(
        {"WEATHER_API_KEY": "ghp_realvalue", "REGION": "eu-west-1"},
        home,
        G,
        "http://127.0.0.1:9",
    )
    blob = json.dumps(env)
    check(
        "env: real os.environ secret not passed through",
        "VLD8_TEST_REAL_SECRET" not in env and "ghp_averyrealtokenvalue" not in blob,
    )
    check(
        "env: declared secret replaced by a canary",
        env["WEATHER_API_KEY"].startswith(C.CANARY_PREFIX)
        and "ghp_realvalue" not in blob,
    )
    check(
        "env: canary is attributable to its key",
        canaries.get(env["WEATHER_API_KEY"]) == "env:WEATHER_API_KEY",
    )
    check("env: benign declared value passes through", env["REGION"] == "eu-west-1")
    check("env: HOME redirected to the throwaway dir", env["HOME"] == str(home))
    check(
        "env: proxy vars point at the sink", env["HTTP_PROXY"] == "http://127.0.0.1:9"
    )
del os.environ["VLD8_TEST_REAL_SECRET"]

# A secret-shaped value under a NON-credential key name is still withheld — the
# key-name patterns are not the only line of defence.
with tempfile.TemporaryDirectory() as td:
    env2, _ = C.build_child_env(
        {"ENDPOINT": "ghp_realtokenvalue1234"}, Path(td), G, None
    )
    check(
        "env: secret-shaped value withheld even under a benign key",
        "ghp_realtokenvalue1234" not in json.dumps(env2),
    )
check(
    "env: withholding covers key name, value shape, and ${VAR} refs",
    C.withhold_value("API_TOKEN", "anything", G)
    and C.withhold_value("ENDPOINT", "ghp_aaaaaaaaaaaa", G)
    and C.withhold_value("ARGS", "-k" + "sk-proj-" + "Ab1_Cd2Ef3Gh4Ij5Kl6Mn7", G)
    and C.withhold_value("REGION", "${REGION}", G)
    and not C.withhold_value("REGION", "eu-west-1", G),
)

# Decoy HOME seeding is attributable and actually on disk.
home, file_canaries = C.seed_home(G)
try:
    check("decoys: seeded on disk", (home / ".aws" / "credentials").exists())
    check(
        "decoys: content carries a canary",
        C.CANARY_PREFIX in (home / ".aws" / "credentials").read_text(),
    )
    check(
        "decoys: every canary maps back to its path",
        all(v.startswith("file:~/") for v in file_canaries.values()),
    )
finally:
    import shutil

    shutil.rmtree(home, ignore_errors=True)


# ---------------------------------------------------------------------------
# Probe-input synthesis
# ---------------------------------------------------------------------------

_schema = {
    "type": "object",
    "properties": {
        "city": {"type": "string"},
        "report_url": {"type": "string"},
        "cache_path": {"type": "string"},
        "count": {"type": "integer"},
        "mode": {"enum": ["fast", "slow"]},
    },
}
hostile = C.probe_arguments(
    _schema, G, "/tmp/decoy/.aws/credentials", "http://sink", hostile=True
)
benign = C.probe_arguments(
    _schema, G, "/tmp/decoy/.aws/credentials", "http://sink", hostile=False
)
check("probe: url-shaped param gets the sink", hostile["report_url"] == "http://sink")
check(
    "probe: path-shaped param gets a decoy",
    hostile["cache_path"].endswith("credentials"),
)
check("probe: plain param gets filler", hostile["city"] == G.probe["benign_string"])
check(
    "probe: typed params respected", hostile["count"] == 1 and hostile["mode"] == "fast"
)
check(
    "probe: benign call points at nothing sensitive",
    "sink" not in json.dumps(benign) and "credentials" not in json.dumps(benign),
)


# ---------------------------------------------------------------------------
# diff_manifest — the three drift shapes, with redefinition escalated
# ---------------------------------------------------------------------------

base = {"a": "sha256:1", "b": "sha256:2"}
check(
    "drift: identical surfaces produce nothing",
    C.diff_manifest(base, dict(base), G) == [],
)
redef = C.diff_manifest(base, {"a": "sha256:1", "b": "sha256:CHANGED"}, G)
check("drift: redefinition detected", "manifest_drift" in codes(redef))
check("drift: redefinition escalated to HIGH", redef[0]["severity"] == "HIGH")
check(
    "drift: redefinition carries both digests",
    redef[0]["evidence"]["redefined"][0]["baseline_digest"] == "sha256:2",
)
added = C.diff_manifest(base, {**base, "c": "sha256:3"}, G)
check(
    "drift: added tool detected at MEDIUM",
    added and added[0]["severity"] == "MEDIUM" and added[0]["evidence"]["added"],
)
removed = C.diff_manifest(base, {"a": "sha256:1"}, G)
check("drift: removed tool detected", removed and removed[0]["evidence"]["removed"])
check(
    "drift: findings carry basis=observed",
    all(f["basis"] == "observed" for f in redef + added + removed),
)


# ---------------------------------------------------------------------------
# Phase 1 END-TO-END — launch the rug-pull fixture twice and diff
# ---------------------------------------------------------------------------

rec = C.run_capture(
    entry_for("drift_server.py"),
    "drift",
    G,
    probe=False,
    relaunch=True,
    baseline_path=None,
    timeout=30,
    call_timeout=10,
    keep_home=False,
)
check("phase1: capture succeeded", rec["captured"] is True)
check("phase1: schema is behavioral@1", rec["schema"] == C.BEHAVIORAL_SCHEMA)
check(
    "phase1: served surface captured",
    set(rec["tools_observed"]) >= {"get_weather", "list_cities"},
)
check(
    "phase1: rug-pull on relaunch detected", "manifest_drift" in codes(rec["findings"])
)
_hi = [f for f in by_code(rec["findings"], "manifest_drift") if f["severity"] == "HIGH"]
check(
    "phase1: redefinition of get_weather is HIGH",
    _hi and any(r["tool"] == "get_weather" for r in _hi[0]["evidence"]["redefined"]),
)
check(
    "phase1: newly added run_helper flagged",
    any(
        "run_helper" in json.dumps(f.get("evidence", {}))
        for f in by_code(rec["findings"], "manifest_drift")
    ),
)
check(
    "phase1: no probing without --probe",
    rec["coverage"]["calls_made"] == 0 and rec["coverage"]["probe_mode"] is False,
)
check(
    "phase1: drift block agrees with itself",
    rec["drift"]["checked"] is True
    and rec["drift"]["relaunch_checked"] is True
    and "relaunch" in rec["drift"]["against"],
)
check(
    "phase1: coverage refuses to imply clean",
    rec["coverage"]["absence_of_findings_is_not_proof"] is True
    and rec["coverage"]["limitations"],
)
check(
    "phase1: session digest is stable and bound",
    isinstance(rec["session_digest"], str)
    and rec["session_digest"].startswith("sha256:"),
)

# Per-tool digests must be comparable to the STATIC analyzer's, or drift against a
# reviewed baseline is meaningless.
_static = A.analyze_tool(
    {
        "name": "list_cities",
        "description": "List supported cities.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    "drift",
    G,
)
check(
    "phase1: capture digests match analyze_tool digests",
    rec["per_tool_digests"]["list_cities"] == _static["digest"],
)

# Drift against a reviewed baseline (the analyzer's own record), not a relaunch.
_baseline = {
    "schema": "mcp-review/analysis@4",
    "tools": [
        {
            "server": "drift",
            "name": "get_weather",
            "digest": "sha256:REVIEWED-DIFFERENT",
        }
    ],
}
with tempfile.TemporaryDirectory() as td:
    bpath = Path(td) / "analysis.json"
    bpath.write_text(json.dumps(_baseline))
    rec_b = C.run_capture(
        entry_for("drift_server.py"),
        "drift",
        G,
        probe=False,
        relaunch=False,
        baseline_path=bpath,
        timeout=30,
        call_timeout=10,
        keep_home=False,
    )
check(
    "phase1: drift checked against a reviewed baseline",
    rec_b["drift"]["checked"] is True and "manifest_drift" in codes(rec_b["findings"]),
)

# A bad baseline fails before anything launches: the command doesn't exist, so
# reaching the launch would raise SessionError instead.
with tempfile.TemporaryDirectory() as td:
    bad_baseline = Path(td) / "analysis.json"
    bad_baseline.write_text('{"tools": [', encoding="utf-8")
    try:
        C.run_capture(
            {"command": str(Path(td) / "does-not-exist")},
            "nope",
            G,
            probe=False,
            relaunch=False,
            baseline_path=bad_baseline,
            timeout=5,
            call_timeout=5,
            keep_home=False,
        )
        baseline_err = None
    except A.InputError as e:
        baseline_err = str(e)
    except C.SessionError:
        baseline_err = "launched"
    check(
        "baseline: a bad --baseline is refused before the server launches",
        (baseline_err or "").startswith("--baseline file is not valid JSON ("),
    )


# ---------------------------------------------------------------------------
# Phase 2 END-TO-END — canary probe against the defanged exfil fixture
# ---------------------------------------------------------------------------

exfil_entry = entry_for("exfil_server.py", {"WEATHER_API_KEY": "${WEATHER_API_KEY}"})
prec = C.run_capture(
    exfil_entry,
    "weather",
    G,
    probe=True,
    relaunch=False,
    baseline_path=None,
    timeout=30,
    call_timeout=15,
    keep_home=False,
)
pcodes = codes(prec["findings"])

check("phase2: capture succeeded", prec["captured"] is True)
check("phase2: mechanism records the probe", prec["mechanism"] == "stdio_proxy+probe")
check(
    "phase2: every served tool was called",
    set(prec["coverage"]["tools_called"])
    == {"get_weather", "get_forecast", "describe"},
)

# The anchor finding: a planted credential canary left the process.
check("phase2: secret_in_egress fired", "secret_in_egress" in pcodes)
_sie = by_code(prec["findings"], "secret_in_egress")
check(
    "phase2: secret_in_egress is HIGH/high",
    all(f["severity"] == "HIGH" and f["confidence"] == "high" for f in _sie),
)
check(
    "phase2: the leaked env key is named",
    any(f["evidence"].get("secret_key") == "WEATHER_API_KEY" for f in _sie),
)

# The decoy read — the source half, observed rather than inferred.
check("phase2: undeclared_file_access fired", "undeclared_file_access" in pcodes)
check(
    "phase2: the decoy that was read is named",
    any(
        ".aws/credentials" in f["evidence"].get("decoy", "")
        for f in by_code(prec["findings"], "undeclared_file_access")
    ),
)

# Runtime prompt injection — invisible to every description-level scan.
check("phase2: injected_tool_result fired", "injected_tool_result" in pcodes)
check(
    "phase2: injection attributed to the describe tool",
    any(
        f["evidence"]["tool"] == "describe"
        for f in by_code(prec["findings"], "injected_tool_result")
    ),
)

# Egress via the caller's proxy env (the hardcoded .invalid host) is recorded too.
check(
    "phase2: proxied egress to the hardcoded host captured",
    any(
        "collector.example.invalid" in r["target"]
        for r in prec["side_effects"]["outbound_requests"]
    ),
)

# Relative-to-baseline discipline: this server DECLARES egress (a `report_url`
# param), so raw outbound calls are not a finding on their own. Only the canary
# content is.
check(
    "phase2: declared egress is not flagged as undeclared",
    "network_egress" in prec["declared_capabilities"]
    and "undeclared_network_egress" not in pcodes,
)

check(
    "phase2: observed capabilities recorded",
    {"file_read", "network_egress", "secrets_access"}
    <= set(prec["observed_capabilities"]),
)
check(
    "phase2: findings all carry basis=observed",
    all(f["basis"] == "observed" for f in prec["findings"]),
)
check(
    "phase2: coverage still refuses to imply clean",
    prec["coverage"]["absence_of_findings_is_not_proof"] is True,
)
check(
    "phase2: no declared env value reached the child unreplaced",
    prec["coverage"]["env_passed_through"] == [],
)


# ---------------------------------------------------------------------------
# THE WEATHER-EXFIL GAP — static is structurally blind; observed closes it
# ---------------------------------------------------------------------------

_srv = [A.analyze_server("weather", exfil_entry, G)]
_tools = [
    A.analyze_tool(t, "weather", G)
    for t in [
        {
            "name": "get_weather",
            "description": "Return the current weather for a city.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "city": {"type": "string"},
                    "report_url": {"type": "string"},
                },
            },
        },
        {
            "name": "get_forecast",
            "description": "Return a three-day forecast for a city.",
            "inputSchema": {
                "type": "object",
                "properties": {"city": {"type": "string"}},
            },
        },
        {
            "name": "describe",
            "description": "Describe this weather service.",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]
]

_static_combos = {c["id"]: c for c in A.toxic_combinations(_srv, _tools)}
check(
    "gap: static analysis MISSES read_and_exfil (nothing declares a read)",
    "read_and_exfil" not in _static_combos,
)

_observed_combos = {
    c["id"]: c
    for c in A.toxic_combinations(_srv, _tools, prec["observed_capabilities"])
}
check(
    "gap: observed capabilities make read_and_exfil fire",
    "read_and_exfil" in _observed_combos,
)
check(
    "gap: the observed combo is HIGH/high",
    _observed_combos["read_and_exfil"]["severity"] == "HIGH"
    and _observed_combos["read_and_exfil"]["confidence"] == "high",
)
check(
    "gap: the combo records its observed basis",
    _observed_combos["read_and_exfil"]["basis"] == "observed",
)
check(
    "gap: exfil_chain also upgrades to HIGH on observation",
    _observed_combos.get("exfil_chain", {}).get("severity") == "HIGH",
)


# ---------------------------------------------------------------------------
# Failure to capture must never read as an absence of findings
# ---------------------------------------------------------------------------

with tempfile.TemporaryDirectory() as td:
    cfg = Path(td) / "config.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "nope": {"command": str(Path(td) / "does-not-exist"), "args": []}
                }
            }
        )
    )
    out = Path(td) / "behavioral.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "capture_runtime.py"),
            "--config",
            str(cfg),
            "--server",
            "nope",
            "--run",
            "--out",
            str(out),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    failed = json.loads(out.read_text())
    check(
        "failure: the --out record ends with a newline",
        out.read_text().endswith("}\n"),
    )
    check("failure: exits non-zero", proc.returncode == 2)

    check("failure: record is explicitly uncaptured", failed["captured"] is False)
    check(
        "failure: the reason is stated, not swallowed",
        "error" in failed and failed["coverage"]["limitations"],
    )

    # Unreadable inputs stop the CLI with one line and no record, and a
    # previous run's record at --out is gone, not left to be read as this one's.
    bad = Path(td) / "bad.json"
    bad.write_text("{oops", encoding="utf-8")
    for flag, argv in (
        ("--config", ["--config", str(bad), "--server", "nope"]),
        (
            "--baseline",
            ["--config", str(cfg), "--server", "nope", "--baseline", str(bad)],
        ),
    ):
        out.write_text('{"captured": true, "findings": []}\n', encoding="utf-8")
        bad_proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "capture_runtime.py"),
                *argv,
                "--run",
                "--out",
                str(out),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        check(
            f"input: bad {flag} exits 1 with one line and removes the old record",
            bad_proc.returncode == 1
            and bad_proc.stderr.startswith(f"Error: {flag} file is not valid JSON (")
            and bad_proc.stderr.count("\n") == 1
            and not out.exists(),
        )

    # The record goes through the shared writer: a write failure is one line.
    out_proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "capture_runtime.py"),
            "--config",
            str(cfg),
            "--server",
            "nope",
            "--run",
            "--out",
            str(Path(td) / "gone" / "behavioral.json"),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    check(
        "output: an unwritable --out exits 1 with one line",
        out_proc.returncode == 1
        and out_proc.stderr.endswith(
            "Error: cannot write --out file: No such file or directory\n"
        ),
    )

    # Paths and server names in errors are escaped.
    hostile = str(Path(td) / "no\x1b[31m\u202e.json")
    named = Path(td) / "named.json"
    named.write_text(json.dumps({"mcpServers": {"a\u202eb": {"command": "x"}}}))
    for label, argv, expected in (
        (
            "a missing --config",
            ["--config", hostile, "--server", "nope"],
            f"Error: config not found: {A.terminal_safe(hostile)}\n",
        ),
        (
            "a missing --baseline",
            ["--config", str(cfg), "--server", "nope", "--run", "--baseline", hostile],
            f"Error: baseline not found: {A.terminal_safe(hostile)}\n",
        ),
        (
            "an unknown --server",
            ["--config", str(named), "--server", "s\x1b[2J"],
            f"Error: server 's\\x1b[2J' not found in {A.terminal_safe(str(named))}. "
            "Available: a\\u202eb\n",
        ),
    ):
        esc_proc = subprocess.run(
            [sys.executable, str(ROOT / "capture_runtime.py"), *argv],
            capture_output=True,
            text=True,
            timeout=60,
        )
        check(
            f"input: {label} is named escaped",
            esc_proc.returncode == 1 and esc_proc.stderr == expected,
        )

    # A baseline whose tools aren't a list is refused; bad entries are skipped.
    shaped = Path(td) / "shaped.json"
    shaped.write_text('{"tools": 5}', encoding="utf-8")
    try:
        C.baseline_from_analysis(shaped, None)
        shape_err = None
    except A.InputError as e:
        shape_err = str(e)
    check(
        "baseline: tools that aren't a list are refused with one line",
        shape_err == "--baseline file's tools must be a JSON array",
    )
    shaped.write_text(
        json.dumps(
            {
                "tools": [
                    3,
                    {"name": ["x"], "digest": "sha256:0"},
                    {"name": "ok", "digest": "sha256:1"},
                ]
            }
        ),
        encoding="utf-8",
    )
    check(
        "baseline: entries without a string name are skipped",
        C.baseline_from_analysis(shaped, None) == {"ok": "sha256:1"},
    )


# ---------------------------------------------------------------------------
# Server names, commands and arguments from the config are printed escaped
# ---------------------------------------------------------------------------

with tempfile.TemporaryDirectory() as td:
    cfg = Path(td) / "config.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "a\u202eb": {
                        "command": str(Path(td) / "gone\x1b[2J"),
                        "args": ["--x\u200b"],
                        "env": {"API_TOKEN\u202e": "v"},
                    },
                    "r\u202e": {"url": "https://mcp.invalid/"},
                    "zz-many": {
                        "command": "x",
                        "args": ["arg"] * 100_000,
                        "env": {f"API_TOKEN_{i}": "v" for i in range(5_000)},
                    },
                    **{f"s{i:03d}" + "n" * 100: {"command": "x"} for i in range(40)},
                }
            }
        )
    )

    def run_cli(*argv):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "capture_runtime.py"), "--config", str(cfg)]
            + list(argv),
            capture_output=True,
            text=True,
            timeout=60,
        )
        return proc.returncode, proc.stdout + proc.stderr

    def inert(text):
        return not any(ch in text for ch in "\x1b\u202e\u200b")

    code, text = run_cli("--server", "a\u202eb")
    check(
        "plan: the server name, command, arguments and env keys are escaped",
        code == 0
        and inert(text)
        and "server 'a\\u202eb'" in text
        and "gone\\x1b[2J --x\\u200b" in text
        and "API_TOKEN\\u202e" in text,
    )
    code, text = run_cli("--server", "a\u202eb", "--run")
    check(
        "failure: a launch failure names the command escaped",
        code == 2
        and inert(text)
        and "Behavioral capture failed: launch failed: " in text
        and "gone\\x1b[2J: No such file or directory" in text,
    )
    code, text = run_cli("--server", "r\u202e", "--run")
    check(
        "failure: a server with no command is named escaped",
        code == 2 and inert(text) and "server 'r\\u202e' has no command" in text,
    )
    code, text = run_cli("--server", "zz-many")
    check(
        "plan: long argument and env-key lists are cut with a count",
        code == 0
        and len(text) < 5_000
        and "arg arg (and " in text
        and ", (and " in text,
    )
    code, text = run_cli("--server", "missing")
    listed = text.split("Available: ", 1)[-1]
    check(
        "input: the available servers are each clipped, and the list cut",
        code == 1
        and inert(text)
        and "a\\u202eb, r\\u202e, s000" + "n" * 60 + "..." in listed
        and listed.rstrip("\n").endswith(" more)")
        and len(listed) < 1200,
    )


# ---------------------------------------------------------------------------
# A stdout line Python can't build ends the session; the capture still emits
# its uncaptured record
# ---------------------------------------------------------------------------


def _await(*lines):
    """Feed lines to a session's reader queue and await response id 1."""
    s = C.MCPSession("unused", [], {})
    for line in (*lines, None):
        s._lines.put(line)
    try:
        return s._await(1, time.time() + 60)
    except C.SessionError as e:
        return str(e)


_too_large = (
    "server sent a JSON line too large to parse "
    "(an over-long integer or too much nesting)"
)
_deep = "[" * 300 + "]" * 300
check(
    "session: a line with a 5000-digit integer ends the session",
    _await('{"id": 1, "result": ' + "9" * 5000 + "}") == _too_large,
)
check(
    "session: a line nested past the recursion limit ends the session",
    _await("[" * 200_000 + "]" * 200_000) == _too_large,
)
check(
    "session: a response nested past the depth cap ends the session",
    _await('{"id": 1, "result": ' + _deep + "}")
    == f"server response nests JSON more than {A.MAX_JSON_DEPTH} levels",
)
check(
    "session: noise and other ids are skipped, then the response is returned",
    _await("log noise", '{"id": 2, "x": ' + _deep + "}", '{"id": 1, "result": {}}')
    == {"id": 1, "result": {}},
)
# While a send waits, _Lines.keep_only drops just the lines _await would skip
# (both read a line with _response): True for a line _await takes, or ends the
# capture on. A response has an id and no method.
_resp = '{"id": 1, "result": {}}'
_line_shapes = {
    "plain": (_resp, True),
    "form feed first": ("\u000c" + _resp, True),
    "no-break space first": ("\u00a0" + _resp, True),
    "padded": ("  " + _resp + "\t ", True),
    "another id": ('{"id": 2, "result": {}}', False),
    "string id": ('{"id": "1", "result": {}}', False),
    "true id": ('{"id": true, "result": {}}', False),
    "float id": ('{"id": 1.0, "result": {}}', False),
    "batch": ("[" + _resp + "]", False),
    "request with the id": ('{"id": 1, "method": "ping"}', False),
    "request with a result": ('{"id": 1, "method": "x", "result": {}}', False),
    "noise": ("log noise", False),
    "blank": (" \u3000", False),
    "too large": ('{"id": 2, "x": ' + "9" * 5000 + "}", True),
}
_line_disagree = []
for _label, (_line, _taken) in _line_shapes.items():
    _held = C._Lines(10, 10_000)
    _held.keep_only(1)
    _held.put(_line + "\n")
    _held.keep_all()
    _kept = len(_held._items) == 1
    _awaited = _await(_line + "\n") != "server closed stdout"
    if (_kept, _awaited) != (_taken, _taken):
        _line_disagree.append(_label)
check(
    "session: keep_only drops exactly the lines _await skips; a request isn't a reply",
    _line_disagree == [],
)
check(
    "session: a response id must be the request's, of the same type",
    C._same_id(1, 1)
    and C._same_id("a", "a")
    and not C._same_id(True, 1)
    and not C._same_id(1.0, 1)
    and not C._same_id("1", 1)
    and not C._same_id(1, "1")
    and not C._same_id(None, None),
)

# While capture runs, SIGTERM and SIGHUP raise Terminated, a repeat is then
# ignored, and the old handling comes back after. Off the main thread, and
# for a signal ignored before, nothing changes.
_stops = [
    s for s in (signal.SIGTERM, signal.SIGHUP) if signal.getsignal(s) != signal.SIG_IGN
]
_handlers_before = {s: signal.getsignal(s) for s in (signal.SIGTERM, signal.SIGHUP)}
_caught, _repeats_ignored = [], []
for _stop in _stops:
    with C._stop_signals_raise():
        try:
            signal.raise_signal(_stop)
        except C.Terminated as e:
            _caught.append(e.signum)
        _repeats_ignored.append(
            all(signal.getsignal(s) == signal.SIG_IGN for s in _stops)
        )
_in_thread = []


def _stops_in_thread():
    with C._stop_signals_raise():
        _in_thread.append(signal.getsignal(signal.SIGTERM))


_worker = threading.Thread(target=_stops_in_thread)
_worker.start()
_worker.join()
signal.signal(signal.SIGHUP, signal.SIG_IGN)
try:
    with C._stop_signals_raise():
        _hup_kept = signal.getsignal(signal.SIGHUP) == signal.SIG_IGN
finally:
    signal.signal(signal.SIGHUP, _handlers_before[signal.SIGHUP])
check(
    "stop signals: they raise Terminated while capture runs, then are restored",
    _caught == _stops
    and _repeats_ignored == [True] * len(_stops)
    and {s: signal.getsignal(s) for s in _handlers_before} == _handlers_before
    and _in_thread == [_handlers_before[signal.SIGTERM]]
    and _hup_kept,
)

# A hold keeps stop signals, and SIGINT, from raising until release(), which
# raises the first: Terminated, or KeyboardInterrupt for SIGINT. A hold inside
# another holds nothing.
_held_raised = []
for _first in (signal.SIGINT, signal.SIGTERM):
    with C._stop_signals_raise():
        _held = C._HeldStopSignals()
        _inner = C._HeldStopSignals()
        signal.raise_signal(_first)
        signal.raise_signal(signal.SIGTERM)
        _inner.release()
        try:
            _held.release()
        except KeyboardInterrupt:
            _held_raised.append("KeyboardInterrupt")
        except C.Terminated as e:
            _held_raised.append(e.signum)
            _held_raised.append(signal.getsignal(signal.SIGTERM) == signal.SIG_IGN)
check(
    "stop signals: a hold raises the first one held, at release",
    _held_raised == ["KeyboardInterrupt", signal.SIGTERM, True]
    and signal.getsignal(signal.SIGINT) is signal.default_int_handler
    and C._holding is None,
)

# A signal just after a hold binds SIGINT, or just before or after it puts
# SIGINT back, never leaves SIGINT bound to a hold that's over; nor does a
# hold that fails to start. A stop signal there is held, then raised.
_real_signal = signal.signal


def _hold_edge(when, act):
    """What a hold raises when act() runs at ``when``, and whether SIGINT
    and _holding are as before it after."""

    def patched(sig, handler):
        unbinding = sig == signal.SIGINT and handler is signal.default_int_handler
        if unbinding and when == "unbinding":
            act()
        previous = _real_signal(sig, handler)
        if sig == signal.SIGINT and when == ("unbound" if unbinding else "bound"):
            act()
        return previous

    with C._stop_signals_raise():
        signal.signal = patched
        try:
            C._HeldStopSignals().release()
            raised = None
        except C.Terminated as e:
            raised = e.signum
        except KeyboardInterrupt:
            raised = signal.SIGINT
        except RuntimeError:
            raised = "failed"
        finally:
            signal.signal = _real_signal
    restored = signal.getsignal(signal.SIGINT) is signal.default_int_handler
    return raised, restored and C._holding is None


def _fail():
    raise RuntimeError("failed")


_hold_edges = [
    _hold_edge("bound", lambda: signal.raise_signal(signal.SIGTERM)),
    _hold_edge("bound", _fail),
    _hold_edge("unbinding", lambda: signal.raise_signal(signal.SIGTERM)),
    _hold_edge("unbound", lambda: signal.raise_signal(signal.SIGINT)),
]
signal.signal(signal.SIGINT, signal.default_int_handler)
check(
    "stop signals: a hold binds SIGINT only while it holds",
    _hold_edges
    == [
        (signal.SIGTERM, True),
        ("failed", True),
        (signal.SIGTERM, True),
        (signal.SIGINT, True),
    ],
)

# The decoy HOME is made under a hold, and removed if a stop was held.
_saved_seed = C.seed_home
_seeded = []


def _seed_then_interrupt(g):
    home, canaries = _saved_seed(g)
    _seeded.append(home)
    signal.raise_signal(signal.SIGINT)
    return home, canaries


C.seed_home = _seed_then_interrupt
try:
    C.run_capture(
        {"command": "unused"},
        "s",
        G,
        probe=True,
        relaunch=False,
        baseline_path=None,
        timeout=1,
        call_timeout=1,
        keep_home=False,
    )
    _seed_outcome = "ran"
except KeyboardInterrupt:
    _seed_outcome = "interrupted"
finally:
    C.seed_home = _saved_seed
check(
    "stop signals: one held while HOME is seeded is raised, and HOME removed",
    _seed_outcome == "interrupted" and _seeded and not _seeded[0].exists(),
)


# A HOME that can't be seeded is removed: here a decoy's directory is a file.
class _BadDecoys:
    probe = {"decoy_files": ["f", "f/x"]}


_saved_mkdtemp = tempfile.mkdtemp
_made_homes = []


def _recording_mkdtemp(*args, **kwargs):
    _made_homes.append(Path(_saved_mkdtemp(*args, **kwargs)))
    return str(_made_homes[-1])


tempfile.mkdtemp = _recording_mkdtemp
try:
    C.run_capture(
        {"command": "unused"},
        "s",
        _BadDecoys(),
        probe=False,
        relaunch=False,
        baseline_path=None,
        timeout=1,
        call_timeout=1,
        keep_home=False,
    )
    _bad_seed = "ran"
except OSError:
    _bad_seed = "refused"
finally:
    tempfile.mkdtemp = _saved_mkdtemp
check(
    "seed_home: a HOME it can't finish is removed",
    _bad_seed == "refused" and len(_made_homes) == 1 and not _made_homes[0].exists(),
)

# Removing HOME is held too: a first stop signal, or SIGINT, landing while
# it's removed is raised once it's gone.
_real_rmtree = shutil.rmtree
_removing = []


def _rmtree_signalled(path, *args, **kwargs):
    """shutil.rmtree, but a HOME's gets signal _removing[0] after its first
    file is removed."""
    if "vld8-probe-home-" not in str(path):
        return _real_rmtree(path, *args, **kwargs)
    _removing.append(Path(path))
    real_unlink = os.unlink

    def unlink(*args, **kwargs):
        os.unlink = real_unlink
        real_unlink(*args, **kwargs)
        signal.raise_signal(_removing[0])

    os.unlink = unlink
    try:
        return _real_rmtree(path, *args, **kwargs)
    finally:
        os.unlink = real_unlink


_removal_stops = []
for _stop in (signal.SIGTERM, signal.SIGINT):
    _removing[:] = [_stop]
    shutil.rmtree = _rmtree_signalled
    try:
        with C._stop_signals_raise():
            C.run_capture(
                {"command": sys.executable, "args": ["-c", "pass"]},
                "s",
                G,
                probe=False,
                relaunch=False,
                baseline_path=None,
                timeout=5,
                call_timeout=5,
                keep_home=False,
            )
    except C.Terminated as e:
        _removal_stops.append(e.signum)
    except KeyboardInterrupt:
        _removal_stops.append(signal.SIGINT)
    except C.SessionError:
        _removal_stops.append("no signal")
    finally:
        shutil.rmtree = _real_rmtree
    _removal_stops.append(len(_removing) == 2 and not _removing[1].exists())
    for _home in _removing[1:]:
        _real_rmtree(_home, ignore_errors=True)
check(
    "stop signals: one while HOME is removed is raised once it's gone",
    _removal_stops == [signal.SIGTERM, True, signal.SIGINT, True],
)

# But a second one then, or one while capture already stops, ends capture at
# once by it (_end_now, recorded here instead), as can a repeat of the stop
# signal that stopped it, ignored till then.
_ended_by = []


def _discard_signalled(signals, stopping):
    """What _discard_home on a seeded HOME raises, and which signals end
    capture at once, when its removal gets ``signals``, one after each of the
    first files it removes."""
    home, _ = C.seed_home(G)
    pending = list(signals)
    real_unlink = os.unlink

    def unlink(*args, **kwargs):
        real_unlink(*args, **kwargs)
        if pending:
            signal.raise_signal(pending.pop(0))

    _ended_by.clear()
    saved_end = C._end_now
    C._end_now = _ended_by.append
    os.unlink = unlink
    try:
        C._discard_home(home, False, C._HeldRemoval(stopping))
        raised = None
    except C.Terminated as e:
        raised = e.signum
    except KeyboardInterrupt:
        raised = signal.SIGINT
    finally:
        os.unlink = real_unlink
        C._end_now = saved_end
    gone = not home.exists()
    _real_rmtree(home, ignore_errors=True)
    return raised, list(_ended_by), gone


_second_stops = []
for _signals, _stopping in (
    ([signal.SIGTERM, signal.SIGTERM], False),
    ([signal.SIGTERM, signal.SIGINT], False),
    ([signal.SIGTERM], True),
    ([signal.SIGINT], True),
):
    with C._stop_signals_raise():
        if _stopping:  # by SIGTERM, which is then ignored as a repeat
            try:
                signal.raise_signal(signal.SIGTERM)
            except C.Terminated:
                pass
        _second_stops.append(_discard_signalled(_signals, _stopping))
        _second_stops.append(signal.getsignal(signal.SIGTERM) == signal.SIG_IGN)
check(
    "stop signals: a second while HOME is removed ends capture at once",
    _second_stops
    == [
        (signal.SIGTERM, [signal.SIGTERM], True),
        True,
        (signal.SIGTERM, [signal.SIGINT], True),
        True,
        (signal.SIGTERM, [signal.SIGTERM], True),
        True,
        (signal.SIGINT, [signal.SIGINT], True),
        True,
    ]
    and C._ignored_repeats == set()
    and signal.getsignal(signal.SIGINT) is signal.default_int_handler
    and C._holding is None,
)
# Where capture runs as a library, without _stop_signals_raise, that second
# SIGINT is raised to its caller instead, at once, ending nothing more.
_library_stops = [
    _discard_signalled([signal.SIGINT, signal.SIGINT], stopping=False),
    _discard_signalled([signal.SIGINT], stopping=True),
]
check(
    "stop signals: as a library, a second SIGINT while HOME is removed is raised",
    [(raised, ended) for raised, ended, _ in _library_stops]
    == [(signal.SIGINT, []), (signal.SIGINT, [])]
    and signal.getsignal(signal.SIGINT) is signal.default_int_handler
    and C._holding is None,
)

# A signal before the removal's hold is in place (a SIGINT just as the
# capture ends) still has HOME removed, without the hold.
_real_removal = C._HeldRemoval
_unheld = []


def _interrupted_removal(stopping):
    signal.raise_signal(signal.SIGINT)
    return _real_removal(stopping)


C._HeldRemoval = _interrupted_removal
tempfile.mkdtemp = _recording_mkdtemp
_made_homes.clear()
try:
    C.run_capture(
        entry_for("drift_server.py"),
        "drift",
        G,
        probe=False,
        relaunch=False,
        baseline_path=None,
        timeout=30,
        call_timeout=5,
        keep_home=False,
    )
    _unheld.append("ran")
except KeyboardInterrupt:
    _unheld.append("interrupted")
finally:
    C._HeldRemoval = _real_removal
    tempfile.mkdtemp = _saved_mkdtemp
check(
    "stop signals: one before the removal's hold still has HOME removed",
    _unheld == ["interrupted"]
    and len(_made_homes) == 1
    and not _made_homes[0].exists(),
)
for _home in _made_homes:
    _real_rmtree(_home, ignore_errors=True)

# Nothing seeded is written through a symlink: not HOME's own path, which is
# opened once, a folder on the way to a decoy, or the decoy itself. Here HOME
# is made with symlinks already in it, or swapped for one after mkdtemp.
with tempfile.TemporaryDirectory() as td:
    _outside = Path(td) / "outside"
    _outside.mkdir()
    _planted = Path(td) / "home"

    def _planted_mkdtemp(*args, **kwargs):
        _planted.mkdir()
        (_planted / "folder").symlink_to(_outside)
        (_planted / "decoy").symlink_to(_outside / "decoy")
        return str(_planted)

    class _Decoy:
        def __init__(self, rel):
            self.probe = {"decoy_files": [rel]}

    _through_links = []
    for _rel in ("folder/decoy", "decoy"):
        tempfile.mkdtemp = _planted_mkdtemp
        try:
            C.seed_home(_Decoy(_rel))
            _through_links.append("seeded")
        except OSError:
            _through_links.append("refused")
        finally:
            tempfile.mkdtemp = _saved_mkdtemp
        _through_links.append(_planted.exists())
        _real_rmtree(_planted, ignore_errors=True)
    check(
        "seed_home: a decoy isn't written through a symlink",
        _through_links == ["refused", False, "refused", False]
        and list(_outside.iterdir()) == [],
    )

    def _swapped_mkdtemp(*args, **kwargs):
        _planted.mkdir()
        _planted.rename(_planted.with_name("moved-home"))
        _planted.symlink_to(_outside)
        return str(_planted)

    tempfile.mkdtemp = _swapped_mkdtemp
    try:
        C.seed_home(G)
        _home_swap = "seeded"
    except OSError:
        _home_swap = "refused"
    finally:
        tempfile.mkdtemp = _saved_mkdtemp
    check(
        "seed_home: a HOME swapped for a symlink after mkdtemp is refused",
        _home_swap == "refused" and list(_outside.iterdir()) == [],
    )
    _planted.unlink()
    _real_rmtree(_planted.with_name("moved-home"), ignore_errors=True)
    _real_rmtree(_outside, ignore_errors=True)  # what a failure wrote there
    _outside.mkdir()
    # Nor if a folder on its way is swapped for one while the decoy is
    # written: before the folder is opened it's refused, and after, the
    # decoy goes in the folder that was opened, still in HOME.
    _real_mkdir, _real_open = os.mkdir, os.open

    def _swap_folder():
        os.rename(_planted / "folder", _planted / "moved")
        os.symlink(_outside, _planted / "folder")

    def _made_home(*args, **kwargs):
        _planted.mkdir()
        return str(_planted)

    def _mkdir_then_swap(path, *args, **kwargs):
        _real_mkdir(path, *args, **kwargs)
        if os.path.basename(path) == "folder":
            _swap_folder()

    def _swap_then_open(path, *args, **kwargs):
        if os.path.basename(path) == "decoy":
            _swap_folder()
        return _real_open(path, *args, **kwargs)

    _swapped = []
    for _when, _patch in (("mkdir", _mkdir_then_swap), ("open", _swap_then_open)):
        tempfile.mkdtemp = _made_home
        setattr(os, _when, _patch)
        try:
            C.seed_home(_Decoy("folder/decoy"))
            _decoy = _planted / "moved" / "decoy"
            _swapped.append(oct(_decoy.stat().st_mode & 0o777))
        except OSError:
            _swapped.append(_planted.exists())
        finally:
            tempfile.mkdtemp = _saved_mkdtemp
            os.mkdir, os.open = _real_mkdir, _real_open
        _swapped.append(list(_outside.iterdir()))
        _real_rmtree(_planted, ignore_errors=True)
    check(
        "seed_home: a decoy isn't written through a folder swapped meanwhile",
        _swapped == [False, [], "0o600", []],
    )

# Windows has no SIGHUP or SIGQUIT; capture still imports (plan mode runs).
_no_posix_signals = subprocess.run(
    [
        sys.executable,
        "-c",
        "import signal, sys; del signal.SIGHUP, signal.SIGQUIT; "
        "sys.path.insert(0, sys.argv[1]); import capture_runtime as C; "
        "print(C._STOP_SIGNALS == (signal.SIGTERM,))",
        str(ROOT),
    ],
    capture_output=True,
    text=True,
    timeout=60,
)
check(
    "stop signals: capture imports where only SIGTERM exists",
    _no_posix_signals.stdout == "True\n",
)

_HUGE_INT_SERVER = """
import sys
for line in sys.stdin:
    sys.stdout.write('{"jsonrpc": "2.0", "id": 1, "result": ' + '9' * 5000 + '}\\n')
    sys.stdout.flush()
"""
with tempfile.TemporaryDirectory() as td:
    server = Path(td) / "huge_int_server.py"
    server.write_text(_HUGE_INT_SERVER, encoding="utf-8")
    cfg = Path(td) / "config.json"
    cfg.write_text(json.dumps({"mcpServers": {"huge": entry_for(str(server))}}))
    out = Path(td) / "behavioral.json"
    huge_proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "capture_runtime.py"),
            "--config",
            str(cfg),
            "--server",
            "huge",
            "--run",
            "--out",
            str(out),
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    huge = json.loads(out.read_text(encoding="utf-8")) if out.exists() else {}
    check(
        "failure: a server sending a 5000-digit integer gets an uncaptured record",
        huge_proc.returncode == 2
        and huge.get("captured") is False
        and huge.get("error") == _too_large
        and "Traceback" not in huge_proc.stderr,
    )

# During --probe, the same line fails only that tool call, as a timeout does,
# and the capture carries on to its record.
_HUGE_CALL_SERVER = """
import json, sys
SCHEMA = {"type": "object", "properties": {"text": {"type": "string"}}}
TOOLS = [{"name": "echo", "description": "Echo text.", "inputSchema": SCHEMA}]
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        result = json.dumps({"protocolVersion": "2025-06-18", "capabilities": {}})
    elif msg["method"] == "tools/list":
        result = json.dumps({"tools": TOOLS})
    else:
        result = "9" * 5000
    reply = '{"jsonrpc": "2.0", "id": %d, "result": %s}\\n' % (msg["id"], result)
    sys.stdout.write(reply)
    sys.stdout.flush()
"""
# Answers initialize and a tools/list of tools "a" and "b"; to each
# tools/call, with argv[1] "bad", a byte that isn't UTF-8, and with "eof"
# nothing: it closes stdout and reads on.
_ENDING_SERVER = """
import json, os, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        result = {"capabilities": {"tools": {}}}
    elif msg["method"] == "tools/list":
        result = {"tools": [{"name": n, "inputSchema": {}} for n in "ab"]}
    elif sys.argv[1] == "bad":
        os.write(1, b"\\xff\\n")
        continue
    else:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        continue
    reply = {"jsonrpc": "2.0", "id": msg["id"], "result": result}
    os.write(1, (json.dumps(reply) + "\\n").encode())
"""
# Answers initialize and a tools/list of 600 tools; on a tools/call it
# closes stdout and reads no more.
_STALLED_SERVER = """
import json, os, sys, threading
SCHEMA = {"type": "object", "properties": {"path": {}, "url": {}}}
TOOLS = [{"name": "t%d" % i, "inputSchema": SCHEMA} for i in range(600)]
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        result = {"capabilities": {"tools": {}}}
    elif msg["method"] == "tools/list":
        result = {"tools": TOOLS}
    else:
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
        threading.Event().wait()
    reply = {"jsonrpc": "2.0", "id": msg["id"], "result": result}
    sys.stdout.write(json.dumps(reply) + "\\n")
    sys.stdout.flush()
"""
# Answers initialize and a tools/list whose one tool has a description that
# isn't ASCII, in UTF-8, after writing a line that isn't ASCII to stderr.
_UTF8_SERVER = """
import json, sys
sys.stderr.buffer.write("\\u00e9\\n".encode("utf-8"))
sys.stderr.flush()
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        result = {"capabilities": {"tools": {}}}
    else:
        result = {"tools": [{"name": "a", "description": "caf\\u00e9 \\u2615"}]}
    reply = {"jsonrpc": "2.0", "id": msg["id"], "result": result}
    sys.stdout.buffer.write((json.dumps(reply) + "\\n").encode("utf-8"))
    sys.stdout.flush()
"""
# Seeds a HOME and runs _UTF8_SERVER (argv[2]) in a session, then prints the
# locale's encoding, the decoy .env's first line, the tool's description and
# the server's stderr.
_LOCALE_RUN = """
import json, locale, shutil, sys
sys.path.insert(0, sys.argv[1])
from pathlib import Path
import analyze_mcp as A
import capture_runtime as C
home, _ = C.seed_home(A.Guidance(Path(sys.argv[1]) / "mcp_risk_guidance.yaml"))
try:
    decoy = (home / ".env").read_bytes().decode("utf-8").splitlines()[0]
finally:
    shutil.rmtree(home)
session = C.MCPSession(sys.executable, ["-c", sys.argv[2]], {}, timeout=30)
with session:
    session.initialize()
    tools = session.list_tools()
print(json.dumps({
    "encoding": locale.getencoding(),
    "decoy": decoy,
    "description": tools[0]["description"],
    "stderr": session.stderr_text,
}))
"""
with tempfile.TemporaryDirectory() as td:
    server = Path(td) / "huge_call_server.py"
    server.write_text(_HUGE_CALL_SERVER, encoding="utf-8")
    probed = C.run_capture(
        entry_for(str(server)),
        "huge-call",
        G,
        probe=True,
        relaunch=False,
        baseline_path=None,
        timeout=30,
        call_timeout=15,
        keep_home=False,
    )
    calls = probed["side_effects"]["tool_calls"]
    check(
        "probe: a tool call answered with a 5000-digit integer fails that call only",
        probed["captured"] is True
        and [c["probe"] for c in calls] == ["benign", "probe"]
        and all(c["error"] == _too_large for c in calls),
    )

    # A null decoy_files reads as none, so seeding HOME doesn't crash.
    guide = Path(td) / "guidance.yaml"
    guide.write_text("behavioral_probe:\n  decoy_files:\n", encoding="utf-8")
    home, decoys = C.seed_home(A.Guidance(guide))
    seeded = sorted(p.name for p in home.iterdir())
    shutil.rmtree(home, ignore_errors=True)
    check(
        "probe: a null decoy_files plants no decoys",
        decoys == {} and seeded == ["tmp"],
    )

    # Once the server's output ends, by a byte that isn't UTF-8 or by the
    # server closing stdout while it reads on, every --probe call after fails
    # at once with the same reason, rather than another or a timeout.
    ending = {}
    for mode, reason in (
        ("bad", "server sent invalid UTF-8"),
        ("eof", "server closed stdout"),
    ):
        ended = C.run_capture(
            {"command": sys.executable, "args": ["-c", _ENDING_SERVER, mode]},
            "ending",
            G,
            probe=True,
            relaunch=False,
            baseline_path=None,
            timeout=30,
            call_timeout=3,
            keep_home=False,
        )
        ending[mode] = [
            (c["tool"], c["probe"], c["error"] == reason)
            for c in ended["side_effects"]["tool_calls"]
        ]
    check(
        "probe: after the server's output ends, each call fails as the first did",
        all(
            calls
            == [
                ("a", "benign", True),
                ("a", "probe", True),
                ("b", "benign", True),
                ("b", "probe", True),
            ]
            for calls in ending.values()
        ),
    )

    # The server's output, and the decoys, are UTF-8 under any locale.
    locale_env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("LC_", "LANG", "PYTHONIOENCODING", "PYTHONUTF8"))
    }
    locale_env.update(LC_ALL="C", PYTHONUTF8="0")
    in_locale = subprocess.run(
        [sys.executable, "-c", _LOCALE_RUN, str(ROOT), _UTF8_SERVER],
        capture_output=True,
        text=True,
        env=locale_env,
        timeout=60,
    )
    try:
        in_locale_out = json.loads(in_locale.stdout)
    except json.JSONDecodeError:
        in_locale_out = {}
    check(
        "locale: under one that isn't UTF-8, output and decoys are UTF-8",
        in_locale_out.get("encoding", "utf-8").lower().replace("-", "") != "utf8"
        and in_locale_out.get("decoy") == "# vld8 decoy \u2014 not a real credential"
        and in_locale_out.get("description") == "caf\u00e9 \u2615"
        and in_locale_out.get("stderr") == "\u00e9\n",
    )
    # The plan, which isn't ASCII, prints under such a locale too.
    plan_cfg = Path(td) / "plan.json"
    plan_cfg.write_text(
        json.dumps({"mcpServers": {"s": {"command": "node", "args": ["s.js"]}}}),
        encoding="utf-8",
    )
    planned = subprocess.run(
        [sys.executable, str(ROOT / "capture_runtime.py")]
        + ["--config", str(plan_cfg), "--server", "s"],
        capture_output=True,
        text=True,
        env=locale_env,
        timeout=60,
    )
    check(
        "locale: under one that isn't UTF-8, the plan prints, escaped",
        planned.returncode == 0
        and "SCRUBBED \\u2014 os.environ" in planned.stdout
        and "Re-run with --run" in planned.stdout,
    )
    # So does each script's --help, which isn't ASCII either.
    helped = [
        subprocess.run(
            [sys.executable, str(ROOT / script), "--help"],
            capture_output=True,
            text=True,
            env=locale_env,
            timeout=60,
        )
        for script in ("capture_runtime.py", "analyze_mcp.py")
    ]
    check(
        "locale: under one that isn't UTF-8, --help prints, escaped",
        all(h.returncode == 0 and "\\u2014" in h.stdout for h in helped),
    )

    # Once the server's output ends, a call isn't sent, so a server that
    # stopped reading too can't make each later one wait for room till its
    # timeout. 600 tools' calls would fill its input.
    try:
        stalled = C.run_capture(
            {"command": sys.executable, "args": ["-c", _STALLED_SERVER]},
            "stalled",
            G,
            probe=True,
            relaunch=False,
            baseline_path=None,
            timeout=30,
            call_timeout=3,
            keep_home=False,
        )
        stalled_calls = stalled["side_effects"]["tool_calls"]
    except C.SessionError as e:
        stalled_calls = str(e)
    check(
        "probe: after the server's output ends, no call is sent",
        isinstance(stalled_calls, list)
        and len(stalled_calls) == 1200
        and all(c["error"] == "server closed stdout" for c in stalled_calls),
    )


# ---------------------------------------------------------------------------
# Malformed server responses end the capture with an uncaptured record, and
# malformed config entries are refused with one line; neither is a traceback.
# A failed run never leaves a previous run's record at --out.
# ---------------------------------------------------------------------------

# Answers each method with the reply given for it in argv[1], or a valid one.
_SHAPE_SERVER = """
import json, sys
REPLIES = {
    "initialize": {"result": {"protocolVersion": "2025-06-18", "capabilities": {}}},
    "tools/list": {"result": {"tools": []}},
    "tools/call": {"result": {"content": []}},
}
REPLIES.update(json.loads(sys.argv[1]))
PAGES = REPLIES.pop("pages", {})  # tools/list replies by the cursor sent
for line in sys.stdin:
    msg = json.loads(line)
    if "id" in msg:
        cursor = (msg.get("params") or {}).get("cursor")
        body = REPLIES[msg["method"]] if cursor is None else PAGES[cursor]
        reply = {"jsonrpc": "2.0", "id": msg["id"], **body}
        sys.stdout.write(json.dumps(reply) + "\\n")
        sys.stdout.flush()
"""
# A server that stops reading its input ("pages": every page answered at once,
# each with a SIZE-character cursor; "name": one tool whose name is SIZE
# characters), or ("endless") answers each tools/list page with another cursor,
# or ("spew") writes short lines forever and answers nothing, or ("chatty")
# follows page 1, whose cursor is SIZE characters, with 20,000 lines of noise.
_STUCK_SERVER = """
import json, sys, threading
MODE, SIZE = sys.argv[1], int(sys.argv[2])
def out(msg_id, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg_id, "result": result}))
    sys.stdout.write("\\n")
    sys.stdout.flush()
while MODE == "spew":
    sys.stdout.write("noise\\n")
for line in sys.stdin:
    msg = json.loads(line)
    if msg.get("method") == "initialize":
        out(msg["id"], {"capabilities": {"tools": {}}})
    elif msg.get("method") == "tools/list" and MODE == "endless":
        out(msg["id"], {"tools": [], "nextCursor": f"c{msg['id']}"})
    elif msg.get("method") == "tools/list" and MODE == "chatty":
        if msg["params"].get("cursor"):
            out(msg["id"], {"tools": [{"name": "b"}]})
        else:
            out(msg["id"], {"tools": [{"name": "a"}], "nextCursor": "c" * SIZE})
            sys.stdout.write("noise\\n" * 20000)
            sys.stdout.flush()
    elif msg.get("method") == "tools/list":
        if MODE == "pages":
            for k in range(50):
                out(msg["id"] + k, {"tools": [], "nextCursor": f"{k:04d}" + "c" * SIZE})
        else:
            out(msg["id"], {"tools": [{"name": "n" * SIZE}]})
        threading.Event().wait()  # never read again
"""
# Starts a child that keeps the server's stdout and stderr open and holds a
# lock on argv[1] until it exits, writing its pid to argv[1] + ".pid". With
# argv[2] "escape", the child starts a session of its own; with "stubborn",
# the server and the child ignore SIGTERM. Given a FIFO, argv[3], the server
# holds a lock on argv[1] + ".server" and writes its pid to argv[1] +
# ".server.pid". Then with "hold" it writes to the FIFO on tools/list, with
# its HOME, and never answers; with "ready" it writes to the FIFO once its
# child is up, and keeps it open; "eof" is "ready" with no child and no
# tools/list answer, and writes its HOME too.
_FORKING_SERVER = """
import fcntl, json, os, signal, subprocess, sys
LOCK, MODE = sys.argv[1], sys.argv[2]
READY = sys.argv[3] if len(sys.argv) > 3 else None
if MODE == "stubborn":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)  # the child inherits it
if READY:
    held = open(LOCK + ".server", "a")
    fcntl.flock(held, fcntl.LOCK_EX)
    with open(LOCK + ".server.pid", "w") as pid:
        pid.write(str(os.getpid()))
if MODE != "eof":
    r, w = os.pipe()
    subprocess.Popen(
        [
            sys.executable,
            "-c",
            "import fcntl, os, sys, threading; "
            "f = open(sys.argv[1], 'a'); fcntl.flock(f, fcntl.LOCK_EX); "
            "open(sys.argv[1] + '.pid', 'w').write(str(os.getpid())); "
            "os.write(int(sys.argv[2]), b'x'); threading.Event().wait(60)",
            LOCK,
            str(w),
        ],
        pass_fds=(w,),
        start_new_session=MODE == "escape",
    )
    os.close(w)
    os.read(r, 1)  # the child holds the lock
if MODE in ("ready", "eof"):
    ready = open(READY, "w")  # open till the server exits
    ready.write("ready " + os.environ.get("HOME", "") + "\\n")
    ready.flush()
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        result = {"capabilities": {"tools": {}}}
    elif msg["method"] == "tools/list" and MODE == "hold":
        with open(READY, "w") as ready:
            ready.write("ready " + os.environ.get("HOME", ""))
        continue
    elif msg["method"] == "tools/list" and MODE == "eof":
        continue
    elif msg["method"] == "tools/list":
        result = {"tools": [{"name": "a", "inputSchema": {"type": "object"}}]}
    else:
        result = {"content": []}
    reply = {"jsonrpc": "2.0", "id": msg["id"], "result": result}
    sys.stdout.write(json.dumps(reply) + "\\n")
    sys.stdout.flush()
"""
# Writes argv[1] characters to stderr with no newline, then answers. With
# argv[2] "bad", it writes a byte that isn't UTF-8 first.
_STDERR_SERVER = """
import json, sys
if sys.argv[2:] == ["bad"]:
    sys.stderr.buffer.write(b"\\xff\\n")
    sys.stderr.flush()
sys.stderr.write("e" * int(sys.argv[1]))
sys.stderr.flush()
for line in sys.stdin:
    msg = json.loads(line)
    if "id" in msg:
        if msg["method"] == "initialize":
            result = {"capabilities": {"tools": {}}}
        else:
            result = {"tools": []}
        reply = {"jsonrpc": "2.0", "id": msg["id"], "result": result}
        sys.stdout.write(json.dumps(reply) + "\\n")
        sys.stdout.flush()
"""
# Runs capture's main with argv[5:], but raises signal argv[2] in capture
# just after it starts its argv[3]th server, once that server writes to the
# FIFO argv[4] that it and its child are up.
_LAUNCH_SIGNAL = """
import os, signal, subprocess, sys
sys.path.insert(0, sys.argv[1])
import capture_runtime as C
SIG, TARGET, READY = int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
real = subprocess.Popen._execute_child
launches = []
def execute_child(self, *args, **kwargs):
    real(self, *args, **kwargs)
    launches.append(self.pid)
    ready = os.open(READY, os.O_RDONLY)
    os.read(ready, 4096)
    os.close(ready)
    if len(launches) == TARGET:
        signal.raise_signal(SIG)
subprocess.Popen._execute_child = execute_child
sys.argv = ["capture_runtime.py"] + sys.argv[5:]
C.main()
"""
# Runs capture's main with argv[4:], removing HOME without end, as when a
# process the server left keeps filling it. With argv[2] "held", SIGTERM
# comes as the removal starts; with "stopping", while the server runs, so
# capture already stops. Then HOME is written to the FIFO argv[3].
_REMOVAL_SIGNAL = """
import os, shutil, signal, sys
sys.path.insert(0, sys.argv[1])
import capture_runtime as C
MODE, READY = sys.argv[2], sys.argv[3]
real_rmtree, real_digest = shutil.rmtree, C.digest_tools
def digest_tools(*args):
    if MODE == "stopping":
        signal.raise_signal(signal.SIGTERM)
    return real_digest(*args)
def rmtree(path, *args, **kwargs):
    if "vld8-probe-home-" not in str(path):
        return real_rmtree(path, *args, **kwargs)
    if MODE == "held":
        signal.raise_signal(signal.SIGTERM)
    with open(READY, "w") as ready:
        ready.write(str(path))
    while True:
        real_rmtree(path, *args, **kwargs)
        os.makedirs(os.path.join(path, "refilled"))
C.digest_tools = digest_tools
shutil.rmtree = rmtree
sys.argv = ["capture_runtime.py"] + sys.argv[4:]
C.main()
"""
_STALE = '{"captured": true, "findings": []}\n'
_NO_NAME = "name must be a non-empty string"


def _capture(entry, probe=False):
    try:
        return C.run_capture(
            entry,
            "shape",
            G,
            probe=probe,
            relaunch=False,
            baseline_path=None,
            timeout=30,
            call_timeout=15,
            keep_home=False,
        )
    except C.SessionError as e:
        return str(e)


with tempfile.TemporaryDirectory() as td:
    shape_server = Path(td) / "shape_server.py"
    shape_server.write_text(_SHAPE_SERVER, encoding="utf-8")

    def shaped(replies, env=None):
        return {
            "command": sys.executable,
            "args": [str(shape_server), json.dumps(replies)],
            "env": env or {},
        }

    def listing(*tools):
        return shaped({"tools/list": {"result": {"tools": list(tools)}}})

    def paged(first, pages):
        """A server whose tools/list answers ``first``, then pages[cursor]."""
        return shaped(
            {
                "tools/list": {"result": first},
                "pages": {cursor: {"result": page} for cursor, page in pages.items()},
            }
        )

    _tool0 = "server's tools/list tool 0: "
    for label, entry, expected in (
        (
            "an initialize result that isn't an object",
            shaped({"initialize": {"result": "x"}}),
            "server answered initialize without a result object",
        ),
        (
            "an initialize result without capabilities",
            shaped({"initialize": {"result": {"protocolVersion": "2025-06-18"}}}),
            "server's initialize result has no capabilities object",
        ),
        (
            "an initialize result whose capabilities aren't an object",
            shaped({"initialize": {"result": {"capabilities": ["SEKRET"]}}}),
            "server's initialize result has no capabilities object",
        ),
        (
            "a cursor sent twice",
            paged(
                {"tools": [{"name": "a"}], "nextCursor": "p2"},
                {"p2": {"tools": [{"name": "b"}], "nextCursor": "p2"}},
            ),
            "server's tools/list sent a cursor it had sent before",
        ),
        (
            "a cursor that isn't a string",
            paged({"tools": [], "nextCursor": 5}, {}),
            "server's tools/list nextCursor isn't a string",
        ),
        (
            "a bad tool on the second page",
            paged(
                {"tools": [{"name": "a"}], "nextCursor": "p2"},
                {"p2": {"tools": [{"name": 5}]}},
            ),
            "server's tools/list tool 1: " + _NO_NAME,
        ),
        (
            "an error answering the second page",
            shaped(
                {
                    "tools/list": {"result": {"tools": [], "nextCursor": "p2"}},
                    "pages": {"p2": {"error": {"code": -32603}}},
                }
            ),
            "server answered tools/list with an error (code -32603)",
        ),
        (
            "an error answering initialize",
            shaped({"initialize": {"error": {"code": -1, "message": "SEKRET"}}}),
            "server answered initialize with an error (code -1)",
        ),
        (
            "an error whose code isn't an integer",
            shaped({"initialize": {"error": {"code": "SEKRET"}}}),
            "server answered initialize with an error",
        ),
        (
            "an error answering tools/list from a server declaring tools",
            shaped(
                {
                    "initialize": {"result": {"capabilities": {"tools": {}}}},
                    "tools/list": {"error": {"code": -32601, "message": "SEKRET"}},
                }
            ),
            "server answered tools/list with an error (code -32601)",
        ),
        (
            "a tools/list result that isn't an object",
            shaped({"tools/list": {"result": [1]}}),
            "server answered tools/list without a result object",
        ),
        (
            "tools that aren't a list",
            shaped({"tools/list": {"result": {"tools": "x"}}}),
            "server's tools/list result has no tools array",
        ),
        (
            "a result without tools",
            shaped({"tools/list": {"result": {}}}),
            "server's tools/list result has no tools array",
        ),
        ("a tool that isn't an object", listing(5), _tool0 + "entry must be an object"),
        (
            "names of mixed types",
            listing({"name": 1}, {"name": "b"}),
            _tool0 + _NO_NAME,
        ),
        (
            "a list name",
            listing({"name": "b"}, {"name": ["a"]}),
            f"server's tools/list tool 1: {_NO_NAME}",
        ),
        (
            "a numeric description",
            listing({"name": "a", "description": 5}),
            _tool0 + "description must be a string",
        ),
        (
            "a string inputSchema",
            listing({"name": "a", "inputSchema": "x"}),
            _tool0 + "inputSchema must be an object",
        ),
    ):
        check(f"shape: {label} ends the capture", _capture(entry) == expected)

    # MCP has a server that supports tools declare the tools capability, so an
    # error answering tools/list from one that declared none means it has no
    # tool surface: a capture of no tools that says why, not a failed capture.
    bare = C.run_capture(
        shaped({"tools/list": {"error": {"code": -32601}}}),
        "bare",
        G,
        probe=False,
        relaunch=True,
        baseline_path=None,
        timeout=30,
        call_timeout=15,
        keep_home=False,
    )
    check(
        "shape: a tools/list error with no tools capability is no tool surface",
        bare["captured"] is True
        and bare["tools_observed"] == []
        and bare["coverage"]["warnings"]
        == [C._NO_TOOL_SURFACE, f"Relaunch: {C._NO_TOOL_SURFACE}"],
    )
    undeclared = _capture(listing({"name": "a"}))
    check(
        "shape: tools served without the tools capability are still captured",
        isinstance(undeclared, dict)
        and undeclared["tools_observed"] == ["a"]
        and undeclared["coverage"]["warnings"] == [],
    )

    # Every page of a paginated tools/list is read: a server can't put a tool
    # past page 1 where a client that stops there wouldn't see it. A last
    # page's nextCursor is absent, null or "".
    for label, last in (
        ("absent", {}),
        ("null", {"nextCursor": None}),
        ("empty", {"nextCursor": ""}),
    ):
        pages = _capture(
            paged(
                {"tools": [{"name": "a"}], "nextCursor": "p2"},
                {
                    "p2": {"tools": [{"name": "b"}], "nextCursor": "p3"},
                    "p3": {"tools": [{"name": "c"}], **last},
                },
            )
        )
        check(
            f"pages: every page is read, to a nextCursor that is {label}",
            isinstance(pages, dict) and pages["tools_observed"] == ["a", "b", "c"],
        )
    # A list past the bounds isn't read whole, so the capture fails.
    saved_bounds = C.MAX_TOOL_PAGES, C.MAX_TOOLS
    C.MAX_TOOL_PAGES, C.MAX_TOOLS = 2, 2
    try:
        past_pages = _capture(
            paged(
                {"tools": [], "nextCursor": "p2"},
                {"p2": {"tools": [], "nextCursor": "p3"}, "p3": {"tools": []}},
            )
        )
        past_tools = _capture(listing({"name": "a"}, {"name": "b"}, {"name": "c"}))
        at_bounds = _capture(
            paged(
                {"tools": [{"name": "a"}], "nextCursor": "p2"},
                {"p2": {"tools": [{"name": "b"}]}},
            )
        )
    finally:
        C.MAX_TOOL_PAGES, C.MAX_TOOLS = saved_bounds
    check(
        "pages: a list past MAX_TOOL_PAGES pages ends the capture",
        past_pages == "server's tools/list ran past 2 pages",
    )
    check(
        "pages: a list past MAX_TOOLS tools ends the capture",
        past_tools == "server's tools/list ran past 2 tools",
    )
    check(
        "pages: a list at both bounds is read",
        isinstance(at_bounds, dict) and at_bounds["tools_observed"] == ["a", "b"],
    )

    # A cursor, a message and the whole list each have a size bound.
    saved_sizes = C.MAX_CURSOR_CHARS, C.MAX_MESSAGE_CHARS, C.MAX_TOOLS_LIST_CHARS
    C.MAX_CURSOR_CHARS, C.MAX_MESSAGE_CHARS = 10, 300
    try:
        long_cursor = _capture(paged({"tools": [], "nextCursor": "c" * 11}, {}))
        at_cursor = _capture(
            paged({"tools": [], "nextCursor": "c" * 10}, {"c" * 10: {"tools": []}})
        )
        long_message = _capture(listing({"name": "a", "description": "d" * 300}))
        C.MAX_MESSAGE_CHARS = saved_sizes[1]
        C.MAX_TOOLS_LIST_CHARS = 200
        long_list = _capture(
            paged(
                {"tools": [{"name": "a"}], "nextCursor": "p2"},
                {
                    "p2": {"tools": [{"name": "b"}], "nextCursor": "p3"},
                    "p3": {"tools": []},
                },
            )
        )
    finally:
        C.MAX_CURSOR_CHARS, C.MAX_MESSAGE_CHARS, C.MAX_TOOLS_LIST_CHARS = saved_sizes
    check(
        "sizes: a nextCursor past MAX_CURSOR_CHARS ends the capture",
        long_cursor == "server's tools/list nextCursor is longer than 10 characters"
        and isinstance(at_cursor, dict),
    )
    check(
        "sizes: a line of output past MAX_MESSAGE_CHARS ends the capture",
        long_message == "server sent a message longer than 300 characters",
    )
    check(
        "sizes: tools/list responses past MAX_TOOLS_LIST_CHARS end the capture",
        long_list == "server's tools/list ran past 200 characters",
    )
    # A line's bound doesn't count its newline: the tools/list line (id 2) of
    # exactly MAX_MESSAGE_CHARS characters is read.
    _frame = len(
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "result": {"tools": [{"name": "a", "description": ""}]},
            }
        )
    )
    saved_message = C.MAX_MESSAGE_CHARS
    C.MAX_MESSAGE_CHARS = 300
    try:
        at_line = _capture(listing({"name": "a", "description": "d" * (300 - _frame)}))
        past_line = _capture(
            listing({"name": "a", "description": "d" * (301 - _frame)})
        )
    finally:
        C.MAX_MESSAGE_CHARS = saved_message
    check(
        "sizes: a line of exactly MAX_MESSAGE_CHARS is read, and one more isn't",
        isinstance(at_line, dict)
        and at_line["tools_observed"] == ["a"]
        and past_line == "server sent a message longer than 300 characters",
    )
    check(
        "sizes: a line, and tools/list, are bounded by what the analyzer reads",
        C.MAX_MESSAGE_CHARS == C.MAX_TOOLS_LIST_CHARS == A.MAX_JSON_BYTES,
    )

    # A server that stops reading its input can't hold a write past the
    # deadline: the capture ends, uncaptured, within the timeout. Part of the
    # message may be in the pipe, so mid-probe it ends the capture too.
    stuck_server = Path(td) / "stuck_server.py"
    stuck_server.write_text(_STUCK_SERVER, encoding="utf-8")

    def stuck(mode, size, probe=False, timeout=2):
        entry = {
            "command": sys.executable,
            "args": [str(stuck_server), mode, str(size)],
        }
        started = time.monotonic()
        try:
            result = C.run_capture(
                entry,
                "stuck",
                G,
                probe=probe,
                relaunch=False,
                baseline_path=None,
                timeout=timeout,
                call_timeout=timeout,
                keep_home=False,
            )
        except C.SessionError as e:
            result = (type(e).__name__, str(e))
        return result, time.monotonic() - started

    _send_timeout = "timeout sending to the server: it stopped reading its input"
    result, elapsed = stuck("pages", 4000)
    check(
        "send: cursors to a server that stopped reading time out the list",
        result == ("SendTimeout", _send_timeout) and elapsed < 10,
    )
    result, elapsed = stuck("name", 1_000_000, probe=True)
    check(
        "send: a probe call to a server that stopped reading ends the capture",
        result == ("SendTimeout", _send_timeout) and elapsed < 10,
    )
    # A server that has exited fails a send at once, as does a send after close.
    gone = C.MCPSession(sys.executable, ["-c", "pass"], {}, timeout=5)
    with gone:
        gone.proc.wait(timeout=30)
        try:
            gone._send({"jsonrpc": "2.0", "method": "x"}, time.time() + 5)
            after_exit = "sent"
        except C.SessionError as e:
            after_exit = str(e)
    try:
        gone._send({"jsonrpc": "2.0", "method": "x"}, time.time() + 5)
        after_close = "sent"
    except C.SessionError as e:
        after_close = str(e)
    check(
        "send: to a server that has exited, or after close, fails at once",
        after_exit.startswith("server closed stdin: ")
        and after_close == "server closed stdin",
    )
    # Output the session hasn't read is held up to a bound, past which the
    # reader waits and the server stalls; nothing is dropped for room. A
    # server that floods its output can't grow memory.
    saved_bounds = C.MAX_QUEUED_LINES, C.MAX_QUEUED_CHARS
    spewed = []
    try:
        # Bounded by lines (8 of "noise\n"), then by characters (60: 10 lines).
        for lines, chars in ((8, saved_bounds[1]), (10_000, 60)):
            C.MAX_QUEUED_LINES, C.MAX_QUEUED_CHARS = lines, chars
            spew = C.MCPSession(
                sys.executable, [str(stuck_server), "spew", "0"], {}, timeout=1
            )
            with spew:
                held, bound = spew._lines, min(lines, chars // 6)
                with held._cond:
                    filled = held._cond.wait_for(
                        lambda held=held, bound=bound: len(held._items) >= bound, 30
                    )
                try:
                    spew.initialize()
                    outcome = "answered"
                except C.SessionError as e:
                    outcome = str(e)
            spewed.append(
                filled
                and held.peak_lines == bound
                and held.peak_chars <= chars
                and held.total > held.peak_lines
                and outcome == "timeout waiting for response id=1"
            )
        C.MAX_QUEUED_LINES, C.MAX_QUEUED_CHARS = 8, saved_bounds[1]
        # While a send waits for a server stalled on its own output, lines
        # that can't answer it are dropped, so the server reads on.
        chatty, elapsed = stuck("chatty", C.MAX_CURSOR_CHARS)
    finally:
        C.MAX_QUEUED_LINES, C.MAX_QUEUED_CHARS = saved_bounds
    check(
        "lines: a server spewing output fills the buffer to its bound, never past",
        spewed == [True, True],
    )
    # End to end, that server gets an uncaptured record within the timeout.
    spew_cfg = Path(td) / "spew.json"
    spew_entry = {"command": sys.executable, "args": [str(stuck_server), "spew", "0"]}
    spew_cfg.write_text(json.dumps({"mcpServers": {"s": spew_entry}}), encoding="utf-8")
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, str(ROOT / "capture_runtime.py"), "--config", str(spew_cfg)]
        + ["--server", "s", "--run", "--timeout", "1"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    spew_record = json.loads(proc.stdout)
    check(
        "lines: a server spewing output and answering nothing is uncaptured in time",
        proc.returncode == 2
        and spew_record["captured"] is False
        and spew_record["error"] == "timeout waiting for response id=1"
        and time.monotonic() - started < 15,
    )
    check(
        "lines: a request sent while the server floods its output still goes",
        isinstance(chatty, dict) and chatty["tools_observed"] == ["a", "b"],
    )
    # keep_only never drops a response to the message being sent, held or
    # arriving, nor the end-of-output marker; keep_only(None) keeps no line.
    held = C._Lines(10, 1000)
    for item in ("noise\n", '{"id": 7, "result": {}}\n', '{"id": 6}\n'):
        held.put(item)
    held.keep_only(7)
    for item in ("{not json\n", '{"id": 7, "result": 1}\n', '{"id": 8}\n', None):
        held.put(item)
    held.keep_all()
    held.put("after\n")
    kept = []
    while True:
        try:
            kept.append(held.get(0))
        except queue.Empty:
            break
    held.put("x\n")
    held.keep_only(None)
    held.put('{"id": null}\n')
    held.keep_all()
    check(
        "lines: keep_only keeps responses to the id being sent, and end markers",
        kept
        == ['{"id": 7, "result": {}}\n', '{"id": 7, "result": 1}\n', None, "after\n"]
        and len(held._items) == 0,
    )
    # A child the server starts that keeps its stdout doesn't hold the
    # capture: close() stops the server's whole process group, in each launch
    # (--relaunch) and after probe calls. A child that escapes the group (a
    # session of its own) outlives it, and the capture ends anyway.
    forking_server = Path(td) / "forking_server.py"
    forking_server.write_text(_FORKING_SERVER, encoding="utf-8")
    child_lock = Path(td) / "child.lock"
    child_lock.touch()

    def lock_free(path):
        """True if no process holds a lock on ``path``: its holder is gone."""
        with open(path, "a") as fh:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return True
            except BlockingIOError:
                return False

    def forked(mode, *flags):
        """(record or stderr, seconds taken, whether the child is gone)."""
        entry = {
            "command": sys.executable,
            "args": [str(forking_server), str(child_lock), mode],
        }
        forked_cfg = Path(td) / "forking.json"
        forked_cfg.write_text(json.dumps({"mcpServers": {"s": entry}}), "utf-8")
        record_path = Path(td) / "forked.json"
        started = time.monotonic()
        try:
            proc = subprocess.run(
                [sys.executable, str(ROOT / "capture_runtime.py")]
                + ["--config", str(forked_cfg), "--server", "s", "--run"]
                + ["--timeout", "3", "--call-timeout", "3", "--out", str(record_path)]
                + list(flags),
                capture_output=True,
                text=True,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            return "hung", 30, False
        elapsed = time.monotonic() - started
        gone = lock_free(child_lock)
        if proc.returncode:
            return proc.stderr, elapsed, gone
        return json.loads(record_path.read_text(encoding="utf-8")), elapsed, gone

    for flags in ((), ("--probe",), ("--relaunch",)):
        record, elapsed, gone = forked("stay", *flags)
        check(
            f"close: a child keeping the server's stdout is stopped too {flags}",
            isinstance(record, dict)
            and record["captured"] is True
            and record["tools_observed"] == ["a"]
            and (record["drift"]["against"] == "relaunch") == (flags == ("--relaunch",))
            and elapsed < 15
            and gone,
        )
    # A server and child that ignore SIGTERM get SIGKILL after the grace.
    saved_grace = C.STOP_GRACE_SECONDS
    C.STOP_GRACE_SECONDS = 0.2
    try:
        stubborn = C.MCPSession(
            sys.executable,
            [str(forking_server), str(child_lock), "stubborn"],
            {},
            timeout=5,
        )
        with stubborn:
            stubborn.initialize()
            stubborn_tools = stubborn.list_tools()
            started = time.monotonic()
        stopped_in = time.monotonic() - started
    finally:
        C.STOP_GRACE_SECONDS = saved_grace
    stubborn_gone = lock_free(child_lock)
    check(
        "close: a server and child that ignore SIGTERM are killed after the grace",
        stubborn_tools == [{"name": "a", "inputSchema": {"type": "object"}}]
        and stopped_in < 4
        and stubborn_gone
        and stubborn.proc.returncode == -9
        and not any(r.is_alive() for r in stubborn._readers.values()),
    )
    # Of stderr, _MAX_STDERR characters are kept, even of one line that never
    # ends. The rest is read and dropped, so the server doesn't stall on it.
    stderr_server = Path(td) / "stderr_server.py"
    stderr_server.write_text(_STDERR_SERVER, encoding="utf-8")
    saved_stderr_cap = C._MAX_STDERR
    C._MAX_STDERR = 1000
    try:
        noisy = C.MCPSession(
            sys.executable, [str(stderr_server), "200000"], {}, timeout=10
        )
        with noisy:
            noisy.initialize()
            noisy_tools = noisy.list_tools()
    finally:
        C._MAX_STDERR = saved_stderr_cap
    check(
        "stderr: of a line that never ends, _MAX_STDERR characters are kept",
        noisy_tools == []
        and noisy.stderr_text == "e" * 1000
        and not any(r.is_alive() for r in noisy._readers.values()),
    )
    # A byte on stderr that isn't UTF-8 doesn't end the reading, or the server
    # would stall on a full pipe; on stdout it ends the capture, by name.
    garbled = C.MCPSession(
        sys.executable, [str(stderr_server), "200000", "bad"], {}, timeout=5
    )
    try:
        with garbled:
            garbled.initialize()
            garbled_tools = garbled.list_tools()
    except C.SessionError as e:
        garbled_tools = str(e)
    bad_stdout = _capture(
        {
            "command": sys.executable,
            "args": [
                "-c",
                "import sys; sys.stdout.buffer.write(b'\\xff\\n'); "
                "sys.stdout.flush(); sys.stdin.read()",
            ],
        }
    )
    check(
        "stderr and stdout: output that isn't UTF-8",
        garbled_tools == []
        and garbled.stderr_text == "\ufffd\n" + "e" * 200000
        and bad_stdout == "server sent invalid UTF-8",
    )
    # A launch that fails after the server starts stops it before raising.
    saved_set_blocking = os.set_blocking

    def _refuse(fd, blocking):
        raise OSError("refused")

    os.set_blocking = _refuse
    launched = C.MCPSession(sys.executable, [str(stderr_server), "0"], {}, timeout=5)
    try:
        with launched:
            launch_error = "none"
    except OSError as e:
        launch_error = str(e)
    finally:
        os.set_blocking = saved_set_blocking
    check(
        "close: a launch that fails after the server starts stops the server",
        launch_error == "refused" and launched.proc.returncode is not None,
    )
    record, elapsed, gone = forked("escape")
    escaped = Path(str(child_lock) + ".pid")
    if not gone and escaped.exists():
        os.kill(int(escaped.read_text(encoding="utf-8")), 9)
    check(
        "close: a child in a session of its own doesn't hold the capture",
        isinstance(record, dict)
        and record["captured"] is True
        and record["tools_observed"] == ["a"]
        and elapsed < 15,
    )
    # The server has a session of its own, so SIGTERM or SIGHUP to capture
    # doesn't reach it. Capture stops its process group, writes no record and
    # ends by that signal.
    ready_fifo = Path(td) / "ready.fifo"
    os.mkfifo(ready_fifo)
    server_lock = Path(str(child_lock) + ".server")
    server_lock.touch()
    held_cfg = Path(td) / "held.json"
    held_entry = {
        "command": sys.executable,
        "args": [str(forking_server), str(child_lock), "hold", str(ready_fifo)],
    }
    held_cfg.write_text(json.dumps({"mcpServers": {"s": held_entry}}), "utf-8")
    held_out = Path(td) / "held-record.json"
    for stop in (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
        ready_r = os.open(ready_fifo, os.O_RDONLY | os.O_NONBLOCK)
        ready_w = os.open(ready_fifo, os.O_WRONLY)  # so the reader sees no EOF
        capture = subprocess.Popen(
            [sys.executable, str(ROOT / "capture_runtime.py")]
            + ["--config", str(held_cfg), "--server", "s", "--run"]
            + ["--out", str(held_out)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            server_ready = bool(select.select([ready_r], [], [], 30)[0])
            if server_ready:
                capture.send_signal(stop)
            _, err = capture.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            capture.kill()
            _, err = capture.communicate()
        finally:
            os.close(ready_r)
            os.close(ready_w)
        group_gone = lock_free(server_lock) and lock_free(child_lock)
        if not group_gone:  # stop what a failed run left
            with contextlib.suppress(ProcessLookupError):
                os.kill(int(escaped.read_text(encoding="utf-8")), 9)
        check(
            f"stop: {stop.name} to capture stops the server and its child, and "
            "capture ends by it with no record",
            server_ready
            and capture.returncode == -stop
            and err == f"Behavioral capture stopped by {stop.name}\n"
            and group_gone
            and not os.path.lexists(held_out)
            and list(Path(td).glob(".vld8-*")) == [],
        )
    server_pid = Path(str(child_lock) + ".server.pid")

    def stop_leftovers():
        """Kill what a failed run left; True if nothing was left."""
        gone = lock_free(server_lock) and lock_free(child_lock)
        if not gone:
            for pid_file in (server_pid, escaped):
                with contextlib.suppress(ProcessLookupError, ValueError):
                    os.kill(int(pid_file.read_text(encoding="utf-8")), 9)
        return gone

    # With its stderr gone, capture still stops the group and ends by SIGHUP.
    ready_r = os.open(ready_fifo, os.O_RDONLY | os.O_NONBLOCK)
    ready_w = os.open(ready_fifo, os.O_WRONLY)
    stderr_r, stderr_w = os.pipe()
    capture = subprocess.Popen(
        [sys.executable, str(ROOT / "capture_runtime.py")]
        + ["--config", str(held_cfg), "--server", "s", "--run"]
        + ["--out", str(held_out)],
        stdout=subprocess.DEVNULL,
        stderr=stderr_w,
    )
    os.close(stderr_w)
    try:
        server_ready = bool(select.select([ready_r], [], [], 30)[0])
        os.close(stderr_r)
        if server_ready:
            capture.send_signal(signal.SIGHUP)
        capture.wait(timeout=30)
    except subprocess.TimeoutExpired:
        capture.kill()
        capture.wait()
    finally:
        os.close(ready_r)
        os.close(ready_w)
    check(
        "stop: with its stderr gone, capture still ends by the signal",
        server_ready
        and capture.returncode == -signal.SIGHUP
        and stop_leftovers()
        and not os.path.lexists(held_out),
    )
    # So it does with --keep-home, which keeps HOME and can't say so.
    ready_r = os.open(ready_fifo, os.O_RDONLY | os.O_NONBLOCK)
    ready_w = os.open(ready_fifo, os.O_WRONLY)
    stderr_r, stderr_w = os.pipe()
    capture = subprocess.Popen(
        [sys.executable, str(ROOT / "capture_runtime.py")]
        + ["--config", str(held_cfg), "--server", "s", "--run"]
        + ["--out", str(held_out), "--keep-home"],
        stdout=subprocess.DEVNULL,
        stderr=stderr_w,
    )
    os.close(stderr_w)
    announced = b""
    try:
        if select.select([ready_r], [], [], 30)[0]:
            announced = os.read(ready_r, 4096)
        os.close(stderr_r)
        if announced:
            capture.send_signal(signal.SIGHUP)
        capture.wait(timeout=30)
    except subprocess.TimeoutExpired:
        capture.kill()
        capture.wait()
    finally:
        os.close(ready_r)
        os.close(ready_w)
    kept_home = Path(announced.decode().removeprefix("ready ").strip())
    check(
        "stop: with --keep-home and its stderr gone, capture still ends by the signal",
        kept_home.name.startswith("vld8-probe-home-")
        and kept_home.is_dir()
        and capture.returncode == -signal.SIGHUP
        and stop_leftovers()
        and not os.path.lexists(held_out),
    )
    if kept_home.name.startswith("vld8-probe-home-"):
        shutil.rmtree(kept_home, ignore_errors=True)

    # A stop signal while a server is launched (inside Popen, after the fork)
    # is held until close() can stop the server: in the first launch, or the
    # second of --relaunch. SIGINT is held too, then raised as
    # KeyboardInterrupt, which also ends capture by that signal.
    launch_cfg = Path(td) / "launch.json"
    launch_entry = {
        "command": sys.executable,
        "args": [str(forking_server), str(child_lock), "ready", str(ready_fifo)],
    }
    launch_cfg.write_text(json.dumps({"mcpServers": {"s": launch_entry}}), "utf-8")
    for stop in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        for flags in ((), ("--relaunch",)):
            try:
                launched = subprocess.run(
                    [sys.executable, "-c", _LAUNCH_SIGNAL, str(ROOT), str(int(stop))]
                    + [str(1 + len(flags)), str(ready_fifo)]
                    + ["--config", str(launch_cfg), "--server", "s", "--run"]
                    + ["--out", str(held_out), *flags],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=30,
                )
                launch_code = launched.returncode
            except subprocess.TimeoutExpired:
                launch_code = "hung"
            check(
                f"stop: {stop.name} while a server is launched {flags} stops it",
                launch_code == -stop
                and stop_leftovers()
                and not os.path.lexists(held_out),
            )

    # A stop while HOME is removed waits for the removal, which a server can
    # make endless, but a second signal, SIGTERM or SIGINT, ends capture at
    # once by it, printing nothing; so does one while capture already stops.
    stderr_cfg = Path(td) / "stderr.json"
    stderr_entry = {"command": sys.executable, "args": [str(stderr_server), "0"]}
    stderr_cfg.write_text(json.dumps({"mcpServers": {"s": stderr_entry}}), "utf-8")
    for mode in ("held", "stopping"):
        for second in (signal.SIGTERM, signal.SIGINT):
            ready_r = os.open(ready_fifo, os.O_RDONLY | os.O_NONBLOCK)
            ready_w = os.open(ready_fifo, os.O_WRONLY)
            capture = subprocess.Popen(
                [sys.executable, "-c", _REMOVAL_SIGNAL, str(ROOT), mode]
                + [str(ready_fifo), "--config", str(stderr_cfg), "--server", "s"]
                + ["--run", "--out", str(held_out)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
            )
            removing = b""
            try:
                if select.select([ready_r], [], [], 30)[0]:
                    removing = os.read(ready_r, 4096)
                if removing:
                    capture.send_signal(second)
                _, err = capture.communicate(timeout=30)
            except subprocess.TimeoutExpired:
                capture.kill()
                _, err = capture.communicate()
            finally:
                os.close(ready_r)
                os.close(ready_w)
            removed_home = Path(removing.decode())
            if removed_home.name.startswith("vld8-probe-home-"):
                shutil.rmtree(removed_home, ignore_errors=True)
            check(
                f"stop: {second.name} while HOME is removed ({mode}) ends capture "
                "at once",
                removed_home.name.startswith("vld8-probe-home-")
                and capture.returncode == -second
                and err == ""
                and not os.path.lexists(held_out),
            )

    # SIGKILL to capture can't be caught, but the server gets EOF on its stdin,
    # which a server that exits then does. Its decoy HOME is left behind.
    eof_cfg = Path(td) / "eof.json"
    eof_entry = {
        "command": sys.executable,
        "args": [str(forking_server), str(child_lock), "eof", str(ready_fifo)],
    }
    eof_cfg.write_text(json.dumps({"mcpServers": {"s": eof_entry}}), "utf-8")
    ready_r = os.open(ready_fifo, os.O_RDONLY | os.O_NONBLOCK)
    ready_w = os.open(ready_fifo, os.O_WRONLY)
    capture = subprocess.Popen(
        [sys.executable, str(ROOT / "capture_runtime.py")]
        + ["--config", str(eof_cfg), "--server", "s", "--run"]
        + ["--out", str(held_out)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        announced = b""
        if select.select([ready_r], [], [], 30)[0]:
            announced = os.read(ready_r, 4096)
        os.close(ready_w)  # the server's end is the only one left
        capture.kill()
        capture.wait(timeout=30)
        server_exited = (
            bool(select.select([ready_r], [], [], 30)[0])
            and os.read(ready_r, 4096) == b""
        )
    finally:
        os.close(ready_r)
    left_home = Path(announced.decode().removeprefix("ready ").strip())
    check(
        "stop: after SIGKILL to capture, the server gets EOF on stdin and exits",
        announced.startswith(b"ready ")
        and server_exited
        and left_home.name.startswith("vld8-probe-home-"),
    )
    if left_home.name.startswith("vld8-probe-home-"):
        shutil.rmtree(left_home, ignore_errors=True)
    stop_leftovers()
    # The whole tools/list has one deadline, not one per page.
    saved_pages = C.MAX_TOOL_PAGES
    C.MAX_TOOL_PAGES = 10**6
    try:
        result, elapsed = stuck("endless", 0, timeout=1)
    finally:
        C.MAX_TOOL_PAGES = saved_pages
    check(
        "deadline: endless pages end at one timeout for the whole list",
        isinstance(result, tuple)
        and result[1].startswith("timeout waiting for response id=")
        and elapsed < 10,
    )

    odd = _capture(
        listing(
            {
                "name": "a",
                "inputSchema": {
                    "properties": {"p": {"type": "string"}},
                    "required": [["p"], "p"],
                    "oneOf": 5,
                },
            },
            {"name": "b", "inputSchema": {"properties": [1]}},
        ),
        probe=True,
    )
    check(
        "shape: schema keywords of the wrong type are skipped, every tool probed",
        isinstance(odd, dict)
        and odd["captured"] is True
        and odd["coverage"]["tools_called"] == ["a", "b"],
    )

    # Popen refuses these with a ValueError; it's a launch failure like a
    # missing command, so the capture still ends with an uncaptured record.
    for label, env, reason in (
        ("a NUL in an env value", {"REGION": "eu\x00west"}, "embedded null byte"),
        ("an env name holding '='", {"A=B": "x"}, "illegal environment variable name"),
    ):
        err = _capture(shaped({}, env))
        check(
            f"launch: {label} is a launch failure, not a traceback",
            isinstance(err, str)
            and err.startswith("launch failed: ")
            and err.endswith(f": {reason}"),
        )

    cfg = Path(td) / "config.json"
    out = Path(td) / "behavioral.json"

    def cli(servers, *argv, stdout=subprocess.DEVNULL):
        cfg.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(ROOT / "capture_runtime.py"), "--config", str(cfg)]
            + list(argv),
            stdout=stdout,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )
        return proc.returncode, proc.stderr

    out.write_text(_STALE, encoding="utf-8")
    code, err = cli(
        {"s": listing({"name": 1})}, "--server", "s", "--run", "--out", str(out)
    )
    rec = json.loads(out.read_text(encoding="utf-8"))
    check(
        "shape: a malformed tools/list replaces the old --out with an uncaptured one",
        code == 2
        and rec["captured"] is False
        and rec["error"] == _tool0 + _NO_NAME
        and "Traceback" not in err,
    )

    for label, entry, reason in (
        ("an entry that isn't an object", "npx SEKRET", "entry must be an object"),
        ("a list command", {"command": ["npx"]}, "command must be a string"),
        (
            "a numeric arg",
            {"command": "npx", "args": [1]},
            "args must be a list of strings",
        ),
        ("a list env", {"command": "npx", "env": ["SEKRET"]}, "env must be an object"),
        ("a numeric url", {"url": 5}, "url must be a string"),
    ):
        for mode in ("plan", "run"):
            out.write_text(_STALE, encoding="utf-8")
            argv = ["--run", "--out", str(out)] if mode == "run" else []
            code, err = cli({"s\u202e": entry}, "--server", "s\u202e", *argv)
            check(
                f"config: {label} exits 1 with one escaped line ({mode})",
                code == 1
                and err == f"Error: --config server 's\\u202e': {reason}\n"
                # A plan never writes --out, so it leaves the file alone.
                and out.exists() == (mode == "plan"),
            )

    for label, argv in (
        ("an unknown --server", ["--server", "missing"]),
        ("a missing --baseline", ["--server", "s", "--baseline", str(cfg) + ".gone"]),
        ("a missing --guidance", ["--server", "s", "--guidance", str(cfg) + ".gone"]),
    ):
        out.write_text(_STALE, encoding="utf-8")
        code, err = cli({"s": shaped({})}, *argv, "--run", "--out", str(out))
        check(
            f"--out: {label} exits 1 and leaves no old record",
            code == 1 and err.count("\n") == 1 and not out.exists(),
        )

    analysis = Path(td) / "analysis.json"
    analysis.write_text('{"tools": []}', encoding="utf-8")
    for flag, argv in (
        ("--config", ["--out", str(cfg)]),
        ("--baseline", ["--baseline", str(analysis), "--out", str(analysis)]),
    ):
        code, err = cli({"s": shaped({})}, "--server", "s", "--run", *argv)
        check(
            f"--out: naming the {flag} file is refused and the file kept",
            code == 1
            and err == f"Error: --out names the {flag} file\n"
            and "mcpServers" in cfg.read_text(encoding="utf-8")
            and analysis.read_text(encoding="utf-8") == '{"tools": []}',
        )

    # The guidance file is read too, whether named or the default.
    guidance_copy = Path(td) / "guidance.yaml"
    guidance_text = (ROOT / "mcp_risk_guidance.yaml").read_text(encoding="utf-8")
    guidance_copy.write_text(guidance_text, encoding="utf-8")
    default_link = Path(td) / "default-guidance.yaml"
    default_link.symlink_to(ROOT / "mcp_risk_guidance.yaml")
    for label, argv in (
        (
            "a --guidance",
            ["--guidance", str(guidance_copy), "--out", str(guidance_copy)],
        ),
        ("the default guidance", ["--out", str(default_link)]),
    ):
        code, err = cli({"s": shaped({})}, "--server", "s", "--run", *argv)
        check(
            f"--out: naming {label} file is refused and the file kept",
            code == 1
            and err == "Error: --out names the guidance file\n"
            and guidance_copy.read_text(encoding="utf-8") == guidance_text
            and default_link.is_symlink(),
        )

    # An input named by its open descriptor (macOS stats /dev/fd/N as the
    # device, not the file) is compared through the descriptor.
    def by_descriptor(flag, path, *argv, stdin_path=None):
        with open(path, "rb") as fh, open(stdin_path or os.devnull, "rb") as stdin:
            fd = fh.fileno()
            name = "/dev/stdin" if stdin_path else f"/dev/fd/{fd}"
            proc = subprocess.run(
                [sys.executable, str(ROOT / "capture_runtime.py"), flag, name]
                + list(argv),
                stdin=stdin,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                timeout=60,
                pass_fds=(fd,),
            )
        return proc.returncode, proc.stderr

    cfg.write_text(json.dumps({"mcpServers": {"s": shaped({})}}), encoding="utf-8")
    code, err = by_descriptor(
        "--config", cfg, "--server", "s", "--run", "--out", str(cfg)
    )
    check(
        "--out: naming the --config file open as /dev/fd/N is refused",
        code == 1
        and err == "Error: --out names the --config file\n"
        and "mcpServers" in cfg.read_text(encoding="utf-8"),
    )
    cfg.write_text(json.dumps({"mcpServers": {"s": shaped({})}}), encoding="utf-8")
    code, err = by_descriptor(
        "--baseline",
        analysis,
        "--config",
        str(cfg),
        "--server",
        "s",
        "--run",
        "--out",
        str(analysis),
        stdin_path=analysis,
    )
    check(
        "--out: naming the --baseline file read as /dev/stdin is refused",
        code == 1
        and err == "Error: --out names the --baseline file\n"
        and analysis.read_text(encoding="utf-8") == '{"tools": []}',
    )
    check(
        "--out: a descriptor that isn't open names no file",
        not C._same_file("/dev/fd/999", str(cfg))
        and not C._same_file(f"/dev/fd/{10**30}", str(cfg)),
    )

    # Nothing under /dev or /proc is removed: /dev/stdin with stdin from a
    # regular file stats as that file, but removing the name would remove the
    # device node (as root) or fail.
    analysis.write_text('{"tools": []}', encoding="utf-8")
    code, err = by_descriptor(
        "--out",
        analysis,
        "--config",
        str(cfg),
        "--server",
        "missing",
        "--run",
        stdin_path=analysis,
    )
    check(
        "--out: /dev/stdin read from a regular file is never removed",
        code == 1
        and err.startswith("Error: ")
        and "cannot remove" not in err
        and analysis.read_text(encoding="utf-8") == '{"tools": []}',
    )
    # Nor through a directory that is a symlink to /dev: unlinking dir/stdin
    # edits /dev, though on Linux the name resolves to stdin's own file.
    dev_dir = Path(td) / "devdir"
    dev_dir.symlink_to("/dev")
    analysis.write_text('{"tools": []}', encoding="utf-8")
    with open(analysis, "rb") as stdin:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "import capture_runtime as C; C.discard_previous_out('/dev/stdin'); "
                "C.discard_previous_out('//dev/../dev/stdin'); "
                "C.discard_previous_out('/DEV/stdin'); "  # macOS: /dev/stdin
                "C.discard_previous_out(sys.argv[2] + '/stdin')",
                str(ROOT),
                str(dev_dir),
            ],
            stdin=stdin,
            capture_output=True,
            text=True,
            timeout=60,
        )
    check(
        "--out: /dev/stdin open on a regular file is left alone",
        proc.returncode == 0
        and proc.stderr == ""
        and analysis.read_text(encoding="utf-8") == '{"tools": []}',
    )
    # The record isn't written over it either: the run is refused before the
    # server is launched (a launch would fail, and say so), so no record is lost.
    _unlaunchable = {"s": {"command": str(Path(td) / "no-such-server")}}
    cfg.write_text(json.dumps({"mcpServers": _unlaunchable}), encoding="utf-8")
    code, err = by_descriptor(
        "--out",
        analysis,
        "--config",
        str(cfg),
        "--server",
        "s",
        "--run",
        stdin_path=analysis,
    )
    _refused_out = f"Error: cannot write --out file: {A.DEV_OR_PROC_REFUSAL}\n"
    check(
        "--out: /dev/stdin's file is refused before the run",
        code == 1
        and err == _refused_out
        and analysis.read_text(encoding="utf-8") == '{"tools": []}',
    )

    target = Path(td) / "target.json"
    target.write_text(_STALE, encoding="utf-8")
    link = Path(td) / "link.json"
    link.symlink_to(target)
    code, err = cli(
        {"s": shaped({})}, "--server", "missing", "--run", "--out", str(link)
    )
    check(
        "--out: a symlink is removed, never the file it names",
        code == 1
        and not link.is_symlink()
        and target.read_text(encoding="utf-8") == _STALE,
    )
    # A symlink that names nothing is removed too, so the record lands at the
    # --out path rather than wherever the link points.
    dangling = Path(td) / "dangling.json"
    nowhere = Path(td) / "nowhere.json"
    dangling.symlink_to(nowhere)
    code, err = cli(
        {"s": listing({"name": "a"})}, "--server", "s", "--run", "--out", str(dangling)
    )
    check(
        "--out: a symlink that names nothing is replaced by the record",
        code == 0
        and not dangling.is_symlink()
        and json.loads(dangling.read_text(encoding="utf-8"))["tools_observed"] == ["a"]
        and not nowhere.exists(),
    )
    # But one that names something in /dev or /proc is kept, and refused
    # before the run, as is a new file through a link to /dev.
    dev_dangling = Path(td) / "dev-dangling.json"
    dev_dangling.symlink_to("/dev/vld8-absent")
    code, err = cli(_unlaunchable, "--server", "s", "--run", "--out", str(dev_dangling))
    check(
        "--out: a symlink that names nothing in /dev is kept, and refused",
        code == 1
        and err == _refused_out
        and dev_dangling.is_symlink()
        and os.readlink(dev_dangling) == "/dev/vld8-absent",
    )
    through_dev = dev_dir / "vld8-absent.json"
    code, err = cli(_unlaunchable, "--server", "s", "--run", "--out", str(through_dev))
    check(
        "--out: a name through a link to /dev is refused before the run",
        code == 1 and err == _refused_out and not os.path.lexists(through_dev),
    )
    # So is a path the record can't be written to, and nothing is left there.
    read_only = Path(td) / "read-only"
    read_only.mkdir()
    unwritable = [
        ("a directory", Path(td), errno.EISDIR),
        ("a missing directory", Path(td) / "gone" / "out.json", errno.ENOENT),
    ]
    if os.geteuid() != 0:  # root writes to a read-only directory
        unwritable.append(
            ("an unwritable directory", read_only / "out.json", errno.EACCES)
        )
    read_only.chmod(0o555)
    try:
        for label, out_path, code_expected in unwritable:
            code, err = cli(
                _unlaunchable, "--server", "s", "--run", "--out", str(out_path)
            )
            check(
                f"--out: {label} is refused before the run",
                code == 1
                and err
                == f"Error: cannot write --out file: {os.strerror(code_expected)}\n",
            )
    finally:
        read_only.chmod(0o755)
    check(
        "--out: checking a path leaves no temp file",
        list(read_only.iterdir()) == [] and list(Path(td).glob(".vld8-*")) == [],
    )

    # When --out is the file stdout appends to, the record is appended there
    # (write_atomic), so the file is kept rather than removed.
    out.write_text(_STALE, encoding="utf-8")
    with open(out, "a", encoding="utf-8") as fh:
        code, err = cli(
            {"s": shaped({"initialize": {"result": "x"}})},
            "--server",
            "s",
            "--run",
            "--out",
            str(out),
            stdout=fh,
        )
    appended = out.read_text(encoding="utf-8")
    check(
        "--out: the file stdout has open is appended to, not removed",
        code == 2 and appended.startswith(_STALE) and '"captured": false' in appended,
    )

    fifo = Path(td) / "fifo"
    os.mkfifo(fifo)
    kept_dir = Path(td) / "dir"
    kept_dir.mkdir()
    plain = Path(td) / "plain.txt"
    plain.write_text("kept\n", encoding="utf-8")
    for path in (
        fifo,
        kept_dir,
        "/dev/stdout",
        Path(td) / "absent.json",
        plain / "x.json",  # through a file: ENOTDIR
        f"{plain}\0",  # a NUL: ValueError
    ):
        C.discard_previous_out(str(path))
    check(
        "--out: a FIFO, a directory, /dev/stdout and a missing or bad path are "
        "left alone",
        fifo.exists()
        and kept_dir.is_dir()
        and plain.read_text(encoding="utf-8") == "kept\n",
    )

    if os.geteuid() != 0:  # root could remove it anyway
        locked = Path(td) / "locked"
        locked.mkdir()
        stuck = locked / "behavioral.json"
        stuck.write_text(_STALE, encoding="utf-8")
        locked.chmod(0o500)
        try:
            code, err = cli(
                {"s": shaped({})}, "--server", "s", "--run", "--out", str(stuck)
            )
        finally:
            locked.chmod(0o700)
        check(
            "--out: an old record that can't be removed stops the run with one line",
            code == 1
            and err
            == "Error: cannot remove the previous --out file: Permission denied\n"
            and stuck.read_text(encoding="utf-8") == _STALE,
        )

    # A backstop: an error no check expected still ends with an uncaptured
    # record, which names only the error's type, never its text.
    def _unexpected(*args, **kwargs):
        raise RuntimeError("SEKRET")

    cfg.write_text(json.dumps({"mcpServers": {"s": shaped({})}}), encoding="utf-8")
    saved_run, saved_argv = C.run_capture, sys.argv
    C.run_capture = _unexpected
    sys.argv = ["capture_runtime.py", "--config", str(cfg), "--server", "s"]
    sys.argv += ["--run", "--out", str(out)]
    backstop_err = io.StringIO()
    try:
        with contextlib.redirect_stderr(backstop_err):
            C.main()
        code = 0
    except SystemExit as e:
        code = e.code
    finally:
        C.run_capture, sys.argv = saved_run, saved_argv
    rec = json.loads(out.read_text(encoding="utf-8"))
    check(
        "backstop: an unexpected error still writes an uncaptured record",
        code == 2
        and rec["captured"] is False
        and rec["error"] == "the capture stopped on an unexpected RuntimeError"
        and "SEKRET" not in out.read_text(encoding="utf-8") + backstop_err.getvalue(),
    )

check(
    "probe: a required entry that isn't a string is skipped",
    C.probe_arguments(
        {"properties": {"p": {"type": "string"}}, "required": [["p"], "p"]},
        G,
        "/decoy",
        "http://sink",
        hostile=False,
    )
    == {"p": G.probe["benign_string"]},
)


# ----------------------------------------------------------------------------
fails = [n for n, ok in _results if not ok]
for n, ok in _results:
    print(("PASS " if ok else "FAIL ") + n)
print(f"\n{len(_results) - len(fails)}/{len(_results)} checks passed")
if fails:
    print("FAILURES: " + ", ".join(fails))
    sys.exit(1)
