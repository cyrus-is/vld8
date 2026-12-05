#!/usr/bin/env python3
"""Suite for the corpus analysis scripts in tests/corpus/.

Dependency-free (no pytest), same shape as test_analyze_mcp.py:

    python tests/test_corpus_scripts.py

Runs run_analysis.sh, top100/run_analysis_top100.sh and top100/validate_all.sh
from a copy of the corpus layout in a temp dir, with stand-ins for
analyze_mcp.py and validate_findings.py. Nothing is launched, fetched or sent to
a model, and the committed corpus is never touched.

Covers what the scripts promise: a server name that isn't a plain file name is
skipped and reported escaped, never used as a path; a config that can't be read
or a server the analyzer fails on makes the run exit 1, and the failed server
keeps its previous analysis; validate_all.sh exits 1 when there are no analyses,
a copy-through fails, or a validation fails.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CORPUS = HERE / "corpus"
BASH = shutil.which("bash") or "bash"
SCRIPTS = (
    "run_analysis.sh",
    "server_names.py",
    "top100/run_analysis_top100.sh",
    "top100/validate_all.sh",
)

_results: list[tuple[str, bool]] = []


def check(name: str, cond) -> None:
    _results.append((name, bool(cond)))


# Stands in for analyze_mcp.py: logs each --server value and prints a minimal
# analysis. The server "boom" fails and "noisy" warns on stderr.
_STUB_ANALYZER = """import json, os, sys
args = sys.argv[1:]
server = next(a.split("=", 1)[1] for a in args if a.startswith("--server="))
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as fh:
    fh.write(ascii(server) + "\\n")
if server == "boom":
    sys.exit("Error: boom")
if server == "noisy":
    print("Warning: noisy", file=sys.stderr)
print(json.dumps({
    "servers": [{"name": server, "findings": [{}, {}]}],
    "toxic_combinations": [],
    "data_profile": {"surface_assessed": "--tools-list" in args},
}))
"""
# Stands in for validate_findings.py: adds a validation block, or fails for an
# analysis marked "fail".
_STUB_VALIDATOR = """import json, sys
args = sys.argv[1:]
src, out = args[args.index("--analysis") + 1], args[args.index("--out") + 1]
with open(src, encoding="utf-8") as fh:
    data = json.load(fh)
if data.get("fail"):
    sys.exit(1)
data["validation"] = {"validated_out": []}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(data, fh)
"""


def make_tree(tmp: Path) -> Path:
    """Lay out tmp/mcp-review/ with the real scripts and the stand-ins.

    Returns the corpus directory. A python3 on PATH runs this interpreter.
    """
    mcp = tmp / "mcp-review"
    corpus = mcp / "tests" / "corpus"
    (corpus / "top100").mkdir(parents=True)
    for rel in SCRIPTS:
        shutil.copy(CORPUS / rel, corpus / rel)
    (mcp / "analyze_mcp.py").write_text(_STUB_ANALYZER, encoding="utf-8")
    (mcp / "validate_findings.py").write_text(_STUB_VALIDATOR, encoding="utf-8")
    bin_dir = tmp / "bin"
    bin_dir.mkdir()
    (bin_dir / "python3").write_text(
        '#!/bin/sh\nexec "$REAL_PYTHON" "$@"\n', encoding="utf-8"
    )
    (bin_dir / "python3").chmod(0o755)
    return corpus


def run(tmp: Path, script: str) -> subprocess.CompletedProcess[str]:
    """Run a corpus script from outside its directory, as a user might."""
    env = {
        **os.environ,
        "PATH": f"{tmp / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}",
        "REAL_PYTHON": sys.executable,
        "STUB_LOG": str(tmp / "analyzer.log"),
        "PAR": "2",
    }
    return subprocess.run(
        [BASH, str(tmp / "mcp-review" / "tests" / "corpus" / script)],
        cwd=tmp,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def analyzed(tmp: Path) -> list[str]:
    """The --server values the stand-in analyzer saw, in order."""
    log = tmp / "analyzer.log"
    return log.read_text(encoding="utf-8").splitlines() if log.exists() else []


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def config(*names: str) -> dict:
    return {"mcpServers": {n: {"command": "npx", "args": ["-y", "x"]} for n in names}}


def leftovers(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.iterdir() if p.suffix in (".tmp", ".err"))


# ---------------------------------------------------------------------------
# run_analysis_top100.sh


def test_top100_names_and_failures() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        top100 = make_tree(tmp) / "top100"
        write_json(
            top100 / "config.json",
            config("ok", "", "../escape", "\x1b[31mred", "boom", "noisy"),
        )
        write_json(top100 / "tools" / "ok.json", {"tools": [{"name": "t"}]})
        (top100 / "analysis").mkdir()
        (top100 / "analysis" / "boom.json").write_text("previous", encoding="utf-8")
        proc = run(tmp, "top100/run_analysis_top100.sh")
        out = top100 / "analysis"

        check("top100: a skipped name or a failed server exits 1", proc.returncode == 1)
        check(
            "top100: only plain names reach the analyzer, in config order",
            analyzed(tmp) == ["'ok'", "'boom'", "'noisy'"],
        )
        check(
            "top100: an empty name writes no analysis/.json",
            not (out / ".json").exists(),
        )
        check(
            "top100: a '../' name writes nothing outside analysis/",
            not list(tmp.rglob("escape*")),
        )
        check(
            "top100: each skipped name is reported escaped on stderr",
            "[skip] '': not a plain file name" in proc.stderr
            and "[skip] '../escape': not a plain file name" in proc.stderr
            and "[skip] '\\x1b[31mred': not a plain file name" in proc.stderr,
        )
        check(
            "top100: no raw control character reaches the terminal",
            "\x1b" not in proc.stdout + proc.stderr,
        )
        ok = json.loads((out / "ok.json").read_text(encoding="utf-8"))
        check(
            "top100: a captured server is analyzed with its tool surface",
            ok["servers"][0]["name"] == "ok"
            and ok["data_profile"]["surface_assessed"] is True,
        )
        check(
            "top100: a failed server is reported and keeps its previous analysis",
            "[FAIL] boom: analyzer exited 1: Error: boom" in proc.stdout
            and (out / "boom.json").read_text(encoding="utf-8") == "previous",
        )
        check(
            "top100: an analyzer warning is shown and the analysis kept",
            "[warn] noisy: Warning: noisy" in proc.stdout
            and (out / "noisy.json").exists(),
        )
        check(
            "top100: the summary counts the failure",
            "analyzed 2 of 3 servers (1 with captured tool surface)" in proc.stdout
            and "done, with failures" in proc.stderr,
        )
        check("top100: no .tmp or .err files are left", not leftovers(out))


def test_top100_clean_run() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        top100 = make_tree(tmp) / "top100"
        write_json(top100 / "config.json", config("a", "b-2.x_y"))
        proc = run(tmp, "top100/run_analysis_top100.sh")
        check(
            "top100: a clean run exits 0 with nothing on stderr",
            proc.returncode == 0
            and proc.stderr == ""
            and "analyzed 2 of 2 servers (0 with captured tool surface)" in proc.stdout
            and (top100 / "analysis" / "b-2.x_y.json").exists(),
        )


def test_top100_bad_config() -> None:
    cases = [
        ("is missing", None, "error: can't read config.json"),
        ("isn't JSON", "{", "error: can't read config.json"),
        ("is a JSON list", "[]", "error: config.json has no mcpServers object"),
        (
            "has a non-object mcpServers",
            '{"mcpServers": ["a"]}',
            "error: config.json has no mcpServers object",
        ),
    ]
    for label, text, message in cases:
        with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
            tmp = Path(tmp_s)
            top100 = make_tree(tmp) / "top100"
            if text is not None:
                (top100 / "config.json").write_text(text, encoding="utf-8")
            proc = run(tmp, "top100/run_analysis_top100.sh")
            check(
                f"top100: a config that {label} exits 1 before analyzing",
                proc.returncode == 1
                and message in proc.stderr
                and "error: no server list from config.json" in proc.stderr
                and not analyzed(tmp)
                and not list((top100 / "analysis").iterdir()),
            )


# ---------------------------------------------------------------------------
# run_analysis.sh


def test_run_analysis() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        corpus = make_tree(tmp)
        write_json(corpus / "top" / "config.json", config("ok", "boom", "a/b"))
        proc = run(tmp, "run_analysis.sh")
        check(
            "run_analysis: a missing config, a failed server and a skipped name exit 1",
            proc.returncode == 1 and "done, with failures" in proc.stderr,
        )
        check(
            "run_analysis: the other corpus still runs after a missing config",
            "=== KNOWN-BAD corpus ===" in proc.stdout
            and "no server list from known-bad/config.json" in proc.stderr,
        )
        check(
            "run_analysis: plain names are analyzed and summarized",
            analyzed(tmp) == ["'ok'", "'boom'"]
            and "ok                       findings=2 toxic=0" in proc.stdout,
        )
        check(
            "run_analysis: a failed server is reported and leaves no file",
            "[FAIL] boom: analyzer exited 1: Error: boom" in proc.stdout
            and not (corpus / "top" / "analysis" / "boom.json").exists()
            and not leftovers(corpus / "top" / "analysis"),
        )
        check(
            "run_analysis: a name with '/' is skipped, not used as a path",
            "[skip] 'a/b': not a plain file name" in proc.stderr
            and not (corpus / "top" / "analysis" / "a").exists(),
        )

    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        corpus = make_tree(tmp)
        write_json(corpus / "top" / "config.json", config("t1"))
        write_json(corpus / "known-bad" / "config.json", config("k1"))
        write_json(corpus / "known-bad" / "tools" / "k1.json", {"tools": []})
        proc = run(tmp, "run_analysis.sh")
        k1 = corpus / "known-bad" / "analysis" / "k1.json"
        check(
            "run_analysis: a clean run over both corpora exits 0",
            proc.returncode == 0
            and proc.stdout.endswith("done\n")
            and analyzed(tmp) == ["'t1'", "'k1'"]
            and json.loads(k1.read_text(encoding="utf-8"))["data_profile"][
                "surface_assessed"
            ]
            is True,
        )


# ---------------------------------------------------------------------------
# validate_all.sh


def analysis(surface: bool, **extra) -> dict:
    return {"data_profile": {"surface_assessed": surface}, **extra}


def test_validate_all() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        top100 = make_tree(tmp) / "top100"
        (top100 / "analysis").mkdir()
        proc = run(tmp, "top100/validate_all.sh")
        check(
            "validate_all: no analyses exits 1 and copies nothing",
            proc.returncode == 1
            and "no analyses in analysis/" in proc.stderr
            and not list((top100 / "analysis_validated").iterdir()),
        )

    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        top100 = make_tree(tmp) / "top100"
        src, dst = top100 / "analysis", top100 / "analysis_validated"
        write_json(src / "cap.json", analysis(True))
        write_json(src / "bad.json", analysis(True, fail=True))
        write_json(src / "cfg.json", analysis(False))
        proc = run(tmp, "top100/validate_all.sh")
        cap = json.loads((dst / "cap.json").read_text(encoding="utf-8"))
        check(
            "validate_all: a failed validation exits 1 and points at FAIL or xargs",
            proc.returncode == 1
            and "  FAIL bad" in proc.stdout
            and "(see FAIL or xargs messages above)" in proc.stderr,
        )
        check(
            "validate_all: the others are validated or copied through",
            "validation" in cap
            and (dst / "cfg.json").read_bytes() == (src / "cfg.json").read_bytes()
            and not (dst / "bad.json").exists(),
        )

    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        top100 = make_tree(tmp) / "top100"
        write_json(top100 / "analysis" / "cfg.json", analysis(False))
        dst = top100 / "analysis_validated"
        dst.mkdir()
        # A link into a directory that doesn't exist: no cp can write through it.
        (dst / "cfg.json").symlink_to(tmp / "missing" / "cfg.json")
        proc = run(tmp, "top100/validate_all.sh")
        check(
            "validate_all: a failed copy-through exits 1",
            proc.returncode == 1 and "  FAIL cfg (copy-through)" in proc.stdout,
        )

    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        top100 = make_tree(tmp) / "top100"
        write_json(top100 / "analysis" / "cap.json", analysis(True))
        write_json(top100 / "analysis" / "cfg.json", analysis(False))
        proc = run(tmp, "top100/validate_all.sh")
        check(
            "validate_all: a clean run exits 0",
            proc.returncode == 0
            and "captured=1 config-only=1" in proc.stdout
            and "=== validation complete" in proc.stdout,
        )


# ---------------------------------------------------------------------------
# server_names.py


def test_server_names_usage() -> None:
    proc = subprocess.run(
        [sys.executable, str(CORPUS / "server_names.py")],
        capture_output=True,
        text=True,
        timeout=60,
    )
    check(
        "server_names: no config argument exits 1 with usage",
        proc.returncode == 1 and proc.stderr.startswith("usage:"),
    )


test_top100_names_and_failures()
test_top100_clean_run()
test_top100_bad_config()
test_run_analysis()
test_validate_all()
test_server_names_usage()

# ----------------------------------------------------------------------------
fails = [n for n, ok in _results if not ok]
for n, ok in _results:
    print(("PASS " if ok else "FAIL ") + n)
print(f"\n{len(_results) - len(fails)}/{len(_results)} checks passed")
if fails:
    print("FAILURES: " + ", ".join(fails))
    sys.exit(1)
