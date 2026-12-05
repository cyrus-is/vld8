#!/usr/bin/env python3
"""Suite for the corpus analysis scripts in tests/corpus/.

Dependency-free (no pytest), same shape as test_analyze_mcp.py:

    python tests/test_corpus_scripts.py

Runs run_analysis.sh, top100/run_analysis_top100.sh and top100/validate_all.sh
from a copy of the corpus layout in a temp dir, with stand-ins for
analyze_mcp.py and validate_findings.py. Nothing is launched, fetched or sent to
a model, and the committed corpus is never touched.

Covers what the scripts promise: a server name that isn't a plain file name is
skipped and reported escaped, never used as a path; a skipped name, a config
that can't be read, or a server the analyzer fails on each makes the run exit 1
on its own, and the failed server keeps its previous analysis; a run stopped
part way leaves no partial files; validate_all.sh exits 1 when there are no
analyses, a copy-through fails, or a validation fails.
"""

import json
import os
import shutil
import signal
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
# analysis. The server "boom" fails, "noisy" warns on stderr, and "stop" writes
# part of its output and then sends SIGTERM to the script that ran it.
_STUB_ANALYZER = """import json, os, signal, sys
args = sys.argv[1:]
server = next(a.split("=", 1)[1] for a in args if a.startswith("--server="))
with open(os.environ["STUB_LOG"], "a", encoding="utf-8") as fh:
    fh.write(ascii(server) + "\\n")
if server == "boom":
    sys.exit("Error: boom")
if server == "noisy":
    print("Warning: noisy", file=sys.stderr)
if server == "stop":
    print("{", flush=True)
    print("stopping", file=sys.stderr, flush=True)
    os.kill(os.getppid(), signal.SIGTERM)
    sys.exit(0)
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

    Returns the corpus directory. A python3 on PATH runs this interpreter, and
    tmp/tmpdir is the scripts' TMPDIR.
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
    (tmp / "tmpdir").mkdir()
    return corpus


def run(tmp: Path, script: str) -> subprocess.CompletedProcess[str]:
    """Run a corpus script from outside its directory, as a user might."""
    env = {
        **os.environ,
        "PATH": f"{tmp / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}",
        "REAL_PYTHON": sys.executable,
        "STUB_LOG": str(tmp / "analyzer.log"),
        "TMPDIR": str(tmp / "tmpdir"),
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


class Run:
    """One script run in a fresh tree: its process, what the analyzer saw, and
    every path left under the corpus directory afterwards."""

    def __init__(self, tmp: Path, corpus: Path, script: str) -> None:
        self.proc = run(tmp, script)
        self.seen = analyzed(tmp)
        self.paths = {str(p.relative_to(corpus)) for p in corpus.rglob("*")}
        self.tmpdir_empty = not list((tmp / "tmpdir").iterdir())


def top100_run(*names: str) -> Run:
    """run_analysis_top100.sh over a config holding `names`."""
    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        corpus = make_tree(tmp)
        write_json(corpus / "top100" / "config.json", config(*names))
        return Run(tmp, corpus, "top100/run_analysis_top100.sh")


def run_analysis_run(top: tuple | None, known_bad: tuple | None) -> Run:
    """run_analysis.sh over the two corpora; None leaves that config missing."""
    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        corpus = make_tree(tmp)
        for name, names in (("top", top), ("known-bad", known_bad)):
            if names is not None:
                write_json(corpus / name / "config.json", config(*names))
        return Run(tmp, corpus, "run_analysis.sh")


def no_partials(r: Run) -> bool:
    return not any(p.endswith((".tmp", ".err")) for p in r.paths) and r.tmpdir_empty


# ---------------------------------------------------------------------------
# run_analysis_top100.sh


def test_top100_names_and_failures() -> None:
    """Every kind of bad name and failure in one run, for the output they give."""
    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        top100 = make_tree(tmp) / "top100"
        write_json(
            top100 / "config.json",
            config("ok", "", "../escape", "\x1b[31mred", "-dash", "boom", "noisy"),
        )
        write_json(top100 / "tools" / "ok.json", {"tools": [{"name": "t"}]})
        (top100 / "analysis").mkdir()
        (top100 / "analysis" / "boom.json").write_text("previous", encoding="utf-8")
        proc = run(tmp, "top100/run_analysis_top100.sh")
        out = top100 / "analysis"

        check(
            "top100: skipped names and a failed server together exit 1",
            proc.returncode == 1,
        )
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
            and "[skip] '\\x1b[31mred': not a plain file name" in proc.stderr
            and "[skip] '-dash': not a plain file name" in proc.stderr,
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


def test_top100_exit_status() -> None:
    """Each cause of exit 1 on its own, against the same run without it."""
    clean = top100_run("ok", "b-2.x_y")
    check(
        "top100: a clean run exits 0 with nothing on stderr",
        clean.proc.returncode == 0
        and clean.proc.stderr == ""
        and "analyzed 2 of 2 servers (0 with captured tool surface)"
        in clean.proc.stdout
        and "top100/analysis/b-2.x_y.json" in clean.paths
        and no_partials(clean),
    )
    skipped = top100_run("ok", "b-2.x_y", "-dash")
    check(
        "top100: a skipped name alone exits 1",
        skipped.proc.returncode == 1
        and skipped.seen == ["'ok'", "'b-2.x_y'"]
        and "[skip] '-dash'" in skipped.proc.stderr
        and "[FAIL]" not in skipped.proc.stdout,
    )
    failed = top100_run("ok", "b-2.x_y", "boom")
    check(
        "top100: a failed server alone exits 1",
        failed.proc.returncode == 1
        and "[FAIL] boom" in failed.proc.stdout
        and "[skip]" not in failed.proc.stderr
        and no_partials(failed),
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


def test_top100_interrupted() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        top100 = make_tree(tmp) / "top100"
        write_json(top100 / "config.json", config("ok", "stop", "after"))
        (top100 / "analysis").mkdir()
        (top100 / "analysis" / "stop.json").write_text("previous", encoding="utf-8")
        proc = run(tmp, "top100/run_analysis_top100.sh")
        check(
            "top100: a run stopped part way removes its partial files",
            proc.returncode == -signal.SIGTERM
            and analyzed(tmp) == ["'ok'", "'stop'"]
            and not leftovers(top100 / "analysis")
            and not list((tmp / "tmpdir").iterdir()),
        )
        check(
            "top100: the stopped server keeps its previous analysis",
            (top100 / "analysis" / "stop.json").read_text(encoding="utf-8")
            == "previous"
            and (top100 / "analysis" / "ok.json").exists(),
        )


# ---------------------------------------------------------------------------
# run_analysis.sh


def test_run_analysis_exit_status() -> None:
    """Each cause of exit 1 on its own, against the same run without it."""
    clean = run_analysis_run(("t1",), ("k1",))
    check(
        "run_analysis: a clean run over both corpora exits 0",
        clean.proc.returncode == 0
        and clean.proc.stderr == ""
        and clean.proc.stdout.endswith("done\n")
        and clean.seen == ["'t1'", "'k1'"]
        and "t1                       findings=2 toxic=0" in clean.proc.stdout
        and {"top/analysis/t1.json", "known-bad/analysis/k1.json"} <= clean.paths
        and no_partials(clean),
    )
    skipped = run_analysis_run(("t1", "a/b"), ("k1",))
    check(
        "run_analysis: a skipped name alone exits 1, not used as a path",
        skipped.proc.returncode == 1
        and skipped.seen == ["'t1'", "'k1'"]
        and "[skip] 'a/b': not a plain file name" in skipped.proc.stderr
        and "[FAIL]" not in skipped.proc.stdout + skipped.proc.stderr
        and "top/analysis/a" not in skipped.paths,
    )
    failed = run_analysis_run(("t1", "boom"), ("k1",))
    check(
        "run_analysis: a failed server alone exits 1 and leaves no file",
        failed.proc.returncode == 1
        and "[FAIL] boom: analyzer exited 1: Error: boom" in failed.proc.stdout
        and "[skip]" not in failed.proc.stderr
        and "top/analysis/boom.json" not in failed.paths
        and no_partials(failed),
    )
    missing = run_analysis_run(None, ("k1",))
    check(
        "run_analysis: a missing config alone exits 1, and the other corpus runs",
        missing.proc.returncode == 1
        and "no server list from top/config.json" in missing.proc.stderr
        and missing.seen == ["'k1'"]
        and "known-bad/analysis/k1.json" in missing.paths,
    )
    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        corpus = make_tree(tmp)
        write_json(corpus / "top" / "config.json", config("t1"))
        write_json(corpus / "known-bad" / "config.json", config("k1"))
        write_json(corpus / "known-bad" / "tools" / "k1.json", {"tools": []})
        proc = run(tmp, "run_analysis.sh")
        k1 = json.loads(
            (corpus / "known-bad" / "analysis" / "k1.json").read_text(encoding="utf-8")
        )
        check(
            "run_analysis: a server with a tools file is analyzed with it",
            proc.returncode == 0 and k1["data_profile"]["surface_assessed"] is True,
        )


def test_run_analysis_interrupted() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        tmp = Path(tmp_s)
        corpus = make_tree(tmp)
        write_json(corpus / "top" / "config.json", config("t1", "stop"))
        write_json(corpus / "known-bad" / "config.json", config("k1"))
        proc = run(tmp, "run_analysis.sh")
        check(
            "run_analysis: a run stopped part way removes its partial files",
            proc.returncode == -signal.SIGTERM
            and analyzed(tmp) == ["'t1'", "'stop'"]
            and not leftovers(corpus / "top" / "analysis")
            and not list((tmp / "tmpdir").iterdir()),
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


def server_names(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CORPUS / "server_names.py"), *args],
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_server_names() -> None:
    proc = server_names()
    check(
        "server_names: no config argument exits 1 with usage",
        proc.returncode == 1 and proc.stderr.startswith("usage:"),
    )
    with tempfile.TemporaryDirectory(prefix="vld8-corpus-") as tmp_s:
        cfg = Path(tmp_s) / "config.json"
        write_json(cfg, config("good", "also.ok_1"))
        proc = server_names(str(cfg))
        check(
            "server_names: plain names print NUL-separated and exit 0",
            proc.returncode == 0
            and proc.stdout == "good\0also.ok_1\0"
            and proc.stderr == "",
        )
        write_json(cfg, config("good", "bad/x"))
        proc = server_names(str(cfg))
        check(
            "server_names: one bad name exits 2 and still prints the good one",
            proc.returncode == 2
            and proc.stdout == "good\0"
            and "[skip] 'bad/x': not a plain file name" in proc.stderr,
        )


test_top100_names_and_failures()
test_top100_exit_status()
test_top100_bad_config()
test_top100_interrupted()
test_run_analysis_exit_status()
test_run_analysis_interrupted()
test_validate_all()
test_server_names()

# ----------------------------------------------------------------------------
fails = [n for n, ok in _results if not ok]
for n, ok in _results:
    print(("PASS " if ok else "FAIL ") + n)
print(f"\n{len(_results) - len(fails)}/{len(_results)} checks passed")
if fails:
    print("FAILURES: " + ", ".join(fails))
    sys.exit(1)
