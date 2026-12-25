"""Tests for the final `scrutineer` release in legacy/scrutineer/.

It must forward every old command to vld8, keep stdout clean (skills read it),
and require a vld8 version this repo actually builds. Dependency-free.
"""

import io
import os
import re
import subprocess
import sys
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
LEGACY = ROOT / "legacy" / "scrutineer"
sys.path[:0] = [str(LEGACY), str(ROOT)]

from scrutineer import cli as shim  # noqa: E402

_results: list[tuple[str, bool]] = []


def check(name: str, ok: bool) -> None:
    _results.append((name, bool(ok)))


def run_shim(*args: str, close_stderr: bool = False) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(LEGACY), str(ROOT)]))
    # The shell closes fd 2 before it starts Python.
    shell = ["/bin/sh", "-c", 'exec "$@" 2>&-', "sh"] if close_stderr else []
    return subprocess.run(
        [*shell, sys.executable, "-m", "scrutineer", *args],
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
    )


def run_unread(module: str, stderr: str, *args: str) -> tuple[int, str]:
    """``python -m module args`` with a stderr nothing can be written to:
    /dev/null opened for reading ("read-only"), or a pipe with no reader
    ("no reader"). Returns the exit status and stdout."""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([str(LEGACY), str(ROOT)]))
    if stderr == "read-only":
        err = os.open(os.devnull, os.O_RDONLY)
    else:
        read_end, err = os.pipe()
        os.close(read_end)
    try:
        proc = subprocess.run(
            [sys.executable, "-m", module, *args],
            stdout=subprocess.PIPE,
            stderr=err,
            text=True,
            env=env,
            cwd=ROOT,
        )
    finally:
        os.close(err)
    return proc.returncode, proc.stdout


def version_of(pyproject: Path) -> str:
    return re.search(r'^version = "([^"]+)"', pyproject.read_text(), re.M).group(1)


def main() -> int:
    check(
        "servicemap becomes map",
        shim.translate(["servicemap", "validate", "x"]) == ["map", "validate", "x"],
    )
    check(
        "other subcommands pass through",
        shim.translate(["mcp", "analyze", "--help"]) == ["mcp", "analyze", "--help"],
    )
    check("no arguments pass through", shim.translate([]) == [])

    proc = run_shim("servicemap", "schema")
    out = proc.stdout.strip()
    check(
        "`scrutineer servicemap schema` prints only the schema path on stdout",
        proc.returncode == 0 and Path(out).is_file() and "\n" not in out,
    )
    check("the notice goes to stderr", "renamed vld8" in proc.stderr)
    check(
        "the notice covers tool installs, where vld8 isn't on PATH",
        "pipx install vld8" in proc.stderr
        and "uv tool install vld8" in proc.stderr
        and "already installed" not in proc.stderr,
    )

    proc = run_shim("servicemap", "schema", close_stderr=True)
    out = proc.stdout.strip()
    check(
        "with stderr closed, `scrutineer servicemap schema` prints only the path",
        proc.returncode == 0 and Path(out).is_file() and "\n" not in out,
    )

    unread: dict[str, object] = {}
    # A report whose findings can't be read writes its errors to stderr.
    no_file = ("review", "report", "--findings", "no-such-findings.json")
    for stderr in ("read-only", "no reader"):
        code, out = run_unread("scrutineer", stderr, "servicemap", "schema")
        unread[f"schema, {stderr}"] = (code, Path(out.strip()).is_file())
        unread[f"report, {stderr}"] = (
            run_unread("scrutineer", stderr, *no_file)[0],
            run_unread("vld8", stderr, *no_file)[0],
        )
    check(
        "with a stderr nothing can be written to, the shim exits as vld8 does",
        unread
        == {
            "schema, read-only": (0, True),
            "report, read-only": (2, 2),
            "schema, no reader": (0, True),
            "report, no reader": (2, 2),
        },
    )

    class Failing(io.StringIO):
        def write(self, text: str) -> int:
            raise OSError(5, "Input/output error")

    read_end, write_end = os.pipe()
    os.close(read_end)
    pipe = open(write_end, "w", encoding="utf-8")
    try:
        notices = []
        with (
            mock.patch.object(sys, "stderr", pipe),
            mock.patch.object(os, "open", side_effect=PermissionError(13, "denied")),
        ):
            notices.append(shim._print_notice())
        for stream in (None, Failing(), pipe):
            with mock.patch.object(sys, "stderr", stream):
                notices.append(shim._print_notice())
        to_null = os.path.samestat(os.fstat(write_end), os.stat(os.devnull))
    finally:
        pipe.close()
    check(
        "in process, a notice nothing can read is dropped, its stream silenced",
        notices == [None, None, None, None] and to_null,
    )

    proc = run_shim("mcp", "analyze", "--help")
    check(
        "`scrutineer mcp analyze --help` reaches the analyzer",
        proc.returncode == 0 and "--config" in proc.stdout,
    )

    proc = run_shim("--version")
    check(
        "`scrutineer --version` reports vld8",
        proc.returncode == 0 and "vld8" in proc.stdout,
    )

    vld8_version = version_of(ROOT / "pyproject.toml")
    legacy_py = (LEGACY / "pyproject.toml").read_text()
    major = int(vld8_version.split(".")[0])
    check(
        f"shim requires the vld8 major this repo builds ({vld8_version})",
        f'"vld8>={major}.0.0,<{major + 1}"' in legacy_py,
    )
    check(
        "shim version is above every pre-rename scrutineer release",
        int(version_of(LEGACY / "pyproject.toml").split(".")[0]) >= 2,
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
