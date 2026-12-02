#!/usr/bin/env python3
"""Regression checks for GitHub Actions publish/test workflows and Dependabot config.

Dependency-free aside from PyYAML; run from the repo root with:

    python tests/test_workflows.py

Tests YAML structure, pinned action SHAs, shell syntax via ``bash -n``,
strict ``vld8`` floor extraction on real and synthetic manifests, and
Dependabot coverage without running workflows or creating tags/releases.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PUBLISH_YML = ROOT / ".github" / "workflows" / "publish.yml"
TEST_YML = ROOT / ".github" / "workflows" / "test.yml"
DEPENDABOT_YML = ROOT / ".github" / "dependabot.yml"

_SHA_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}\Z", re.ASCII)
_PY_HEREDOC_RE = re.compile(
    r"python - <<'PY'\n(?P<code>.*?)\nPY\n",
    re.DOTALL,
)

_results: list[tuple[str, bool]] = []


def check(name: str, cond: object) -> None:
    _results.append((name, bool(cond)))


def _run_floor_script(script: str, repo_dir: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-"],
        input=script,
        cwd=repo_dir,
        capture_output=True,
        text=True,
    )


def _check_action_pins(workflow_path: Path, workflow: dict) -> None:
    jobs = workflow.get("jobs", {})
    bad: list[str] = []
    for job in jobs.values():
        for step in job.get("steps", []):
            uses = step.get("uses")
            if uses is not None and not _SHA_RE.match(uses):
                bad.append(uses)
    check(f"{workflow_path.name}: all action references are SHA-pinned {bad}", not bad)


def _check_bash_syntax(workflow: dict) -> None:
    steps = workflow["jobs"]["publish"]["steps"]
    bad: list[str] = []
    for idx, step in enumerate(steps):
        script = step.get("run")
        if script is None:
            continue
        proc = subprocess.run(
            ["bash", "-n"],
            input=script,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            bad.append(f"step[{idx}]: {proc.stderr.strip()}")
    check(f"publish.yml: every run block passes bash -n {bad}", not bad)


def _check_publish_workflow(publish: dict) -> None:
    _check_action_pins(PUBLISH_YML, publish)
    _check_bash_syntax(publish)

    job = publish["jobs"]["publish"]
    env = job.get("env", {})
    check(
        "publish.yml: sets PIP_CONSTRAINT to requirements/ci-constraints.txt",
        "requirements/ci-constraints.txt" in env.get("PIP_CONSTRAINT", ""),
    )

    steps = job["steps"]
    setup_python = [
        s for s in steps if str(s.get("uses", "")).startswith("actions/setup-python@")
    ]
    check(
        "publish.yml: pins explicit python-version 3.14",
        len(setup_python) == 1
        and setup_python[0].get("with", {}).get("python-version") == "3.14",
    )

    build_step = next((s for s in steps if s.get("name") == "Build sdist + wheel"), {})
    run_text = build_step.get("run", "")
    check(
        "publish.yml: hash-pins build tools without unpinned --upgrade build",
        "--require-hashes --only-binary=:all: build hatchling" in run_text
        and "pip install --upgrade build" not in run_text
        and "python -m build --no-isolation --outdir dist" in run_text,
    )
    check(
        "publish.yml: verifies both built wheel and sdist filenames against TAG",
        "dist/${pkg}-${want}-py3-none-any.whl" in run_text
        and "dist/${pkg}-${want}.tar.gz" in run_text,
    )
    check(
        "publish.yml: fails closed if extracted vld8 floor is empty",
        'if [ -z "$floor" ]; then' in run_text
        and run_text.index('if [ -z "$floor" ]; then')
        < run_text.index("https://pypi.org/pypi/vld8/"),
    )

    match = _PY_HEREDOC_RE.search(run_text)
    check("publish.yml: contains python tomllib floor extraction heredoc", bool(match))
    if not match:
        return

    script = match.group("code")
    real_proc = _run_floor_script(script, ROOT)
    check(
        "publish.yml floor script extracts 2.0.0 from repo legacy/scrutineer",
        real_proc.returncode == 0 and real_proc.stdout.strip() == "2.0.0",
    )

    valid_cases = [
        ("tight range", '["vld8>=2.0.0,<3"]'),
        ("spaces around operator", '["vld8 >= 2.0.0 , < 3"]'),
        ("no upper bound", '["vld8>=2.0.0"]'),
        ("reversed bounds", '["vld8<3,>=2.0.0"]'),
        ("env marker", "[\"vld8>=2.0.0; python_version >= '3.10'\"]"),
        ("extras and second dep", '["other>=1.0", "VLD8[cli]>=2.0.0,<3"]'),
    ]
    invalid_cases = [
        ("exact pin instead of >=", '["vld8==2.0.0"]'),
        ("different package prefix", '["vld8-extra>=2.0.0"]'),
        ("empty dependencies", "[]"),
        ("multiple >= floors", '["vld8>=2.0.0,>=2.1.0"]'),
        ("path-like malformed version", '["vld8>=2.0.0/../../other"]'),
        ("non-list dependencies", '"vld8>=2.0.0"'),
    ]
    with tempfile.TemporaryDirectory(prefix="vld8-wf-test-") as tmp:
        manifest = Path(tmp) / "legacy" / "scrutineer" / "pyproject.toml"
        manifest.parent.mkdir(parents=True)
        for label, deps_toml in valid_cases:
            manifest.write_text(
                f'[project]\nname = "scrutineer"\ndependencies = {deps_toml}\n',
                encoding="utf-8",
            )
            proc = _run_floor_script(script, Path(tmp))
            check(
                f"floor script accepts {label}",
                proc.returncode == 0 and proc.stdout.strip() == "2.0.0",
            )
        for label, deps_toml in invalid_cases:
            manifest.write_text(
                f'[project]\nname = "scrutineer"\ndependencies = {deps_toml}\n',
                encoding="utf-8",
            )
            proc = _run_floor_script(script, Path(tmp))
            check(
                f"floor script fails closed on {label}",
                proc.returncode != 0 and proc.stdout.strip() == "",
            )


def _check_dependabot(dependabot: dict, test_wf: dict) -> None:
    _check_action_pins(TEST_YML, test_wf)
    check("dependabot.yml: version is 2", dependabot.get("version") == 2)

    updates = dependabot.get("updates", [])
    both_keys = any("directory" in u and "directories" in u for u in updates)
    check(
        "dependabot.yml: no update rule mixes directory and directories",
        not both_keys,
    )

    covered_pip: list[dict] = []
    for entry in updates:
        if entry.get("package-ecosystem") != "pip":
            continue
        dirs = entry.get("directories") or (
            [entry["directory"]] if "directory" in entry else []
        )
        for d in dirs:
            covered_pip.append({"dir": d, "entry": entry})

    by_dir = {item["dir"]: item["entry"] for item in covered_pip}
    expected_dirs = {
        "/",
        "/requirements",
        "/generate-peer-review",
        "/generate-security-review",
        "/mcp-review",
    }
    check(
        "dependabot.yml: pip covers root, requirements, and tool manifests",
        expected_dirs <= set(by_dir),
    )
    check(
        "dependabot.yml: frozen legacy/scrutineer is not monitored",
        "/legacy/scrutineer" not in by_dir,
    )
    for d in sorted(expected_dirs):
        entry = by_dir.get(d, {})
        cooldown = entry.get("cooldown", {})
        check(
            f"dependabot.yml {d}: targets staging, weekly, >=7d cooldown, grouped",
            entry.get("target-branch") == "staging"
            and entry.get("schedule", {}).get("interval") == "weekly"
            and isinstance(cooldown.get("default-days"), int)
            and cooldown["default-days"] >= 7
            and bool(entry.get("groups")),
        )


def main() -> int:
    publish = yaml.safe_load(PUBLISH_YML.read_text(encoding="utf-8"))
    test_wf = yaml.safe_load(TEST_YML.read_text(encoding="utf-8"))
    dependabot = yaml.safe_load(DEPENDABOT_YML.read_text(encoding="utf-8"))

    _check_publish_workflow(publish)
    _check_dependabot(dependabot, test_wf)

    for name, ok in _results:
        print(("PASS " if ok else "FAIL ") + name)
    fails = [name for name, ok in _results if not ok]
    if fails:
        print(f"\nFAILURES: {len(fails)}")
        return 1
    print(f"\nAll {len(_results)} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
