#!/usr/bin/env python3
"""Regression checks for GitHub Actions publish/test workflows and Dependabot config.

Dependency-free aside from PyYAML; run from the repo root with:

    python tests/test_workflows.py

Tests YAML structure, pinned action SHAs, shell syntax via ``bash -n``,
strict ``vld8`` floor extraction on real and synthetic manifests, the
diff-coverage gate and its coverage config, and Dependabot coverage without
running workflows or creating tags/releases.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PUBLISH_YML = ROOT / ".github" / "workflows" / "publish.yml"
TEST_YML = ROOT / ".github" / "workflows" / "test.yml"
DEPENDABOT_YML = ROOT / ".github" / "dependabot.yml"
PYPROJECT = ROOT / "pyproject.toml"

_SHA_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}\Z", re.ASCII)
_PY_HEREDOC_RE = re.compile(
    r"python - <<'PY'\n(?P<code>.*?)\nPY\n",
    re.DOTALL,
)

# The matrix flag on the one leg that measures coverage and runs the gate.
_COVERAGE_LEG = "matrix.coverage"
# Coverage source dirs are anchored here so the mcp-review suites, which run
# from mcp-review/, resolve them too.
_SOURCE_ANCHOR = "${VLD8_ROOT-.}/"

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


def _check_bash_syntax(workflow_path: Path, steps: list[dict]) -> None:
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
    check(f"{workflow_path.name}: every run block passes bash -n {bad}", not bad)


def _check_publish_workflow(publish: dict) -> None:
    _check_action_pins(PUBLISH_YML, publish)
    _check_bash_syntax(PUBLISH_YML, publish["jobs"]["publish"]["steps"])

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


def _check_coverage_gate(test_wf: dict) -> None:
    job = test_wf["jobs"]["test"]
    steps = job["steps"]
    by_name = {step.get("name"): step for step in steps}
    _check_bash_syntax(TEST_YML, steps)

    matrix = job.get("strategy", {}).get("matrix", {})
    coverage_legs = [
        entry for entry in matrix.get("include", []) if entry.get("coverage") is True
    ]
    check(
        "test.yml: exactly one existing matrix leg turns coverage on",
        len(coverage_legs) == 1
        and coverage_legs[0].get("python-version") in matrix.get("python-version", [])
        and "coverage" not in matrix,
    )
    check(
        "test.yml: job is named test (<python-version>), the required check names",
        job.get("name") == "test (${{ matrix.python-version }})",
    )

    # PyYAML reads the bare `on:` key as the boolean True.
    pull_request = (test_wf.get(True) or {}).get("pull_request") or {}
    pr_types = pull_request.get("types", [])
    check(
        "test.yml: pull_request keeps the default types and re-runs on label changes",
        set(pr_types) == {"opened", "synchronize", "reopened", "labeled", "unlabeled"},
    )
    concurrency = test_wf.get("concurrency") or {}
    check(
        "test.yml: superseded PR runs are cancelled; push runs never share a group",
        concurrency.get("group")
        == "${{ github.workflow }}-"
        "${{ github.event.pull_request.number || github.run_id }}"
        and concurrency.get("cancel-in-progress")
        == "${{ github.event_name == 'pull_request' }}",
    )
    checkout = next(
        (s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@")),
        {},
    )
    check(
        "test.yml: checkout fetches full history for the diff-cover base",
        checkout.get("with", {}).get("fetch-depth") == 0,
    )
    check(
        "test.yml: checkout does not persist the token in .git/config",
        checkout.get("with", {}).get("persist-credentials") is False,
    )

    install = by_name.get("Install dependencies", {}).get("run", "")
    coverage_install = by_name.get("Install coverage tools", {})
    check(
        "test.yml: only the coverage leg installs coverage and diff-cover, pinned",
        coverage_install.get("if") == _COVERAGE_LEG
        and coverage_install.get("run", "").split()
        == "python -m pip install --require-hashes --only-binary=:all: "
        "coverage diff-cover".split()
        and not {"coverage", "diff-cover"} & set(install.split()),
    )

    check(
        "test.yml: RUN is `coverage run` on the coverage leg and python otherwise",
        job.get("env", {}).get("RUN")
        == "${{ " + _COVERAGE_LEG + " && 'coverage run' || 'python' }}",
    )
    suite_lines = [
        line.strip()
        for name in ("Generator and CLI tests", "MCP review tests")
        for line in by_name.get(name, {}).get("run", "").splitlines()
        if line.strip()
    ]
    check(
        "test.yml: every suite runs through $RUN",
        suite_lines
        and all(
            re.fullmatch(r"\$RUN tests/test_\w+\.py", line) for line in suite_lines
        ),
    )
    mcp = by_name.get("MCP review tests", {})
    check(
        "test.yml: mcp-review suites use the root coverage config and data file",
        mcp.get("working-directory") == "mcp-review"
        and mcp.get("env")
        == {"COVERAGE_RCFILE": "../pyproject.toml", "VLD8_ROOT": ".."},
    )

    report = by_name.get("Coverage report", {})
    check(
        "test.yml: coverage leg combines the parallel data and writes coverage.xml",
        report.get("if") == _COVERAGE_LEG
        and report.get("run", "").split() == ["coverage", "combine", "coverage", "xml"],
    )
    gate = by_name.get("Diff coverage gate", {})
    gate_if = gate.get("if", "")
    check(
        "test.yml: diff-cover fails PRs under 80% of changed lines against the base",
        gate.get("run", "").startswith(
            'diff-cover coverage.xml --compare-branch="origin/$BASE_REF" '
        )
        and "--fail-under=80" in gate.get("run", "").split()
        and gate.get("env", {}).get("BASE_REF") == "${{ github.base_ref }}",
    )
    check(
        "test.yml: gate runs after the report, on the coverage leg, for PRs only, "
        "unless the PR has the coverage-override label",
        report in steps
        and gate in steps
        and steps.index(report) < steps.index(gate)
        and gate_if.split(" && ")
        == [
            _COVERAGE_LEG,
            "github.event_name == 'pull_request'",
            "!contains(github.event.pull_request.labels.*.name, 'coverage-override')",
        ],
    )


def _check_coverage_config() -> None:
    pyproject = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    coverage_cfg = pyproject.get("tool", {}).get("coverage", {})
    run_cfg = coverage_cfg.get("run", {})
    check(
        "pyproject.toml: coverage measures subprocesses",
        run_cfg.get("patch") == ["subprocess"],
    )
    check(
        "pyproject.toml: coverage reports never-executed files outside packages",
        coverage_cfg.get("report", {}).get("include_namespace_packages") is True,
    )
    check(
        "pyproject.toml: coverage omits only the mcp-review tests",
        run_cfg.get("omit") == ["*/mcp-review/tests/*"],
    )
    check(
        "pyproject.toml: coverage records absolute paths, not cwd-relative ones",
        not run_cfg.get("relative_files", False),
    )
    source_dirs = run_cfg.get("source_dirs", [])
    check(
        "pyproject.toml: coverage source dirs and data file are anchored at VLD8_ROOT",
        source_dirs
        and all(d.startswith(_SOURCE_ANCHOR) for d in source_dirs)
        and run_cfg.get("data_file") == _SOURCE_ANCHOR + ".coverage",
    )
    measured = [d.removeprefix(_SOURCE_ANCHOR) + "/" for d in source_dirs]
    tracked = subprocess.run(
        ["git", "ls-files", "-z", "--", "*.py"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split("\0")
    unmeasured = [
        path
        for path in tracked
        if path
        and not path.startswith(("tests/", "mcp-review/tests/"))
        and not path.startswith(tuple(measured))
    ]
    check(
        f"pyproject.toml: coverage measures every non-test Python file {unmeasured}",
        not unmeasured,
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
    _check_coverage_gate(test_wf)
    _check_coverage_config()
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
