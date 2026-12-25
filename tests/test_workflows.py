#!/usr/bin/env python3
"""Regression checks for GitHub Actions publish/test workflows and Dependabot config.

Dependency-free aside from PyYAML; run from the repo root with:

    python tests/test_workflows.py

Tests YAML structure, pinned action SHAs, shell syntax via ``bash -n``,
strict ``vld8`` floor extraction on real and synthetic manifests, the publish
steps' failure paths (run with stub ``git``, ``python`` and ``curl``, on a PATH
where no tool a step calls by name can reach the network; ``python -`` runs the
step's floor heredoc on the real interpreter), the split between the build job
and the token-holding publish job, the build job's check that the run's ref is
the tag it publishes and the publish job's dist check (both run on an empty
PATH), the keys publish.yml and each of its jobs and steps may set (no
workflow-level ``defaults``, no ``continue-on-error``, and no ``if``, ``env`` or
``shell`` on a check step), that no ``run`` block in either workflow contains a
``${{ }}`` expression, the smoke test's sdist-then-wheel build, that every
install from PyPI in either workflow is hash-checked and wheel-only, that the
constraints file's comments match its pins, that every PyYAML floor the repo
states is the same, the diff-coverage gate and its coverage config, and
Dependabot coverage without running workflows or creating tags/releases.
"""

from __future__ import annotations

import ast
import fnmatch
import os
import re
import shutil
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
CONSTRAINTS = ROOT / "requirements" / "ci-constraints.txt"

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


# Stand-ins for the tools the publish steps call; none touches the network or
# the real repo. curl logs its arguments for the floor-lookup checks.
_STUB_GIT = """#!/bin/sh
case "$1" in
  fetch) exit 0 ;;
  merge-base) exit "$GIT_MERGE_BASE_EXIT" ;;
  rev-parse) echo abc1234 ;;
  *) exit 99 ;;
esac
"""
_STUB_PYTHON = """#!/bin/sh
# pip and build are faked and only the floor heredoc (`python -`) runs for real.
# Any other python call fails closed.
case "$1 $2" in
  "-m pip") exit 0 ;;
  "-m build")
    mkdir -p dist && touch "dist/$FAKE_BUILT-py3-none-any.whl" "dist/$FAKE_BUILT.tar.gz"
    exit 0 ;;
esac
if [ "$#" -eq 1 ] && [ "$1" = - ]; then exec "$REAL_PYTHON" -; fi
exit 99
"""
_STUB_CURL = """#!/bin/sh
printf '%s\\n' "$@" > "$STUB_LOG/curl.args"
exit "$CURL_EXIT"
"""
_STUBS = (("git", _STUB_GIT), ("python", _STUB_PYTHON), ("curl", _STUB_CURL))
# A step's PATH holds only the stubs and links to these real tools, which the
# steps and stubs run as well. A changed step that calls any other tool by name
# (pip, python3, uv) gets "command not found" before it can reach the network.
_STEP_TOOLS = ("ls", "mkdir", "rm", "touch")
_FLOOR_MANIFEST = '[project]\nname = "scrutineer"\ndependencies = ["vld8>=2.0.0,<3"]\n'
_DIST_CHECK = "Publish only what the tag names"
_REF_CHECK = "Only publish the tag this run is on"
_MAIN_CHECK = "Only publish what's on main"
_BUILD_STEP = "Build sdist + wheel"
# The keys each publish.yml job may set. Anything else (`if`,
# `continue-on-error`, `env` on the publish job) could let a run past a check.
_PUBLISH_JOB_KEYS = {
    "build": {"runs-on", "permissions", "env", "steps"},
    "publish": {"needs", "runs-on", "environment", "permissions", "steps"},
}
_VLD8_DISTS = ("vld8-2.0.2-py3-none-any.whl", "vld8-2.0.2.tar.gz")
_TAG_EXPR = "${{ github.event.release.tag_name || inputs.tag }}"


def _action_refs(workflow: dict) -> tuple[list[str], list[str]]:
    """Every action or reusable-workflow reference, and the ones not SHA-pinned."""
    jobs = (workflow.get("jobs") or {}).values()
    refs = [job["uses"] for job in jobs if "uses" in job]
    refs += [
        step["uses"] for job in jobs for step in job.get("steps", []) if "uses" in step
    ]
    return refs, [ref for ref in refs if not _SHA_RE.match(str(ref))]


def _check_action_pins(workflow_path: Path, workflow: dict) -> None:
    refs, bad = _action_refs(workflow)
    # A workflow with no references (no jobs, say) would pass vacuously.
    check(
        f"{workflow_path.name}: has action references, all SHA-pinned {bad}",
        refs and not bad,
    )


def _check_action_pin_detection() -> None:
    sha = "0" * 40
    cases = [
        ("no jobs", {}, False),
        ("a job with no steps", {"jobs": {"a": {"runs-on": "x"}}}, False),
        ("a tag-pinned step", {"jobs": {"a": {"steps": [{"uses": "o/a@v1"}]}}}, False),
        (
            "a tag-pinned reusable workflow",
            {"jobs": {"a": {"uses": "o/r/.github/workflows/w.yml@v1"}}},
            False,
        ),
        (
            "a SHA-pinned step",
            {"jobs": {"a": {"steps": [{"uses": f"o/a@{sha}"}]}}},
            True,
        ),
    ]
    for label, workflow, ok in cases:
        refs, bad = _action_refs(workflow)
        check(
            f"action pin check {'passes' if ok else 'fails'} {label}",
            bool(refs and not bad) is ok,
        )


def _real_tool(name: str) -> str:
    """Where `name` is on the real PATH, for a step whose PATH won't find it."""
    path = shutil.which(name)
    if path is None:
        raise RuntimeError(f"{name} is not on PATH")
    return path


def _run_publish_step(
    step: dict,
    tag: str,
    *,
    manifest: str = _FLOOR_MANIFEST,
    built: str = "",
    curl_exit: int = 0,
    on_main: bool = True,
    dist: tuple[str, ...] = (),
    bare: bool = False,
    ref: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[str] | None]:
    """Run one publish.yml step as the runner does (`bash -e`), with stub tools.

    `dist` names files to put in dist/ first (a name ending in / is a
    directory). `bare` runs the step on an empty PATH, so it can call no tool.
    `ref` is the run's GITHUB_REF, by default the tag's own ref (a release run).
    Returns the process and curl's arguments, or None if curl never ran.
    """
    with tempfile.TemporaryDirectory(prefix="vld8-wf-step-") as tmp:
        work = Path(tmp)
        stubs = work / "stubs"
        stubs.mkdir()
        for name, body in () if bare else _STUBS:
            (stubs / name).write_text(body, encoding="utf-8")
            (stubs / name).chmod(0o755)
        for name in () if bare else _STEP_TOOLS:
            (stubs / name).symlink_to(_real_tool(name))
        repo = work / "repo"
        legacy = repo / "legacy" / "scrutineer" / "pyproject.toml"
        legacy.parent.mkdir(parents=True)
        legacy.write_text(manifest, encoding="utf-8")
        for name in dist:
            path = repo / "dist" / name
            if name.endswith("/"):
                path.mkdir(parents=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"")
        script = work / "step.sh"
        script.write_text(step.get("run", ""), encoding="utf-8")
        env = {
            **os.environ,
            "PATH": str(stubs),
            "TAG": tag,
            # Set even when unused, so the CI run's own GITHUB_REF can't leak in.
            "GITHUB_REF": f"refs/tags/{tag}" if ref is None else ref,
            "STUB_LOG": str(work),
            "REAL_PYTHON": sys.executable,
            "FAKE_BUILT": built,
            "CURL_EXIT": str(curl_exit),
            "GIT_MERGE_BASE_EXIT": "0" if on_main else "1",
        }
        proc = subprocess.run(
            # bash isn't on the step's PATH either.
            [_real_tool("bash"), "-e", str(script)],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
        )
        curl_log = work / "curl.args"
        curl_args = curl_log.read_text().splitlines() if curl_log.exists() else None
    return proc, curl_args


def _check_publish_steps(steps: list[dict], publish_steps: list[dict]) -> None:
    by_name = {step.get("name"): step for step in steps}
    main_step = by_name.get("Only publish what's on main", {})
    build_step = by_name.get("Build sdist + wheel", {})
    dist_step = next((s for s in publish_steps if s.get("name") == _DIST_CHECK), {})
    ref_step = by_name.get(_REF_CHECK, {})

    raw_tag = [
        line.strip()
        for step in steps + publish_steps
        for line in step.get("run", "").splitlines()
        if "::error::" in line and re.search(r"\$\{?(TAG|GITHUB_REF)\b", line)
    ]
    check(
        "publish.yml: no ::error:: message puts the unescaped $TAG or $GITHUB_REF "
        f"in {raw_tag}",
        not raw_tag,
    )
    escapes = [
        line.strip()
        for step in (ref_step, main_step, build_step, dist_step)
        for line in step.get("run", "").splitlines()
        if line.strip().startswith("tag_msg=")
    ]
    check(
        "publish.yml: all four tag-checking steps escape the tag with the same line",
        len(escapes) == 4 and len(set(escapes)) == 1,
    )
    ref_escapes = [
        line.strip()
        for line in ref_step.get("run", "").splitlines()
        if line.strip().startswith("ref_msg=")
    ]
    check(
        "publish.yml: the ref is escaped with the tag's line, renamed",
        bool(escapes)
        and ref_escapes
        == [escapes[0].replace("tag_msg", "ref_msg").replace("TAG", "GITHUB_REF")],
    )

    # The runner decodes %25, %0D and %0A in a command's message, so each must
    # come out escaped, on one line.
    hostile = "v1%0A::warning::x\r\ny"
    escaped = "v1%250A::warning::x%0D%0Ay"
    proc, _ = _run_publish_step(main_step, hostile, on_main=False)
    check(
        "publish.yml: a tag off main fails with the tag escaped in ::error::",
        proc.returncode == 1
        and proc.stdout
        == f"::error::{escaped} points at abc1234, which is not on main. "
        "Release from main only.\n",
    )
    proc, _ = _run_publish_step(main_step, "v2.0.1", on_main=True)
    check(
        "publish.yml: a tag on main passes the main-ancestry step",
        proc.returncode == 0 and "::error::" not in proc.stdout,
    )

    proc, curl_args = _run_publish_step(build_step, "x%0A::warning::x\r\ny")
    check(
        "publish.yml: a tag that is neither form fails, escaped in ::error::",
        proc.returncode == 1
        and proc.stdout
        == "::error::tag 'x%250A::warning::x%0D%0Ay' is neither vX.Y.Z nor "
        "scrutineer-vX.Y.Z\n"
        and curl_args is None,
    )
    # The hostile tag starts with v, so it is built as vld8 and can't match.
    proc, _ = _run_publish_step(build_step, hostile, built="vld8-2.0.1")
    check(
        "publish.yml: a tag that doesn't match the build fails, escaped in ::error::",
        proc.returncode == 1
        and proc.stdout.startswith(
            f"::error::tag {escaped} does not match the built version:\n"
        ),
    )
    proc, curl_args = _run_publish_step(build_step, "v2.0.1", built="vld8-2.0.1")
    check(
        "publish.yml: a matching vld8 build passes without a PyPI floor lookup",
        proc.returncode == 0 and curl_args is None,
    )

    floor_url = "https://pypi.org/pypi/vld8/2.0.0/json"
    scrutineer = {"tag": "scrutineer-v2.0.0", "built": "scrutineer-2.0.0"}
    proc, curl_args = _run_publish_step(build_step, **scrutineer, curl_exit=22)
    check(
        "publish.yml: a scrutineer build fails when the vld8 floor isn't on PyPI",
        proc.returncode == 1
        and "::error::vld8 2.0.0 is not on PyPI yet; publish v2.0.0 first"
        in proc.stdout,
    )
    check(
        "publish.yml: the floor lookup fails on HTTP errors and is time-bounded",
        curl_args
        == [
            "-fsS",
            "--connect-timeout",
            "10",
            "--max-time",
            "30",
            "-o",
            "/dev/null",
            floor_url,
        ],
    )
    proc, curl_args = _run_publish_step(build_step, **scrutineer, curl_exit=0)
    check(
        "publish.yml: a scrutineer build passes when the vld8 floor is on PyPI",
        proc.returncode == 0 and curl_args is not None and curl_args[-1] == floor_url,
    )
    no_floor = '[project]\nname = "scrutineer"\ndependencies = ["other>=1"]\n'
    proc, curl_args = _run_publish_step(build_step, **scrutineer, manifest=no_floor)
    check(
        "publish.yml: a scrutineer build with no vld8 floor fails before the lookup",
        proc.returncode != 0 and curl_args is None,
    )

    _check_dist_step(dist_step, hostile, escaped)
    _check_ref_step(ref_step, hostile, escaped)

    # A step changed to install or fetch with a tool other than the stubbed
    # python must fail before it runs, not reach the network.
    for cmd in ("python3 -m pip install build", "pip install build", "uv --version"):
        proc, _ = _run_publish_step({"run": cmd}, "v2.0.1")
        check(
            f"publish step stubs: `{cmd}` finds no real tool on PATH",
            proc.returncode == 127 and "not found" in proc.stderr,
        )


def _check_dist_step(step: dict, hostile: str, escaped: str) -> None:
    """The publish job's check of the downloaded artifact.

    Each run has an empty PATH: the step runs with the token in reach, so it
    may call no tool, the project's or any other.
    """
    vld8_error = (
        "::error::the build artifact for v2.0.2 must hold exactly its wheel and sdist\n"
    )
    for label, tag, dist in (
        ("the tagged vld8 wheel and sdist", "v2.0.2", _VLD8_DISTS),
        (
            "the tagged scrutineer wheel and sdist",
            "scrutineer-v2.0.0",
            ("scrutineer-2.0.0-py3-none-any.whl", "scrutineer-2.0.0.tar.gz"),
        ),
    ):
        proc, _ = _run_publish_step(step, tag, dist=dist, bare=True)
        check(
            f"publish.yml dist check: passes {label} on an empty PATH",
            proc.returncode == 0 and proc.stdout == "" and proc.stderr == "",
        )
    for label, dist in (
        ("an empty artifact", ()),
        ("a wheel with no sdist", _VLD8_DISTS[:1]),
        ("an sdist with no wheel", _VLD8_DISTS[1:]),
        ("another version", ("vld8-2.0.1-py3-none-any.whl", "vld8-2.0.1.tar.gz")),
        (
            "the other project",
            ("scrutineer-2.0.2-py3-none-any.whl", "scrutineer-2.0.2.tar.gz"),
        ),
        ("a third dist", (*_VLD8_DISTS, "scrutineer-9.9.9-py3-none-any.whl")),
        ("a hidden extra file", (*_VLD8_DISTS, ".extra")),
        ("a directory in place of the sdist", (_VLD8_DISTS[0], "vld8-2.0.2.tar.gz/")),
    ):
        proc, _ = _run_publish_step(step, "v2.0.2", dist=dist, bare=True)
        check(
            f"publish.yml dist check: refuses {label}",
            proc.returncode == 1 and proc.stdout == vld8_error,
        )
    # The artifact's file names come from the build, so they stay out of the
    # log, where a line could be read as a workflow command.
    planted = "::warning::planted-name"
    proc, _ = _run_publish_step(step, "v2.0.2", dist=(*_VLD8_DISTS, planted), bare=True)
    check(
        "publish.yml dist check: never prints the artifact's file names",
        proc.returncode == 1
        and proc.stdout == vld8_error
        and "planted" not in proc.stdout + proc.stderr,
    )
    # A tag can't widen the match: its glob characters and path separators
    # are matched literally against dist/'s own entries.
    for tag, dist in (
        ("v*", _VLD8_DISTS),
        ("v2.0.2/x", ("vld8-2.0.2/", "vld8-2.0.2/x-py3-none-any.whl")),
    ):
        proc, _ = _run_publish_step(step, tag, dist=dist, bare=True)
        check(
            f"publish.yml dist check: tag {tag!r} matches no other files",
            proc.returncode == 1 and "::error::the build artifact for" in proc.stdout,
        )
    proc, _ = _run_publish_step(step, "x%0A::warning::x\r\ny", bare=True)
    check(
        "publish.yml dist check: a tag that is neither form fails, escaped",
        proc.returncode == 1
        and proc.stdout
        == "::error::tag 'x%250A::warning::x%0D%0Ay' is neither vX.Y.Z nor "
        "scrutineer-vX.Y.Z\n",
    )
    proc, _ = _run_publish_step(step, hostile, dist=_VLD8_DISTS, bare=True)
    check(
        "publish.yml dist check: a mismatched tag fails, escaped in ::error::",
        proc.returncode == 1
        and proc.stdout
        == f"::error::the build artifact for {escaped} must hold exactly its "
        "wheel and sdist\n",
    )


def _check_ref_step(step: dict, hostile: str, escaped: str) -> None:
    """The build job's first step: the run's ref must be refs/tags/<TAG>.

    A release run carries its tag's ref; a manual run carries the ref it was
    dispatched from, which must be the tag `inputs.tag` names.
    """
    for label, tag in (
        ("a vld8 release", "v2.0.2"),
        ("a scrutineer release", "scrutineer-v2.0.0"),
    ):
        proc, _ = _run_publish_step(step, tag, bare=True)
        check(
            f"publish.yml ref check: passes {label} on its own tag ref, on an "
            "empty PATH",
            proc.returncode == 0 and proc.stdout == "" and proc.stderr == "",
        )
    for label, ref, tag in (
        ("a dispatch from main", "refs/heads/main", "v2.0.2"),
        ("a dispatch from another tag", "refs/tags/v2.0.1", "v2.0.2"),
        ("a branch named like the tag", "refs/heads/v2.0.2", "v2.0.2"),
        ("a tag that only prefixes the ref", "refs/tags/v2.0.2", "v2.0"),
        ("a glob in the tag", "refs/tags/v2.0.2", "v*"),
        ("an empty tag", "refs/tags/v2.0.2", ""),
    ):
        proc, _ = _run_publish_step(step, tag, ref=ref, bare=True)
        check(
            f"publish.yml ref check: refuses {label}",
            proc.returncode == 1
            and proc.stdout
            == f"::error::this run is on {ref}, not refs/tags/{tag}. Dispatch it "
            "from the tag it publishes.\n",
        )
    proc, _ = _run_publish_step(
        step, hostile, ref="refs/heads/x%0A::warning::y", bare=True
    )
    check(
        "publish.yml ref check: escapes the ref and the tag in ::error::",
        proc.returncode == 1
        and proc.stdout
        == "::error::this run is on refs/heads/x%250A::warning::y, not "
        f"refs/tags/{escaped}. Dispatch it from the tag it publishes.\n",
    )


def _check_no_expressions_in_scripts(workflow_path: Path, workflow: dict) -> None:
    """Values reach scripts through env, never `${{ }}` pasted into the script."""
    bad = [
        step.get("name") or f"{job_id} step {idx}"
        for job_id, job in (workflow.get("jobs") or {}).items()
        for idx, step in enumerate(job.get("steps") or [])
        if "${{" in str(step.get("run", ""))
    ]
    check(f"{workflow_path.name}: no run block contains ${{{{ }}}} {bad}", not bad)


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


def _uses(step: dict) -> str:
    return str(step.get("uses", ""))


def _check_publish_jobs(publish: dict) -> None:
    """Build without the token; publish with it, running no project code.

    PyPI's trusted publisher for both projects names this repo, publish.yml
    and the `pypi` environment, so the token-minting job keeps all three.
    """
    jobs = publish.get("jobs") or {}
    build = jobs.get("build") or {}
    pub = jobs.get("publish") or {}
    check(
        "publish.yml: has exactly a build job and a publish job",
        set(jobs) == {"build", "publish"},
    )
    # PyYAML reads the bare `on:` key as the boolean True.
    trigger = publish.get(True) or {}
    tag_input = ((trigger.get("workflow_dispatch") or {}).get("inputs") or {}).get(
        "tag"
    ) or {}
    check(
        "publish.yml: triggers on a published release or a manual run naming a tag",
        set(trigger) == {"release", "workflow_dispatch"}
        and trigger.get("release") == {"types": ["published"]}
        and tag_input.get("required") is True,
    )
    check(
        "publish.yml: TAG is set once, for both jobs, from the release or the input",
        (publish.get("env") or {}).get("TAG") == _TAG_EXPR
        and not any("TAG" in (job.get("env") or {}) for job in jobs.values()),
    )
    top_perms = publish.get("permissions")
    holders = sorted(
        name
        for name, job in jobs.items()
        if "environment" in job
        or not isinstance(job.get("permissions"), dict)
        or "id-token" in job["permissions"]
    )
    check(
        "publish.yml: no top-level grant, and only the publish job can reach the "
        f"token or the environment {holders}",
        top_perms in (None, {}) and holders == ["publish"],
    )
    check(
        "publish.yml: the build job can only read contents",
        build.get("permissions") == {"contents": "read"},
    )
    check(
        "publish.yml: the publish job needs the build, runs in pypi, may mint a "
        "token and nothing else",
        pub.get("needs") in ("build", ["build"])
        and pub.get("environment") == "pypi"
        and pub.get("permissions") == {"id-token": "write"},
    )
    check(
        "publish.yml: only the build job sets PIP_CONSTRAINT, to the constraints file",
        str((build.get("env") or {}).get("PIP_CONSTRAINT", "")).endswith(
            "/requirements/ci-constraints.txt"
        )
        and "PIP_CONSTRAINT" not in (publish.get("env") or {})
        and "env" not in pub,
    )

    build_steps = build.get("steps") or []
    checkout = next(
        (s for s in build_steps if _uses(s).startswith("actions/checkout@")), {}
    )
    check(
        "publish.yml: the build checks out the commit the run was triggered on, "
        "with full history, keeping no token in .git/config",
        checkout.get("with")
        == {
            "ref": "${{ github.sha }}",
            "fetch-depth": 0,
            "persist-credentials": False,
        },
    )
    check(
        "publish.yml: the build checks the run's ref before anything else, on "
        "every trigger",
        bool(build_steps)
        and build_steps[0].get("name") == _REF_CHECK
        and "if" not in build_steps[0],
    )
    upload = build_steps[-1] if build_steps else {}
    check(
        "publish.yml: the build's last step uploads dist/, failing if it is empty "
        "and replacing an earlier attempt's",
        _uses(upload).startswith("actions/upload-artifact@")
        and upload.get("with")
        == {
            "name": "dist",
            "path": "dist/",
            "if-no-files-found": "error",
            "overwrite": True,
        },
    )

    pub_steps = pub.get("steps") or []
    check(
        "publish.yml: the publish job downloads the artifact, checks it in shell "
        "and publishes it, and does nothing else",
        [_uses(s).split("@")[0] or s.get("name") for s in pub_steps]
        == ["actions/download-artifact", _DIST_CHECK, "pypa/gh-action-pypi-publish"]
        and all(("uses" in s) != ("run" in s) for s in pub_steps),
    )
    download = pub_steps[0] if pub_steps else {}
    check(
        "publish.yml: the publish job takes the build's artifact into dist/",
        download.get("with") == {"name": "dist", "path": "dist/"},
    )
    pypi = pub_steps[-1] if pub_steps else {}
    check(
        "publish.yml: the PyPI action runs with its defaults (dist/, attestations)",
        not pypi.get("with"),
    )


def _check_publish_keys(publish: dict) -> None:
    """No job or step can be told to skip, ignore or redefine a check.

    A check step with `continue-on-error`, an `if`, its own `env` (TAG
    redefined) or a custom `shell` would still pass every behavioural test
    above, and could let a run past the gate on GitHub. A workflow-level
    `defaults` would set the shell for every run step at once.
    """
    check(
        "publish.yml: sets no workflow-level defaults",
        "defaults" not in publish,
    )
    jobs = publish.get("jobs") or {}
    steps = [s for job in jobs.values() for s in job.get("steps") or []]
    lenient = [
        name
        for name, job in jobs.items()
        if "continue-on-error" in job
        or any("continue-on-error" in s for s in job.get("steps") or [])
    ]
    check(
        f"publish.yml: no job or step sets continue-on-error {lenient}",
        not lenient,
    )
    for name, keys in _PUBLISH_JOB_KEYS.items():
        got = set(jobs.get(name) or {})
        check(
            f"publish.yml: the {name} job sets exactly {sorted(keys)}",
            got == keys,
        )
    by_name = {s.get("name"): s for s in steps if s.get("name")}
    for name in (_REF_CHECK, _MAIN_CHECK, _BUILD_STEP, _DIST_CHECK):
        got = set(by_name.get(name) or {})
        check(
            f"publish.yml: step {name!r} sets only name and run, got {sorted(got)}",
            got == {"name", "run"},
        )
    extra = sorted({key for s in steps for key in s} - {"name", "run", "uses", "with"})
    check(
        f"publish.yml: no step sets keys beyond name, run, uses and with {extra}",
        not extra,
    )


def _check_publish_workflow(publish: dict) -> None:
    _check_action_pins(PUBLISH_YML, publish)
    jobs = publish.get("jobs") or {}
    _check_bash_syntax(
        PUBLISH_YML, [s for job in jobs.values() for s in job.get("steps") or []]
    )
    _check_publish_jobs(publish)
    _check_publish_keys(publish)
    _check_no_expressions_in_scripts(PUBLISH_YML, publish)

    job = jobs.get("build") or {}
    steps = job.get("steps") or []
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
    guard = run_text.find('if [ -z "$floor" ]; then')
    lookup = run_text.find("https://pypi.org/pypi/vld8/")
    check(
        "publish.yml: fails closed if extracted vld8 floor is empty",
        0 <= guard < lookup,
    )
    _check_publish_steps(steps, (jobs.get("publish") or {}).get("steps") or [])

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
        ("a non-string dependency", '["vld8>=2.0.0", 1]'),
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
    _check_action_pins(TEST_YML, test_wf)
    _check_bash_syntax(TEST_YML, steps)
    _check_no_expressions_in_scripts(TEST_YML, test_wf)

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
        "test.yml: the report combines the parallel data and writes coverage.xml",
        report.get("run", "").split() == ["coverage", "combine", "coverage", "xml"],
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
    # The report only feeds the gate. Run unconditionally, an error in it (a
    # never-run .py or .pyw file that doesn't parse) would fail pushes too, and
    # the coverage-override label couldn't skip it.
    check(
        "test.yml: the report runs exactly when the gate does",
        report and report.get("if") == gate_if,
    )


def _build_commands(run: str) -> list[list[str]]:
    return [line.split() for line in run.splitlines() if "python -m build" in line]


def _check_smoke_build(test_wf: dict, publish: dict) -> None:
    """CI builds what publish.yml builds: the sdist, then the wheel from it."""
    steps = test_wf["jobs"]["test"]["steps"]
    smoke = next((s for s in steps if s.get("name") == "Wheel install smoke test"), {})
    run = smoke.get("run", "")
    builds = _build_commands(run)
    flags = ["python", "-m", "build", "--no-isolation", "--outdir"]
    check(
        "test.yml: the smoke test builds each package's sdist, then its wheel "
        "from that sdist",
        builds
        == [
            [*flags, '"$work/dist"', "."],
            [*flags, '"$work/dist"', "legacy/scrutineer"],
        ],
    )
    publish_build = next(
        (
            s
            for s in (publish.get("jobs") or {}).get("build", {}).get("steps") or []
            if s.get("name") == "Build sdist + wheel"
        ),
        {},
    )
    check(
        "publish.yml: builds with the flags the smoke test runs",
        _build_commands(publish_build.get("run", "")) == [[*flags, "dist", '"$dir"']],
    )
    lines = [line.strip() for line in run.splitlines()]
    names = [
        'test -f "$work/dist/vld8-$pkg_version.tar.gz"',
        'test -f "$work/dist/vld8-$pkg_version-py3-none-any.whl"',
    ]
    version = next(
        (i for i, line in enumerate(lines) if line.startswith("pkg_version=")), -1
    )
    install = next(
        (i for i, line in enumerate(lines) if 'wheel-venv/bin/pip" install' in line),
        -1,
    )
    found = [lines.index(name) if name in lines else -1 for name in names]
    check(
        "test.yml: the smoke test checks the built names carry the version, as "
        "publish.yml does, before installing the wheel",
        -1 < version < min(found) and max(found) < install,
    )


def _pip_commands(workflow: dict) -> list[str]:
    """Every line of a workflow's ``run`` blocks that calls pip, however spelled:
    ``pip``, ``pip3``, ``pip3.14``, ``-m pip`` or ``-mpip``."""
    return [
        line.strip()
        for job in (workflow.get("jobs") or {}).values()
        for step in job.get("steps") or []
        for line in step.get("run", "").splitlines()
        if re.search(r"(?:\b|-m)pip[0-9.]*\b", line)
        and not line.lstrip().startswith("#")
    ]


# What pip may run in each workflow, in order. All but the smoke test's offline
# install into its venv fetch from PyPI, so they take only hashed wheels.
_FROM_PYPI = "--require-hashes --only-binary=:all:"
_TEST_PIP = [
    f"python -m pip install {_FROM_PYPI} build hatchling pyyaml ruff",
    f"python -m pip install {_FROM_PYPI} coverage diff-cover",
    f'python -m pip download {_FROM_PYPI} --no-deps --dest "$work/dist" pyyaml',
    'PIP_CONSTRAINT= "$work/wheel-venv/bin/pip" install --no-index '
    '--find-links "$work/dist" "$work/dist"/vld8-*.whl "$work/dist"/scrutineer-*.whl',
]
_PUBLISH_PIP = [f"python -m pip install {_FROM_PYPI} build hatchling"]


def _check_pip_commands(test_wf: dict, publish: dict) -> None:
    spelled = ["pip install x", "pip3 install x", "pip3.14 install x"]
    spelled += ["python -m pip install x", "python -mpip install x"]
    spelled += ['"$work/venv/bin/pip" install x']
    run = "\n".join([*spelled, "pipx run x", "# pip install x", "echo pipeline"])
    found = _pip_commands({"jobs": {"j": {"steps": [{"run": run}, {"uses": "a@b"}]}}})
    check(
        "pip commands are found by every spelling, and nothing else is",
        found == spelled,
    )
    check(
        "test.yml: pip takes only hashed wheels from PyPI, and builds no dependency",
        _pip_commands(test_wf) == _TEST_PIP,
    )
    check(
        "publish.yml: pip takes only hashed wheels from PyPI, and builds no dependency",
        _pip_commands(publish) == _PUBLISH_PIP,
    )


def _check_constraints() -> None:
    """Dependabot moves the pins and hashes but never the comments, so the
    comments may not give a version, and must cover the pins there are."""
    text = CONSTRAINTS.read_text(encoding="utf-8")
    pins = re.findall(r"^([a-z0-9.-]+)==", text, re.MULTILINE)
    labelled = re.findall(
        r"^# ([a-z0-9.-]+) \([^(),;]+\)\n\1==\S+ \\\n    --hash=sha256:",
        text,
        re.MULTILINE,
    )
    check(
        "ci-constraints.txt: each pin has hashes, and only its name and licence above",
        pins and labelled == pins,
    )
    comments = "".join(re.findall(r"^#.*\n", text, re.MULTILINE))
    names = "|".join(map(re.escape, pins))
    versions = re.findall(
        rf"(?<![\w-])(?:{names})\s*[=<>~]*\s*v?\d\S*", comments, re.IGNORECASE
    )
    check(
        f"ci-constraints.txt: no comment gives a pin's version {versions}",
        not versions,
    )
    # "Attested (…): a, b." and then one "* name: role" line per unattested pin.
    attested = re.search(r"^#   - Attested [^:]*:([^.]*)\.$", comments, re.MULTILINE)
    listed = re.findall(r"[a-z0-9-]+", attested[1]) if attested else []
    listed += re.findall(r"^#     \* ([a-z0-9.-]+): ", comments, re.MULTILINE)
    check(
        "ci-constraints.txt: the provenance lists name each pin once "
        f"{sorted(set(listed) ^ set(pins))}",
        sorted(listed) == sorted(pins),
    )


_FLOOR_RE = re.compile(r"pyyaml\s*>=\s*([0-9]+(?:\.[0-9]+)*)(?:\s*,\s*<[0-9.]+)?")


def _pyyaml_floors(requirements: list[str]) -> list[str]:
    """The floor of each PyYAML requirement; "?" for one that isn't `>=X[,<Y]`."""
    return [
        m[1] if (m := _FLOOR_RE.fullmatch(req.strip())) else "?"
        for req in requirements
        if re.match(r"\s*pyyaml\b", req, re.IGNORECASE)
    ]


def _check_pyyaml_floor() -> None:
    """The package, the standalone tools and the READMEs state one PyYAML floor."""
    pyproject = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    floors = {"pyproject.toml": _pyyaml_floors(pyproject["project"]["dependencies"])}
    for tool in ("generate-peer-review", "generate-security-review", "mcp-review"):
        path = f"{tool}/requirements.txt"
        lines = (ROOT / path).read_text(encoding="utf-8").splitlines()
        floors[path] = _pyyaml_floors(lines)
    for path in ("README.md", "mcp-review/README.md"):
        code = re.findall(r"`([^`\n]+)`", (ROOT / path).read_text(encoding="utf-8"))
        floors[path] = _pyyaml_floors([c for c in code if re.search("[<>=~]", c)])
    package = floors["pyproject.toml"]
    check(
        f"every PyYAML floor is pyproject.toml's; move them together {floors}",
        len(package) == 1
        and package != ["?"]
        and all(found == package for found in floors.values()),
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
        # Coverage finds .pyw files under the source dirs too.
        ["git", "ls-files", "-z", "--", "*.py", "*.pyw"],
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
    # include_namespace_packages makes `coverage xml` parse every measured
    # file, run or not, and it fails on one that isn't valid Python.
    omit = run_cfg.get("omit", [])
    unparsable = []
    for path in tracked:
        if (
            not path
            or not path.startswith(tuple(measured))
            or any(fnmatch.fnmatch(str(ROOT / path), pat) for pat in omit)
        ):
            continue
        try:
            ast.parse((ROOT / path).read_bytes(), filename=path)
        except SyntaxError, ValueError:
            unparsable.append(path)
    check(
        "pyproject.toml: every measured Python file parses; a fixture that "
        f"doesn't belongs under tests/ {unparsable}",
        not unparsable,
    )


def _update_rule_ok(entry: dict) -> bool:
    """Targets staging, weekly, waits >=7 days for new versions, grouped."""
    cooldown = entry.get("cooldown") or {}
    return (
        entry.get("target-branch") == "staging"
        and entry.get("schedule", {}).get("interval") == "weekly"
        and isinstance(cooldown.get("default-days"), int)
        and cooldown["default-days"] >= 7
        and bool(entry.get("groups"))
    )


def _check_dependabot(dependabot: dict) -> None:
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
        check(
            f"dependabot.yml {d}: targets staging, weekly, >=7d cooldown, grouped",
            _update_rule_ok(by_dir.get(d, {})),
        )

    actions = [u for u in updates if u.get("package-ecosystem") == "github-actions"]
    check(
        "dependabot.yml github-actions: one rule for /, targets staging, weekly, "
        ">=7d cooldown, grouped",
        len(actions) == 1
        and actions[0].get("directory") == "/"
        and _update_rule_ok(actions[0]),
    )


def main() -> int:
    publish = yaml.safe_load(PUBLISH_YML.read_text(encoding="utf-8"))
    test_wf = yaml.safe_load(TEST_YML.read_text(encoding="utf-8"))
    dependabot = yaml.safe_load(DEPENDABOT_YML.read_text(encoding="utf-8"))

    _check_publish_workflow(publish)
    _check_coverage_gate(test_wf)
    _check_smoke_build(test_wf, publish)
    _check_pip_commands(test_wf, publish)
    _check_constraints()
    _check_pyyaml_floor()
    _check_coverage_config()
    _check_action_pin_detection()
    _check_dependabot(dependabot)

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
