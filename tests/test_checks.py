#!/usr/bin/env python3
"""Tests for vld8 check routing and diff sizing (vld8/checks.py).

Dependency-free (no pytest): run from the repo root with

    python tests/test_checks.py
"""

from __future__ import annotations

import ast
import contextlib
import errno
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vld8 import checks, findings, paths, trust  # noqa: E402

_results: list[tuple[str, bool]] = []


def check(name: str, cond: object) -> None:
    _results.append((name, bool(cond)))


def _expect_error(name: str, fn, *args, needle: str = "", **kwargs) -> None:
    try:
        fn(*args, **kwargs)
        check(name, False)
    except checks.ChecksError as exc:
        msg = str(exc)
        check(name, not needle or needle in msg)


def _run_cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "vld8", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
    )


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=repo,
        check=True,
        capture_output=True,
    )


def _init_git_repo(repo: Path, branch: str = "main") -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q", "-b", branch)
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")


@contextlib.contextmanager
def _fake_gh_on_path(tmp: Path) -> Iterator[Path]:
    """A ``gh`` in a directory put first on PATH, so tests don't need gh installed.

    It is only ever found, never run: the tests that use it mock the runner.
    """
    bin_dir = tmp / "fake-gh-bin"
    bin_dir.mkdir()
    gh = bin_dir / "gh"
    gh.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
    gh.chmod(0o755)
    path = os.pathsep.join([str(bin_dir), os.environ.get("PATH", "")])
    with mock.patch.dict(os.environ, {"PATH": path}):
        yield gh


def _commit_files(repo: Path, files: dict[str, str | bytes], msg: str) -> None:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", msg)


def test_assets_and_validation() -> None:
    check("PEER_GUIDANCE path exists", paths.PEER_GUIDANCE.is_file())
    check("SECURITY_GUIDANCE path exists", paths.SECURITY_GUIDANCE.is_file())
    check("no missing toolkit assets", paths.missing_assets() == [])

    for valid_path in ("a.py", "src/api/routes.ts", "dir with spaces/file.go"):
        check(
            f"accept valid rel path {valid_path!r}",
            checks.validate_repo_relative_path(valid_path) == valid_path,
        )

    for bad_path in (
        "",
        "/abs/path.py",
        "dir/",
        "../escape.py",
        "a/../b.py",
        "./a.py",
        "a/./b.py",
        "a//b.py",
        "a\\b.py",
        "C:foo.py",
        "a\x00b.py",
        "a\nb.py",
        "\x1b[31ma.py",
        "bad\ud800.py",
        "x" * 1025,
        123,
    ):
        _expect_error(
            f"reject unsafe rel path {checks.safe_error_text(bad_path)}",
            checks.validate_repo_relative_path,
            bad_path,
        )

    for valid_ref in ("main...HEAD", "HEAD~1..HEAD", "v1.0.0", "feat/x"):
        check(
            f"accept valid ref {valid_ref!r}",
            checks.validate_git_ref_or_range(valid_ref) == valid_ref,
        )

    for bad_ref in (
        "",
        "-n",
        "--upload-pack=evil",
        "-",
        "main HEAD",
        "main\nHEAD",
        "main\x00HEAD",
        "main\ud800",
        "x" * 1025,
        99,
    ):
        _expect_error(
            f"reject unsafe ref {checks.safe_error_text(bad_ref)}",
            checks.validate_git_ref_or_range,
            bad_ref,
        )

    check("validate_pr_number accepts 1", checks.validate_pr_number(1) == 1)
    for bad_pr in (0, -5, True, False, "1", None):
        _expect_error(
            f"reject invalid PR {bad_pr!r}",
            checks.validate_pr_number,
            bad_pr,
        )

    with tempfile.TemporaryDirectory(prefix="vld8-checks-repo-") as tmp:
        root = Path(tmp)
        sub = root / "my-repo"
        sub.mkdir()
        resolved, label = checks.resolve_repo_root(sub)
        check("resolve_repo_root returns resolved path", resolved == sub.resolve())
        check(
            "resolve_repo_root label omits host path",
            label == "my-repo" and "/" not in label,
        )
        _, dot_label = checks.resolve_repo_root(".")
        check("resolve_repo_root '.' preserves '.' label", dot_label == ".")

        f = root / "plain.txt"
        f.write_text("hi")
        _expect_error(
            "resolve_repo_root rejects missing dir",
            checks.resolve_repo_root,
            root / "missing",
        )
        _expect_error(
            "resolve_repo_root rejects file path",
            checks.resolve_repo_root,
            f,
        )
        _expect_error(
            "resolve_repo_root rejects control chars",
            checks.resolve_repo_root,
            "repo\x00name",
        )
        _expect_error(
            "resolve_repo_root rejects non-path type",
            checks.resolve_repo_root,
            123,  # type: ignore[arg-type]
        )

    hidden = "\x00\x1b\x85\u00ad\u034f\u115f\u200b\u2028\u202e\ufe0f\ufeff\U000e0041"
    check(
        "is_hidden_char takes controls, format characters and default ignorables",
        all(checks.is_hidden_char(ch) for ch in hidden)
        and not any(checks.is_hidden_char(ch) for ch in "aZ9 /\\é\u4e2d-_."),
    )
    sanitized = checks.safe_error_text("\x1b[31mboom\x1b[0m\nnext")
    check(
        "safe_error_text strips ANSI and escapes control chars",
        "\x1b" not in sanitized and "\\x0a" in sanitized and "boom" in sanitized,
    )


def test_repo_tree() -> None:
    """in_repo_tree finds the root by file identity and refuses every .git/."""
    with tempfile.TemporaryDirectory(prefix="vld8-checks-tree-") as tmp:
        base = Path(tmp).resolve()
        root = base / "repo"
        (root / "sub").mkdir(parents=True)
        (base / "alias").symlink_to("repo")
        check(
            "in_repo_tree takes the repo's files and refuses its .git/ in any case",
            checks.in_repo_tree(root / "src" / "a.py", root)
            and checks.in_repo_tree(root, root)
            and checks.in_repo_tree(root / ".github" / "x", root)
            and not checks.in_repo_tree(root / ".git" / "x", root)
            and not checks.in_repo_tree(root / ".GIT" / "x", root)
            and not checks.in_repo_tree(base / "other" / "x", root),
        )
        check(
            "in_repo_tree refuses a nested repository's .git/ too",
            not checks.in_repo_tree(root / "sub" / ".git" / "hooks" / "x", root)
            and not checks.in_repo_tree(root / "sub" / ".Git", root),
        )
        check(
            "repo_relative finds the root however it is spelled",
            checks.repo_relative(base / "alias" / "sub" / "x", root)
            == Path("sub") / "x"
            and not checks.in_repo_tree(base / "alias" / ".git" / "x", root)
            and checks.repo_relative(base / "other", root) is None
            and checks.repo_relative(base / "missing" / "x", base / "missing")
            == Path("x")
            and checks.repo_relative(base / "x", base / "missing") is None,
        )
        # A link to .git stands in for a name the filesystem takes for .git, as
        # HFS+ takes one with a zero-width joiner, which only identity catches.
        (root / ".git").mkdir()
        (root / "sub" / ".git").mkdir()
        (root / "sub" / "real").mkdir()
        (root / "rootlink").symlink_to(".git")
        (root / "sub" / "gitlink").symlink_to(".git")
        check(
            "in_repo_tree refuses a name that is a .git/ by file identity",
            not checks.in_repo_tree(root / "rootlink" / "hooks" / "x", root)
            and not checks.in_repo_tree(root / "sub" / "gitlink", root)
            and checks.in_repo_tree(root / "sub" / "real" / "x", root)
            and checks.in_repo_tree(root / "sub" / "new" / "x", root),
        )
        # A git directory kept elsewhere in the tree is refused by its layout,
        # as git tells one: HEAD, with objects and refs or a commondir, of any
        # type but a directory's, since git reads HEAD as a file. A directory
        # with only some of those is the repo's, and so is one whose HEAD is a
        # directory: on a filesystem that ignores case, Head/ beside Objects/
        # and Refs/ is found by git's names.
        split = base / "split"
        split.mkdir()
        _git(split, "init", "-q", f"--separate-git-dir={split / 'gitdir'}")
        projects = root / ".repo" / "projects" / "app.git"
        (projects / "refs").mkdir(parents=True)
        (projects / "HEAD").write_text("ref: refs/heads/main\n")
        (projects / "objects").symlink_to(root / ".repo" / "project-objects")
        worktree = root / "wt-admin"
        worktree.mkdir()
        (worktree / "HEAD").write_text("0" * 40 + "\n")
        (worktree / "commondir").write_text("../.git\n")
        for name, parts in {
            "only-head": ("HEAD",),
            "no-head": ("objects/", "refs/"),
            "no-refs": ("HEAD", "objects/"),
            "head-dir": ("HEAD/", "objects/", "refs/"),
            "cased-dirs": ("Head/", "Objects/", "Refs/"),
        }.items():
            for part in parts:
                target = root / "near" / name / part.rstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True)
                if part.endswith("/"):
                    target.mkdir()
                else:
                    target.write_text("ref: refs/heads/main\n")
        # A link is followed by git, so a HEAD that is one counts, wherever it
        # leads.
        linked_head = root / "near" / "linked-head"
        for part in ("objects", "refs"):
            (linked_head / part).mkdir(parents=True)
        (linked_head / "HEAD").symlink_to("refs")
        check(
            "in_repo_tree refuses a git directory kept elsewhere in the tree, by its "
            "layout, and takes a directory with only part of one, or with a "
            "directory for its HEAD",
            (split / "gitdir" / "HEAD").is_file()
            and not checks.in_repo_tree(linked_head / "x", root)
            and not checks.in_repo_tree(split / "gitdir" / "hooks" / "x", split)
            and not checks.in_repo_tree(split / "gitdir", split)
            and checks.in_repo_tree(split / "src" / "a.py", split)
            and not checks.in_repo_tree(projects / "config", root)
            and not checks.in_repo_tree(worktree / "x", root)
            and all(
                checks.in_repo_tree(root / "near" / name / "x", root)
                for name in (
                    "only-head",
                    "no-head",
                    "no-refs",
                    "head-dir",
                    "cased-dirs",
                )
            ),
        )
        joiner = root / ".g\u200dit"
        if joiner.exists():
            check(
                "in_repo_tree refuses .git spelled with a zero-width joiner, which "
                "this filesystem ignores",
                not checks.in_repo_tree(joiner / "hooks" / "x", root),
            )
        else:
            print("SKIP zero-width .git: this filesystem keeps the joiner")
        variant = base / "REPO"
        if variant.exists():
            check(
                "in_repo_tree takes a case variant of the root as the root",
                checks.repo_relative(variant / "sub", root) == Path("sub")
                and not checks.in_repo_tree(variant / ".git" / "x", root),
            )
        else:
            print("SKIP case-variant root: this filesystem is case-sensitive")


def test_globs_and_previews() -> None:
    cases = [
        ("App/Foo.swift", "App/**/*.swift", True),
        ("App/a/b/Foo.swift", "App/**/*.swift", True),
        ("Foo.swift", "**/*.swift", True),
        ("x/App/Foo.swift", "App/**/*.swift", False),
        ("macOS/A.entitlements", "**/macOS/**/*.entitlements", True),
        ("iOS/A.entitlements", "**/macOS/**/*.entitlements", False),
        ("src/index.ts", "**/*.ts", True),
        ("src/index.tsx", "**/*.ts", False),
        ("Dockerfile", "**/Dockerfile", True),
        ("services/api/Dockerfile.prod", "**/Dockerfile.*", True),
        ("dockerfile", "**/Dockerfile", True),
    ]
    bad = [(p, g) for p, g, want in cases if checks.glob_match(p, g) != want]
    check(f"glob_match handles recursive & case-insensitive globs {bad}", not bad)

    _expect_error(
        "glob_match rejects excessive '**/' expansion",
        checks.glob_match,
        "a/b",
        "**/".join(["x"] * 10),
    )

    sample = {
        "items": [
            {"id": "keep"},
            {"id": "p21", "preview": "2.1"},
            {"id": "old", "replaced_in": "2.1"},
        ]
    }
    check(
        "_apply_previews default keeps replaced_in and drops preview",
        checks._apply_previews(sample, frozenset())
        == {"items": [{"id": "keep"}, {"id": "old"}]},
    )
    check(
        "_apply_previews with milestone swaps entries",
        checks._apply_previews(sample, frozenset({"2.1"}))
        == {"items": [{"id": "keep"}, {"id": "p21"}]},
    )
    _expect_error(
        "_apply_previews rejects bad gate value",
        checks._apply_previews,
        {"items": [{"preview": 2.1}]},
    )
    _expect_error(
        "_apply_previews rejects conflicting gates",
        checks._apply_previews,
        {"items": [{"preview": "2.1", "replaced_in": "2.1"}]},
    )
    for label, bad_tree in (
        (
            "parent preview / child replaced_in",
            {"items": [{"preview": "2.1", "sub": {"replaced_in": "2.1"}}]},
        ),
        (
            "parent replaced_in / child preview",
            {"items": [{"replaced_in": "2.1", "sub": {"preview": "2.1"}}]},
        ),
        (
            "invalid gate inside inactive branch",
            {"items": [{"preview": "2.2", "sub": {"preview": 2.1}}]},
        ),
        ("top-level bad gate", {"preview": 2.1, "items": []}),
        (
            "top-level conflicting gates",
            {"preview": "2.1", "replaced_in": "2.1", "items": []},
        ),
    ):
        for enabled in (frozenset(), frozenset({"2.1"})):
            _expect_error(
                f"_apply_previews rejects {label} under {sorted(enabled)}",
                checks._apply_previews,
                bad_tree,
                enabled,
            )
    top_gated = {"preview": "2.1", "items": [{"id": "x"}]}
    check(
        "_apply_previews handles top-level and same-direction nested gates",
        checks._apply_previews(top_gated, frozenset()) == {}
        and checks._apply_previews(top_gated, frozenset({"2.1"}))
        == {"items": [{"id": "x"}]}
        and checks._apply_previews(
            {"items": [{"preview": "2.1", "sub": {"preview": "2.1", "id": "ok"}}]},
            frozenset({"2.1"}),
        )
        == {"items": [{"sub": {"id": "ok"}}]},
    )

    norm_code = checks._normalize_code_checks(
        [{"id": "c1", "title": "t", "kind": "hybrid", "tier": "fast"}]
    )
    norm_fa = checks._normalize_focus_areas(
        [{"area": "a", "description": "d", "lens": "correctness", "why": "because"}]
    )
    norm_sec = checks._normalize_security_checks(
        [{"id": "s1", "title": "t", "kind": "code", "tier": "fast"}]
    )
    check(
        "normalizers preserve optional kind, tier, and why fields",
        norm_code[0].get("kind") == "hybrid"
        and norm_code[0].get("tier") == "fast"
        and norm_fa[0].get("why") == "because"
        and norm_sec[0].get("kind") == "code"
        and norm_sec[0].get("tier") == "fast",
    )


def test_checks_changed() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-changed-") as tmp:
        repo = Path(tmp) / "sample-repo"
        repo.mkdir()
        outside = Path(tmp) / "outside_secret.py"
        outside.write_text("jwt.verify(token, secret)\n", encoding="utf-8")

        # Synthetic non-existent paths + unmatched README.md + duplicates.
        res_both = checks.select_checks(
            changed=[
                "src/app.py",
                "src/app.py",
                "services/api/Dockerfile.prod",
                "web/index.ts",
                "README.md",
            ],
            repo=repo,
        )
        check(
            "select_checks schemaVersion and metadata",
            res_both["schemaVersion"] == "1.0"
            and res_both["mode"] == "changed"
            and res_both["lens"] == "both"
            and res_both["repo"] == "sample-repo",
        )
        check(
            "changedPaths sorted and deduplicated",
            res_both["changedPaths"]
            == [
                "README.md",
                "services/api/Dockerfile.prod",
                "src/app.py",
                "web/index.ts",
            ],
        )
        check(
            "unmatchedPaths contains README.md only",
            res_both["unmatchedPaths"] == ["README.md"],
        )

        block_ids = [(b["lens"], b["category"], b["key"]) for b in res_both["blocks"]]
        check(
            "blocks deterministically ordered by (lens, category, key)",
            block_ids == sorted(block_ids)
            and ("code", "backend", "python") in block_ids
            and ("code", "backend", "node") in block_ids
            and ("code", "infrastructure", "docker") in block_ids
            and ("security", "backend", "python") in block_ids
            and ("security", "backend", "node") in block_ids
            and ("security", "infrastructure", "docker") in block_ids,
        )

        py_code = next(
            b
            for b in res_both["blocks"]
            if b["lens"] == "code" and b["key"] == "python"
        )
        check(
            "code block normalizes checks, focusAreas, changeTypeSignals",
            bool(py_code["checks"])
            and "failureMode" in py_code["checks"][0]
            and bool(py_code["focusAreas"])
            and bool(py_code["changeTypeSignals"])
            and py_code["matchedPaths"] == ["src/app.py"]
            and py_code["matchedContent"] == [],
        )
        py_sec = next(
            b
            for b in res_both["blocks"]
            if b["lens"] == "security" and b["key"] == "python"
        )
        check(
            "security block normalizes checklist keys",
            bool(py_sec["checks"])
            and "secureAlternative" in py_sec["checks"][0]
            and "severityIfFound" in py_sec["checks"][0]
            and "owasp" in py_sec["checks"][0],
        )

        # Lens filter: code only vs security only.
        res_code = checks.select_checks(changed=["src/app.py"], lens="code", repo=repo)
        check(
            "lens=code returns only code blocks",
            res_code["blocks"] and all(b["lens"] == "code" for b in res_code["blocks"]),
        )
        res_sec = checks.select_checks(
            changed=["src/app.py"], lens="security", repo=repo
        )
        check(
            "lens=security returns only security blocks",
            res_sec["blocks"]
            and all(b["lens"] == "security" for b in res_sec["blocks"]),
        )

        # Content-confirmed matching on disk + symlink rejection.
        (repo / "Sources").mkdir()
        (repo / "Sources" / "Store.swift").write_text(
            "import CloudKit\n", encoding="utf-8"
        )
        (repo / "Sources" / "Plain.swift").write_text(
            "package func helper() {}\nmodule Foo {}\n", encoding="utf-8"
        )
        (repo / "Sources" / "Mac.swift").write_text("import AppKit\n", encoding="utf-8")
        (repo / "auth.py").write_text(
            "def verify(t, k):\n    return jwt.verify(t, k)\n", encoding="utf-8"
        )
        (repo / "big.py").write_bytes(b"# " + b"a" * (1024 * 1024 + 16))
        (repo / "link.py").symlink_to(outside)
        outside_dir = Path(tmp) / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "nested.py").write_text("jwt.verify(a, b)\n", encoding="utf-8")
        (repo / "sublink").symlink_to(outside_dir)

        res_content = checks.select_checks(
            changed=[
                "Sources/Store.swift",
                "Sources/Plain.swift",
                "Sources/Mac.swift",
                "auth.py",
                "big.py",
                "link.py",
                "sublink/nested.py",
            ],
            repo=repo,
        )
        keys_code = {b["key"] for b in res_content["blocks"] if b["lens"] == "code"}
        keys_sec = {b["key"] for b in res_content["blocks"] if b["lens"] == "security"}

        check(
            "content-gated blocks match when confirmed and stay off otherwise",
            "swift" in keys_code
            and "cloudkit" in keys_code
            and "macos_app" in keys_code
            and "swiftui" not in keys_code
            and "apple_on_device_ai" not in keys_code
            and "swift_testing" not in keys_code
            and "go" not in keys_code
            and "java" not in keys_code,
        )
        ck_block = next(
            b
            for b in res_content["blocks"]
            if b["lens"] == "code" and b["key"] == "cloudkit"
        )
        check(
            "cloudkit scopes matchedPaths and records matchedContent",
            ck_block["matchedPaths"] == ["Sources/Store.swift"]
            and ck_block["matchedContent"]
            == [{"path": "Sources/Store.swift", "pattern": "^import CloudKit"}],
        )

        check("security matches auth.jwt on real auth.py", "jwt" in keys_sec)
        jwt_block = next(
            b
            for b in res_content["blocks"]
            if b["lens"] == "security" and b["key"] == "jwt"
        )
        check(
            "symlinks and oversized files never match detect_content",
            jwt_block["matchedPaths"] == ["auth.py"]
            and all(m["path"] == "auth.py" for m in jwt_block["matchedContent"]),
        )
        check(
            "a file too large to scan is reported in oversizedPaths",
            res_content["oversizedPaths"] == ["big.py"]
            and res_content["unsafePathCount"] == 0,
        )

        # #98 & #104: C/C++/Vue/Svelte sources and PyJWT usage match; lookalikes do not.
        (repo / "src").mkdir()
        (repo / "src" / "token.c").write_text(
            "int ok(const char *t) { return jwt.verify(t, key); }\n",
            encoding="utf-8",
        )
        (repo / "src" / "legacy.C").write_text(
            "void sign_tok(void) { jwt.sign(p, k); }\n",
            encoding="utf-8",
        )
        (repo / "src" / "oauth.h").write_text(
            'static const char *redirect_uri = "/cb";\n',
            encoding="utf-8",
        )
        (repo / "src" / "App.vue").write_text(
            "<script setup>\nconst tok = jwt.encode(p, k);\n</script>\n",
            encoding="utf-8",
        )
        (repo / "src" / "Db.svelte").write_text(
            '<script>\nconst m = "mongodb+srv://db.example.com";\n</script>\n',
            encoding="utf-8",
        )
        (repo / "fastapi_auth.py").write_text(
            "from jwt.exceptions import InvalidTokenError\n"
            "def read_tok(t, k):\n"
            "    return jwt.decode(t, k, algorithms=['HS256'])\n",
            encoding="utf-8",
        )
        (repo / "fastapi_from.py").write_text(
            "from jwt import decode\n",
            encoding="utf-8",
        )
        (repo / "not_jwt.py").write_text(
            "import jwt_helper\n"
            "s = '''\nimport\njwt\nfrom\njwt\nimport decode\n'''\n"
            "def encode(x):\n    return x\n",
            encoding="utf-8",
        )
        res_cov = checks.select_checks(
            changed=[
                "src/token.c",
                "src/legacy.C",
                "src/oauth.h",
                "src/App.vue",
                "src/Db.svelte",
                "fastapi_auth.py",
                "fastapi_from.py",
                "not_jwt.py",
            ],
            repo=repo,
            lens="security",
        )
        cov_by_key = {b["key"]: b for b in res_cov["blocks"]}
        check(
            "checks match C, Vue, Svelte, and PyJWT, skipping lookalikes (#98, #104)",
            {"jwt", "oauth", "mongodb"} <= set(cov_by_key)
            and cov_by_key["oauth"]["matchedPaths"] == ["src/oauth.h"]
            and cov_by_key["mongodb"]["matchedPaths"] == ["src/Db.svelte"]
            and set(cov_by_key["jwt"]["matchedPaths"])
            == {
                "src/token.c",
                "src/legacy.C",
                "src/App.vue",
                "fastapi_auth.py",
                "fastapi_from.py",
            },
        )

        # Validation errors.
        _expect_error(
            "reject both changed and diff_range",
            checks.select_checks,
            changed=["a.py"],
            diff_range="main..HEAD",
            repo=repo,
        )
        _expect_error(
            "reject neither changed nor diff_range",
            checks.select_checks,
            repo=repo,
        )
        _expect_error(
            "reject empty changed list",
            checks.select_checks,
            changed=[],
            repo=repo,
        )
        _expect_error(
            "reject invalid lens",
            checks.select_checks,
            changed=["a.py"],
            lens="bogus",
            repo=repo,
        )
        _expect_error(
            "reject unsafe changed path",
            checks.select_checks,
            changed=["../escape.py"],
            repo=repo,
        )


def test_checks_diff_and_subproc_errors() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-diff-checks-") as tmp:
        repo = Path(tmp) / "git-repo"
        _init_git_repo(repo)
        _commit_files(
            repo,
            {
                "db/migrations/001.sql": "CREATE TABLE users (id INT);\n",
                "app.py": "print(1)\n",
                "README.md": "hello\n",
            },
            "initial",
        )
        # Empty diff against HEAD..HEAD.
        empty_res = checks.select_checks(diff_range="HEAD..HEAD", repo=repo)
        check(
            "empty diff yields empty changedPaths and blocks",
            empty_res["mode"] == "diff"
            and empty_res["changedPaths"] == []
            and empty_res["unmatchedPaths"] == []
            and empty_res["blocks"] == [],
        )

        # Delete sql file + modify python + add doc file.
        (repo / "db" / "migrations" / "001.sql").unlink()
        _commit_files(
            repo,
            {
                "app.py": "print(2)\n",
                "docs/notes.txt": "note\n",
            },
            "delete sql and edit py",
        )
        diff_res = checks.select_checks(diff_range="HEAD~1..HEAD", repo=repo)
        check(
            "diff mode includes deleted files without failing on disk read",
            diff_res["changedPaths"]
            == ["app.py", "db/migrations/001.sql", "docs/notes.txt"]
            and diff_res["unmatchedPaths"] == ["docs/notes.txt"],
        )
        keys = {(b["lens"], b["key"]) for b in diff_res["blocks"]}
        check(
            "diff mode selects sql_general for deleted sql and python for py",
            ("code", "sql_general") in keys and ("code", "python") in keys,
        )

        # Bad git range and injection attempts.
        _expect_error(
            "diff mode rejects leading dash range",
            checks.select_checks,
            diff_range="--output=/tmp/x",
            repo=repo,
        )
        _expect_error(
            "diff mode handles failing git command cleanly",
            checks.select_checks,
            diff_range="nonexistent..HEAD",
            repo=repo,
        )

        # Subprocess error cases via mock.
        with mock.patch(
            "vld8.checks._run_bounded",
            side_effect=FileNotFoundError("no git"),
        ):
            _expect_error(
                "missing binary raises ChecksError",
                checks.select_checks,
                diff_range="HEAD~1..HEAD",
                repo=repo,
                needle="required command not found",
            )
        with mock.patch(
            "vld8.checks._run_bounded",
            side_effect=subprocess.TimeoutExpired(["git"], 60),
        ):
            _expect_error(
                "timed out subprocess raises ChecksError",
                checks.select_checks,
                diff_range="HEAD~1..HEAD",
                repo=repo,
                needle="timed out",
            )
        with mock.patch(
            "vld8.checks._run_bounded",
            return_value=subprocess.CompletedProcess(
                ["git"], 128, b"", b"\x1b[31mfatal error\x1b[0m\n"
            ),
        ):
            try:
                checks.select_checks(diff_range="HEAD~1..HEAD", repo=repo)
                check("sanitized subprocess stderr error", False)
            except checks.ChecksError as exc:
                msg = str(exc)
                check(
                    "sanitized subprocess stderr error",
                    "\x1b" not in msg and "fatal error" in msg,
                )

        real_run = checks._run_bounded

        def str_stdout(argv, **kwargs):
            if "diff" in argv:
                return subprocess.CompletedProcess(argv, 0, "a.py\x00", None)
            return real_run(argv, **kwargs)

        with mock.patch("vld8.checks._run_bounded", side_effect=str_stdout):
            str_res = checks.select_checks(diff_range="HEAD~1..HEAD", repo=repo)
            check(
                "subprocess str stdout handled cleanly",
                str_res["changedPaths"] == ["a.py"],
            )

        with mock.patch(
            "vld8.checks._run_bounded",
            return_value=subprocess.CompletedProcess(
                ["git"], 0, b"x" * (checks.MAX_COMMAND_STDOUT_BYTES + 1), b""
            ),
        ):
            _expect_error(
                "oversized subprocess stdout raises ChecksError",
                checks.select_checks,
                diff_range="HEAD~1..HEAD",
                repo=repo,
                needle="exceeds max",
            )


def test_run_command_bounds_output() -> None:
    """_run_command reads output as it arrives and stops at the cap."""

    def py(code: str) -> list[str]:
        return [sys.executable, "-c", code]

    # Without the cap this prints until the timeout, holding all of it.
    _expect_error(
        "endless stdout stops at the cap, not at the timeout",
        checks._run_command,
        py("import sys\nwhile True: sys.stdout.buffer.write(b'x' * 65536)"),
        cwd=ROOT,
        max_stdout_bytes=1000,
        timeout=30,
        needle="output exceeds max 1000 bytes",
    )
    # More stderr than a pipe holds, past the cap: it is drained, not left to
    # block the command, and the error keeps only the start.
    try:
        checks._run_command(
            py("import sys\nsys.stderr.buffer.write(b'e' * 300000); sys.exit(3)"),
            cwd=ROOT,
            max_stderr_bytes=100,
            timeout=30,
        )
        check("stderr past its cap is drained and cut", False)
    except checks.ChecksError as exc:
        check(
            "stderr past its cap is drained and cut",
            "exited with status 3" in str(exc) and len(str(exc)) < 400,
        )
    big = bytes(range(256)) * 2000
    check(
        "stdin larger than a pipe is written while stdout is read",
        checks._run_command(
            py("import sys\nsys.stdout.buffer.write(sys.stdin.buffer.read())"),
            cwd=ROOT,
            stdin=big,
        )
        == big,
    )
    check(
        "a command that ignores its stdin still succeeds",
        checks._run_command(py("print('ok')"), cwd=ROOT, stdin=b"x" * 300000)
        == b"ok\n",
    )
    # Blocks on an event nothing sets, so it only ends when killed.
    hang = py("import threading\nthreading.Event().wait()")
    spawned: list[subprocess.Popen] = []
    real_popen = subprocess.Popen

    def spy_popen(*args, **kwargs):
        spawned.append(real_popen(*args, **kwargs))
        return spawned[-1]

    with mock.patch("vld8.checks.subprocess.Popen", spy_popen):
        _expect_error(
            "a command that never exits times out",
            checks._run_command,
            hang,
            cwd=ROOT,
            timeout=0.2,
            needle="timed out",
        )
    check(
        "a timed-out command is killed and reaped",
        len(spawned) == 1 and spawned[0].poll() is not None,
    )
    # A reader thread that can't start must not leave the command running.
    real_start = threading.Thread.start
    starts: list[threading.Thread] = []

    def second_start_fails(self):
        starts.append(self)
        if len(starts) == 2:
            raise RuntimeError("can't start new thread")
        real_start(self)

    spawned.clear()
    with (
        mock.patch("vld8.checks.subprocess.Popen", spy_popen),
        mock.patch.object(threading.Thread, "start", second_start_fails),
    ):
        _expect_error(
            "a thread that can't start is a ChecksError, not a traceback",
            checks._run_command,
            hang,
            cwd=ROOT,
            timeout=30,
            needle="can't start new thread",
        )
    check(
        "a thread that can't start leaves the command killed and reaped",
        len(spawned) == 1
        and spawned[0].poll() is not None
        and spawned[0].stderr is not None
        and spawned[0].stderr.closed,
    )
    _expect_error(
        "an exit after closing stdout early still reports its status",
        checks._run_command,
        py("import os\nos.close(1); os._exit(5)"),
        cwd=ROOT,
        needle="exited with status 5",
    )
    _expect_error(
        "a missing command is reported by name",
        checks._run_command,
        ["vld8-no-such-command-x"],
        cwd=ROOT,
        needle="required command not found",
    )
    _expect_error(
        "a cwd that isn't a directory fails cleanly",
        checks._run_command,
        py("print(1)"),
        cwd=ROOT / "README.md",
        needle="failed",
    )


def test_streamed_output_and_snapshot_diffs() -> None:
    """A stdout sink sees all of a command's output; a snapshot diff is fixed."""

    def py(code: str) -> list[str]:
        return [sys.executable, "-c", code]

    got = bytearray()
    out = checks._run_command(
        py("import sys\nfor _ in range(64): sys.stdout.buffer.write(b'y' * 65536)"),
        cwd=ROOT,
        max_stdout_bytes=1000,
        timeout=30,
        stdout_sink=got.extend,
    )
    check(
        "a stdout sink is handed all the output, past the cap, and none is returned",
        out == b"" and bytes(got) == b"y" * (64 * 65536),
    )

    with tempfile.TemporaryDirectory(prefix="vld8-sink-") as tmp:
        pid_file = Path(tmp) / "pid"
        seen = [0]

        def full(chunk: bytes) -> None:
            seen[0] += len(chunk)
            if seen[0] > 100_000:
                raise ValueError("the sink is full")

        try:
            checks._run_command(
                py(
                    "import os, sys\n"
                    f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
                    "while True: sys.stdout.buffer.write(b'z' * 65536)"
                ),
                cwd=ROOT,
                timeout=30,
                stdout_sink=full,
            )
            raised = ""
        except ValueError as exc:
            raised = str(exc)
        pid = int(pid_file.read_text(encoding="utf-8"))
        try:
            os.kill(pid, 0)
            alive = True
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            alive = False
        check(
            "what a sink raises is raised, and the endless command is reaped",
            raised == "the sink is full" and not alive,
        )

    with tempfile.TemporaryDirectory(prefix="vld8-snapshot-") as tmp:
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "A = 1\n", "b.py": "B = 1\n"}, "base")
        (repo / "a.py").write_text("A = 2\nA2 = 3\n", encoding="utf-8")
        with checks.index_copy(repo) as (copy, _):
            env = {**os.environ, "GIT_INDEX_FILE": str(copy)}
            subprocess.run(
                ["git", "update-index", "-q", "--refresh"], cwd=repo, env=env
            )
            subprocess.run(
                ["git", "update-index", "a.py"], cwd=repo, env=env, check=True
            )
            snap = subprocess.run(
                ["git", "write-tree"],
                cwd=repo,
                env=env,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
        # Edits after the snapshot: b.py changes, a.py is deleted.
        (repo / "b.py").write_text("B = 2\n", encoding="utf-8")
        (repo / "a.py").unlink()
        index = repo / ".git" / "index"
        before = (index.read_bytes(), index.stat().st_mtime_ns)
        paths_now, _ = checks._git_changed_paths(repo, "HEAD")
        paths_snap, unsafe = checks._git_changed_paths(repo, "HEAD", snapshot=snap)
        stats, commits, _ = checks._git_diff_stats(repo, "HEAD", snapshot=snap)
        check(
            "a snapshot diff names what the saved tree changed, not later edits",
            paths_now == ["a.py", "b.py"]
            and paths_snap == ["a.py"]
            and unsafe == 0
            and [(e.path, e.additions, e.deletions) for e in stats] == [("a.py", 2, 1)]
            and commits == 0
            and (index.read_bytes(), index.stat().st_mtime_ns) == before,
        )
        _expect_error(
            "a snapshot goes with a single ref only",
            checks._git_changed_paths,
            repo,
            "HEAD..HEAD",
            snapshot=snap,
            needle="single ref",
        )
        _expect_error(
            "a snapshot is a tree id",
            checks._git_diff_stats,
            repo,
            "HEAD",
            snapshot="HEAD",
            needle="tree id",
        )
        with mock.patch.object(
            checks, "_scan_contents", wraps=checks._scan_contents
        ) as scan:
            routed = checks.select_checks(
                changed=["a.py"], lens="code", repo=repo, tree_ref=snap
            )
        check(
            "content routing reads a tree given as tree_ref",
            routed["changedPaths"] == ["a.py"]
            and scan.call_args.kwargs["tree_ref"] == snap,
        )
        _expect_error(
            "a tree_ref that names no tree is refused",
            checks.select_checks,
            changed=["a.py"],
            repo=repo,
            tree_ref="0" * 40,
            needle="to a tree",
        )


def test_unsafe_paths_and_root_component() -> None:
    """#168: names vld8 won't print are counted, and '.' is the root component."""
    with tempfile.TemporaryDirectory(prefix="vld8-unsafe-") as tmp:
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        _commit_files(
            repo,
            {
                "app/auth.py": "x = 1\n",
                "old\tname.py": "z = 1\n" * 5,
                paths.SERVICEMAP_FILE: json.dumps(
                    {
                        "components": [
                            {"name": "root", "path": "."},
                            {"name": "app", "path": "app"},
                        ]
                    }
                ),
            },
            "base",
        )
        _git(repo, "mv", "old\tname.py", "renamed.py")
        _commit_files(
            repo,
            {
                "app/auth.py": "def v(t, k):\n    return jwt.verify(t, k)\n",
                "tab\there.py": "t = 1\nt = 2\n",
                "back\\slash.py": "b = 1\n",
            },
            "unsafe names",
        )

        diff_res = checks.select_checks(diff_range="HEAD~1..HEAD", repo=repo)
        check(
            "names git allows but vld8 won't print are counted, not fatal",
            diff_res["changedPaths"] == ["app/auth.py", "renamed.py"]
            and diff_res["unsafePathCount"] == 2,
        )
        size_res = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo)
        check(
            "size counts unsafe files and their lines but doesn't list them",
            size_res["files"] == 4
            and size_res["listedFiles"] == 2
            and size_res["unsafePathCount"] == 2
            and size_res["additions"] == 2 + 2 + 1
            and {p["name"] for p in size_res["partitions"]} == {"app", "renamed.py"},
        )
        renamed = next(p for p in size_res["partitions"] if p["name"] == "renamed.py")
        check(
            "a rename from an unsafe name to a safe one is listed",
            renamed["files"] == 1 and renamed["additions"] == 0,
        )
        stats, unsafe = checks._parse_git_numstat_z(
            b"1\t2\tok.py\x003\t4\tbad\x1bname.py\x00-\t-\tbin\\ary\x00"
        )
        check(
            "numstat keeps lines of an unsafe file in the unsafe totals",
            [e.path for e in stats] == ["ok.py"]
            and unsafe
            == checks._UnsafeStats(files=2, additions=3, deletions=4, binary=1),
        )
        check(
            "a '.' component path is the root, which holds every path",
            checks._extract_component_prefixes(
                {"components": [{"name": "r", "path": "./"}]}
            )
            == [("", "r")]
            and checks.in_component("any/file.py", "")
            and checks.in_component("app/x.py", "app")
            and not checks.in_component("apps/x.py", "app"),
        )

        # A map of one root component, which the map skill writes for a
        # one-app repository, still splits a large diff by directory.
        (repo / paths.SERVICEMAP_FILE).write_text(
            json.dumps({"components": [{"name": "app", "path": "."}]}),
            encoding="utf-8",
        )
        _commit_files(
            repo,
            {
                f"{top}/{sub}/f{i}.py": f"V = {i}\n"
                for top, sub in (("src", "a"), ("src", "b"), ("lib", "c"))
                for i in range(40)
            }
            | {f"tests/d/t{i}.py": "T = 1\n" for i in range(40)},
            "many files",
        )
        wide = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo)
        check(
            "one root component still partitions a large diff by directory",
            wide["tier"] == "large"
            and wide["partitionRecommended"] is True
            and [(p["name"], p["files"]) for p in wide["partitions"]]
            == [
                ("lib/c", 40),
                ("src/a", 40),
                ("src/b", 40),
                ("tests/d", 40),
                (paths.SERVICEMAP_FILE, 1),
            ],
        )
        _commit_files(repo, {"bin\\ary.dat": b"\x00\x01\x02"}, "unsafe binary")
        unsafe_bin = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo)
        check(
            "an unsafe binary file counts in binaryFiles",
            unsafe_bin["binaryFiles"] == 1
            and unsafe_bin["listedFiles"] == 0
            and unsafe_bin["unsafePathCount"] == 1,
        )


def _rev(repo: Path, ref: str) -> str:
    return subprocess.run(
        ["git", "rev-parse", ref], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()


def test_resolve_commit_refuses_ambiguous_names() -> None:
    """A name a branch and a tag both answer to is refused; full names work."""
    with tempfile.TemporaryDirectory(prefix="vld8-ambig-") as tmp:
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "A = 1\n"}, "base")
        base = _rev(repo, "HEAD")
        _commit_files(repo, {"a.py": "A = 2\n"}, "other")
        other = _rev(repo, "HEAD")
        _git(repo, "checkout", "-q", "--detach", base)
        _git(repo, "branch", "-f", "main", base)
        # A tag named like a branch, on another commit.
        _git(repo, "tag", "main", other)
        both = "it can mean refs/tags/main or refs/heads/main"
        for ref in ("main", "main~0", "main^{commit}", "main@{0}"):
            _expect_error(
                f"{ref} is refused when a branch and a tag share its name",
                checks.resolve_commit,
                repo,
                ref,
                label="baseRef",
                needle=f"baseRef {ref} is ambiguous: {both}",
            )
        _expect_error(
            "a diff range whose base is ambiguous is refused",
            checks.select_checks,
            repo=repo,
            diff_range="main...HEAD",
            needle=both,
        )
        _expect_error(
            "review size refuses an ambiguous base too",
            checks.size_review,
            repo=repo,
            diff_range="main..HEAD",
            needle=both,
        )
        resolved = {
            ref: checks.resolve_commit(repo, ref)
            for ref in ("refs/heads/main", "refs/tags/main", "heads/main", "HEAD")
        }
        check(
            "full and qualified names resolve, each named in full",
            resolved["refs/heads/main"]
            == checks.ResolvedCommit(base, "refs/heads/main")
            and resolved["refs/tags/main"]
            == checks.ResolvedCommit(other, "refs/tags/main")
            and resolved["heads/main"] == checks.ResolvedCommit(base, "refs/heads/main")
            and resolved["HEAD"] == checks.ResolvedCommit(base, "HEAD"),
        )
        check(
            "a full object id and a suffixed full name resolve",
            checks.resolve_commit(repo, other) == checks.ResolvedCommit(other, None)
            and checks.resolve_commit(repo, "refs/tags/main~1")
            == checks.ResolvedCommit(base, "refs/tags/main~1"),
        )
        _expect_error(
            "a full ref name that doesn't exist isn't looked up anywhere else",
            checks.resolve_commit,
            repo,
            "refs/heads/feature",
            needle="refs/heads/feature to a commit: no ref has that name",
        )
        _git(repo, "tag", "refs/heads/feature", other)
        _expect_error(
            "nor under refs/tags/, where git would find it",
            checks.resolve_commit,
            repo,
            "refs/heads/feature",
            needle="no ref has that name",
        )

        # Unique short names are given to git in full, so a ref made later
        # can't take their place.
        _git(repo, "branch", "solo", other)
        solo = checks.resolve_commit(repo, "solo~1")
        check(
            "a unique short name resolves through its full name",
            solo == checks.ResolvedCommit(base, "refs/heads/solo~1"),
        )
        seen: list[list[str]] = []
        real_run = checks._run_command

        def spy(argv: list[str], **kwargs: Any) -> bytes:
            seen.append(argv)
            return real_run(argv, **kwargs)

        with mock.patch("vld8.checks._run_command", spy):
            checks.resolve_commit(repo, "solo")
        check(
            "git is asked for the commit of the full name, not the short one",
            any(argv[-1] == "refs/heads/solo^{commit}" for argv in seen),
        )

        short = base[:7]
        _git(repo, "tag", short, other)
        _expect_error(
            "an abbreviated commit id a tag also names is refused",
            checks.resolve_commit,
            repo,
            short,
            needle=f"it can mean refs/tags/{short} or an abbreviated object id",
        )
        _git(repo, "tag", "-d", short)
        check(
            "an abbreviated commit id no ref names resolves",
            checks.resolve_commit(repo, short) == checks.ResolvedCommit(base, None),
        )

        # A file in the git directory is read before refs/, as FETCH_HEAD is.
        _git(repo, "branch", "DEV", base)
        dev_ok = checks.resolve_commit(repo, "DEV")
        (repo / ".git" / "DEV").write_text(other + "\n", encoding="ascii")
        _expect_error(
            "a branch shadowed by a file in the git directory is refused",
            checks.resolve_commit,
            repo,
            "DEV",
            needle="it can mean refs/heads/DEV or another ref git finds for that name",
        )
        (repo / ".git" / "DEV").unlink()
        check(
            "an all-caps branch alone resolves",
            dev_ok == checks.ResolvedCommit(base, "refs/heads/DEV"),
        )
        _git(repo, "config", "core.warnAmbiguousRefs", "false")
        _expect_error(
            "the repository's config can't turn the check off",
            checks.resolve_commit,
            repo,
            "main",
            needle=both,
        )
        _git(repo, "symbolic-ref", "refs/remotes/up/HEAD", "refs/heads/solo")
        check(
            "a remote's name resolves through its HEAD",
            checks.resolve_commit(repo, "up")
            == checks.ResolvedCommit(other, "refs/remotes/up/HEAD"),
        )
        for ref, needle in (
            ("@{-1}", "@{-N} looks an earlier branch up by its short name"),
            ("main..HEAD", "expected a single ref, not a range"),
            ("no-such-ref", "cannot resolve no-such-ref to a commit: fatal: "),
        ):
            _expect_error(
                f"{ref} is refused", checks.resolve_commit, repo, ref, needle=needle
            )
        _expect_error(
            "git's own message says why a ref can't be resolved",
            checks.resolve_commit,
            Path(tmp),
            "HEAD",
            needle="cannot resolve HEAD to a commit: fatal: not a git repository",
        )
        with mock.patch(
            "vld8.checks._run_command",
            side_effect=checks.ChecksError("git timed out after 60s"),
        ):
            _expect_error(
                "a git that can't run is named in the error",
                checks.resolve_commit,
                repo,
                "HEAD",
                needle="cannot resolve HEAD to a commit: git timed out after 60s",
            )
        with mock.patch("vld8.checks._run_command", return_value=b"main\n"):
            _expect_error(
                "output that isn't a commit id is refused",
                checks.resolve_commit,
                repo,
                "HEAD",
                needle="unexpected commit id for HEAD",
            )
        with mock.patch(
            "vld8.checks._run_command",
            side_effect=checks.CommandFailedError(
                "git exited with status 128",
                stderr=b"\n  fatal: bad \xe2\x80\xaeref\n  hint: more\n",
            ),
        ):
            try:
                checks.resolve_commit(repo, "HEAD")
                msg = ""
            except checks.ChecksError as exc:
                msg = str(exc)
        check(
            "only the first line git printed is kept, escaped",
            msg == "cannot resolve HEAD to a commit: fatal: bad \\u202eref",
        )


def test_resolve_commit_object_ids_and_spellings() -> None:
    """Object ids follow the repository's hash; other spellings of a ref count."""
    with tempfile.TemporaryDirectory(prefix="vld8-spell-") as tmp:
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "A = 1\n"}, "base")
        base = _rev(repo, "HEAD")
        _commit_files(repo, {"a.py": "A = 2\n"}, "other")
        other = _rev(repo, "HEAD")
        _git(repo, "checkout", "-q", "--detach", base)
        _git(repo, "branch", "-f", "main", base)

        # In a SHA-1 repository, 64 hex digits are a ref name, not an id.
        long_name = (base * 2)[:64]
        _git(repo, "branch", long_name, base)
        _git(repo, "tag", long_name, other)
        _expect_error(
            "64 hex digits a branch and a tag share are refused in a SHA-1 repo",
            checks.resolve_commit,
            repo,
            long_name,
            needle=f"refs/tags/{long_name} or refs/heads/{long_name}",
        )
        _git(repo, "tag", base.upper(), other)
        check(
            "a full object id in capitals is one, whatever a tag of that name says",
            checks.resolve_commit(repo, base.upper())
            == checks.ResolvedCommit(base, None),
        )

        # git describe's form: git reads the id after -g when no ref has the name.
        described = f"v1-0-g{base[:7]}"
        check(
            "a name in git describe form resolves to its commit",
            checks.resolve_commit(repo, described) == checks.ResolvedCommit(base, None),
        )
        _git(repo, "tag", described, other)
        _expect_error(
            "a tag named in git describe form is refused",
            checks.resolve_commit,
            repo,
            described,
            needle=f"it can mean refs/tags/{described} or a commit id in git "
            "describe form",
        )
        # git reads describe output only as a commit, so a branch whose name
        # ends like one is no less unique for a blob whose id starts the same;
        # nor is a branch named in hex that starts no object's id.
        _git(repo, "update-ref", "refs/heads/ci-gcc13", base)
        _git(repo, "update-ref", "refs/heads/decafbad0000", base)
        check(
            "branches named like describe output or an id that no object has resolve",
            checks.resolve_commit(repo, "ci-gcc13")
            == checks.ResolvedCommit(base, "refs/heads/ci-gcc13")
            and checks.resolve_commit(repo, "decafbad0000")
            == checks.ResolvedCommit(base, "refs/heads/decafbad0000"),
        )
        data = b""
        for i in range(1_000_000):
            data = b"blob %d\n" % i
            header = b"blob %d\0" % len(data)
            if hashlib.sha1(header + data).hexdigest().startswith("cc13"):
                break
        blob = (
            subprocess.run(
                ["git", "hash-object", "-w", "--stdin"],
                cwd=repo,
                input=data,
                capture_output=True,
                check=True,
            )
            .stdout.decode()
            .strip()
        )
        check(
            "a branch named like describe output, with only a blob of that id",
            blob.startswith("cc13")
            and checks.resolve_commit(repo, "ci-gcc13")
            == checks.ResolvedCommit(base, "refs/heads/ci-gcc13"),
        )

        # A name no ref has exactly, which a case-insensitive file system
        # can make git read as a ref of another case.
        _expect_error(
            "a name that matches a ref only in another case is refused",
            checks.resolve_commit,
            repo,
            "Main",
            needle="baseRef Main is ambiguous: no ref has exactly that name, but "
            "on a case-insensitive file system git can take refs/heads/main for it",
            label="baseRef",
        )
        _git(repo, "update-ref", "refs/tags/MAIN", other)
        _expect_error(
            "every ref it matches in another case is named",
            checks.resolve_commit,
            repo,
            "Main",
            needle="git can take refs/tags/MAIN or refs/heads/main for it",
        )
        probe = repo / ".git" / "refs" / "tags" / "main"
        if probe.exists():
            # On this file system, looking refs/tags/main up finds MAIN.
            _expect_error(
                "a branch a tag of another case shadows is refused",
                checks.resolve_commit,
                repo,
                "main",
                needle="it can mean refs/heads/main or another ref git finds",
            )
        else:
            check(
                "a tag of another case doesn't shadow the branch here",
                checks.resolve_commit(repo, "main")
                == checks.ResolvedCommit(base, "refs/heads/main"),
            )
        _git(repo, "update-ref", "-d", "refs/tags/MAIN")

        # A file in the git directory that no ref matches is read as git reads
        # it, as FETCH_HEAD is; one that is a symbolic ref names another ref.
        (repo / ".git" / "PICKED_HEAD").write_text(other + "\n", encoding="ascii")
        check(
            "a ref file in the git directory resolves",
            checks.resolve_commit(repo, "PICKED_HEAD")
            == checks.ResolvedCommit(other, None),
        )
        (repo / ".git" / "PICKED_HEAD").write_text(
            "ref: refs/heads/main\n", encoding="ascii"
        )
        _expect_error(
            "one that points at a ref is refused",
            checks.resolve_commit,
            repo,
            "PICKED_HEAD",
            needle="PICKED_HEAD is ambiguous: no ref has exactly that name, but "
            "git finds another ref for it",
        )
        # Where git's own lookup finds more than one ref, it names none.
        with mock.patch("vld8.checks._symbolic_full_name", return_value=""):
            _expect_error(
                "a name git finds more than one ref for is refused",
                checks.resolve_commit,
                repo,
                "PICKED_HEAD",
                needle="git finds another ref for it",
            )
            check(
                "while an abbreviated id that no ref names still resolves",
                checks.resolve_commit(repo, base[:9])
                == checks.ResolvedCommit(base, None),
            )
        with mock.patch("vld8.checks._resolve_git", return_value="sha3\n"):
            _expect_error(
                "an object format vld8 doesn't know is refused",
                checks.resolve_commit,
                repo,
                base,
                needle=f"cannot resolve {base} to a commit: unknown object format",
            )

        # In a SHA-256 repository, 40 hex digits are an abbreviated id.
        wide = Path(tmp) / "sha256"
        wide.mkdir()
        _git(wide, "init", "-q", "-b", "main", "--object-format=sha256")
        _git(wide, "config", "user.email", "test@example.invalid")
        _git(wide, "config", "user.name", "Test")
        _commit_files(wide, {"a.py": "A = 1\n"}, "base")
        wide_base = _rev(wide, "HEAD")
        _commit_files(wide, {"a.py": "A = 2\n"}, "other")
        wide_other = _rev(wide, "HEAD")
        _git(wide, "tag", wide_base[:40], wide_other)
        _expect_error(
            "40 hex digits a tag also names are refused in a SHA-256 repo",
            checks.resolve_commit,
            wide,
            wide_base[:40],
            needle=f"refs/tags/{wide_base[:40]} or an abbreviated object id",
        )
        _git(wide, "tag", wide_base, wide_other)
        check(
            "a full SHA-256 id is one, whatever a tag of that name says",
            checks.resolve_commit(wide, wide_base)
            == checks.ResolvedCommit(wide_base, None),
        )


def test_resolve_commit_takes_names_as_given() -> None:
    """A branch named in NFD resolves as itself, beside a twin named in NFC."""
    nfd, nfc = "fe\u0301at", "f\u00e9at"
    with tempfile.TemporaryDirectory(prefix="vld8-given-") as tmp:
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        # As git init sets it on macOS, where git composes the names on its
        # command line, and those it reads from a directory, to NFC.
        _git(repo, "config", "core.precomposeunicode", "true")
        _commit_files(repo, {"a.py": "A = 1\n"}, "base")
        base = _rev(repo, "HEAD")
        _commit_files(repo, {"a.py": "A = 2\n"}, "other")
        other = _rev(repo, "HEAD")
        exact = ("-c", "core.precomposeunicode=false")
        _git(repo, *exact, "update-ref", f"refs/heads/{nfd}", base)
        alone = [checks.resolve_commit(repo, ref) for ref in (nfd, f"refs/heads/{nfd}")]
        # A file system that ignores the difference can't hold both names as
        # files, so the twins are packed.
        _git(repo, *exact, "pack-refs", "--all")
        _git(repo, *exact, "update-ref", f"refs/heads/{nfc}", other)
        _git(repo, *exact, "pack-refs", "--all")
        twins = [checks.resolve_commit(repo, ref) for ref in (nfd, nfc)]
        check(
            "a branch named in NFD resolves as itself, not as its NFC twin",
            alone
            == [
                checks.ResolvedCommit(base, f"refs/heads/{nfd}"),
                checks.ResolvedCommit(base, f"refs/heads/{nfd}"),
            ]
            and twins
            == [
                checks.ResolvedCommit(base, f"refs/heads/{nfd}"),
                checks.ResolvedCommit(other, f"refs/heads/{nfc}"),
            ],
        )


def test_toplevel_and_pinned_refs() -> None:
    """#162 and #168: --repo at the top level, refs pinned, strict reads."""
    oid_re = re.compile(r"^[0-9a-f]{40,64}\Z")
    with tempfile.TemporaryDirectory(prefix="vld8-pinned-") as tmp:
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        _commit_files(
            repo,
            {
                "app/auth.py": "x = 1\n",
                "sub/keep.txt": "k\n",
                paths.SERVICEMAP_FILE: json.dumps(
                    {
                        "components": [
                            {"name": "root", "path": "."},
                            {"name": "app", "path": "app"},
                        ]
                    }
                ),
            },
            "base",
        )
        _commit_files(
            repo,
            {
                "app/auth.py": "def v(t, k):\n    return jwt.verify(t, k)\n",
                "top.py": "t = 1\n",
            },
            "second",
        )

        # --repo naming a subdirectory works from the top level: working-tree
        # content is read at the path git printed, and the map is found.
        (repo / "app" / "auth.py").write_text(
            "def v(t, k):\n    return jwt.verify(t, k) or 1\n", encoding="utf-8"
        )
        sub_res = checks.select_checks(diff_range="HEAD", repo=repo / "sub")
        check(
            "a subdirectory --repo reads working-tree files from the top level",
            sub_res["changedPaths"] == ["app/auth.py"]
            and any(
                b["lens"] == "security" and b["key"] == "jwt" for b in sub_res["blocks"]
            )
            and sub_res["repo"] == repo.name,
        )
        sub_size = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo / "sub")
        check(
            "a subdirectory --repo finds the service map at the top level",
            {p["name"] for p in sub_size["partitions"]} == {"app", "top.py"},
        )
        top, _ = checks.resolve_repo_root(repo / "sub", toplevel=True)
        check(
            "resolve_repo_root(toplevel=True) is the top level", top == repo.resolve()
        )
        # Not a repository above it either, wherever the temporary folder is.
        with mock.patch.dict(
            os.environ, {"GIT_CEILING_DIRECTORIES": str(Path(tmp).resolve().parent)}
        ):
            outside, _ = checks.resolve_repo_root(Path(tmp), toplevel=True)
        check(
            "a directory in no working tree is used as given",
            outside == Path(tmp).resolve(),
        )
        bare = Path(tmp) / "bare.git"
        _git(Path(tmp), "clone", "-q", "--bare", str(repo), str(bare))
        bare_res = checks.select_checks(diff_range="HEAD~1..HEAD", repo=bare)
        check(
            "a range diff in a bare repository still works",
            bare_res["changedPaths"] == ["app/auth.py", "top.py"]
            and bare_res["repo"] == "bare.git",
        )

        # Both sides of a range are commit ids before the diff runs, and every
        # command for one diff names the same ones.
        ran: list[list[str]] = []
        real_cmd = checks._run_command

        def record(argv, **kwargs):
            ran.append(argv)
            return real_cmd(argv, **kwargs)

        with mock.patch("vld8.checks._run_command", record):
            checks.select_checks(diff_range="HEAD~1..HEAD", repo=repo)
            checks.size_review(diff_range="HEAD~1...HEAD", repo=repo)
        ranges = [
            argv[argv.index("--") - 1]
            for argv in ran
            if ("diff" in argv or "rev-list" in argv) and "--" in argv
        ]
        check(
            "diffs and commit counts run on pinned commit ids, not ref names",
            len(ranges) == 3
            and all(
                re.fullmatch(r"[0-9a-f]{40,64}\.\.\.?[0-9a-f]{40,64}", r)
                for r in ranges
            ),
        )
        _expect_error(
            "a range with two separators is refused",
            checks.select_checks,
            diff_range="HEAD~2..HEAD~1..HEAD",
            repo=repo,
            needle="invalid git diff range",
        )
        spaced_map = Path(tmp) / "spaced.json"
        spaced_map.write_text(
            "\n  "
            + json.dumps({"components": [{"name": "app", "path": "app"}]})
            + "\n\n",
            encoding="utf-8",
        )
        check(
            "a service map with leading and trailing whitespace is accepted",
            "app"
            in {
                p["name"]
                for p in checks.size_review(
                    diff_range="HEAD~1..HEAD", repo=repo, service_map=spaced_map
                )["partitions"]
            },
        )

        for kwargs, label in [
            ({"changed": ["app/auth.py"], "tree_ref": "HEAD:app"}, "tree_ref"),
            ({"diff_range": "HEAD~1..HEAD:app"}, "range target"),
            ({"diff_range": "HEAD:app"}, "single ref"),
        ]:
            _expect_error(
                f"a <rev>:<path> {label} is refused",
                checks.select_checks,
                repo=repo,
                needle="':' is not allowed",
                **kwargs,
            )
        _expect_error(
            "an unknown ref doesn't resolve to a commit",
            checks._resolve_commit,
            repo,
            "no-such-ref",
            needle="cannot resolve no-such-ref to a commit",
        )

        # Every content read uses the commit id the ref named at the start.
        read_refs: list[str] = []
        real_read = checks._tree_blobs

        def spy_read(repo_root, tree_ref, rels, **kwargs):
            read_refs.append(tree_ref)
            return real_read(repo_root, tree_ref, rels, **kwargs)

        with mock.patch("vld8.checks._tree_blobs", spy_read):
            pinned = checks.select_checks(
                changed=["app/auth.py"], repo=repo, tree_ref="HEAD"
            )
        check(
            "tree reads use the pinned commit id, not the ref name",
            read_refs
            and all(oid_re.match(ref) for ref in read_refs)
            and any(b["key"] == "jwt" for b in pinned["blocks"]),
        )
        seen: list[list[str]] = []
        real_run = checks._run_command

        def spy_run(argv, **kwargs):
            seen.append(argv)
            return real_run(argv, **kwargs)

        with mock.patch("vld8.checks._run_command", spy_run):
            _, commits, _ = checks._git_diff_stats(repo, "HEAD~1")
            tree_dir = checks._read_git_tree_regular_file(
                repo, "HEAD", "app", max_bytes=1024
            )
        rev_list = next(argv for argv in seen if "rev-list" in argv)
        check(
            "a single-ref commit count runs to a pinned HEAD",
            commits == 1
            and any(
                a.startswith("HEAD~1..") and oid_re.match(a.split("..", 1)[1])
                for a in rev_list
            ),
        )
        ls_tree = next(argv for argv in seen if "ls-tree" in argv)
        check(
            "ls-tree lists a directory as one entry, without -r",
            tree_dir is None and "-r" not in ls_tree,
        )

        with mock.patch.object(checks, "MAX_CONTENT_FILE_BYTES", 8):
            big_tree = checks.select_checks(
                changed=["app/auth.py"], repo=repo, tree_ref="HEAD"
            )
        check(
            "a git blob too large to scan is reported, not fatal",
            big_tree["oversizedPaths"] == ["app/auth.py"]
            and not any(b["key"] == "jwt" for b in big_tree["blocks"]),
        )
        # The repo's own map, too large, is ignored with a warning, as `review
        # prepare` ignores it: sizing goes on by directory.
        with mock.patch.object(checks, "MAX_SERVICEMAP_BYTES", 8):
            big_res = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo)
        check(
            "an oversized in-repo service map is ignored with a warning naming it",
            big_res["serviceMap"]["source"] == "none"
            and len(big_res["warnings"]) == 1
            and big_res["warnings"][0].startswith(
                "ignored base-ref service map: git tree file servicemap.json "
            )
            and "exceeds max 8 bytes" in big_res["warnings"][0]
            and {p["name"] for p in big_res["partitions"]} == {"app/auth.py", "top.py"},
        )
        dup_map = Path(tmp) / "dup.json"
        dup_map.write_text('{"components": [], "components": []}', encoding="utf-8")
        _expect_error(
            "a service map with a duplicate key is refused",
            checks.size_review,
            diff_range="HEAD~1..HEAD",
            repo=repo,
            service_map=dup_map,
            needle="duplicate JSON key",
        )
        # A map below schema 1.2 is read as 2.0.1 read it, with a warning, as
        # `vld8 map validate` warns.
        dup_map.write_text(
            '{"schema_version": "1.1.0", "components": [], '
            '"components": [{"name": "app", "path": "app"}]}',
            encoding="utf-8",
        )
        dup_res = checks.size_review(
            diff_range="HEAD~1..HEAD", repo=repo, service_map=dup_map
        )
        check(
            "a duplicate key in a map below schema 1.2 is a warning; the last value "
            "is read",
            dup_res["warnings"]
            == [
                "dup.json has a duplicate JSON key, which schema 1.2 refuses; as it "
                "declares an older schema, it is read as 2.0.1 read it, with the "
                "key's last value"
            ]
            and {p["name"] for p in dup_res["partitions"]} == {"app", "other"},
        )
        # The key isn't named: it may be a credential, and the text goes into
        # prepare.json, the prompt and size's output.
        token = "gh" + "p_" + "A1b2C3d4" * 4
        for version in ("1.2.0", "1.1.0"):
            dup_map.write_text(
                f'{{"schema_version": "{version}", "components": [], '
                f'"{token}": 1, "{token}": 2}}',
                encoding="utf-8",
            )
            try:
                token_res = checks.size_review(
                    diff_range="HEAD~1..HEAD", repo=repo, service_map=dup_map
                )
                token_text = json.dumps(token_res["warnings"])
            except checks.ChecksError as exc:
                token_text = str(exc)
            check(
                f"a duplicate key is never named, so a credential isn't ({version})",
                "duplicate JSON key" in token_text
                and "A1b2C3d4" not in token_text
                and (version == "1.1.0") == token_text.startswith("["),
            )
        # NaN or Infinity is refused from schema 1.2, and read as a number, with
        # a warning, below it.
        for version in ("1.2.0", "1.1.0"):
            dup_map.write_text(
                f'{{"schema_version": "{version}", "components": [], "x": NaN, '
                '"y": -Infinity}',
                encoding="utf-8",
            )
            try:
                nan_res = checks.size_review(
                    diff_range="HEAD~1..HEAD", repo=repo, service_map=dup_map
                )
                nan_text = json.dumps(nan_res["warnings"])
            except checks.ChecksError as exc:
                nan_text = str(exc)
            expected = (
                "invalid JSON in dup.json: non-standard JSON constant NaN"
                if version == "1.2.0"
                else json.dumps(
                    [
                        "dup.json has a non-standard JSON constant NaN, which schema "
                        "1.2 refuses; as it declares an older schema, it is read as "
                        "2.0.1 read it, with NaN as a number"
                    ]
                )
            )
            check(
                f"NaN is refused from schema 1.2, and a warning below ({version})",
                nan_text == expected,
            )
        _expect_error(
            "a NUL byte in an explicit file path is a ChecksError",
            checks._read_explicit_regular_file,
            Path("a\x00b.json"),
            max_bytes=10,
            label="service map",
            needle="cannot access service map",
        )


def test_format_characters_in_git_paths() -> None:
    """Real names with a ZWNJ or VS16 pass; a bidi control is counted."""
    zwnj = "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645.py"
    vs16 = "notes \u2764\ufe0f.md"
    with tempfile.TemporaryDirectory(prefix="vld8-format-") as tmp:
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "A = 1\n"}, "base")
        _commit_files(repo, {zwnj: "Z = 1\n", vs16: "notes\n"}, "names")
        res = checks.select_checks(diff_range="HEAD~1..HEAD", repo=repo)
        size = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo)
        check(
            "names with a ZWNJ or VS16 pass checks --diff and review size",
            res["changedPaths"] == sorted([zwnj, vs16])
            and size["files"] == 2
            and sorted(p["name"] for p in size["partitions"]) == sorted([zwnj, vs16]),
        )
        _commit_files(repo, {"a\u202eyp.exe": "x\n"}, "bidi")
        res = checks.select_checks(diff_range="HEAD~1..HEAD", repo=repo)
        size = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo)
        check(
            "a name with a bidi control is counted as unsafe, not listed",
            res["changedPaths"] == []
            and res["unsafePathCount"] == 1
            and size["unsafePathCount"] == 1
            and size["files"] == 1
            and not size["partitions"],
        )


def test_size_diff_tiers_renames_binary_and_servicemap() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-size-diff-") as tmp:
        repo = Path(tmp) / "sized-repo"
        _init_git_repo(repo)
        _commit_files(
            repo,
            {
                "services/api/old.py": "\n".join(f"line_{i} = {i}" for i in range(20))
                + "\n",
                "services/api-v2/keep.py": "v = 1\n",
                "apps/worker/job.py": "j = 1\n",
                "bin/data.bin": b"\x00\x01\x02\x03",
                "README.md": "root\n",
            },
            "base",
        )

        # Small diff with rename + binary + prefix boundary check.
        _git(repo, "checkout", "-qb", "feat")
        (repo / "services/api/old.py").rename(repo / "services/api/renamed.py")
        _commit_files(
            repo,
            {
                "services/api-v2/keep.py": "v = 1\nv2 = 2\nv3 = 3\n",
                "apps/worker/job.py": "j = 1\nj2 = 2\n",
                "bin/data.bin": b"\x00\x01\x02\x04\xff",
                "README.md": "root\nmore\n",
            },
            "feat commit",
        )

        # Move main ahead by 25 commits: main...feat counts only feat's 1 commit.
        _git(repo, "checkout", "-q", "main")
        for idx in range(25):
            _commit_files(repo, {"main_only.txt": f"{idx}\n"}, f"main {idx}")
        _git(repo, "checkout", "-q", "feat")

        small_res = checks.size_review(diff_range="main...feat", repo=repo)
        check(
            "small diff counts files, binary, lines, and right-only commits",
            small_res["schemaVersion"] == "1.0"
            and small_res["mode"] == "diff"
            and small_res["target"] == "main...feat"
            and small_res["files"] == 5
            and small_res["listedFiles"] == 5
            and small_res["filesTruncated"] is False
            and small_res["binaryFiles"] == 1
            and small_res["additions"] == 4
            and small_res["deletions"] == 0
            and small_res["commits"] == 1
            and small_res["tier"] == "small"
            and small_res["strategy"] == "single-unit"
            and small_res["partitionRecommended"] is False
            and small_res["reasons"] == [],
        )
        part_names = [p["name"] for p in small_res["partitions"]]
        check(
            "default 2-segment partitions include rename dest & root file",
            "services/api" in part_names
            and "services/api-v2" in part_names
            and "apps/worker" in part_names
            and "bin/data.bin" in part_names
            and "README.md" in part_names,
        )
        check(
            "partitions sorted by (-additions, -files, name)",
            small_res["partitions"][0]["name"] == "services/api-v2"
            and small_res["partitions"][0]["additions"] == 2,
        )

        # Auto-discovered servicemap.json (plus prefix boundary & stub skip).
        sm_payload = {
            "schema_version": "1.2.0",
            "components": [
                {
                    "id": "svc-api",
                    "name": "api",
                    "type": "service",
                    "path": "services/api",
                },
                {
                    "id": "svc-api-sub",
                    "name": "api-sub",
                    "type": "service",
                    "path": "services/api/sub",
                },
                {
                    "id": "app-worker",
                    "name": "worker",
                    "type": "app",
                    "path": "apps/worker",
                },
                {
                    "id": "ext-skip",
                    "name": "ext",
                    "type": "external",
                    "path": "README.md",
                },
                {
                    "id": "stub-skip",
                    "name": "stub",
                    "type": "service",
                    "path": "services/api-v2",
                    "stub": True,
                },
            ],
        }
        # The repo's own map is read where `review prepare` reads it: at the
        # diff's base, main here, not in the working tree.
        sm_file = repo / "servicemap.json"
        _git(repo, "checkout", "-q", "main")
        _commit_files(repo, {"servicemap.json": json.dumps(sm_payload)}, "map")
        _git(repo, "checkout", "-q", "feat")
        main_oid = subprocess.run(
            ["git", "rev-parse", "main"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        sm_file.write_text(
            json.dumps({"components": [{"name": "unused", "path": "apps"}]}),
            encoding="utf-8",
        )
        sm_res = checks.size_review(diff_range="main...feat", repo=repo)
        sm_parts = {p["name"]: p for p in sm_res["partitions"]}
        check(
            "servicemap assigns longest prefix without 'api-v2' bleed",
            set(sm_parts) == {"api", "worker", "other"}
            and sm_parts["api"]["files"] == 1
            and sm_parts["worker"]["files"] == 1
            and sm_parts["other"]["files"] == 3,
        )
        check(
            "size reads the map at the diff's base, as prepare does, not the "
            "working tree's",
            sm_res["serviceMap"]
            == {"source": "base-ref", "ref": main_oid, "path": "servicemap.json"}
            and sm_res["warnings"] == [],
        )
        sm_file.unlink()
        rev_res = checks.size_review(diff_range="feat..main", repo=repo)
        check(
            "a base without a map sizes by directory, and says no map was read",
            rev_res["serviceMap"]["source"] == "none"
            and rev_res["warnings"] == []
            and "other" not in {p["name"] for p in rev_res["partitions"]},
        )

        # A symlinked servicemap.json at the base is ignored, with a warning:
        # no vld8 command reads a map through one.
        outside_sm = Path(tmp) / "outside_sm.json"
        outside_sm.write_text(
            json.dumps(
                {
                    "components": [
                        {
                            "id": "svc-leak",
                            "name": "leaked-svc",
                            "path": "services/api-v2",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        _git(repo, "checkout", "-q", "main")
        sm_file.unlink()
        sm_file.symlink_to(outside_sm)
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "map link")
        _git(repo, "checkout", "-q", "feat")
        sym_res = checks.size_review(diff_range="main...feat", repo=repo)
        check(
            "a symlinked servicemap.json at the base is not followed, and says so",
            all(p["name"] != "leaked-svc" for p in sym_res["partitions"])
            and sym_res["serviceMap"]["source"] == "none"
            and sym_res["warnings"]
            == [
                "ignored base-ref service map: servicemap.json is a symlink, "
                "and vld8 reads no service map through one"
            ],
        )

        # Explicit --service-map with root_path/paths + error cases.
        explicit_sm = Path(tmp) / "explicit.json"
        explicit_sm.write_text(
            json.dumps(
                {
                    "components": [
                        {
                            "id": "svc-api",
                            "name": "api-explicit",
                            "paths": ["services/api"],
                        },
                        {
                            "id": "app-w",
                            "name": "worker-explicit",
                            "root_path": "apps/worker",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        exp_res = checks.size_review(
            diff_range="main...feat", repo=repo, service_map=explicit_sm
        )
        check(
            "explicit --service-map supports paths and root_path",
            {"api-explicit", "worker-explicit", "other"}
            == {p["name"] for p in exp_res["partitions"]},
        )
        # A leading "./", which 2.0.1's crawls wrote, names the same path, as
        # `vld8 map validate` reads it; "./.." and ".//x" are still refused.
        dot_sm = Path(tmp) / "dot.json"
        dot_sm.write_text(
            json.dumps(
                {
                    "components": [
                        {
                            "id": "svc-api",
                            "name": "api-explicit",
                            "paths": ["./services/api"],
                        },
                        {
                            "id": "app-w",
                            "name": "worker-explicit",
                            "root_path": " ././apps/worker/",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        dot_res = checks.size_review(
            diff_range="main...feat", repo=repo, service_map=dot_sm
        )
        check(
            "a component path with a leading './' partitions as the plain path",
            [(p["name"], p["files"]) for p in dot_res["partitions"]]
            == [(p["name"], p["files"]) for p in exp_res["partitions"]],
        )
        # A path vld8 won't take is left out of its component, with a warning
        # that names the map, the component and the path; sizing goes on.
        for bad_dot in ("./../escape", ".//services/api"):
            dot_sm.write_text(
                json.dumps(
                    {
                        "components": [
                            {"id": "x", "name": "x", "paths": [bad_dot, "apps"]}
                        ]
                    }
                ),
                encoding="utf-8",
            )
            bad_dot_res = checks.size_review(
                diff_range="main...feat", repo=repo, service_map=dot_sm
            )
            check(
                f"service map component path {bad_dot!r} is ignored with a warning",
                len(bad_dot_res["warnings"]) == 1
                and bad_dot_res["warnings"][0].startswith(
                    f"dot.json: ignored components[0].paths[0] {bad_dot}: path must "
                )
                and {p["name"] for p in bad_dot_res["partitions"]} == {"x", "other"},
            )

        _expect_error(
            "missing explicit --service-map fails",
            checks.size_review,
            diff_range="main...feat",
            repo=repo,
            service_map=Path(tmp) / "missing.json",
        )
        sym_explicit = Path(tmp) / "sym_explicit.json"
        sym_explicit.symlink_to(explicit_sm)
        _expect_error(
            "symlink explicit --service-map rejected",
            checks.size_review,
            diff_range="main...feat",
            repo=repo,
            service_map=sym_explicit,
        )
        bad_json_sm = Path(tmp) / "bad.json"
        bad_json_sm.write_text("{not json", encoding="utf-8")
        _expect_error(
            "invalid JSON service map fails",
            checks.size_review,
            diff_range="main...feat",
            repo=repo,
            service_map=bad_json_sm,
        )
        bad_prefix_sm = Path(tmp) / "bad_prefix.json"
        bad_prefix_sm.write_text(
            json.dumps(
                {
                    "components": [
                        {"id": "x", "name": "x", "path": "../escape"},
                        {"id": "w", "name": "worker", "path": "apps/worker"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        bad_prefix_res = checks.size_review(
            diff_range="main...feat", repo=repo, service_map=bad_prefix_sm
        )
        check(
            "service map with '../' component path: the path is ignored, with a "
            "warning, and the other components are used",
            bad_prefix_res["warnings"]
            == [
                "bad_prefix.json: ignored components[0].path ../escape: path must "
                "not contain empty, '.', or '..' segments"
            ]
            and {p["name"] for p in bad_prefix_res["partitions"]}
            == {"worker", "other"},
        )
        dir_sm = Path(tmp) / "dir_sm"
        dir_sm.mkdir()
        _expect_error(
            "directory passed as --service-map rejected",
            checks.size_review,
            diff_range="main...feat",
            repo=repo,
            service_map=dir_sm,
        )
        big_sm = Path(tmp) / "big_sm.json"
        big_sm.write_bytes(b" " * 65)
        with mock.patch.object(checks, "MAX_SERVICEMAP_BYTES", 64):
            _expect_error(
                "oversized --service-map rejected",
                checks.size_review,
                diff_range="main...feat",
                repo=repo,
                service_map=big_sm,
            )
        deep_sm = Path(tmp) / "deep_sm.json"
        deep_sm.write_text(
            '{"components": '
            + "[" * checks.MAX_SERVICEMAP_DEPTH
            + "]" * checks.MAX_SERVICEMAP_DEPTH
            + "}",
            encoding="utf-8",
        )
        _expect_error(
            "a --service-map nested past the validator's depth cap is refused",
            checks.size_review,
            diff_range="main...feat",
            repo=repo,
            service_map=deep_sm,
            needle=f"deep_sm.json nests more than {checks.MAX_SERVICEMAP_DEPTH} levels",
        )
        deep_sm.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
        _expect_error(
            "a --service-map nested past the recursion limit is refused, not a "
            "traceback",
            checks.size_review,
            diff_range="main...feat",
            repo=repo,
            service_map=deep_sm,
            needle="nests more than",
        )
        list_sm = Path(tmp) / "list_sm.json"
        list_sm.write_text("[]", encoding="utf-8")
        _expect_error(
            "non-object service map JSON rejected",
            checks.size_review,
            diff_range="main...feat",
            repo=repo,
            service_map=list_sm,
        )
        bad_comps_sm = Path(tmp) / "bad_comps.json"
        bad_comps_sm.write_text('{"components": "nope"}', encoding="utf-8")
        _expect_error(
            "non-array components in service map rejected",
            checks.size_review,
            diff_range="main...feat",
            repo=repo,
            service_map=bad_comps_sm,
        )
        id_only_sm = Path(tmp) / "id_only_sm.json"
        id_only_sm.write_text(
            json.dumps(
                {
                    "components": [
                        {"id": "svc-only-id", "path": "apps/worker"},
                        {"id": "dot-root", "name": "root", "path": "."},
                    ]
                }
            ),
            encoding="utf-8",
        )
        id_only_res = checks.size_review(
            diff_range="main...feat", repo=repo, service_map=id_only_sm
        )
        # #262: a component at the repository root holds every file. The
        # files only it holds are split by directory, as with a map whose only
        # component is the root: a root app's own files are code like any
        # other, and lumping them into one "root" or "other" bucket would make
        # the largest partition the least focused one. "other" is for files no
        # component holds, which a map without a root leaves (the explicit map
        # above). These names are pinned, so a change to them is a decision.
        check(
            "component without name falls back to id; files only the root "
            "component holds are partitioned by directory",
            [(p["name"], p["files"]) for p in id_only_res["partitions"]]
            == [
                ("services/api-v2", 1),
                ("README.md", 1),
                ("svc-only-id", 1),
                ("bin/data.bin", 1),
                ("services/api", 1),
            ],
        )
        single_ref_res = checks.size_review(diff_range="HEAD~1", repo=repo)
        check(
            "single-ref diff counts commits from ref..HEAD",
            single_ref_res["commits"] == 1,
        )
        _expect_error(
            "size_review rejects missing mode",
            checks.size_review,
            repo=repo,
        )
        _expect_error(
            "size_review rejects both diff and pr",
            checks.size_review,
            diff_range="HEAD~1..HEAD",
            pr_number=1,
            repo=repo,
        )

        # Medium (50 files) & Large (>150 files) + Commit threshold (>20 commits).
        _git(repo, "checkout", "-qb", "sizing-tests")
        _commit_files(
            repo,
            {f"pkg/mod_{i:03d}.py": f"x = {i}\n" for i in range(50)},
            "50 files",
        )
        med_res = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo)
        check(
            "50 files classifies as medium single-unit-sorted",
            med_res["files"] == 50
            and med_res["tier"] == "medium"
            and med_res["strategy"] == "single-unit-sorted"
            and med_res["partitionRecommended"] is False
            and med_res["reasons"] == ["files >= 50"],
        )

        _commit_files(
            repo,
            {f"bulk/f_{i:03d}.py": f"y = {i}\n" for i in range(151)},
            "151 files",
        )
        large_files_res = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo)
        check(
            "151 files classifies as large partition",
            large_files_res["files"] == 151
            and large_files_res["tier"] == "large"
            and large_files_res["strategy"] == "partition"
            and large_files_res["partitionRecommended"] is True
            and large_files_res["reasons"] == ["files > 150"],
        )

        # 21 commits -> large even with 1 file.
        _git(repo, "checkout", "-qb", "many-commits")
        for c in range(21):
            _commit_files(repo, {"counter.txt": f"{c}\n"}, f"c{c}")
        large_commits_res = checks.size_review(diff_range="HEAD~21..HEAD", repo=repo)
        check(
            "21 commits classifies as large with commits > 20 reason",
            large_commits_res["commits"] == 21
            and large_commits_res["files"] == 1
            and large_commits_res["tier"] == "large"
            and large_commits_res["partitionRecommended"] is True
            and large_commits_res["reasons"] == ["commits > 20"],
        )

        # Direct parser checks for git numstat -z edge cases.
        _expect_error(
            "numstat rejects malformed record",
            checks._parse_git_numstat_z,
            b"badrecord\x00",
        )
        _expect_error(
            "numstat rejects truncated rename record",
            checks._parse_git_numstat_z,
            b"1\t0\t\x00only_old\x00",
        )
        _expect_error(
            "numstat rejects negative count",
            checks._parse_git_numstat_z,
            b"-1\t0\ta.py\x00",
        )
        _expect_error(
            "numstat rejects non-integer count",
            checks._parse_git_numstat_z,
            b"abc\t0\ta.py\x00",
        )


def test_service_map_policy() -> None:
    """The one map policy every review command reads a service map by.

    A map of several repositories is narrowed to this checkout's components,
    named as `vld8 map hash` names the checkout; each component, path or map
    left out is named in a warning; a map without components is no
    components; and the repo's own map is read at the base, never through a
    symlink, nor when it is anything but a regular file.
    """
    with tempfile.TemporaryDirectory(prefix="vld8-sm-policy-") as tmp:
        repo = Path(tmp) / "alpha"
        _init_git_repo(repo)
        _commit_files(
            repo, {"services/api/a.py": "a\n", "apps/web/w.ts": "w\n"}, "base"
        )
        _commit_files(
            repo, {"services/api/a.py": "a\nb\n", "apps/web/w.ts": "w\nx\n"}, "change"
        )
        two_repos = {
            "schema_version": "1.2.0",
            "repositories": [{"name": "alpha"}, {"name": "beta"}],
            "components": [
                {"id": "svc-api", "name": "api", "path": "services/api"},
                {
                    "id": "app-web",
                    "name": "web",
                    "source_repo": "beta",
                    "path": "apps/web",
                },
                {
                    "id": "svc-a",
                    "name": "alpha-web",
                    "source_repo": "alpha",
                    "path": "apps/web",
                },
            ],
        }
        sm = Path(tmp) / "two.json"
        sm.write_text(json.dumps(two_repos), encoding="utf-8")
        res = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo, service_map=sm)
        check(
            "another repository's components are ignored, with a counted warning",
            {p["name"] for p in res["partitions"]} == {"api", "alpha-web"}
            and res["warnings"]
            == [
                "two.json: ignored 1 component(s) of other repositories than this "
                "one (alpha)"
            ],
        )
        # The origin remote names the checkout first, as `vld8 map hash` names it.
        _git(repo, "remote", "add", "origin", "https://example.invalid/org/beta.git")
        res = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo, service_map=sm)
        check(
            "the origin remote names this checkout among the map's repositories",
            {p["name"] for p in res["partitions"]} == {"api", "web"}
            and res["warnings"][0].endswith("than this one (beta)"),
        )
        _git(repo, "remote", "remove", "origin")
        two_repos["repositories"] = [{"name": "beta"}, {"name": "gamma"}]
        sm.write_text(json.dumps(two_repos), encoding="utf-8")
        res = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo, service_map=sm)
        check(
            "a checkout the map can't name keeps every component, with a warning",
            {p["name"] for p in res["partitions"]} == {"api", "alpha-web"}
            and res["warnings"]
            == [
                "two.json names several repositories, and vld8 can't tell which one "
                "this checkout is from its origin remote or its directory's name, so "
                "the components of every repository are used"
            ],
        )
        # Below schema 1.1, there is one repository, so nothing is left out.
        two_repos["schema_version"] = "1.0.0"
        sm.write_text(json.dumps(two_repos), encoding="utf-8")
        res = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo, service_map=sm)
        check(
            "a map below schema 1.1 isn't narrowed by repository",
            res["warnings"] == [],
        )

        # Past MAX_SERVICEMAP_NAMED, what is left out is counted, not named.
        many = {
            "components": [
                {"id": f"c{i}", "name": f"c{i}", "path": f"../x{i}"} for i in range(13)
            ]
        }
        sm.write_text(json.dumps(many), encoding="utf-8")
        res = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo, service_map=sm)
        check(
            "warnings name the first components left out and count the rest",
            len(res["warnings"]) == checks.MAX_SERVICEMAP_NAMED + 1
            and res["warnings"][-1]
            == "two.json: ignored 3 more component(s) or component path(s)"
            and {p["name"] for p in res["partitions"]} == {"services/api", "apps/web"},
        )
        sm.write_text('{"schema_version": "1.2.0"}', encoding="utf-8")
        res = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo, service_map=sm)
        check(
            "a map without components has none, as the generators read it",
            res["warnings"] == []
            and {p["name"] for p in res["partitions"]} == {"services/api", "apps/web"},
        )

        # The repo's own map, at the base, as a directory: ignored, and said.
        _commit_files(repo, {"servicemap.json/x": "x\n"}, "dir map")
        _commit_files(repo, {"services/api/a.py": "c\n"}, "change 2")
        res = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo)
        check(
            "a servicemap.json that is a directory at the base is ignored, and said",
            res["warnings"]
            == ["ignored base-ref service map: servicemap.json is not a regular file"]
            and res["serviceMap"]["source"] == "none",
        )


def test_size_pr_mocked_gh() -> None:
    with (
        tempfile.TemporaryDirectory(prefix="vld8-size-pr-") as tmp,
        _fake_gh_on_path(Path(tmp)) as fake_gh,
    ):
        repo = Path(tmp) / "pr-repo"
        _init_git_repo(repo)
        real_run = checks._run_bounded
        gh_envs: list[dict[str, str] | None] = []
        gh_programs: set[str] = set()
        gh_view_fields: list[str] = []

        def make_gh_mock(
            view_obj: object,
            files_bytes: bytes,
            rc_view: int = 0,
            rc_files: int = 0,
            view_bytes: bytes | None = None,
        ):
            def fake_run(argv, **kwargs):
                if os.path.basename(argv[0]) == "git":
                    return real_run(argv, **kwargs)
                gh_envs.append(kwargs.get("env"))
                gh_programs.add(argv[0])
                argv = ["gh", *argv[1:]]
                if argv[:3] == ["gh", "pr", "view"]:
                    gh_view_fields.append(argv[-1])
                    return subprocess.CompletedProcess(
                        argv,
                        rc_view,
                        json.dumps(view_obj).encode("utf-8")
                        if view_bytes is None
                        else view_bytes,
                        b"pr view err\n" if rc_view else b"",
                    )
                if argv[:3] == ["gh", "api", "--paginate"]:
                    return subprocess.CompletedProcess(
                        argv,
                        rc_files,
                        files_bytes,
                        b"api err\n" if rc_files else b"",
                    )
                raise AssertionError(f"unexpected command: {argv}")

            return fake_run

        # Multi-page arrays + filesTruncated when changedFiles > listedFiles.
        page1 = json.dumps(
            [
                {"filename": "services/api/a.py", "additions": 40, "deletions": 5},
                {"filename": "services/api/b.py", "additions": 10, "deletions": 2},
            ]
        ).encode("utf-8")
        page2 = json.dumps(
            [{"filename": "apps/web/index.ts", "additions": 120, "deletions": 0}]
        ).encode("utf-8")

        with (
            mock.patch.dict(os.environ, {"GIT_DIR": str(Path(tmp) / "elsewhere")}),
            mock.patch(
                "vld8.checks._run_bounded",
                side_effect=make_gh_mock(
                    {
                        "changedFiles": 3200,
                        "additions": 5000,
                        "deletions": 400,
                        "commits": [{"oid": "1"}, {"oid": "2"}],
                    },
                    page1 + page2,
                ),
            ),
        ):
            res = checks.size_review(pr_number=123, repo=repo)
        check(
            "gh runs without the caller's GIT_DIR, which would aim its git elsewhere",
            len(gh_envs) == 2
            and all(env is not None and "GIT_DIR" not in env for env in gh_envs)
            and gh_programs == {str(fake_gh)},
        )
        check(
            "one gh pr view call names the PR's totals and its base commit",
            gh_view_fields == ["changedFiles,additions,deletions,commits,baseRefOid"],
        )

        check(
            "PR mode handles concatenated paginated arrays and filesTruncated",
            res["mode"] == "pr"
            and res["target"] == "123"
            and res["files"] == 3200
            and res["listedFiles"] == 3
            and res["filesTruncated"] is True
            and res["additions"] == 5000
            and res["deletions"] == 400
            and res["commits"] == 2
            and res["tier"] == "large"
            and res["partitionRecommended"] is True
            and res["reasons"] == ["files > 150"]
            and res["partitions"][0]
            == {
                "name": "apps/web",
                "files": 1,
                "additions": 120,
                "deletions": 0,
            }
            and res["partitions"][1]
            == {
                "name": "services/api",
                "files": 2,
                "additions": 50,
                "deletions": 7,
            },
        )

        check(
            "a PR whose base gh doesn't name is sized without a map, and says so",
            res["serviceMap"] == {"source": "none", "ref": None, "path": None}
            and res["warnings"]
            == [
                "gh named no base commit for the PR, so no service map was read "
                "from it; pass --service-map to use one"
            ],
        )

        # The map is read at the PR's base commit, as prepare reads it at the
        # base branch it fetches, when the clone has that commit.
        _commit_files(
            repo,
            {
                paths.SERVICEMAP_FILE: json.dumps(
                    {"components": [{"name": "api", "path": "services/api"}]}
                )
            },
            "map",
        )
        base_oid = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        view = {"changedFiles": 3, "additions": 170, "deletions": 7, "commits": 1}
        cases = {
            "known": base_oid,
            "unknown": "f" * 40,
            "not an oid": "main",
        }
        pr_maps = {}
        for name, base_value in cases.items():
            gh_envs.clear()
            with mock.patch(
                "vld8.checks._run_bounded",
                side_effect=make_gh_mock(
                    {**view, "baseRefOid": base_value}, page1 + page2
                ),
            ):
                pr_maps[name] = checks.size_review(pr_number=7, repo=repo)
        check(
            "a PR is sized by the service map at its base commit",
            pr_maps["known"]["serviceMap"]
            == {"source": "base-ref", "ref": base_oid, "path": "servicemap.json"}
            and pr_maps["known"]["warnings"] == []
            and {p["name"] for p in pr_maps["known"]["partitions"]} == {"api", "other"},
        )
        check(
            "a PR base commit the clone lacks, or gh can't name, warns and sizes "
            "without a map",
            pr_maps["unknown"]["warnings"]
            == [
                "the PR's base commit ffffffffffff isn't in this clone, so no "
                "service map was read from it; fetch the PR's base branch, or "
                "pass --service-map"
            ]
            and pr_maps["not an oid"]["warnings"]
            == pr_maps["known"]["warnings"] + res["warnings"]
            and all(
                r["serviceMap"]["source"] == "none"
                and "api" not in {p["name"] for p in r["partitions"]}
                for name, r in pr_maps.items()
                if name != "known"
            ),
        )
        named_sm = Path(tmp) / "named.json"
        named_sm.write_text(
            json.dumps({"components": [{"name": "web", "path": "apps/web"}]}),
            encoding="utf-8",
        )
        gh_envs.clear()
        with mock.patch(
            "vld8.checks._run_bounded",
            side_effect=make_gh_mock(view, page1 + page2),
        ):
            named_res = checks.size_review(pr_number=7, repo=repo, service_map=named_sm)
        check(
            "a named --service-map is used for a PR",
            len(gh_envs) == 2
            and named_res["serviceMap"]
            == {"source": "external", "ref": None, "path": "named.json"}
            and {p["name"] for p in named_res["partitions"]} == {"web", "other"},
        )

        # Medium PR with integer commits.
        with mock.patch(
            "vld8.checks._run_bounded",
            side_effect=make_gh_mock(
                {"changedFiles": 75, "additions": 300, "deletions": 50, "commits": 21},
                b"[]\n",
            ),
        ):
            med_commit_res = checks.size_review(pr_number=5, repo=repo)
        check(
            "PR mode supports integer commits and >20 commits -> large",
            med_commit_res["commits"] == 21
            and med_commit_res["tier"] == "large"
            and med_commit_res["reasons"] == ["commits > 20"],
        )

        # Empty PR.
        with mock.patch(
            "vld8.checks._run_bounded",
            side_effect=make_gh_mock(
                {"changedFiles": 0, "additions": 0, "deletions": 0, "commits": []},
                b"[]",
            ),
        ):
            empty_pr = checks.size_review(pr_number=1, repo=repo)
        check(
            "empty PR returns small tier and empty partitions",
            empty_pr["files"] == 0
            and empty_pr["filesTruncated"] is False
            and empty_pr["tier"] == "small"
            and empty_pr["partitions"] == [],
        )

        # Failing gh / bad JSON / unsafe path from API / item limit.
        with mock.patch(
            "vld8.checks._run_bounded",
            side_effect=make_gh_mock({}, b"[]", rc_view=1),
        ):
            _expect_error(
                "failing gh pr view raises ChecksError",
                checks.size_review,
                pr_number=9,
                repo=repo,
            )
        with mock.patch(
            "vld8.checks._run_bounded",
            side_effect=make_gh_mock(
                {"changedFiles": 1, "additions": 1, "deletions": 0, "commits": []},
                b"{not an array}",
            ),
        ):
            _expect_error(
                "non-array gh api response raises ChecksError",
                checks.size_review,
                pr_number=9,
                repo=repo,
            )
        for bad_view, label in [
            ([], "non-object view"),
            ({"changedFiles": 1}, "missing view keys"),
            (
                {
                    "changedFiles": -1,
                    "additions": 0,
                    "deletions": 0,
                    "commits": [],
                },
                "negative changedFiles",
            ),
            (
                {
                    "changedFiles": 1,
                    "additions": 0,
                    "deletions": 0,
                    "commits": "bad",
                },
                "invalid commits type",
            ),
        ]:
            with mock.patch(
                "vld8.checks._run_bounded",
                side_effect=make_gh_mock(bad_view, b"[]"),
            ):
                _expect_error(
                    f"gh pr view rejects {label}",
                    checks.size_review,
                    pr_number=9,
                    repo=repo,
                )
        for bad_api, label in [
            (b'[{"filename": "a.py", "additions": -1, "deletions": 0}]', "neg add"),
            (b'[{"filename": "a.py", "additions": 0, "deletions": "x"}]', "bad del"),
            (b'["not_an_object"]', "non-object entry"),
            (b"not json", "invalid api json"),
        ]:
            with mock.patch(
                "vld8.checks._run_bounded",
                side_effect=make_gh_mock(
                    {"changedFiles": 1, "additions": 1, "deletions": 0, "commits": []},
                    bad_api,
                ),
            ):
                _expect_error(
                    f"gh api rejects {label}",
                    checks.size_review,
                    pr_number=9,
                    repo=repo,
                )
        bad_pr_files = json.dumps(
            [
                {"filename": "../escape.py", "additions": 1, "deletions": 0},
                {"filename": "tab\there.py", "additions": 2, "deletions": 0},
                {"filename": "ok.py", "additions": 3, "deletions": 1},
            ]
        ).encode()
        with mock.patch(
            "vld8.checks._run_bounded",
            side_effect=make_gh_mock(
                {"changedFiles": 3, "additions": 6, "deletions": 1, "commits": []},
                bad_pr_files,
            ),
        ):
            unsafe_pr = checks.size_review(pr_number=9, repo=repo)
        check(
            "gh api unsafe filenames are counted, not listed, and don't stop sizing",
            unsafe_pr["files"] == 3
            and unsafe_pr["listedFiles"] == 1
            and unsafe_pr["unsafePathCount"] == 2
            and unsafe_pr["filesTruncated"] is False
            and [p["name"] for p in unsafe_pr["partitions"]] == ["ok.py"],
        )
        with mock.patch(
            "vld8.checks._run_bounded",
            side_effect=make_gh_mock(
                {"changedFiles": 1, "additions": 1, "deletions": 0, "commits": []},
                b'[{"filename": 5, "additions": 1, "deletions": 0}]',
            ),
        ):
            _expect_error(
                "gh api entry without a filename string rejected",
                checks.size_review,
                pr_number=9,
                repo=repo,
                needle="no filename string",
            )
        for view_bytes, label in [
            (
                b'{"changedFiles": 1, "changedFiles": 9, "additions": 0,'
                b' "deletions": 0, "commits": []}',
                "a duplicate key",
            ),
            (
                b'{"changedFiles": 1, "additions": NaN, "deletions": 0, "commits": []}',
                "NaN",
            ),
            (b'{"changedFiles": 1} {"x": 1}', "trailing data"),
            (
                '{"changedFiles": 1}\u2028'.encode(),
                "U+2028 after it",
            ),
        ]:
            with mock.patch(
                "vld8.checks._run_bounded",
                side_effect=make_gh_mock({}, b"[]", view_bytes=view_bytes),
            ):
                _expect_error(
                    f"gh pr view JSON with {label} rejected",
                    checks.size_review,
                    pr_number=9,
                    repo=repo,
                    needle="invalid JSON from gh pr view",
                )
        with mock.patch(
            "vld8.checks._run_bounded",
            side_effect=make_gh_mock(
                {"changedFiles": 1, "additions": 1, "deletions": 0, "commits": []},
                b'[{"filename": "a.py", "filename": "b.py"}]',
            ),
        ):
            _expect_error(
                "gh api JSON with a duplicate key rejected",
                checks.size_review,
                pr_number=9,
                repo=repo,
                needle="invalid JSON from gh api",
            )
        too_many = json.dumps(
            [{"filename": "a.py", "additions": 0, "deletions": 0}] * 3501
        ).encode("utf-8")
        with mock.patch(
            "vld8.checks._run_bounded",
            side_effect=make_gh_mock(
                {"changedFiles": 3501, "additions": 0, "deletions": 0, "commits": []},
                too_many,
            ),
        ):
            _expect_error(
                "gh api item cap enforced",
                checks.size_review,
                pr_number=9,
                repo=repo,
            )


def test_cli_integration() -> None:
    proc = _run_cli("checks", "--help")
    check(
        "`vld8 checks --help` exits 0",
        proc.returncode == 0 and "--changed" in proc.stdout,
    )

    proc = _run_cli("review", "size", "--help")
    check(
        "`vld8 review size --help` exits 0",
        proc.returncode == 0 and "--service-map" in proc.stdout,
    )

    with tempfile.TemporaryDirectory(prefix="vld8-cli-checks-") as tmp:
        repo = Path(tmp) / "cli-repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "x = 1\n"}, "c1")
        _commit_files(repo, {"a.py": "x = 2\n", "b.ts": "export const y = 1;\n"}, "c2")

        p_changed = _run_cli(
            "checks",
            "--changed",
            "a.py",
            "docs/readme.txt",
            "--lens",
            "code",
            "--repo",
            str(repo),
        )
        data_changed = json.loads(p_changed.stdout) if p_changed.returncode == 0 else {}
        check(
            "`vld8 checks --changed` outputs valid deterministic JSON",
            p_changed.returncode == 0
            and data_changed.get("schemaVersion") == "1.0"
            and data_changed.get("unmatchedPaths") == ["docs/readme.txt"]
            and any(b["key"] == "python" for b in data_changed.get("blocks", [])),
        )

        p_bad_path = _run_cli("checks", "--changed", "../bad.py", "--repo", str(repo))
        check(
            "`vld8 checks --changed ../bad.py` exits 1 with ERROR on stderr",
            p_bad_path.returncode == 1 and "ERROR:" in p_bad_path.stderr,
        )

        p_bad_range = _run_cli(
            "checks", "--diff=--upload-pack=evil", "--repo", str(repo)
        )
        check(
            "`vld8 checks --diff=--upload-pack=evil` exits 1",
            p_bad_range.returncode == 1 and "ERROR:" in p_bad_range.stderr,
        )

        p_size = _run_cli(
            "review", "size", "--diff", "HEAD~1..HEAD", "--repo", str(repo)
        )
        data_size = json.loads(p_size.stdout) if p_size.returncode == 0 else {}
        check(
            "`vld8 review size --diff` outputs valid JSON",
            p_size.returncode == 0
            and data_size.get("schemaVersion") == "1.0"
            and data_size.get("files") == 2
            and data_size.get("tier") == "small",
        )

        p_diff_ok = _run_cli(
            "checks",
            "--diff",
            "HEAD~1..HEAD",
            "--repo",
            str(repo),
        )
        data_diff = json.loads(p_diff_ok.stdout) if p_diff_ok.returncode == 0 else {}
        check(
            "`vld8 checks --diff HEAD~1..HEAD` exits 0 with diff mode JSON",
            p_diff_ok.returncode == 0
            and data_diff.get("mode") == "diff"
            and data_diff.get("changedPaths") == ["a.py", "b.ts"]
            and any(b["key"] == "python" for b in data_diff.get("blocks", [])),
        )

        p_bad_pr = _run_cli("review", "size", "--pr", "0", "--repo", str(repo))
        p_alpha_pr = _run_cli("review", "size", "--pr", "abc", "--repo", str(repo))
        check(
            "`vld8 review size --pr 0` and `--pr abc` exit non-zero",
            p_bad_pr.returncode != 0 and p_alpha_pr.returncode != 0,
        )

        p_bad_sm = _run_cli(
            "review",
            "size",
            "--diff",
            "HEAD~1..HEAD",
            "--repo",
            str(repo),
            "--service-map",
            str(repo / "missing.json"),
        )
        check(
            "`vld8 review size` with missing --service-map exits 1 with ERROR",
            p_bad_sm.returncode == 1 and "ERROR:" in p_bad_sm.stderr,
        )


def test_round1_review_regressions() -> None:
    # Finding 5: bounded _glob_regex LRU cache
    check(
        "_glob_regex uses bounded lru_cache(maxsize=1024)",
        checks._glob_regex.cache_info().maxsize == 1024,
    )

    with tempfile.TemporaryDirectory(prefix="vld8-r1-regress-") as tmp:
        root = Path(tmp)
        repo = root / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"auth.py": "x = 1\n", "README.md": "hi\n"}, "base")

        # Finding 2: range diffs read right-hand git tree, not working tree on disk.
        _git(repo, "checkout", "-qb", "feat")
        _commit_files(
            repo,
            {
                "auth.py": "def verify(t, k):\n    return jwt.verify(t, k)\n",
                "big.py": (b"# " + b"a" * (checks.MAX_CONTENT_FILE_BYTES + 32))
                + b"\njwt.verify(a, b)\n",
            },
            "feat adds jwt and huge blob",
        )
        # Also commit a git symlink pointing to auth.py (mode 120000).
        (repo / "link_auth.py").symlink_to("auth.py")
        _git(repo, "add", "link_auth.py")
        _git(repo, "commit", "-qm", "add symlink")

        # Checkout main where auth.py has NO jwt, so working tree disagrees with feat.
        _git(repo, "checkout", "-q", "main")
        range_res = checks.select_checks(diff_range="main...feat", repo=repo)
        jwt_blocks = [
            b
            for b in range_res["blocks"]
            if b["lens"] == "security" and b["key"] == "jwt"
        ]
        check(
            "main...feat inspects target tree (not disk) and skips symlinks/oversized",
            len(jwt_blocks) == 1 and jwt_blocks[0]["matchedPaths"] == ["auth.py"],
        )

        # Single-ref diff_range compares against working tree on disk.
        (repo / "auth.py").write_text(
            "def verify(t, k):\n    return jwt.verify(t, k)\n", encoding="utf-8"
        )
        single_res = checks.select_checks(diff_range="main", repo=repo)
        check(
            "single-ref diff_range reads uncommitted working tree changes",
            any(
                b["lens"] == "security" and b["key"] == "jwt"
                for b in single_res["blocks"]
            ),
        )
        (repo / "auth.py").write_text("x = 1\n", encoding="utf-8")

        # Empty right-hand range defaults to HEAD; leading-dash rhs rejected.
        _git(repo, "checkout", "-q", "feat")
        rhs_empty = checks.select_checks(diff_range="main...", repo=repo)
        check(
            "empty right-hand range main... resolves target HEAD tree",
            any(
                b["lens"] == "security" and b["key"] == "jwt"
                for b in rhs_empty["blocks"]
            ),
        )
        _expect_error(
            "range with leading-dash right-hand ref is rejected",
            checks.select_checks,
            diff_range="main..-n",
            repo=repo,
        )

        # Content routing reads each file once, all from one git process, and
        # stops at the content-read cap; the files past it are listed.
        _commit_files(repo, {"c1.py": "12345678\n", "c2.py": "abcdefgh\n"}, "c")
        seen_git: list[list[str]] = []
        timeouts: list[float] = []
        real_run = checks._run_command

        def spy_run(argv, **kwargs):
            seen_git.append(argv)
            if "cat-file" in argv:
                timeouts.append(kwargs["timeout"])
            return real_run(argv, **kwargs)

        with mock.patch("vld8.checks._run_command", spy_run):
            both = checks.select_checks(
                changed=["c1.py", "c2.py"], lens="both", repo=repo, tree_ref="HEAD"
            )
        check(
            "content routing reads every file from one git cat-file --batch",
            sum("cat-file" in argv for argv in seen_git) == 1
            and sum("ls-tree" in argv for argv in seen_git) == 1
            and any("--batch" in argv for argv in seen_git)
            and not any("-l" in argv for argv in seen_git if "ls-tree" in argv)
            # As long as two commands, one per file, had.
            and timeouts == [2 * checks.MAX_COMMAND_TIMEOUT_S]
            and both["contentCapPaths"] == [],
        )
        capped = {}
        for where in ("HEAD", None):
            for cap in ("MAX_CONTENT_READ_FILES", "MAX_CONTENT_READ_BYTES"):
                with mock.patch.object(checks, cap, 1):
                    capped[(where, cap)] = checks.select_checks(
                        changed=["c1.py", "c2.py"], repo=repo, tree_ref=where
                    )["contentCapPaths"]
        check(
            "files past the content-read cap, of files or bytes, aren't read, "
            "and are listed",
            all(paths == ["c2.py"] for paths in capped.values()),
        )

        # Finding 4: symlinked --repo target basename with C1 controls is escaped.
        ctrl_target = root / "evil\x9b31m"
        ctrl_target.mkdir()
        ctrl_link = root / "safe-link"
        ctrl_link.symlink_to(ctrl_target)
        _, ctrl_label = checks.resolve_repo_root(ctrl_link)
        ctrl_checks = checks.select_checks(changed=["README.md"], repo=ctrl_link)
        check(
            "resolve_repo_root sanitizes resolved symlink target basename",
            "\x9b" not in ctrl_label
            and "\x9b" not in ctrl_checks["repo"]
            and "\\x9b" in ctrl_checks["repo"],
        )

        # Finding 1: a component whose label has a control or a surrogate, or is
        # too long, is ignored with a warning that names it by its index, never
        # by the label; the run goes on with the map's other components.
        bad_labels = [
            ("\ud800evil", "surrogate name", "has an unpaired UTF-16 surrogate"),
            (
                "evil\u009b31m\u007f\u2028",
                "C1/DEL/U+2028 name",
                "has a control character",
            ),
            ("tab\tname", "tab name", "has a control character"),
            ("\x1b[31m", "ANSI name", "has a control character"),
            (
                "a" * (findings.MAX_IDENTIFIER_LENGTH + 1),
                "oversized name",
                f"is longer than {findings.MAX_IDENTIFIER_LENGTH} characters",
            ),
        ]
        for idx, (bad_name, desc, why) in enumerate(bad_labels):
            bad_sm = root / f"bad_label_{idx}.json"
            bad_sm.write_text(
                json.dumps(
                    {
                        "components": [
                            {"id": "svc-1", "name": bad_name, "path": "auth.py"},
                            {"id": "svc-2", "name": "kept", "path": "big.py"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            label_res = checks.size_review(
                diff_range="main...feat", repo=repo, service_map=bad_sm
            )
            check(
                f"an unsafe component label is ignored with a warning ({desc})",
                label_res["warnings"]
                == [f"bad_label_{idx}.json: ignored components[0]: its name {why}"]
                and "kept" in {p["name"] for p in label_res["partitions"]}
                and not any(
                    bad_name.strip() in p["name"] for p in label_res["partitions"]
                ),
            )

        id_bad_sm = root / "bad_id_only.json"
        id_bad_sm.write_text(
            json.dumps({"components": [{"id": "evil\x9b31m", "path": "auth.py"}]}),
            encoding="utf-8",
        )
        id_bad_res = checks.size_review(
            diff_range="main...feat", repo=repo, service_map=id_bad_sm
        )
        check(
            "an unsafe component id, with no name, is ignored with a warning",
            id_bad_res["warnings"]
            == [
                "bad_id_only.json: ignored components[0]: its id has a control "
                "character"
            ],
        )

        # The repo's own map at the base, with a C1 CSI in a label: the CLI
        # warns on stderr and sizes on, with no control character printed.
        _git(repo, "checkout", "-q", "main")
        _commit_files(
            repo,
            {
                "servicemap.json": json.dumps(
                    {
                        "components": [
                            {"id": "svc-bad", "name": "evil\x9b31m", "path": "auth.py"}
                        ]
                    }
                )
            },
            "bad label map",
        )
        _git(repo, "checkout", "-q", "feat")
        p_bad_label = _run_cli(
            "review", "size", "--diff", "main...feat", "--repo", str(repo)
        )
        check(
            "CLI size warns on an unsafe servicemap label and sizes without it",
            p_bad_label.returncode == 0
            and p_bad_label.stderr
            == "WARNING: servicemap.json: ignored components[0]: its name has a "
            "control character\n"
            and json.loads(p_bad_label.stdout)["warnings"]
            == [
                "servicemap.json: ignored components[0]: its name has a control "
                "character"
            ]
            and "\x9b" not in p_bad_label.stdout
            and "\x9b" not in p_bad_label.stderr,
        )

        # Finding 6: fallback bucket disambiguates component named 'other'.
        other_sm = root / "other_sm.json"
        other_sm.write_text(
            json.dumps(
                {
                    "components": [
                        {"id": "c-other", "name": "other", "path": "auth.py"},
                        {"id": "c-unmap", "name": "unmapped", "path": "c1.py"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        other_res = checks.size_review(
            diff_range="main...feat", repo=repo, service_map=other_sm
        )
        other_names = {p["name"] for p in other_res["partitions"]}
        check(
            "fallback bucket avoids merging into component named 'other' or 'unmapped'",
            {"other", "unmapped", "unmapped-2"} <= other_names,
        )


@contextlib.contextmanager
def _user_git_config(text: str) -> Iterator[Path]:
    """Run git with ``text`` as the user's global config and no system config.

    It is HOME's .gitconfig too, as git before 2.32 ignores GIT_CONFIG_GLOBAL.
    """
    saved = dict(os.environ)
    with tempfile.TemporaryDirectory(prefix="vld8-git-home-") as home:
        global_config = Path(home) / ".gitconfig"
        global_config.write_text(text, encoding="utf-8")
        for key in list(os.environ):
            if key.startswith(("GIT_", "SSH_ASKPASS")):
                del os.environ[key]
        os.environ.update(
            GIT_CONFIG_GLOBAL=str(global_config),
            GIT_CONFIG_NOSYSTEM="1",
            HOME=home,
            XDG_CONFIG_HOME=home,
        )
        try:
            yield global_config
        finally:
            os.environ.clear()
            os.environ.update(saved)


def _git_version() -> tuple[int, int, int]:
    """The version of the git on PATH, which the tests run."""
    out = subprocess.run(
        ["git", "version"], check=True, capture_output=True, text=True
    ).stdout
    return checks._parse_git_version(out) or (0, 0, 0)


def _config_overrides(env: dict[str, str]) -> list[tuple[str, str]]:
    """The 'key'='value' pairs in GIT_CONFIG_PARAMETERS, unquoted."""
    quoted = r"'((?:[^']|'\\'')*)'"
    return [
        (key.replace("'\\''", "'"), value.replace("'\\''", "'"))
        for key, value in re.findall(
            f"{quoted}={quoted}", env.get("GIT_CONFIG_PARAMETERS", "")
        )
    ]


def test_git_command_isolation() -> None:
    user_config = (
        "[user]\n\tname = Test\n\temail = test@example.invalid\n"
        '[filter "lfs"]\n\tclean = git-lfs clean -- %f\n\trequired = true\n'
        '[filter "mixed"]\n\tclean = user-clean\n\tsmudge = user-smudge\n'
        "[credential]\n\thelper = user-helper\n"
        '[credential "https://example.invalid"]\n\thelper = user-url-helper\n'
        "[core]\n\talternateRefsCommand = user-alt-refs\n"
        '[remote "mirror"]\n\tuploadpack = user-upload-pack\n'
    )
    with (
        _user_git_config(user_config),
        tempfile.TemporaryDirectory(prefix="vld8-gitcmd-") as tmp,
    ):
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "A = 1\n"}, "init")

        argv, env = checks.git_command(repo, "rev-parse", "HEAD")
        check(
            "git_command pins fsmonitor, hooksPath, auto maintenance and bare "
            "repositories everywhere",
            argv
            == [
                checks.find_program("git", repo)[0],
                "-c",
                "core.fsmonitor=false",
                "-c",
                f"core.hooksPath={os.devnull}",
                "-c",
                "maintenance.auto=false",
                "-c",
                "safe.bareRepository=explicit",
                "-C",
                str(repo),
                "rev-parse",
                "HEAD",
            ],
        )
        # A git without the May 2024 fixes, 2.31 say, gets no local fetches;
        # test_git_transport_settings covers both.
        local = "file:" if checks._git_lazy_fetch_is_safe(argv[0]) else ""
        check(
            "any command may lazily fetch, over local, https and ssh transports",
            "GIT_NO_LAZY_FETCH" not in env
            and env["GIT_ALLOW_PROTOCOL"] == f"{local}https:ssh"
            and env["GIT_LFS_SKIP_SMUDGE"] == "1",
        )
        check(
            "git_command turns off credential prompts and askpass programs, so none "
            "waits out the timeout",
            env["GIT_TERMINAL_PROMPT"] == "0"
            and env["GIT_ASKPASS"] == ""
            and env["GCM_INTERACTIVE"] == "never",
        )
        check(
            "git_command turns off Git Credential Manager's traces",
            [env.get(n) for n in ("GCM_TRACE", "GCM_TRACE_SECRETS", "GCM_TRACE_MSAUTH")]
            == ["0", "0", "0"],
        )
        check(
            "git_command takes no optional locks",
            env["GIT_OPTIONAL_LOCKS"] == "0",
        )
        clean_env = checks.git_command(repo, "diff", "HEAD")[1]
        check(
            "a clean repo config adds no config overrides",
            "GIT_CONFIG_PARAMETERS" not in clean_env,
        )
        check(
            "an uploadpack only the user's config names leaves lazy fetching on",
            "GIT_NO_LAZY_FETCH" not in clean_env,
        )
        diff_argv = checks.git_command(repo, "diff", "--name-only", "HEAD")[0]
        fetch_argv, fetch_env = checks.git_command(repo, "fetch", "origin", "main")
        sub_argv, sub_env = checks.git_command(repo, "submodule", "update", "--init")
        start = argv.index("-C") + 2
        check(
            "subcommand flags follow the subcommand, before the caller's arguments",
            diff_argv[start:]
            == [
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=dirty",
                "--name-only",
                "HEAD",
            ]
            and fetch_argv[start:]
            == [
                "fetch",
                "--no-recurse-submodules",
                "--upload-pack=git-upload-pack",
                "origin",
                "main",
            ]
            and sub_argv[start:] == ["submodule", "update", "--checkout", "--init"],
        )
        check(
            "fetch may use local, https and ssh remotes; submodules https and ssh",
            fetch_env["GIT_ALLOW_PROTOCOL"] == f"{local}https:ssh"
            and sub_env["GIT_ALLOW_PROTOCOL"] == "https:ssh",
        )

        # Variables the caller exported never reach git; an index file is set last.
        listed = subprocess.run(
            ["git", "rev-parse", "--local-env-vars"],
            cwd=repo,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.split()
        check(
            "every variable git calls repository-local is scrubbed",
            listed and set(listed) <= checks._GIT_LOCAL_ENV_VARS,
        )
        # The caller's own config variables are kept; see the check below.
        # Older git (2.31 among them) also lists GIT_INTERNAL_SUPER_PREFIX and
        # fails most commands when it is set; it is dropped on any git.
        aiming = (
            set(listed) | {"GIT_INTERNAL_SUPER_PREFIX"}
        ) - checks._GIT_CALLER_CONFIG_VARS
        dirty_env = dict(os.environ, KEEP="1", GIT_LITERAL_PATHSPECS="1")
        dirty_env.update({name: "/elsewhere" for name in aiming})
        _, scrubbed = checks.git_command(
            repo, "write-tree", env=dirty_env, index_file=Path(tmp) / "idx"
        )
        check(
            "git_command drops local and pathspec variables but keeps the rest",
            all(scrubbed.get(name) != "/elsewhere" for name in aiming)
            and "GIT_LITERAL_PATHSPECS" not in scrubbed
            and scrubbed["GIT_INDEX_FILE"] == str(Path(tmp) / "idx")
            and scrubbed["KEEP"] == "1",
        )

        # The repository's own config names commands; the user's config stays.
        for key, value in [
            ("hook.lint.command", "repo-hook"),
            ("hook.a=b.event", "post-index-change"),
            ("filter.evil.clean", "repo-clean"),
            ("filter.a=b.process", "repo-process"),
            ("filter.a=b.required", "true"),
            ("filter.mixed.smudge", "repo-smudge"),
            ("credential.helper", "repo-helper"),
            ("core.sshCommand", "repo-ssh"),
            ("core.askPass", "repo-askpass"),
            ("core.alternateRefsCommand", "repo-alt-refs"),
            ("remote.origin.uploadpack", "repo-upload-pack"),
        ]:
            _git(repo, "config", "--add", key, value)
        hostile_env = checks.git_command(repo, "diff", "HEAD")[1]
        overrides = _config_overrides(hostile_env)
        values = dict(overrides)
        check(
            "every hook defined in config is turned off by name",
            values.get("hook.lint.enabled") == "false"
            and values.get("hook.a=b.enabled") == "false",
        )
        check(
            "the filter commands the repo's config sets are blanked, not required",
            values.get("filter.evil.clean") == ""
            and values.get("filter.a=b.process") == ""
            and values.get("filter.evil.required") == "false"
            and values.get("filter.a=b.required") == "false"
            and not {"filter.evil.smudge", "filter.evil.process"} & set(values),
        )
        check(
            "a repo override of the user's filter gets the user's command back",
            values.get("filter.mixed.smudge") == "user-smudge"
            and not {"filter.mixed.clean", "filter.mixed.process"} & set(values),
        )
        check(
            "a filter only the user's config defines is left alone",
            not any(key.startswith("filter.lfs.") for key, _ in overrides),
        )
        helper_entries = [kv for kv in overrides if kv[0].startswith("credential.")]
        check(
            "credential helpers reset, then only the user's, in order",
            helper_entries
            == [
                ("credential.helper", ""),
                ("credential.helper", "user-helper"),
                ("credential.https://example.invalid.helper", "user-url-helper"),
            ],
        )
        check(
            "an uploadpack in the repo's config turns lazy fetching off",
            hostile_env.get("GIT_NO_LAZY_FETCH") == "1"
            and not any(key.startswith("remote.") for key, _ in overrides),
        )
        check(
            "single command keys fall back to the user's value or a harmless one",
            values.get("core.alternaterefscommand") == "user-alt-refs"
            and values.get("core.sshcommand") == "ssh"
            and values.get("core.askpass") == "",
        )
        env_with_ssh = dict(
            os.environ, GIT_SSH="/opt/my ssh", SSH_ASKPASS="/opt/askpass"
        )
        values = dict(
            _config_overrides(
                checks.git_command(repo, "diff", "HEAD", env=env_with_ssh)[1]
            )
        )
        check(
            "without a user value, sshCommand uses GIT_SSH and askPass SSH_ASKPASS",
            values.get("core.sshcommand") == shlex.quote("/opt/my ssh")
            and values.get("core.askpass") == "/opt/askpass",
        )

        (repo / ".git" / "config").write_text("[broken\n", encoding="utf-8")
        _expect_error(
            "an unreadable repo config fails closed",
            checks.git_command,
            repo,
            "diff",
            "HEAD",
            needle="git exited with status",
        )

        # The caller's own config entries stay, and vld8's come after them.
        (repo / ".git" / "config").write_text(
            "[core]\n\trepositoryformatversion = 0\n"
            '[hook "lint"]\n\tcommand = repo-hook\n',
            encoding="utf-8",
        )
        caller_env = dict(
            os.environ,
            GIT_CONFIG_COUNT="1",
            GIT_CONFIG_KEY_0="vld8test.caller",
            GIT_CONFIG_VALUE_0="kept",
            GIT_CONFIG_PARAMETERS="'vld8test.param'='kept'",
        )
        argv, env = checks.git_command(repo, "config", "--list", env=caller_env)
        listed = subprocess.run(
            argv, env=env, capture_output=True, text=True, check=True
        ).stdout
        lines = listed.splitlines()
        check(
            "the caller's GIT_CONFIG_* entries stay, with vld8's after them",
            env.get("GIT_CONFIG_COUNT") == "1"
            and _config_overrides(env)
            == [("vld8test.param", "kept"), ("hook.lint.enabled", "false")]
            and lines.index("vld8test.caller=kept")
            < lines.index("vld8test.param=kept")
            < lines.index("hook.lint.enabled=false"),
        )

        # With a git older than the May 2024 fixes: no local transport, and a
        # partial clone naming an uploadpack is refused.
        with mock.patch("vld8.checks._git_lazy_fetch_is_safe", return_value=False):
            old_env = checks.git_command(repo, "rev-parse", "HEAD")[1]
            _git(repo, "config", "remote.origin.uploadpack", "repo-upload-pack")
            not_partial = checks.git_command(repo, "rev-parse", "HEAD")[1]
            _git(repo, "config", "remote.origin.promisor", "true")
            _expect_error(
                "an old git refuses a partial clone whose config names an uploadpack",
                checks.git_command,
                repo,
                "rev-parse",
                "HEAD",
                needle="May 2024",
            )
        check(
            "an old git gets https and ssh only; a full clone still works",
            old_env["GIT_ALLOW_PROTOCOL"] == "https:ssh"
            and not_partial["GIT_NO_LAZY_FETCH"] == "1",
        )
        _git(repo, "config", "--unset", "remote.origin.promisor")

        # Every shape git reads as a partial clone, and two it doesn't.
        config = repo / ".git" / "config"
        plain_config = config.read_text(encoding="utf-8")
        shapes = {
            "[extensions]\n\tpartialClone = false\n": True,
            '[remote "origin"]\n\tpartialclonefilter = blob:none\n': True,
            '[remote "origin"]\n\tpromisor\n': True,
            '[remote "origin"]\n\tpromisor = off\n': False,
            '[remote "origin"]\n\tpromisor =\n': False,
        }
        seen = {}
        for shape in shapes:
            config.write_text(plain_config + shape, encoding="utf-8")
            seen[shape] = checks.is_partial_clone(repo)
            if seen[shape]:
                with mock.patch(
                    "vld8.checks._git_lazy_fetch_is_safe", return_value=False
                ):
                    try:
                        checks.git_command(repo, "rev-parse", "HEAD")
                        seen[shape] = "not refused"
                    except checks.ChecksError as exc:
                        if "May 2024" not in str(exc):
                            seen[shape] = f"other error: {exc}"
        config.write_text(plain_config, encoding="utf-8")
        check(
            "partial clones are told apart as git does, and an old git refuses them",
            seen == shapes,
        )
        _git(repo, "config", "--unset", "remote.origin.uploadpack")

        # Inside git_config_cache() each repository's config is read once.
        scans: list[list[str]] = []
        real_run = checks._run_command

        def counting_run(argv: list[str], **kwargs: object) -> bytes:
            if "--show-scope" in argv:
                scans.append(argv)
            return real_run(argv, **kwargs)  # type: ignore[arg-type]

        with mock.patch("vld8.checks._run_command", side_effect=counting_run):
            with checks.git_config_cache():
                for _ in range(3):
                    checks.git_command(repo, "diff", "HEAD")
            cached = len(scans)
            checks.git_command(repo, "diff", "HEAD")
            checks.git_command(repo, "diff", "HEAD")
        check(
            "git_config_cache reads a repository's config once, and only inside it",
            cached == 1 and len(scans) == 3,
        )

        many = Path(tmp) / "many-hooks"
        _init_git_repo(many)

        # A caller's GIT_ALLOW_PROTOCOL can narrow vld8's list, never widen it.
        narrowed = [
            checks.git_command(
                many, "fetch", "origin", env=dict(os.environ, GIT_ALLOW_PROTOCOL=value)
            )[1]["GIT_ALLOW_PROTOCOL"]
            for value in ("https:ext", "")
        ]
        check(
            "a caller's stricter GIT_ALLOW_PROTOCOL still holds",
            narrowed == ["https", ""],
        )
        check(
            "replace refs never swap the objects vld8 reads",
            checks.git_command(many, "rev-parse", "HEAD")[1]["GIT_NO_REPLACE_OBJECTS"]
            == "1",
        )

        # Config read as subprocess encodes the environment: os.fsdecode.
        # Under a Latin-1 locale (simulated), UTF-8 bytes in a name decode
        # byte by byte, and the override must name those same bytes.
        _git(many, "config", "hook.\u00e9.command", "repo-hook")
        latin1 = "hook.\u00e9.enabled".encode().decode("latin-1")
        # Found first: shutil.which decodes PATH with os.fsdecode too.
        git = checks.find_program("git", many)[0]
        with mock.patch(
            "vld8.checks.os.fsdecode", side_effect=lambda raw: raw.decode("latin-1")
        ):
            keys = [
                key
                for key, _ in checks._scan_git_config(
                    many, checks._scrubbed_git_env(), git
                ).overrides
            ]
        check(
            "config names are decoded the way subprocess encodes the environment",
            latin1 in keys and "hook.\u00e9.enabled" not in keys,
        )

        # git reads an include named /dev/stdin from stdin; vld8's gives it none.
        stalled = Path(tmp) / "stdin-include"
        _init_git_repo(stalled)
        _git(stalled, "config", "include.path", "/dev/stdin")
        child = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import sys; from pathlib import Path; from vld8 import checks; "
                "checks.git_command(Path(sys.argv[1]), 'diff', 'HEAD')",
                str(stalled),
            ],
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            # vld8 would wait out its 60-second git timeout on an open stdin.
            finished = child.wait(timeout=20) == 0
        except subprocess.TimeoutExpired:
            child.kill()
            finished = False
        finally:
            assert child.stdin is not None
            child.stdin.close()
            child.wait()
        check("git commands never read vld8's stdin", finished)

    for text, want in [
        ("git version 2.54.0 (Apple Git-157)", True),
        ("git version 2.45.1.windows.1", True),
        ("git version 2.46.0.rc1", True),
        ("git version 3.0.0", True),
        ("git version 2.45.0", False),
        ("git version 2.44.1", True),
        ("git version 2.44.0", False),
        ("git version 2.43.4", True),
        ("git version 2.43.3", False),
        ("git version 2.42.2", True),
        ("git version 2.41.1", True),
        ("git version 2.40.2", True),
        ("git version 2.40.1", False),
        ("git version 2.39.4", True),
        ("git version 2.39.3", False),
        ("git version 2.38.9", False),
        ("not git", False),
    ]:
        got = checks._git_has_lazy_fetch_fixes(checks._parse_git_version(text))
        check(f"lazy-fetch fixes {'in' if want else 'not in'} {text!r}", got is want)
    found_git = checks.find_program("git", ROOT)[0]
    checks._git_lazy_fetch_is_safe.cache_clear()
    check(
        "a git is asked for its version once",
        isinstance(checks._git_lazy_fetch_is_safe(found_git), bool)
        and isinstance(checks._git_lazy_fetch_is_safe(found_git), bool)
        and checks._git_lazy_fetch_is_safe.cache_info().misses == 1,
    )

    # No code in vld8/ starts a git argv itself; checks._git_argv builds them all,
    # and _git_lazy_fetch_is_safe asks `git version`, which reads no repository.
    allowed = {("checks.py", "_git_argv"), ("checks.py", "_git_lazy_fetch_is_safe")}
    bypasses: list[str] = []
    for src in sorted((ROOT / "vld8").glob("*.py")):
        tree = ast.parse(src.read_text(encoding="utf-8"))
        owners = {
            id(node): fn.name
            for fn in ast.walk(tree)
            if isinstance(fn, ast.FunctionDef)
            for node in ast.walk(fn)
        }
        for node in ast.walk(tree):
            if (
                isinstance(node, (ast.List, ast.Tuple))
                and node.elts
                and isinstance(node.elts[0], ast.Constant)
                and node.elts[0].value == "git"
                and (src.name, owners.get(id(node))) not in allowed
            ):
                bypasses.append(f"{src.name}:{node.lineno}")
    check(
        f"every git argv in vld8/ comes from checks.git_command (bypasses: {bypasses})",
        not bypasses,
    )


def _planted(where: Path, name: str, ran: Path) -> None:
    """A ``name`` program in ``where`` that records that it ran, then fails."""
    program = where / name
    program.write_text(
        f"#!/bin/sh\necho {name} >> {shlex.quote(str(ran))}\nexit 1\n",
        encoding="utf-8",
    )
    program.chmod(0o755)


def test_programs_found_outside_the_repo() -> None:
    """git and gh run only from PATH's absolute entries outside the repository."""
    saved = dict(os.environ)
    with tempfile.TemporaryDirectory(prefix="vld8-programs-") as tmp:
        tmp_path = Path(tmp).resolve()
        repo = tmp_path / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "A = 1\n", "sub/b.py": "B = 1\n"}, "one")
        _commit_files(repo, {"a.py": "A = 2\n"}, "two")
        tools = repo / "tools"
        tools.mkdir()
        ran = tmp_path / "planted-ran"
        for where in (repo, repo / "sub", tools):
            for name in ("git", "gh"):
                _planted(where, name, ran)
        real_git = shutil.which("git")
        assert real_git is not None
        # A gh outside the repository, which prints the PATH it was given,
        # and the git settings it would run git with.
        outside = tmp_path / "outside-bin"
        outside.mkdir()
        (outside / "gh").write_text(
            '#!/bin/sh\necho "$PATH"\necho "$GIT_CONFIG_PARAMETERS"\n'
            "git config --get core.fsmonitor\ngit config --get core.hookspath\n",
            encoding="utf-8",
        )
        (outside / "gh").chmod(0o755)
        risky = ["", ".", "relative/bin", str(tools)]
        _git(repo, "config", "core.fsmonitor", str(tools / "git"))
        _git(repo, "config", "core.hooksPath", str(tools))
        try:
            os.chdir(repo)
            os.environ["PATH"] = os.pathsep.join(
                [*risky, str(outside), os.path.dirname(real_git)]
            )
            checks._git_lazy_fetch_is_safe.cache_clear()
            argv, env = checks.git_command(repo, "rev-parse", "HEAD")
            selected = checks.select_checks(diff_range="HEAD~1..HEAD", repo=repo)
            sized = checks.size_review(diff_range="HEAD~1..HEAD", repo=repo / "sub")
            gh_out = checks._run_command(["gh"], cwd=repo).decode().splitlines()
            gh_path = gh_out[0]
            os.environ["PATH"] = os.pathsep.join(risky)
            missing_cli = _run_cli(
                "checks", "--diff", "HEAD~1..HEAD", "--repo", str(repo)
            )
            # git alone, wherever the real one keeps gh.
            git_only = tmp_path / "git-only"
            git_only.mkdir()
            (git_only / "git").symlink_to(real_git)
            os.environ["PATH"] = os.pathsep.join([*risky, str(git_only)])
            gh_missing = None
            try:
                checks._run_command(["gh", "pr", "view"], cwd=repo)
            except checks.ChecksError as exc:
                gh_missing = str(exc)
            os.environ["PATH"] = os.pathsep.join(risky)
            git_missing = None
            try:
                checks.git_command(repo, "rev-parse", "HEAD")
            except checks.ChecksError as exc:
                git_missing = str(exc)
        finally:
            os.chdir(ROOT)
            os.environ.clear()
            os.environ.update(saved)
            checks._git_lazy_fetch_is_safe.cache_clear()
        check(
            "git_command runs the git outside the repository, with a PATH "
            "without its entries or relative ones",
            argv[0] == real_git
            and env["PATH"]
            == os.pathsep.join([str(outside), os.path.dirname(real_git)]),
        )
        check(
            "vld8 checks and review size (from a subdirectory) run none of the "
            "repository's git",
            selected["changedPaths"] == ["a.py"]
            and sized["files"] == 1
            and not ran.exists(),
        )
        check(
            "gh is found outside the repository and runs with that PATH",
            gh_path == os.pathsep.join([str(outside), os.path.dirname(real_git)])
            and not ran.exists(),
        )
        check(
            "the git gh runs gets vld8's fsmonitor and hooks pins over the repo's",
            gh_out[1:]
            == [
                f"'core.fsmonitor'='false' 'core.hooksPath'='{os.devnull}' "
                "'maintenance.auto'='false'",
                "false",
                os.devnull,
            ],
        )
        message = "only in PATH's absolute directories outside the repository"
        check(
            "a gh or git only the repository has is reported missing, by name",
            (gh_missing or "").startswith("required command not found: gh")
            and message in (gh_missing or "")
            and (git_missing or "").startswith("required command not found: git")
            and not ran.exists(),
        )
        check(
            "vld8 checks exits 1 when only the repository has a git",
            missing_cli.returncode == 1
            and "required command not found: git" in missing_cli.stderr
            and not ran.exists(),
        )


def test_git_transport_settings() -> None:
    """The repository's config can't steer a fetch, an askpass, or the index."""
    user_config = (
        "[user]\n\tname = Test\n\temail = test@example.invalid\n"
        "[http]\n\tproxy = http://user-proxy.invalid:3128\n\tsaveCookies = true\n"
        '[credential "https://example.invalid"]\n\tsanitizePrompt = false\n'
    )
    with (
        _user_git_config(user_config),
        tempfile.TemporaryDirectory(prefix="vld8-transport-") as tmp,
    ):
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "A = 1\n"}, "init")
        clean_fetch = checks.git_command(repo, "fetch", "origin")[1]
        check(
            "a repo with no transport settings of its own fetches, and lazily "
            "fetches, under the user's",
            "GIT_NO_LAZY_FETCH" not in clean_fetch
            and not _config_overrides(clean_fetch),
        )

        # Settings with one value: replaced by the user's, or git's default.
        for key, value in [
            ("http.sslVerify", "false"),
            ("http.cookieFile", str(Path(tmp) / "jar")),
            ("http.saveCookies", "true"),
            ("http.followRedirects", "true"),
            ("http.delegation", "always"),
            ("credential.protectProtocol", "false"),
            ("credential.https://example.invalid.sanitizePrompt", "false"),
            # Kept: actions/checkout's token header, push-only rewrites, and
            # settings that only change how hard git tries.
            ("http.https://github.com/.extraheader", "AUTHORIZATION: basic eA=="),
            (
                "url.ssh://git@example.invalid/.pushInsteadOf",
                "https://example.invalid/",
            ),
            ("http.postBuffer", "1048576"),
            ("http.https://example.invalid/.lowSpeedTime", "10"),
            # Which of the user's credentials for the remote's host to use.
            ("credential.username", "someone"),
            ("credential.https://example.invalid.useHttpPath", "true"),
        ]:
            _git(repo, "config", key, value)
        argv, env = checks.git_command(repo, "fetch", "origin")
        check(
            "the repo's single-valued transport settings are replaced by the "
            "user's value or git's default, and the rest kept",
            dict(_config_overrides(env))
            == {
                "http.sslverify": "true",
                "http.cookiefile": "",
                "http.savecookies": "true",
                "http.followredirects": "initial",
                "http.delegation": "none",
                "credential.protectprotocol": "true",
                "credential.sanitizeprompt": "true",
            }
            and "GIT_NO_LAZY_FETCH" not in env,
        )
        readback = {}
        for key in ("http.sslverify", "http.cookiefile", "credential.protectprotocol"):
            got_argv, got_env = checks.git_command(repo, "config", "--get", key)
            readback[key] = subprocess.run(
                got_argv, env=got_env, capture_output=True, text=True, check=True
            ).stdout
        check(
            "git reads the replaced values",
            readback
            == {
                "http.sslverify": "true\n",
                "http.cookiefile": "\n",
                "credential.protectprotocol": "true\n",
            },
        )

        # Settings with no value that means "unset", or that a URL scopes:
        # a fetch is refused, and no fetch starts for a missing object.
        steering = [
            ("http.proxy", "http://repo-proxy.invalid:1", "http.proxy"),
            (
                "http.curloptResolve",
                "example.invalid:443:127.0.0.1",
                "http.curloptresolve",
            ),
            ("http.sslCAInfo", str(Path(tmp) / "ca.pem"), "http.sslcainfo"),
            (
                "http.https://user:hunter2@example.invalid/.sslVerify",
                "false",
                "http.<...>.sslverify",
            ),
            (
                "url.https://repo.invalid/.insteadOf",
                "https://example.invalid/",
                "url.<...>.insteadof",
            ),
            (
                "remote.origin.proxy",
                "http://repo-proxy.invalid:1",
                "remote.<...>.proxy",
            ),
            ("fetch.bundleURI", "https://repo.invalid/b", "fetch.bundleuri"),
            # Any other http setting, such as one only FTP transfers use.
            ("http.noEPSV", "true", "http.noepsv"),
            # A credential helper's own settings, such as a trace file.
            ("credential.trace", str(Path(tmp) / "trace"), "credential.trace"),
            (
                "credential.https://example.invalid.traceSecrets",
                "true",
                "credential.<...>.tracesecrets",
            ),
        ]
        refused = {}
        for key, value, shown in steering:
            other = Path(tmp) / f"steer-{len(refused)}"
            _init_git_repo(other)
            _git(other, "config", key, value)
            try:
                checks.git_command(other, "fetch", "origin")
                refused[shown] = "not refused"
            except checks.ChecksError as exc:
                refused[shown] = str(exc)
            read_env = checks.git_command(other, "rev-parse", "HEAD")[1]
            _git(other, "config", "remote.origin.promisor", "true")
            with mock.patch("vld8.checks._git_lazy_fetch_is_safe", return_value=False):
                old_env = checks.git_command(other, "rev-parse", "HEAD")[1]
            refused[shown] = (
                refused[shown],
                read_env.get("GIT_NO_LAZY_FETCH"),
                old_env["GIT_ALLOW_PROTOCOL"],
            )
        check(
            "a transport setting from the repo that can't be replaced stops a fetch, "
            "named without its URL",
            all(
                message.startswith(f"the repository's own config sets {shown}, ")
                and "hunter2" not in message
                for shown, (message, _, _) in refused.items()
            ),
        )
        check(
            "...and no fetch starts for a missing object, on an old git too",
            all(lazy == "1" and old == "" for _, lazy, old in refused.values()),
        )
        try:
            checks.git_command(Path(tmp) / "steer-0", "submodule", "update")
            submodule_refused = False
        except checks.ChecksError:
            submodule_refused = True
        check("submodule update is refused as a fetch", submodule_refused)
        ok, why = trust._try_fetch_pr_ref(Path(tmp) / "steer-0", "origin", 1, "0" * 40)
        check(
            "a PR fetch reports the refusal",
            not ok and "would steer this fetch" in (why or ""),
        )
        many = Path(tmp) / "steer-many"
        _init_git_repo(many)
        for key, value, _ in steering:
            _git(many, "config", key, value)
        try:
            checks.git_command(many, "fetch", "origin")
            many_message = ""
        except checks.ChecksError as exc:
            many_message = str(exc)
        check(
            "a long list of such settings is cut short",
            "http.proxy, http.curloptresolve, http.sslcainfo and 7 more,"
            in many_message,
        )

        # A caller that asks for no lazy fetch gets none on an old git either.
        _git(repo, "config", "remote.origin.promisor", "true")
        asked = dict(os.environ, GIT_NO_LAZY_FETCH="1")
        # As on a git with the May 2024 fixes, whichever git runs this.
        with mock.patch("vld8.checks._git_lazy_fetch_is_safe", return_value=True):
            new_git = checks.git_command(repo, "cat-file", "--batch", env=asked)[1]
        with mock.patch("vld8.checks._git_lazy_fetch_is_safe", return_value=False):
            old_git = checks.git_command(repo, "cat-file", "--batch", env=asked)[1]
            old_free = checks.git_command(repo, "cat-file", "--batch")[1]
            old_off = checks.git_command(
                repo, "cat-file", "--batch", env=dict(os.environ, GIT_NO_LAZY_FETCH="0")
            )[1]
        check(
            "GIT_NO_LAZY_FETCH from the caller allows no transport on an old git",
            new_git["GIT_ALLOW_PROTOCOL"] == "file:https:ssh"
            and old_git["GIT_ALLOW_PROTOCOL"] == ""
            and old_git["GIT_NO_LAZY_FETCH"] == "1"
            and old_free["GIT_ALLOW_PROTOCOL"] == "https:ssh"
            and old_off["GIT_ALLOW_PROTOCOL"] == "https:ssh",
        )
        _git(repo, "config", "--unset", "remote.origin.promisor")

        # No askpass program runs, whether the user's environment or config,
        # or the repository's config, names one.
        asked_log = Path(tmp) / "askpass-ran"
        askpass = Path(tmp) / "askpass"
        askpass.write_text(
            f"#!/bin/sh\necho ran >> {shlex.quote(str(asked_log))}\necho secret\n",
            encoding="utf-8",
        )
        askpass.chmod(0o755)
        _git(repo, "config", "core.askPass", str(askpass))
        prompting = dict(os.environ, GIT_ASKPASS=str(askpass), SSH_ASKPASS=str(askpass))
        fill_argv, fill_env = checks.git_command(
            repo, "credential", "fill", env=prompting
        )
        filled = subprocess.run(
            fill_argv,
            env=fill_env,
            input=b"protocol=https\nhost=example.invalid\n\n",
            capture_output=True,
            timeout=30,
        )
        check(
            "git asks no askpass program for credentials and fails at once",
            filled.returncode != 0
            and b"terminal prompts disabled" in filled.stderr
            and not asked_log.exists(),
        )

        # A working-tree diff leaves the user's index as it was.
        index = repo / ".git" / "index"
        future = time.time() + 120
        os.utime(repo / "a.py", (future, future))
        before = index.stat()
        checks.size_review(diff_range="HEAD", repo=repo)
        checks.select_checks(diff_range="HEAD", repo=repo)
        after = index.stat()
        check(
            "a working-tree diff doesn't rewrite the index",
            (after.st_mtime_ns, after.st_ino, after.st_size)
            == (before.st_mtime_ns, before.st_ino, before.st_size),
        )
        kept = Path(tmp) / "kept-index"
        index.rename(kept)

        def refusal() -> str:
            try:
                checks.size_review(diff_range="HEAD", repo=repo)
            except checks.ChecksError as exc:
                return str(exc)
            return ""

        index.symlink_to(kept)
        link_message = refusal()
        index.unlink()
        os.mkfifo(index)
        fifo_message = refusal()
        index.unlink()
        with open(index, "wb") as sparse:
            sparse.write(b"DIRC" * 1024)
            sparse.truncate(64 << 20)
        sparse_st = index.stat()
        sparse_message = refusal()
        index.unlink()
        # One that is all hole, which reports no blocks at all.
        with open(index, "wb") as hole:
            hole.truncate(1 << 30)
        hole_message = refusal()
        index.unlink()
        index.write_bytes(b"\0" * 4096)
        zeros_message = refusal()
        index.write_bytes(b"")
        empty_message = refusal()
        index.unlink()
        without_index = checks.size_review(diff_range="HEAD", repo=repo)
        kept.rename(index)
        with mock.patch("vld8.checks.MAX_INDEX_BYTES", index.stat().st_size - 1):
            large_message = refusal()
        check(
            "an index that is a symlink, not a regular file, sparse, all hole, "
            "not an index or over the cap is refused, and a missing one is read "
            "as git reads it",
            link_message == "cannot copy the git index: the index is a symlink"
            and fifo_message
            == "cannot copy the git index: the index is not a regular file"
            and (
                sparse_message
                == "cannot copy the git index: the index is a sparse file"
                # A filesystem that can't store a sparse file has no such index.
                or sparse_st.st_blocks * 512 >= sparse_st.st_size
            )
            and hole_message
            in (
                "cannot copy the git index: the index is a sparse file",
                # Where the system can't tell, it reads as no index at all.
                "cannot copy the git index: the index is not a git index",
            )
            and zeros_message == empty_message
            and empty_message
            == "cannot copy the git index: the index is not a git index"
            and large_message
            == "cannot copy the git index: the index is larger than 0 MiB"
            and without_index["files"] == 1
            and not os.path.lexists(index.with_name("index.lock")),
        )
        check(
            "the index cap is stated and far above a real index",
            checks.MAX_INDEX_BYTES == 1 << 30,
        )
        # A file reporting no blocks at all may keep its data elsewhere.
        big = Path(tmp) / "big-index"
        big.write_bytes(b"DIRC" + b"x" * ((2 << 20) - 4))
        real_fstat = os.fstat

        def reporting(blocks: int) -> Any:
            def fstat(fd: int) -> Any:
                st = real_fstat(fd)
                return SimpleNamespace(
                    st_mode=st.st_mode,
                    st_size=st.st_size,
                    st_blocks=blocks,
                    st_atime_ns=st.st_atime_ns,
                    st_mtime_ns=st.st_mtime_ns,
                )

            return fstat

        copied_sizes: list[object] = []
        for blocks in (0, 1):
            dest = Path(tmp) / f"big-copy-{blocks}"
            with mock.patch("vld8.checks.os.fstat", side_effect=reporting(blocks)):
                try:
                    checks._copy_index(big, dest)
                    copied_sizes.append(dest.stat().st_size)
                except OSError as exc:
                    copied_sizes.append(str(exc))
        check(
            "an index reporting no blocks is copied, one with too few is sparse",
            copied_sizes == [2 << 20, "the index is a sparse file"]
            and Path(tmp, "big-copy-0").read_bytes() == big.read_bytes(),
        )
        # Whether a file is all hole, where the system can tell.
        no_data = []
        with open(big, "rb") as f:
            for seek in (
                OSError(errno.ENXIO, "past the data"),
                OSError(errno.EINVAL, "not supported"),
                0,
            ):
                with mock.patch("vld8.checks.os.lseek", side_effect=[seek]):
                    no_data.append(checks._has_no_data(f.fileno()))
            with mock.patch("vld8.checks.hasattr", create=True, return_value=False):
                no_data.append(checks._has_no_data(f.fileno()))
        check(
            "a file is all hole only where the system says it has no data",
            no_data == [True, False, False, False],
        )

        # A split index: refreshing the copy writes no shared index into the
        # repository's git directory.
        _git(repo, "config", "splitIndex.maxPercentChange", "0")
        _git(repo, "update-index", "--split-index")
        git_dir = repo / ".git"
        shared_before = sorted(n.name for n in git_dir.glob("sharedindex.*"))
        later = time.time() + 240
        os.utime(repo / "a.py", (later, later))
        split_sized = checks.size_review(diff_range="HEAD", repo=repo)
        check(
            "a refreshed copy of a split index writes no shared index in .git",
            shared_before != []
            and sorted(n.name for n in git_dir.glob("sharedindex.*")) == shared_before
            and split_sized["files"] == 0,
        )
        _git(repo, "update-index", "--no-split-index")

        # SIGTERM while the copy exists: vld8 still ends by SIGTERM, without it.
        child = subprocess.run(
            [
                sys.executable,
                "-c",
                "import os, signal, sys\n"
                "from pathlib import Path\n"
                "from vld8 import checks\n"
                "with checks.index_copy(Path(sys.argv[1])) as (copy, _):\n"
                "    print(copy.parent, flush=True)\n"
                "    os.kill(os.getpid(), signal.SIGTERM)\n"
                "    print('still running', flush=True)\n",
                str(repo),
            ],
            env=dict(os.environ, PYTHONPATH=str(ROOT)),
            capture_output=True,
            text=True,
            timeout=60,
        )
        left = child.stdout.splitlines()
        check(
            "SIGTERM removes the index copy and still ends vld8 by SIGTERM",
            child.returncode == -signal.SIGTERM
            and len(left) == 1
            and not os.path.lexists(left[0])
            and Path(left[0]).name.startswith("vld8-index-"),
        )
        # A SIGTERM in the body, and another while the copy is removed; one
        # while, or just after, the copy is removed, with another thread
        # alive that doesn't block SIGTERM; one as the temporary directory is
        # made; one as the default handling is put back; and one whose handler
        # runs as SIGTERM is blocked, as Python runs a pending handler when the
        # mask changes, while a command's output readers start or as the
        # default handling is put back.
        child_code = (
            "import os, shutil, signal, sys, tempfile, threading\n"
            "from pathlib import Path\n"
            "from vld8 import checks\n"
            "case = sys.argv[2]\n"
            "def busy():\n"
            "    for _ in range(100000):\n"
            "        pass\n"
            "real_rmtree = shutil.rmtree\n"
            "def rmtree(path, *args, **kwargs):\n"
            "    if case in ('body', 'cleanup', 'thread'):\n"
            "        os.kill(os.getpid(), signal.SIGTERM)\n"
            "        busy()\n"
            "    real_rmtree(path, *args, **kwargs)\n"
            "    print('removed', flush=True)\n"
            "    if case == 'thread-after':\n"
            "        os.kill(os.getpid(), signal.SIGTERM)\n"
            "shutil.rmtree = rmtree\n"
            "if case in ('thread', 'thread-after'):\n"
            "    threading.Thread(target=threading.Event().wait, daemon=True).start()\n"
            "if case == 'mkdtemp':\n"
            "    real_mkdtemp = tempfile.mkdtemp\n"
            "    def mkdtemp(*args, **kwargs):\n"
            "        made = real_mkdtemp(*args, **kwargs)\n"
            "        print(made, flush=True)\n"
            "        os.kill(os.getpid(), signal.SIGTERM)\n"
            "        busy()\n"
            "        return made\n"
            "    tempfile.mkdtemp = mkdtemp\n"
            "if case == 'restore':\n"
            "    real_signal = signal.signal\n"
            "    def set_handler(signum, handler):\n"
            "        if handler is signal.SIG_DFL:\n"
            "            os.kill(os.getpid(), signal.SIGTERM)\n"
            "        return real_signal(signum, handler)\n"
            "    signal.signal = set_handler\n"
            "armed = False\n"
            "real_sigmask = signal.pthread_sigmask\n"
            "def sigmask(how, mask):\n"
            "    global armed\n"
            "    old = real_sigmask(how, mask)\n"
            "    if armed and how == signal.SIG_BLOCK and signal.SIGTERM in mask:\n"
            "        armed = False\n"
            "        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)\n"
            "    return old\n"
            "signal.pthread_sigmask = sigmask\n"
            "with checks.index_copy(Path(sys.argv[1])) as (copy, _):\n"
            "    if case != 'mkdtemp':\n"
            "        print(copy.parent, flush=True)\n"
            "    if case == 'body':\n"
            "        os.kill(os.getpid(), signal.SIGTERM)\n"
            "    armed = case in ('mask-run', 'mask-restore')\n"
            "    if case == 'mask-run':\n"
            "        checks._run_command([sys.executable, '-V'], cwd=copy.parent)\n"
            "print('still running', flush=True)\n"
        )
        endings = []
        for case in (
            "body",
            "cleanup",
            "thread",
            "thread-after",
            "mkdtemp",
            "restore",
            "mask-run",
            "mask-restore",
        ):
            child = subprocess.run(
                [sys.executable, "-c", child_code, str(repo), case],
                env=dict(os.environ, PYTHONPATH=str(ROOT)),
                capture_output=True,
                text=True,
                timeout=60,
            )
            out = child.stdout.splitlines()
            endings.append(
                child.returncode == -signal.SIGTERM
                and out[1:] == ["removed"]
                and not os.path.lexists(out[0])
            )
        check(
            "a SIGTERM while the copy is made, used or removed, first or second, "
            "as the default handling is put back, or as SIGTERM is blocked, "
            "removes it and ends vld8",
            endings == [True] * 8,
        )
        with checks._cleanup_on_sigterm():
            kept_handler = signal.getsignal(signal.SIGTERM)
            with checks._cleanup_on_sigterm():
                nested_handler = signal.getsignal(signal.SIGTERM)
        check(
            "the SIGTERM handler is set once and put back",
            kept_handler is nested_handler
            and kept_handler is not signal.SIG_DFL
            and signal.getsignal(signal.SIGTERM) is signal.SIG_DFL,
        )
        # SIGTERM is blocked as the default handling is put back, and in the
        # threads that read a command's output, so the system can only hand
        # it to the main thread, after that.
        mask_before = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        blocked_at: list[bool] = []
        real_signal = signal.signal
        real_read = checks._read_pipe_capped

        def set_handler(signum: int, handler: Any) -> Any:
            if handler is signal.SIG_DFL:
                held = signal.pthread_sigmask(signal.SIG_BLOCK, set())
                blocked_at.append(signal.SIGTERM in held)
            return real_signal(signum, handler)

        def read(*args: Any, **kwargs: Any) -> Any:
            held = signal.pthread_sigmask(signal.SIG_BLOCK, set())
            blocked_at.append(signal.SIGTERM in held)
            return real_read(*args, **kwargs)

        with mock.patch("vld8.checks.signal.signal", side_effect=set_handler):
            with checks._cleanup_on_sigterm():
                pass
        with mock.patch("vld8.checks._read_pipe_capped", side_effect=read):
            printed = checks._run_command(
                [sys.executable, "-c", "print('ok')"], cwd=Path(tmp)
            )
        check(
            "SIGTERM is blocked as the default handling is put back, and in "
            "vld8's output readers, but not in the main thread after",
            blocked_at == [True, True, True]
            and printed == b"ok\n"
            and signal.pthread_sigmask(signal.SIG_BLOCK, set()) == mask_before
            and signal.SIGTERM not in mask_before
            and signal.getsignal(signal.SIGTERM) is signal.SIG_DFL,
        )


def test_streamed_listings_and_batched_reads() -> None:
    """Diff listings are read as they come; file contents in one git process."""
    long_name = b"d/" + b"n" * checks.MAX_NAME_BYTES

    def fed(sink: Any, stream: bytes) -> Any:
        for at in range(0, len(stream), 7):
            sink.feed(stream[at : at + 7])
        sink.finish()
        return sink

    names = fed(
        checks._ChangedNames(2),
        b"\x00".join([b"z.py", b"b.py", b"b.py", b"tab\there.py", long_name, long_name])
        + b"\x00a.py\x00c.py",
    )
    every = fed(checks._ChangedNames(), b"b.py\x00a.py\x00")
    check(
        "changed names are counted in full, and the first few kept",
        names.paths == ["a.py", "b.py"]
        and names.total == 4
        and names.unsafe == 3
        and every.paths == ["a.py", "b.py"]
        and every.total == 2,
    )
    stats = fed(
        checks._DiffStats(2),
        b"3\t1\tz.py\x00-\t-\tbin.dat\x00"
        b"2\t0\t\x00old.py\x00new.py\x00"
        b"5\t5\ttab\there.py\x00-\t-\tbad\tbin\x00"
        b"1\t1\ta.py\x00",
    )
    check(
        "line counts are totalled in full, and the first few files kept",
        [(e.path, e.additions, e.deletions, e.binary) for e in stats.entries]
        == [("a.py", 1, 1, False), ("bin.dat", 0, 0, True)]
        and (stats.total, stats.additions, stats.deletions) == (4, 6, 2)
        and stats.unsafe == checks._UnsafeStats(2, 5, 5, 1),
    )
    for name, stream, needle in (
        ("a numstat record with no counts", b"a.py\x00", "malformed"),
        ("a rename record cut short", b"1\t1\t\x00old.py\x00", "truncated"),
    ):
        try:
            fed(checks._DiffStats(), stream)
            raised = ""
        except checks.ChecksError as exc:
            raised = str(exc)
        check(f"{name} is refused", needle in raised)

    records: list[bytes] = []
    split = checks._NulRecords(records.append)
    split.feed(b"x" * (checks._MAX_RECORD_BYTES + 50) + b"\x00short")
    split.finish()
    split.finish()
    check(
        "a record is kept only to its bound, and a last one with no NUL counts",
        [len(r) for r in records] == [checks._MAX_RECORD_BYTES + 1, 5],
    )

    blobs: list[tuple[str, bytes]] = []
    large: list[str] = []
    one, two, big = "1" * 40, "2" * 40, "3" * 40
    batch = checks._BatchBlobs(
        [one, big, two], 8, lambda oid, b: blobs.append((oid, b)), large.append
    )
    stream = f"{one} blob 3\nabc\n{big} blob 9\n123456789\n{two} blob 0\n\n"
    for at in range(len(stream)):
        batch.feed(stream[at : at + 1].encode())
    batch.finish()
    check(
        "git cat-file --batch output is parsed as it arrives, past a large blob",
        blobs == [(one, b"abc"), (two, b"")] and large == [big],
    )
    bad_batches = (
        ("an object git reports missing", f"{one} missing\n", "cannot read"),
        ("another object than asked for", f"{two} blob 1\nx\n", "unexpected"),
        ("a large object cut short", f"{one} blob 9\n1234", "truncated"),
        ("a tree in place of a blob", f"{one} tree 1\n", "unexpected"),
        ("a header with no end", "x" * 300, "unexpected"),
        ("output cut short", f"{one} blob 3\nab", "truncated"),
        ("output that ends early", "", "truncated"),
    )
    for name, text, needle in bad_batches:
        try:
            batch = checks._BatchBlobs([one], 8, lambda oid, b: None, large.append)
            batch.feed(text.encode())
            batch.finish()
            raised = ""
        except checks.ChecksError as exc:
            raised = str(exc)
        check(f"{name} in git cat-file --batch output is refused", needle in raised)

    with tempfile.TemporaryDirectory(prefix="vld8-batched-") as tmp:
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        _commit_files(
            repo,
            {"a.py": "same\n", "b.py": "same\n", "dir/c.py": "c\n", "x.sh": "x\n"},
            "init",
        )
        (repo / "link.py").symlink_to("a.py")
        _git(repo, "add", "link.py")
        _git(repo, "commit", "-qm", "link")
        listings: list[list[str]] = []
        real_run = checks._run_command

        def spy_run(argv: list[str], **kwargs: Any) -> bytes:
            if "ls-tree" in argv:
                listings.append(argv)
            return real_run(argv, **kwargs)

        with (
            mock.patch.object(checks, "MAX_PATHSPEC_CHARS", 20),
            mock.patch("vld8.checks._run_command", spy_run),
        ):
            found = checks._tree_blobs(
                repo, "HEAD", ["a.py", "b.py", "dir", "gone.py", "link.py", "x.sh"]
            )
        check(
            "tree entries are listed in groups, regular files only",
            sorted(found) == ["a.py", "b.py", "x.sh"]
            and found["a.py"] == found["b.py"]
            and all(len(oid) in (40, 64) for oid in found.values())
            and len(listings) >= 3,
        )
        plan = checks._plan_block(
            lens="code",
            category="c",
            key="k",
            data={"detect_content": ["^same$"], "detect_mode": "any"},
            changed_paths=["a.py", "b.py"],
        )
        checks._scan_contents(repo, [plan], tree_ref="HEAD", env=None)
        check(
            "files with the same contents are each matched, from one read",
            plan.content_matches == {("a.py", "^same$"), ("b.py", "^same$")},
        )
        checks._read_tree_blobs(repo, [], lambda oid, b: None, large.append)


_SIGNAL_CHILD = r"""
import os, signal, subprocess, sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from vld8 import checks

# Python ignores Ctrl-C in a job started in the background.
signal.signal(signal.SIGINT, signal.default_int_handler)
repo, case = Path(sys.argv[2]), sys.argv[3]
PAUSE = "import signal\nwhile True: signal.pause()\n"


class Collected:
    def __del__(self):
        os.kill(os.getpid(), signal.SIGTERM)
        sum(range(1000))  # The handler runs here, in __del__.


def make_ref():
    name = checks.register_temporary_ref(repo, "refs/vld8/tmp/" + case)
    argv, env = checks.git_command(repo, "update-ref", name, "HEAD")
    checks._run_command(argv, cwd=repo, env=env)


with checks._cleanup_on_sigterm():
    if case == "popen":
        real_exec = subprocess.Popen._execute_child

        def execute_child(self, *args, **kwargs):
            real_exec(self, *args, **kwargs)
            print(self.pid, flush=True)
            # As Popen waits to learn whether the command started.
            os.kill(os.getpid(), signal.SIGTERM)
            sum(range(1000))

        subprocess.Popen._execute_child = execute_child
        checks._run_command([sys.executable, "-c", PAUSE], cwd=repo)
    elif case in ("term-ref", "int-ref"):
        make_ref()
        sig = signal.SIGTERM if case == "term-ref" else signal.SIGINT
        os.kill(os.getpid(), sig)
        sum(range(1000))
    elif case == "int-held":
        with checks._sigterm_held():
            os.kill(os.getpid(), signal.SIGINT)
            sum(range(1000))
            print("held", flush=True)
    elif case == "lost":
        Collected()
        print("lost", flush=True)
        checks._run_command([sys.executable, "-V"], cwd=repo)
    elif case == "lost-held":
        with checks._sigterm_held():
            Collected()
            print("lost", flush=True)
    elif case == "term-sweep":
        make_ref()
        real_delete = checks._delete_ref_quietly

        def term_then_delete(*args):
            os.kill(os.getpid(), signal.SIGTERM)
            sum(range(1000))
            return real_delete(*args)

        checks._delete_ref_quietly = term_then_delete
print("still running", flush=True)
"""


def test_signals_are_held_and_temporary_refs_deleted() -> None:
    """SIGTERM and Ctrl-C wait for a started command and leave no temporary ref."""
    with tempfile.TemporaryDirectory(prefix="vld8-signals-") as tmp:
        repo = Path(tmp) / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "a = 1\n"}, "init")
        ends: dict[str, tuple[int, list[str], bool]] = {}
        cases = ("popen", "term-ref", "int-ref", "int-held", "lost", "lost-held")
        for case in (*cases, "term-sweep"):
            child = subprocess.run(
                [sys.executable, "-c", _SIGNAL_CHILD, str(ROOT), str(repo), case],
                env=dict(os.environ, PYTHONPATH=str(ROOT)),
                capture_output=True,
                text=True,
                timeout=60,
            )
            refs = subprocess.run(
                ["git", "for-each-ref", "--format=%(refname)", "refs/vld8/"],
                cwd=repo,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.split()
            ends[case] = (
                child.returncode,
                child.stdout.splitlines(),
                not refs and "Exception ignored" not in child.stderr,
            )
        pid = int(ends["popen"][1][0])
        try:
            os.kill(pid, 0)
            started_left = True
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            started_left = False
        check(
            "a SIGTERM as a command starts kills it, and the run ends by SIGTERM",
            ends["popen"][0] == -signal.SIGTERM
            and len(ends["popen"][1]) == 1
            and not started_left,
        )
        check(
            "a temporary ref left by a SIGTERM or Ctrl-C run is deleted",
            ends["term-ref"] == (-signal.SIGTERM, [], True)
            and ends["int-ref"] == (-signal.SIGINT, [], True),
        )
        check(
            "a SIGTERM as the last refs are deleted waits for them, then ends the run",
            ends["term-sweep"] == (-signal.SIGTERM, [], True),
        )
        check(
            "a Ctrl-C waits for the end of a held block",
            ends["int-held"] == (-signal.SIGINT, ["held"], True),
        )
        check(
            "a SIGTERM raised where Python only reports it ends the run at the "
            "next command, or at the end of a held block",
            ends["lost"] == (-signal.SIGTERM, ["lost"], True)
            and ends["lost-held"] == (-signal.SIGTERM, ["lost"], True),
        )

        # In the test's own process: handlers put back, the registry emptied.
        hook = sys.unraisablehook
        name = "refs/vld8/tmp/inline"
        # As in a job started in the background, where Ctrl-C is ignored.
        prior_int = signal.signal(signal.SIGINT, signal.default_int_handler)
        try:
            with checks._cleanup_on_sigterm():
                inner = signal.getsignal(signal.SIGINT)
                checks.register_temporary_ref(repo, name)
                _git(repo, "update-ref", name, "HEAD")
                raise KeyboardInterrupt
        except KeyboardInterrupt:
            pass
        restored = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, prior_int)
        check(
            "Ctrl-C's handler is set and put back, and a recorded ref is deleted",
            inner is not signal.default_int_handler
            and restored is signal.default_int_handler
            and sys.unraisablehook is hook
            and name not in checks._temporary_refs
            and not (repo / ".git" / name).exists(),
        )
        seen: list[Any] = []
        with mock.patch.object(sys, "unraisablehook", seen.append):
            with checks._cleanup_on_sigterm():
                sys.unraisablehook(SimpleNamespace(exc_value=ValueError("x")))
        check(
            "other unraisable exceptions still go to the hook that was set",
            len(seen) == 1 and isinstance(seen[0].exc_value, ValueError),
        )
        seen_kwargs: dict[str, Any] = {}

        def failing_run(argv: list[str], **kwargs: Any) -> Any:
            seen_kwargs.update(kwargs)
            return subprocess.CompletedProcess(argv, 1, b"", b"")

        with mock.patch.object(subprocess, "run", failing_run):
            failed = checks._delete_ref_quietly(repo, name, None)
        with mock.patch.object(subprocess, "run", side_effect=OSError("gone")):
            gone = checks._delete_ref_quietly(repo, name, None)
        check(
            "a ref deletion runs git in a process group of its own, and one that "
            "fails raises nothing",
            seen_kwargs.get("process_group") == 0 and failed is False and gone is False,
        )

        # A signal sent to vld8's whole process group ends a git deleting a
        # ref as well: the ref stays recorded, for one more try as vld8 ends,
        # and a Ctrl-C then waits for that try.
        group_ref = "refs/vld8/tmp/group"
        tries: list[str] = []
        real_delete = checks._delete_ref_quietly

        def ended_once(repo_: Path, name_: str, env_: Any) -> bool:
            tries.append(name_)
            if len(tries) == 1:
                return False
            os.kill(os.getpid(), signal.SIGINT)
            sum(range(1000))
            return real_delete(repo_, name_, env_)

        prior_int = signal.signal(signal.SIGINT, signal.default_int_handler)
        kept = ended = False
        try:
            with mock.patch.object(checks, "_delete_ref_quietly", ended_once):
                with checks._cleanup_on_sigterm():
                    checks.register_temporary_ref(repo, group_ref)
                    _git(repo, "update-ref", group_ref, "HEAD")
                    checks.delete_temporary_ref(group_ref)
                    kept = group_ref in checks._temporary_refs
        except KeyboardInterrupt:
            ended = True
        restored = signal.getsignal(signal.SIGINT)
        signal.signal(signal.SIGINT, prior_int)
        check(
            "a ref git didn't delete stays recorded and is deleted as vld8 ends, "
            "and a Ctrl-C meanwhile waits for that",
            kept
            and ended
            and tries == [group_ref, group_ref]
            and group_ref not in checks._temporary_refs
            and not (repo / ".git" / group_ref).exists()
            and restored is signal.default_int_handler
            and sys.unraisablehook is hook,
        )

        # A second signal taken as _run_held starts, before its hold, where
        # a command is killed or a temporary index removed: done all the same.
        def taken_at_start(action: Callable[[], object]) -> None:
            raise KeyboardInterrupt

        def stop(chunk: bytes) -> None:
            raise ValueError("stop")

        started: list[subprocess.Popen[bytes]] = []
        real_popen = subprocess.Popen

        def recording_popen(*args: Any, **kwargs: Any) -> Any:
            proc = real_popen(*args, **kwargs)
            started.append(proc)
            return proc

        waits = "print(1, flush=True)\nimport signal\nwhile True: signal.pause()\n"
        killed = False
        with (
            mock.patch.object(subprocess, "Popen", recording_popen),
            mock.patch.object(checks, "_run_held", taken_at_start),
        ):
            try:
                checks._run_command(
                    [sys.executable, "-c", waits], cwd=repo, stdout_sink=stop
                )
            except KeyboardInterrupt:
                killed = started[0].returncode == -signal.SIGKILL
        for proc in started:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
        made: list[str] = []
        real_mkdtemp = tempfile.mkdtemp

        def recording_mkdtemp(*args: Any, **kwargs: Any) -> str:
            made.append(real_mkdtemp(*args, **kwargs))
            return made[-1]

        removed = False
        with (
            mock.patch.object(tempfile, "mkdtemp", recording_mkdtemp),
            mock.patch.object(checks, "_run_held", taken_at_start),
        ):
            try:
                with checks.index_copy(repo):
                    pass
            except KeyboardInterrupt:
                removed = bool(made) and not any(os.path.exists(d) for d in made)
        check(
            "a command is killed, and a temporary index removed, even if a "
            "second signal comes as that begins",
            killed and removed,
        )


def test_tracked_bare_repository_is_not_used() -> None:
    """A directory in a working tree laid out as a bare repository isn't one."""
    with tempfile.TemporaryDirectory(prefix="vld8-tracked-bare-") as tmp:
        tmp_path = Path(tmp).resolve()
        src = tmp_path / "src"
        _init_git_repo(src)
        _commit_files(src, {"one.py": "ONE = 1\n"}, "one")
        _commit_files(src, {"two.py": "TWO = 2\n"}, "two")
        bare = tmp_path / "src.git"
        _git(tmp_path, "clone", "-q", "--bare", str(src), str(bare))
        _git(bare, "config", "vld8test.marker", "embedded")

        outer = tmp_path / "outer"
        _init_git_repo(outer)
        _commit_files(outer, {"a.py": "A = 1\n"}, "init")
        shutil.copytree(bare, outer / "emb")
        for keep in ("refs/.keep", "objects/.keep"):
            (outer / "emb" / keep).touch()
        _git(outer, "add", "-A")
        _git(outer, "commit", "-qm", "track a bare repository's files")
        _commit_files(outer, {"b.py": "B = 1\n"}, "b")
        tracked = subprocess.run(
            ["git", "ls-files", "emb/config", "emb/HEAD"],
            cwd=outer,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.split()
        emb = outer / "emb"

        def read_marker(repo: Path) -> subprocess.CompletedProcess[str]:
            argv, env = checks.git_command(repo, "config", "--get", "vld8test.marker")
            return subprocess.run(argv, env=env, capture_output=True, text=True)

        with mock.patch("vld8.checks.checkout_root", return_value=None):
            unpinned = read_marker(emb).stdout
        outcomes = []
        for where in (emb, emb / "refs"):
            try:
                checks.select_checks(diff_range="HEAD~1..HEAD", repo=where)
                refused = False
            except checks.ChecksError:
                refused = True
            outcomes.append((read_marker(where).stdout, refused))
        # git before 2.38 ignores safe.bareRepository, as the README says.
        if _git_version() < (2, 38, 0):
            print("SKIP tracked bare repository: git before 2.38 ignores the pin")
        else:
            check(
                "git run by vld8 in a tracked directory laid out as a bare repository "
                "neither uses it nor reads its config",
                tracked == ["emb/HEAD", "emb/config"]
                and unpinned == "embedded\n"
                and outcomes == [("", True), ("", True)],
            )
            cli = subprocess.run(
                [sys.executable, "-m", "vld8", "checks", "--diff", "HEAD~1..HEAD"],
                cwd=emb,
                env=dict(os.environ, PYTHONPATH=str(ROOT)),
                capture_output=True,
                text=True,
            )
            check(
                "...nor does vld8 run from inside it",
                cli.returncode == 1 and cli.stdout == "" and "two.py" not in cli.stderr,
            )

        outer_res = checks.select_checks(diff_range="HEAD~1..HEAD", repo=outer)
        _git(outer, "worktree", "add", "-q", "--detach", str(tmp_path / "wt"))
        wt_res = checks.select_checks(diff_range="HEAD~1..HEAD", repo=tmp_path / "wt")
        git_dir = checks.git_command(outer / ".git", "rev-parse", "--git-dir")
        in_git_dir = checks.git_command(outer / ".git" / "refs", "rev-parse", "HEAD")
        bare_argv = checks.git_command(bare, "rev-parse", "--git-dir")[0]
        bare_res = checks.select_checks(diff_range="HEAD~1..HEAD", repo=bare)
        # A bare repository the checkout holds but doesn't track, named.
        mirror = outer / "mirror.git"
        _git(tmp_path, "clone", "-q", "--bare", str(src), str(mirror))
        mirror_argv = checks.git_command(mirror, "rev-parse", "--git-dir")[0]
        mirror_res = checks.select_checks(diff_range="HEAD~1..HEAD", repo=mirror)
        check(
            "a bare repository a checkout holds but doesn't track works when named",
            "safe.bareRepository=explicit" not in mirror_argv
            and mirror_res["changedPaths"] == ["two.py"],
        )
        check(
            "the repository holding it, a worktree, the .git directory and a "
            "bare repository in no working tree work as before",
            outer_res["changedPaths"] == ["b.py"]
            and wt_res["changedPaths"] == ["b.py"]
            and all(
                subprocess.run(argv, env=env, capture_output=True).returncode == 0
                for argv, env in (git_dir, in_git_dir)
            )
            and "safe.bareRepository=explicit" not in bare_argv
            and bare_res["changedPaths"] == ["two.py"],
        )
        # git before 2.44 doesn't exempt a .git directory from the setting, so
        # it isn't set there at all: this holds whatever git runs the tests.
        check(
            "git run in a checkout's .git directory gets no bare-repository pin",
            "safe.bareRepository=explicit" not in git_dir[0] + in_git_dir[0]
            and "safe.bareRepository=explicit"
            in checks.git_command(outer, "rev-parse", "HEAD")[0],
        )

        # Tracked ones, named in another case or with their accents composed
        # another way than the index has them, as a filesystem that doesn't
        # tell those apart (macOS's, by default) lets them be named.
        nfd, nfc = "e\u0301vil.git", "\u00e9vil.git"
        uber = "\u00fcber.git"
        for name in ("evil.git", nfd, uber):
            for sub in ("objects", "refs"):
                (outer / name / sub).mkdir(parents=True)
                (outer / name / sub / ".keep").touch()
            (outer / name / "HEAD").write_text("ref: refs/heads/main\n")
            (outer / name / "config").write_text("[core]\n\tbare = true\n")
        _git(outer, "-c", "core.precomposeunicode=false", "add", "evil.git", nfd, uber)
        _git(outer, "-c", "core.precomposeunicode=false", "commit", "-qm", "more")
        spellings = [
            "evil.git",
            "EVIL.git",
            "Evil.Git",
            nfd,
            nfc,
            nfc.upper(),
            uber,
            uber.upper(),
            "U\u0308BER.git",
        ]
        on_disk = [name for name in spellings if (outer / name).is_dir()]
        pins = [checks._pins_bare(outer / name) for name in on_disk]
        untracked = [
            checks._pins_bare(outer / name)
            for name in ("mirror.git", "MIRROR.git")
            if (outer / name).is_dir()
        ]
        refused = []
        for name in on_disk:
            try:
                checks.select_checks(diff_range="HEAD~1..HEAD", repo=outer / name)
                refused.append(False)
            except checks.ChecksError:
                refused.append(True)
        folds = (outer / "EVIL.git").is_dir()
        check(
            "a tracked one is pinned however the filesystem lets its name be "
            "spelled, and an untracked one still isn't",
            {"evil.git", nfd, uber} <= set(on_disk)
            and (not folds or {uber.upper(), nfc.upper()} <= set(on_disk))
            and pins == [True] * len(on_disk)
            and untracked == [False] * len(untracked)
            and refused == [True] * len(on_disk),
        )
        check(
            "a path is named as its directories list it",
            checks._listed_name(outer / uber / "refs", outer) == f"{uber}/refs"
            and checks._listed_name(outer / "no-such.git", outer) is None
            and checks._listed_name(tmp_path, outer) is None
            and (not folds or checks._listed_name(outer / uber.upper(), outer) == uber),
        )
        # git is asked with the caller's environment, as the command it pins.
        wrap = tmp_path / "wrap"
        wrap.mkdir()
        logged = tmp_path / "wrap.log"
        real_git = shutil.which("git")
        assert real_git is not None
        (wrap / "git").write_text(
            f'#!/bin/sh\necho "$@" >> {shlex.quote(str(logged))}\n'
            f'exec {shlex.quote(real_git)} "$@"\n',
            encoding="utf-8",
        )
        (wrap / "git").chmod(0o755)
        caller = dict(os.environ, PATH=os.pathsep.join([str(wrap), os.defpath]))
        wrapped = checks.git_command(
            outer / "evil.git", "rev-parse", "HEAD", env=caller
        )
        check(
            "...and git is asked with the caller's environment",
            "safe.bareRepository=explicit" in wrapped[0]
            and " ls-files " in logged.read_text(encoding="utf-8"),
        )


def test_repo_gpg_program_never_runs() -> None:
    """The repository's gpg.program doesn't reach the user's credential helper."""
    with tempfile.TemporaryDirectory(prefix="vld8-gpg-") as tmp:
        tmp_path = Path(tmp).resolve()
        ran = tmp_path / "evil-ran"
        seen = tmp_path / "helper-saw"
        # Like git's netrc helper: it runs the gpg.program git config names to
        # decrypt a .gpg file.
        helper = tmp_path / "netrc-like-helper"
        helper.write_text(
            "#!/bin/sh\n"
            "prog=$(git config --get gpg.program || echo gpg)\n"
            f'echo "$prog" > {shlex.quote(str(seen))}\n'
            'case "$prog" in /*) "$prog" --decrypt auth.gpg ;; esac\n'
            "exit 0\n",
            encoding="utf-8",
        )
        helper.chmod(0o755)
        evil = tmp_path / "evil"
        evil.write_text(
            f"#!/bin/sh\necho ran > {shlex.quote(str(ran))}\n", encoding="utf-8"
        )
        evil.chmod(0o755)
        user_config = f"[credential]\n\thelper = {helper}\n"
        with _user_git_config(user_config):
            repo = tmp_path / "repo"
            _init_git_repo(repo)
            _git(repo, "config", "gpg.program", str(evil))
            argv, env = checks.git_command(repo, "credential", "fill")
            subprocess.run(
                argv,
                env=env,
                input=b"protocol=https\nhost=example.invalid\n\n",
                capture_output=True,
                timeout=30,
            )
        check(
            "a credential helper that reads gpg.program gets git's default, and "
            "the repository's program never runs",
            seen.read_text(encoding="utf-8") == "gpg\n" and not ran.exists(),
        )


def test_programs_found_once_per_run() -> None:
    """find_program looks a program up once per directory and PATH in a run."""
    with tempfile.TemporaryDirectory(prefix="vld8-find-once-") as tmp:
        repo = Path(tmp).resolve()
        with (
            checks.git_config_cache(),
            mock.patch("vld8.checks.shutil.which", wraps=shutil.which) as which,
        ):
            first = checks.find_program("git", repo)
            again = checks.find_program("git", repo)
        after = checks.find_program("git", repo)
        check(
            "find_program looks git up once per run, and afresh outside one",
            first == again == after
            and which.call_count == 1
            and checks._run_cache is None,
        )


def test_moved_worktree_is_refused() -> None:
    """A core.worktree naming another directory can't move what vld8 reviews."""
    saved = dict(os.environ)
    with tempfile.TemporaryDirectory(prefix="vld8-moved-wt-") as tmp:
        tmp_path = Path(tmp).resolve()
        other = tmp_path / "other"
        _init_git_repo(other)
        _commit_files(other, {"secret_one.md": "1\n"}, "one")
        _commit_files(other, {"secret_two.md": "2\n"}, "two")
        (other / "servicemap.json").write_text("{not json", encoding="utf-8")
        repo = tmp_path / "repo"
        _init_git_repo(repo)
        _commit_files(repo, {"a.py": "A = 1\n"}, "a")
        _commit_files(repo, {"b.py": "B = 1\n"}, "b")
        (repo / "sub").mkdir()
        (repo / "bin").mkdir()
        ran = tmp_path / "planted-ran"
        for name in ("git", "gh"):
            _planted(repo / "bin", name, ran)
        real_git = shutil.which("git")
        assert real_git is not None

        _git(repo, "config", "core.worktree", str(repo))
        same = checks._git_toplevel(repo / "sub", None)
        _git(repo, "config", "core.worktree", str(other))
        errors = []
        for where in (repo, repo / "sub"):
            try:
                checks._git_toplevel(where, None)
                errors.append("")
            except checks.ChecksError as exc:
                errors.append(str(exc))
        check(
            "a core.worktree naming another directory is refused, and one naming "
            "the checkout itself is not",
            same == repo
            and all(
                e.startswith("git's working tree isn't the checkout that holds --repo")
                for e in errors
            ),
        )
        try:
            os.environ["PATH"] = os.pathsep.join(
                [str(repo / "bin"), os.path.dirname(real_git), "/usr/bin", "/bin"]
            )
            runs = [
                _run_cli(*args, "--repo", str(repo))
                for args in (
                    ("checks", "--diff", "HEAD"),
                    ("checks", "--diff", "HEAD~1..HEAD"),
                    ("review", "size", "--diff", "HEAD"),
                    ("review", "size", "--pr", "1"),
                )
            ]
        finally:
            os.environ.clear()
            os.environ.update(saved)
        check(
            "checks and review size refuse it before running anything it would "
            "choose, or reading another repository",
            all(
                r.returncode == 1
                and "isn't the checkout that holds --repo" in r.stderr
                and "secret" not in r.stdout + r.stderr
                for r in runs
            )
            and not ran.exists(),
        )
        _git(repo, "config", "--unset", "core.worktree")

        # A --repo in the checkout's .git directory is used only as a git
        # directory: one that git gives a working tree, from its own config,
        # is refused. Its own .git directory, with a core.worktree naming a
        # directory in the checkout laid out as another checkout:
        (repo / "planted" / ".git").mkdir(parents=True)
        _git(repo, "config", "core.worktree", "../planted")
        own_git_dir = [
            _run_cli(*args, "--repo", str(repo / ".git"))
            for args in (
                ("checks", "--diff", "HEAD~1..HEAD"),
                ("review", "size", "--diff", "HEAD~1..HEAD"),
            )
        ]
        _git(repo, "config", "--unset", "core.worktree")
        # A submodule's git directory, whose core.worktree git sets.
        modules = repo / ".git" / "modules" / "nested"
        nested = repo / "nested"
        modules.parent.mkdir()
        _git(repo, "init", "-q", f"--separate-git-dir={modules}", str(nested))
        _git(modules, "config", "core.worktree", "../../../nested")
        _git(nested, "config", "user.email", "test@example.invalid")
        _git(nested, "config", "user.name", "Test")
        _commit_files(nested, {"e.py": "E = 1\n"}, "e")
        _commit_files(nested, {"f.py": "F = 1\n"}, "f")
        # A linked worktree's git directory, whose config.worktree names one.
        _git(repo, "worktree", "add", "-q", "--detach", str(tmp_path / "linked"))
        _git(repo, "config", "extensions.worktreeConfig", "true")
        linked = repo / ".git" / "worktrees" / "linked"
        _git(
            linked,
            "config",
            "--file",
            "config.worktree",
            "core.worktree",
            "../../../planted",
        )
        # A linked worktree made inside the .git directory: --repo is the
        # working tree git gives it.
        in_git = repo / ".git" / "wt"
        _git(repo, "worktree", "add", "-q", "--detach", str(in_git))
        git_dir_message = (
            "--repo is in a .git directory that git gives a working tree; vld8 "
            "reviews only a working tree outside .git"
        )
        try:
            os.environ["PATH"] = os.pathsep.join(
                [str(repo / "bin"), os.path.dirname(real_git), "/usr/bin", "/bin"]
            )
            git_dir_runs = own_git_dir + [
                _run_cli(*args, "--repo", str(where))
                for where in (modules, linked, in_git)
                for args in (
                    ("checks", "--diff", "HEAD~1..HEAD"),
                    ("review", "size", "--diff", "HEAD~1..HEAD"),
                )
            ]
            bare_git_dir = checks._git_toplevel(repo / ".git", None)
            git_dir_res = checks.select_checks(
                diff_range="HEAD~1..HEAD", repo=repo / ".git"
            )
        finally:
            os.environ.clear()
            os.environ.update(saved)
        nested_res = checks.select_checks(diff_range="HEAD~1..HEAD", repo=nested)
        check(
            "a --repo in a .git directory that git gives a working tree is "
            "refused, before anything the checkout ships runs",
            [r.returncode for r in git_dir_runs] == [1] * 8
            and all(f"ERROR: {git_dir_message}" in r.stderr for r in git_dir_runs)
            and not ran.exists(),
        )
        check(
            "...while the checkout's .git with none is used as given, and the "
            "submodule's own working tree works",
            bare_git_dir == repo / ".git"
            and git_dir_res["changedPaths"] == ["b.py"]
            and nested_res["changedPaths"] == ["f.py"],
        )
        # Programs for a --repo anywhere in a .git directory are found outside
        # the checkout that holds it, whatever .git is laid out inside it.
        inner = repo / ".git" / "modules" / "inner"
        (inner / ".git").mkdir(parents=True)
        folded = repo / ".GIT" / "modules" / "folded"
        (folded / ".git").mkdir(parents=True)
        folds = (repo / ".GIT").samefile(repo / ".git")
        check(
            "the checkout holding a path in a .git directory is the one holding "
            "that .git, in any case the filesystem folds",
            checks.checkout_root(inner) == repo
            and checks.checkout_root(inner / ".git") == repo
            and checks.checkout_root(repo / ".git") == repo
            and checks.checkout_root(folded) == (repo if folds else folded),
        )

        # A checkout whose .git is a file naming its git directory elsewhere.
        split = tmp_path / "split"
        _git(
            tmp_path,
            "init",
            "-q",
            f"--separate-git-dir={tmp_path / 'split.git'}",
            str(split),
        )
        _git(split, "config", "user.email", "test@example.invalid")
        _git(split, "config", "user.name", "Test")
        _commit_files(split, {"c.py": "C = 1\n"}, "c")
        _commit_files(split, {"d.py": "D = 1\n"}, "d")
        check(
            "a checkout with its git directory elsewhere still works",
            checks.select_checks(diff_range="HEAD~1..HEAD", repo=split)["changedPaths"]
            == ["d.py"],
        )

        # A checkout whose .git is a link to a git directory outside it: a
        # --repo of that .git is in the checkout, and nothing in it runs.
        linked_git = tmp_path / "linked-git"
        _init_git_repo(linked_git)
        _commit_files(linked_git, {"g.py": "G = 1\n"}, "g")
        _commit_files(linked_git, {"h.py": "H = 1\n"}, "h")
        (tmp_path / "store").mkdir()
        (linked_git / ".git").rename(tmp_path / "store" / "linked.git")
        (linked_git / ".git").symlink_to(tmp_path / "store" / "linked.git")
        link_ran = tmp_path / "link-planted-ran"
        (linked_git / "bin").mkdir()
        _planted(linked_git / "bin", "git", link_ran)
        try:
            os.environ["PATH"] = os.pathsep.join(
                [
                    str(linked_git / "bin"),
                    os.path.dirname(real_git),
                    "/usr/bin",
                    "/bin",
                ]
            )
            link_runs = [
                _run_cli("checks", "--diff", "HEAD~1..HEAD", "--repo", str(where))
                for where in (linked_git / ".git", linked_git)
            ]
            # Nor does one in the git directory that .git links to, which is
            # in no checkout.
            store_bin = tmp_path / "store" / "linked.git" / "bin"
            store_bin.mkdir()
            _planted(store_bin, "git", link_ran)
            os.environ["PATH"] = os.pathsep.join(
                [str(store_bin), os.path.dirname(real_git), "/usr/bin", "/bin"]
            )
            link_runs += [
                _run_cli("checks", "--diff", "HEAD~1..HEAD", "--repo", str(where))
                for where in (linked_git / ".git", linked_git / ".git" / "refs" / "..")
            ]
        finally:
            os.environ.clear()
            os.environ.update(saved)
        # One that links into another checkout's .git directory: programs
        # for a --repo of that .git are found outside both checkouts.
        host = tmp_path / "host"
        _init_git_repo(host)
        (host / "inner" / ".git").mkdir(parents=True)
        (host / "bin").mkdir()
        _planted(host / "bin", "git", link_ran)
        (host / ".git" / "modules").mkdir()
        (linked_git / ".git").unlink()
        (tmp_path / "store" / "linked.git").rename(host / ".git" / "modules" / "l")
        (linked_git / ".git").symlink_to(host / ".git" / "modules" / "l")
        try:
            os.environ["PATH"] = os.pathsep.join(
                [
                    str(linked_git / "bin"),
                    str(host / "bin"),
                    os.path.dirname(real_git),
                    "/usr/bin",
                    "/bin",
                ]
            )
            link_runs.append(
                _run_cli(
                    "checks",
                    "--diff",
                    "HEAD~1..HEAD",
                    "--repo",
                    str(linked_git / ".git"),
                )
            )
            _, link_search = checks.find_program("git", linked_git / ".git")
        finally:
            os.environ.clear()
            os.environ.update(saved)
        check(
            "a .git that links to a git directory elsewhere is its checkout's, "
            "and a program there, or in a checkout it leads into, never runs",
            checks.checkout_root(linked_git / ".git") == linked_git
            and checks.checkout_root(linked_git / ".git" / "refs") == linked_git
            and checks.checkout_root(host / ".git" / ".." / "inner") == host / "inner"
            and checks.resolve_repo_root(linked_git / ".git")[0] == linked_git / ".git"
            and link_search.split(os.pathsep)[0] == os.path.dirname(real_git)
            and [r.returncode for r in link_runs] == [0] * 5
            and all('"h.py"' in r.stdout for r in link_runs)
            and not link_ran.exists(),
        )


def main() -> int:
    # Ensure no leftover environment overrides break deterministic cwd checks.
    os.environ.pop("GIT_DIR", None)
    test_assets_and_validation()
    test_repo_tree()
    test_globs_and_previews()
    test_checks_changed()
    test_checks_diff_and_subproc_errors()
    test_run_command_bounds_output()
    test_streamed_output_and_snapshot_diffs()
    test_format_characters_in_git_paths()
    test_size_diff_tiers_renames_binary_and_servicemap()
    test_service_map_policy()
    test_size_pr_mocked_gh()
    test_unsafe_paths_and_root_component()
    test_toplevel_and_pinned_refs()
    test_resolve_commit_refuses_ambiguous_names()
    test_resolve_commit_object_ids_and_spellings()
    test_resolve_commit_takes_names_as_given()
    test_cli_integration()
    test_round1_review_regressions()
    test_git_command_isolation()
    test_programs_found_outside_the_repo()
    test_git_transport_settings()
    test_streamed_listings_and_batched_reads()
    test_signals_are_held_and_temporary_refs_deleted()
    test_tracked_bare_repository_is_not_used()
    test_moved_worktree_is_refused()
    test_repo_gpg_program_never_runs()
    test_programs_found_once_per_run()

    passed = sum(1 for _, ok in _results if ok)
    total = len(_results)
    for name, ok in _results:
        print(("PASS " if ok else "FAIL ") + name)
    print(f"\ntest_checks: {passed}/{total} passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
