#!/usr/bin/env python3
"""Smoke + regression suite for fetch_source.py.

Dependency-free (no pytest, no network): run with the project venv from the
mcp-review dir:

    .venv/bin/python tests/test_fetch_source.py

Covers the guarantees that matter most: the path-sanitizing extractor resists
zip-slip / symlink escape / absolute paths / link & special members / tar &
zip bombs, fetched code is never executed, and source_artifact_match reflects
the pin (and is disqualified by tampering). Archives are built in memory so the
suite never touches the network — the network resolve/download path sits behind
a seam (resolve_*/http_get) and is exercised only under --fetch in real use.
"""

import base64
import contextlib
import hashlib
import io
import json
import shutil
import stat
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from urllib.error import HTTPError

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

import fetch_source as F  # noqa: E402

_results: list[tuple[str, bool]] = []


def check(name: str, cond) -> None:
    _results.append((name, bool(cond)))


def _tar_bytes(members: list[tuple]) -> bytes:
    """Build a .tar.gz from (name, kind, payload) tuples.
    kind: 'file' | 'dir' | 'sym' | 'lnk' | 'fifo' | 'chr'. payload is file
    content (str) for files, or the link target for sym/lnk."""
    bio = io.BytesIO()
    with tarfile.open(fileobj=bio, mode="w:gz") as tar:
        for name, kind, payload in members:
            ti = tarfile.TarInfo(name)
            if kind == "file":
                data = payload.encode()
                ti.size = len(data)
                tar.addfile(ti, io.BytesIO(data))
            elif kind == "dir":
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                tar.addfile(ti)
            elif kind == "sym":
                ti.type = tarfile.SYMTYPE
                ti.linkname = payload
                tar.addfile(ti)
            elif kind == "lnk":
                ti.type = tarfile.LNKTYPE
                ti.linkname = payload
                tar.addfile(ti)
            elif kind == "fifo":
                ti.type = tarfile.FIFOTYPE
                tar.addfile(ti)
            elif kind == "chr":
                ti.type = tarfile.CHRTYPE
                tar.addfile(ti)
    return bio.getvalue()


def _in_tmp(fn):
    d = Path(tempfile.mkdtemp(prefix="fetch-test-"))
    try:
        return fn(d)
    finally:
        shutil.rmtree(d, ignore_errors=True)


# --- spec parsing -----------------------------------------------------------
check(
    "npm split scoped+ver",
    F.split_npm_spec("@scope/pkg@1.2.3") == ("@scope/pkg", "1.2.3"),
)
check("npm split bare", F.split_npm_spec("pkg") == ("pkg", ""))
check("npm split tag", F.split_npm_spec("pkg@latest") == ("pkg", "latest"))
check(
    "npm exact yes",
    F.is_exact_npm_version("1.2.3") and F.is_exact_npm_version("1.2.3-rc.1"),
)
check("npm exact no (tag)", not F.is_exact_npm_version("latest"))
check("pypi split exact", F.split_pypi_spec("pkg==1.2.3") == ("pkg", "1.2.3"))
check("pypi split range empties ver", F.split_pypi_spec("pkg>=1.2")[1] == "")
check("pypi split tilde range", F.split_pypi_spec("pkg~=1.2")[1] == "")
check("pypi split bare", F.split_pypi_spec("pkg") == ("pkg", ""))
check(
    "gh parse github:",
    F.parse_github_spec("github:owner/repo#" + "a" * 40) == ("owner", "repo", "a" * 40),
)
check(
    "gh parse https .git",
    F.parse_github_spec("https://github.com/o/r.git#v1") == ("o", "r", "v1"),
)
check("gh parse bare", F.parse_github_spec("o/r") == ("o", "r", ""))

# --- predicted match from the pin alone (offline) ---------------------------
check(
    "match npm exact verified",
    F.plan_npm("pkg@1.2.3")["predicted_match"] == F.MATCH_VERIFIED,
)
check(
    "match npm tag unverifiable",
    F.plan_npm("pkg@latest")["predicted_match"] == F.MATCH_UNVERIFIABLE,
)
check(
    "match pypi exact verified",
    F.plan_pypi("pkg==1.2.3")["predicted_match"] == F.MATCH_VERIFIED,
)
check(
    "match pypi range unverifiable",
    F.plan_pypi("pkg>=1")["predicted_match"] == F.MATCH_UNVERIFIABLE,
)
check(
    "match gh sha verified",
    F.plan_github("o", "r", "b" * 40)["predicted_match"] == F.MATCH_VERIFIED,
)
check(
    "match gh branch unverifiable",
    F.plan_github("o", "r", "main")["predicted_match"] == F.MATCH_UNVERIFIABLE,
)
# npm exact artifact URL is deterministic (no metadata needed for the plan)
check(
    "plan npm exact deterministic url",
    any(".tgz" in u for u in F.plan_npm("pkg@1.2.3")["would_fetch"]),
)


# --- benign extraction: files land, NOTHING is executed ---------------------
def _benign(d):
    tb = _tar_bytes(
        [
            ("package/", "dir", ""),
            (
                "package/package.json",
                "file",
                '{"scripts":{"postinstall":"touch /tmp/PWNED_fetch_test"}}',
            ),
            ("package/index.js", "file", "console.log('hi')\n"),
        ]
    )
    rep = F.safe_extract_tar(tb, d)
    pkg_json = (d / "package" / "package.json").read_text()
    return rep, pkg_json


_rep, _pkgjson = _in_tmp(_benign)
check("benign extracts 2 files", _rep["extracted"] == 2)
check("benign no rejections", _rep["rejected"] == [])
check("benign not tampering", _rep["tampering_detected"] is False)
check("benign root dir captured", "package" in _rep["root_dirs"])
# the postinstall script is present as INERT TEXT and was never run
check("postinstall present as text", "postinstall" in _pkgjson)
check("postinstall NOT executed", not Path("/tmp/PWNED_fetch_test").exists())


# --- zip-slip (tar): parent-dir escape is rejected, nothing written outside --
def _zipslip(d):
    tb = _tar_bytes([("package/../../escape.txt", "file", "owned")])
    rep = F.safe_extract_tar(tb, d)
    escaped = (d.parent / "escape.txt").exists()
    return rep, escaped


_rep, _escaped = _in_tmp(_zipslip)
check(
    "tar zip-slip rejected", any(r["reason"] == "path_escape" for r in _rep["rejected"])
)
check("tar zip-slip nothing extracted", _rep["extracted"] == 0)
check("tar zip-slip no escape on disk", _escaped is False)
check("tar zip-slip flags tampering", _rep["tampering_detected"] is True)

# --- absolute path member is rejected ---------------------------------------
_rep = _in_tmp(
    lambda d: F.safe_extract_tar(_tar_bytes([("/abs/evil.txt", "file", "x")]), d)
)
check(
    "tar absolute path rejected",
    any(r["reason"] == "absolute_path" for r in _rep["rejected"]),
)
check("tar absolute path nothing extracted", _rep["extracted"] == 0)


# --- symlink / hardlink / special members are refused, never created --------
def _symlink(d):
    tb = _tar_bytes([("package/evil", "sym", "/etc/passwd")])
    rep = F.safe_extract_tar(tb, d)
    return rep, (d / "package" / "evil").is_symlink()


_rep, _is_link = _in_tmp(_symlink)
check("tar symlink rejected", any(r["reason"] == "symlink" for r in _rep["rejected"]))
check("tar symlink not created", _is_link is False)
check("tar symlink flags tampering", _rep["tampering_detected"] is True)

_rep = _in_tmp(
    lambda d: F.safe_extract_tar(_tar_bytes([("package/h", "lnk", "package/x")]), d)
)
check("tar hardlink rejected", any(r["reason"] == "hardlink" for r in _rep["rejected"]))

_rep = _in_tmp(
    lambda d: F.safe_extract_tar(_tar_bytes([("package/dev", "fifo", "")]), d)
)
check(
    "tar fifo rejected special",
    any(r["reason"] == "special_file" for r in _rep["rejected"]),
)
_rep = _in_tmp(
    lambda d: F.safe_extract_tar(_tar_bytes([("package/dev", "chr", "")]), d)
)
check(
    "tar chardev rejected special",
    any(r["reason"] == "special_file" for r in _rep["rejected"]),
)


# --- size caps: per-entry and cumulative (tar bomb) -------------------------
def _entry_cap(d):
    saved = F.MAX_ENTRY_BYTES
    F.MAX_ENTRY_BYTES = 10
    try:
        return F.safe_extract_tar(
            _tar_bytes([("package/big.txt", "file", "x" * 50)]), d
        )
    finally:
        F.MAX_ENTRY_BYTES = saved


_rep = _in_tmp(_entry_cap)
check(
    "tar entry-too-large rejected",
    any(r["reason"] == "entry_too_large" for r in _rep["rejected"]),
)


def _total_cap(d):
    saved = F.MAX_TOTAL_BYTES
    F.MAX_TOTAL_BYTES = 10
    try:
        return F.safe_extract_tar(
            _tar_bytes(
                [
                    ("package/a.txt", "file", "x" * 8),
                    ("package/b.txt", "file", "y" * 8),
                ]
            ),
            d,
        )
    finally:
        F.MAX_TOTAL_BYTES = saved


_rep = _in_tmp(_total_cap)
check(
    "tar total-too-large rejected",
    any(r["reason"] == "total_too_large" for r in _rep["rejected"]),
)
check("tar total cap still extracts first", _rep["extracted"] == 1)


# --- zip variants: zip-slip + symlink ---------------------------------------
def _zip_bytes(entries: list[tuple]) -> bytes:
    """entries: (name, content, is_symlink)."""
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w") as zf:
        for name, content, is_sym in entries:
            zi = zipfile.ZipInfo(name)
            if is_sym:
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, content)
    return bio.getvalue()


def _zipslip_zip(d):
    zb = _zip_bytes([("../escape.txt", "owned", False)])
    rep = F.safe_extract_zip(zb, d)
    return rep, (d.parent / "escape.txt").exists()


_rep, _escaped = _in_tmp(_zipslip_zip)
check(
    "zip zip-slip rejected", any(r["reason"] == "path_escape" for r in _rep["rejected"])
)
check("zip zip-slip no escape on disk", _escaped is False)

_rep = _in_tmp(
    lambda d: F.safe_extract_zip(_zip_bytes([("link", "/etc/passwd", True)]), d)
)
check("zip symlink rejected", any(r["reason"] == "symlink" for r in _rep["rejected"]))


def _zip_benign(d):
    zb = _zip_bytes([("pkg/m.py", "print('hi')", False)])
    rep = F.safe_extract_zip(zb, d)
    return rep, (d / "pkg" / "m.py").exists()


_rep, _exists = _in_tmp(_zip_benign)
check("zip benign extracts", _rep["extracted"] == 1 and _exists)

# --- source_artifact_match: requires immutable ref AND a byte binding --------
clean = {"tampering_detected": False}
check(
    "match npm exact + integrity verified -> verified",
    F.compute_match({"pin_is_exact": True, "ecosystem": "npm"}, clean, True)
    == F.MATCH_VERIFIED,
)
# exact version but NO/failed cryptographic binding must NOT be 'verified'
check(
    "match npm exact + integrity unverified -> unverifiable",
    F.compute_match({"pin_is_exact": True, "ecosystem": "npm"}, clean, None)
    == F.MATCH_UNVERIFIABLE,
)
check(
    "match npm exact + integrity False -> unverifiable",
    F.compute_match({"pin_is_exact": True, "ecosystem": "npm"}, clean, False)
    == F.MATCH_UNVERIFIABLE,
)
# github: the commit SHA itself is the binding (no published digest exists)
check(
    "match github exact -> verified (no digest needed)",
    F.compute_match({"pin_is_exact": True, "ecosystem": "github"}, clean, None)
    == F.MATCH_VERIFIED,
)
check(
    "match unverifiable when not exact",
    F.compute_match({"pin_is_exact": False, "ecosystem": "npm"}, clean, True)
    == F.MATCH_UNVERIFIABLE,
)
check(
    "match downgraded by tampering",
    F.compute_match(
        {"pin_is_exact": True, "ecosystem": "github"},
        {"tampering_detected": True},
        True,
    )
    == F.MATCH_UNVERIFIABLE,
)


# --- a member resolving onto a directory must reject, not crash the run ------
def _dot_member(d):
    # a benign file plus a hostile '.' member; the run must survive and still
    # extract the benign file rather than aborting on IsADirectoryError.
    tb = _tar_bytes(
        [("package/", "dir", ""), ("package/ok.js", "file", "x"), (".", "file", "evil")]
    )
    return F.safe_extract_tar(tb, d)


_rep = _in_tmp(_dot_member)
check(
    "dot-member rejected not fatal",
    any(r["reason"] == "invalid_name" for r in _rep["rejected"]),
)
check("dot-member run still extracts benign", _rep["extracted"] == 1)
_rep = _in_tmp(
    lambda d: F.safe_extract_tar(
        _tar_bytes([("pkg/", "dir", ""), ("pkg/.", "file", "x")]), d
    )
)
check(
    "dir-resolving member rejected",
    any(r["reason"] == "invalid_name" for r in _rep["rejected"]),
)

# --- github URL hardening: userinfo stripped, segments encoded ---------------
check(
    "gh strips userinfo token",
    F.parse_github_spec("https://user:ghp_tok@github.com/o/r.git#v1")
    == ("o", "r", "v1"),
)
check(
    "gh url stays on codeload host",
    F.resolve_github("o", "r", "a/../../evil")["artifact_url"].startswith(
        "https://codeload.github.com/o/r/tar.gz/"
    ),
)
check(
    "gh token never in resolved url",
    "ghp_tok"
    not in json.dumps(
        F.resolve_github(
            *F.parse_github_spec("https://x:ghp_tok@github.com/o/r#" + "a" * 40)
        )
    ),
)

# --- manifest binding digest is stable across runs --------------------------
b = {
    "ecosystem": "npm",
    "name": "pkg",
    "resolved_version": "1.2.3",
    "content_sha256": "abc",
}
check(
    "manifest digest stable", F.digest(b) == F.digest(dict(reversed(list(b.items()))))
)

# --- npm integrity verification (SRI) ---------------------------------------
_payload = b"hello mcp"
_sri = "sha512-" + base64.b64encode(hashlib.sha512(_payload).digest()).decode()
check("npm integrity verifies", F.verify_npm_integrity(_payload, _sri) is True)
check("npm integrity rejects wrong", F.verify_npm_integrity(b"tampered", _sri) is False)


# --- from_analysis: registry npm vs pypi disambiguated by command -----------
def _analysis(servers):
    d = Path(tempfile.mkdtemp(prefix="fetch-an-"))
    p = d / "a.json"
    p.write_text(json.dumps({"servers": servers}))
    return p, d


_p, _d = _analysis(
    [
        {
            "name": "gh",
            "command": "uvx",
            "provenance": {
                "source_type": "registry",
                "spec": "mcp-server-github==1.2.3",
            },
        }
    ]
)
try:
    eco, plan = F.from_analysis(_p, "gh")
    check("from_analysis uvx -> pypi", eco == "pypi" and plan["pin_is_exact"] is True)
finally:
    shutil.rmtree(_d, ignore_errors=True)

_p, _d = _analysis(
    [
        {
            "name": "fs",
            "command": "npx",
            "provenance": {"source_type": "registry", "spec": "@scope/fs"},
        }
    ]
)
try:
    eco, plan = F.from_analysis(_p, "fs")
    check("from_analysis npx -> npm", eco == "npm")
    check(
        "from_analysis npx unpinned -> unverifiable",
        plan["predicted_match"] == F.MATCH_UNVERIFIABLE,
    )
finally:
    shutil.rmtree(_d, ignore_errors=True)

_p, _d = _analysis(
    [
        {
            "name": "rem",
            "command": None,
            "provenance": {"source_type": "remote", "spec": None},
        }
    ]
)
try:
    eco, plan = F.from_analysis(_p, "rem")
    check(
        "from_analysis remote -> unfetchable",
        plan["predicted_match"] == F.MATCH_UNFETCHABLE,
    )
finally:
    shutil.rmtree(_d, ignore_errors=True)


# --- from_analysis: --analysis is read through the bounded JSON loader ------
def _from_analysis_error(text: str) -> str | None:
    p, d = _analysis([])
    try:
        p.write_text(text, encoding="utf-8")
        F.from_analysis(p, "gh")
    except ValueError as exc:
        return str(exc)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return None


check(
    "from_analysis: invalid JSON is a one-line ValueError without the content",
    (_from_analysis_error('{"servers": SEKRET}') or "").startswith(
        "--analysis file is not valid JSON ("
    )
    and "SEKRET" not in (_from_analysis_error('{"servers": SEKRET}') or ""),
)
check(
    "from_analysis: an analysis that isn't an object is refused",
    _from_analysis_error("[]") == "--analysis file must contain a JSON object",
)

check(
    "from_analysis: server entries of the wrong shape are skipped, not a crash",
    all(
        (_from_analysis_error(body) or "").startswith("server 'gh' not found in ")
        for body in ('{"servers": [1]}', '{"servers": 5}', '{"servers": [{"name": 1}]}')
    ),
)


def _from_analysis_with(server: dict, name: str = "gh"):
    p, d = _analysis([server])
    try:
        return F.from_analysis(p, name)
    except ValueError as exc:
        return str(exc)
    finally:
        shutil.rmtree(d, ignore_errors=True)


check(
    "from_analysis: a provenance that isn't an object reads as unknown",
    _from_analysis_with({"name": "gh", "provenance": 5})[0] == "unknown",
)
check(
    "from_analysis: a provenance spec that isn't a string is refused",
    _from_analysis_with(
        {"name": "gh", "provenance": {"source_type": "registry", "spec": ["x"]}}
    )
    == "server 'gh': provenance source_type and spec must be strings",
)
check(
    "from_analysis: a null spec for a registry or github source is refused",
    all(
        _from_analysis_with(
            {"name": "gh", "provenance": {"source_type": stype, "spec": None}}
        )
        == "server 'gh': provenance spec must be a string"
        for stype in ("registry", "github")
    ),
)
check(
    "from_analysis: a command that isn't a string reads as the npm default",
    _from_analysis_with(
        {
            "name": "gh",
            "command": 5,
            "provenance": {"source_type": "registry", "spec": "pkg@1.0.0"},
        }
    )[0]
    == "npm",
)
_err = _from_analysis_with({"name": "gh"}, name="g\x1b[2Jh\u202e")
check(
    "from_analysis: a server that isn't found is named escaped",
    isinstance(_err, str)
    and _err.startswith("server 'g\\x1b[2Jh\\u202e' not found in ")
    and "\x1b" not in _err,
)

# --- registry JSON gets the depth cap and one-line errors -------------------
_saved_get = F.http_get
try:
    for _label, _body, _expected in (
        (
            "nesting that crashes json",
            b"[" * 200_000 + b"]" * 200_000,
            "registry response nests JSON too deeply (over 256 levels)",
        ),
        (
            "nesting past the cap",
            b'{"a": ' + b"[" * 300 + b"]" * 300 + b"}",
            "registry response nests JSON too deeply (over 256 levels)",
        ),
        (
            "a 5000-digit integer",
            b'{"n": ' + b"9" * 5000 + b"}",
            "registry response is not valid JSON (Exceeds the limit (4300 digits) "
            "for integer string conversion)",
        ),
        ("a top-level array", b"[]", "registry response must contain a JSON object"),
    ):
        F.http_get = lambda url, max_bytes=0, _b=_body: _b
        try:
            F.http_get_json("https://registry.invalid/pkg")
            _rerr = None
        except ValueError as exc:
            _rerr = str(exc)
        check(
            f"registry JSON with {_label} is a one-line ValueError", _rerr == _expected
        )

    # main reports it as one line, not a RecursionError traceback.
    F.http_get = lambda url, max_bytes=0: b"[" * 200_000 + b"]" * 200_000
    _mdir = Path(tempfile.mkdtemp(prefix="fetch-main-"))
    _saved_argv = sys.argv
    sys.argv = [
        "fetch_source.py",
        "--npm",
        "pkg@1.0.0",
        "--fetch",
        "--dest",
        str(_mdir),
    ]
    _merr = io.StringIO()
    try:
        with (
            contextlib.redirect_stderr(_merr),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            F.main()
        _mcode = 0
    except SystemExit as exc:
        _mcode = exc.code
    finally:
        sys.argv = _saved_argv
        shutil.rmtree(_mdir, ignore_errors=True)
    check(
        "main: deeply nested registry JSON exits 1 with one line",
        _mcode == 1
        and _merr.getvalue()
        == "Error: registry response nests JSON too deeply (over 256 levels)\n",
    )
finally:
    F.http_get = _saved_get


# --- registry and spec values in errors are escaped -------------------------
def _error_of(fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        return str(exc)
    return ""


_saved_json, _saved_get = F.http_get_json, F.http_get
try:
    F.http_get_json = lambda url: {
        "versions": {},
        "dist-tags": {"latest": "\x1b[2J"},
        "info": {"version": "\u202e1"},
        "releases": {"\u202e1": [{"packagetype": "wheel"}]},
    }
    F.http_get = lambda url, max_bytes=0: b"not the published bytes"
    _escaped = [
        _error_of(F.parse_github_spec, "\x1b[2J"),
        _error_of(F.resolve_npm, "pkg@latest"),
        _error_of(F.resolve_pypi, "pkg"),
        _error_of(F.resolve_pypi, "pkg==\u202e9"),
        _error_of(F.plan_to_resolved, {"ecosystem": "e\u202e"}),
        _error_of(F.safe_cleanup, "x\x1b[2J"),
        _error_of(
            F.fetch_and_extract,
            {
                "artifact_url": "https://files.invalid/\x1b[2J.tar.gz",
                "ecosystem": "pypi",
                "integrity": "sha256-00",
            },
            Path(tempfile.gettempdir()) / "unused",
        ),
    ]
finally:
    F.http_get_json, F.http_get = _saved_json, _saved_get
check(
    "spec, registry and path values in errors are escaped",
    all(e and "\x1b" not in e and "\u202e" not in e for e in _escaped)
    and all(("\\x1b" in e or "\\u202e" in e) for e in _escaped),
)
# A github spec that fails to parse is repeated without its userinfo, for any
# scheme, a password holding '@', or no scheme at all; still escaped.
_unparsed = {
    spec: _error_of(F.parse_github_spec, spec)
    for spec in (
        "https://user:ghp_tok@gitlab.com/o/r#v1",
        "git+ssh://git:ghp_tok@github.com/",
        "https://user:p@ss:ghp_tok@github.com/o",
        "user:ghp_tok@github.com",
        "https://x:ghp_tok@\x1b[2J/",
        "https://user:pa#ghp_tok@github.com/",
        "https://user:pa?ghp_tok@github.com/o",
        "user:pa#ghp_tok@github.com",
    )
}
_prefix = "cannot parse owner/repo from github spec: "
check(
    "gh parse error leaves out the spec's userinfo",
    list(_unparsed.values())
    == [
        f"{_prefix}'https://gitlab.com/o/r#v1'",
        f"{_prefix}'git+ssh://github.com/'",
        f"{_prefix}'https://github.com/o'",
        f"{_prefix}'github.com'",
        f"{_prefix}'https://\\x1b[2J/'",
        f"{_prefix}'https://github.com/'",
        f"{_prefix}'https://github.com/o'",
        f"{_prefix}'github.com'",
    ]
    and not any("ghp_tok" in e for e in _unparsed.values()),
)
# With no scheme, or in scp form, a github spec's userinfo is dropped before
# it is parsed, as with one, so no plan carries it; then github.com's own
# name, so the spec names owner/repo. A "://" later in the spec is no scheme.
_bare = {
    "user:ghp_tok@github.com/o/r#v1": ("o", "r", "v1"),
    "u:ghp_tok@github.com:o/r": ("o", "r", ""),
    "ghp_tok@github.com/o/r": ("o", "r", ""),
    "git@github.com:o/r.git#v2": ("o", "r", "v2"),
    "github.com/o/r": ("o", "r", ""),
    "github.com:o/r": ("o", "r", ""),
    "GitHub.com/o/r": ("o", "r", ""),
}
_bare_plans = [F.plan_github(*F.parse_github_spec(spec)) for spec in _bare]
_late_scheme = F.parse_github_spec("u:ghp_tok@github.com/o/r?x=://")
check(
    "gh drops the userinfo and github.com of a spec with no scheme or in scp "
    "form before parsing",
    {spec: F.parse_github_spec(spec) for spec in _bare} == _bare
    and [plan["name"] for plan in _bare_plans] == ["o/r"] * len(_bare)
    and not any("ghp_tok" in json.dumps(plan) for plan in _bare_plans)
    and _late_scheme[0] == "o"
    and "ghp_tok" not in json.dumps(F.plan_github(*_late_scheme)),
)
# npm, PyPI and unfetchable plans show the spec without a URL's userinfo, and
# --fetch resolves it so; an '@' outside a URL is the spec's own.
_npm_url = "https://user:ghp_tok@registry.example/pkg.tgz"
_pypi_url = "pkg @ https://user:ghp_tok@files.example/pkg-1.0.tar.gz"
_shown_plans = [F.plan_npm(_npm_url), F.plan_pypi(_pypi_url)]


def _public(plan: dict) -> dict:
    return {k: v for k, v in plan.items() if not k.startswith("_")}


_remote, _rd = _analysis(
    [
        {
            "name": "rem",
            "command": None,
            "provenance": {
                "source_type": "remote",
                "spec": "https://user:ghp_tok@mcp.example/sse",
            },
        }
    ]
)
try:
    _remote_plan = F.from_analysis(_remote, "rem")[1]
finally:
    shutil.rmtree(_rd, ignore_errors=True)
_got_specs: list = []
_saved_resolvers = F.resolve_npm, F.resolve_pypi
F.resolve_npm = F.resolve_pypi = lambda spec: _got_specs.append(spec)
try:
    for _plan in _shown_plans:
        F.plan_to_resolved(_plan)
finally:
    F.resolve_npm, F.resolve_pypi = _saved_resolvers
_shown_specs = [
    "https://registry.example/pkg.tgz",
    "pkg @ https://files.example/pkg-1.0.tar.gz",
]
check(
    "npm, PyPI and unfetchable plans leave a URL's userinfo out, and --fetch "
    "resolves the spec without it",
    [plan["requested"] for plan in _shown_plans] == _shown_specs
    and all(_public(plan) == plan for plan in _shown_plans)
    and _remote_plan["requested"] == "https://mcp.example/sse"
    and not any("ghp_tok" in json.dumps(plan) for plan in (*_shown_plans, _remote_plan))
    and _got_specs == _shown_specs,
)
# Under --fetch, with the registry call stubbed where http_get makes it, no
# URL requested holds the userinfo, and the error doesn't repeat it.
_fetch_urls: list = []


def _no_network(req, timeout):
    _fetch_urls.append(req.full_url)
    raise OSError("stubbed: no network")


_fetch_errors = []
_saved_urlopen = F.urlopen
F.urlopen = _no_network
try:
    for _flag, _url_spec in (("--npm", _npm_url), ("--pypi", _pypi_url)):
        _fdir = Path(tempfile.mkdtemp(prefix="fetch-userinfo-"))
        _saved_argv = sys.argv
        sys.argv = [
            "fetch_source.py",
            _flag,
            _url_spec,
            "--fetch",
            "--dest",
            str(_fdir),
        ]
        _ferr = io.StringIO()
        try:
            with (
                contextlib.redirect_stderr(_ferr),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                F.main()
        except SystemExit:
            pass
        finally:
            sys.argv = _saved_argv
            shutil.rmtree(_fdir, ignore_errors=True)
        _fetch_errors.append(_ferr.getvalue())
finally:
    F.urlopen = _saved_urlopen
check(
    "--fetch requests no URL holding an npm or PyPI spec's userinfo, and its "
    "error doesn't repeat it",
    [url.split("/")[2] for url in _fetch_urls] == ["registry.npmjs.org", "pypi.org"]
    and all(e.startswith("Error: cannot download https://") for e in _fetch_errors)
    and not any("ghp_tok" in text for text in (*_fetch_urls, *_fetch_errors)),
)
check(
    "a plan shows an npm or PyPI spec with no URL as it is",
    [
        F.plan_npm(s)["requested"]
        for s in ("@scope/pkg@1.2.3", "pkg@1.2.3", "alias@npm:pkg@1")
    ]
    == ["@scope/pkg@1.2.3", "pkg@1.2.3", "alias@npm:pkg@1"]
    and F.plan_npm("@scope/pkg@1.2.3")["name"] == "@scope/pkg"
    and F.plan_pypi("pkg==1.2.3")["requested"] == "pkg==1.2.3",
)
_saved_json = F.http_get_json
try:
    F.http_get_json = lambda url: {
        "versions": {},
        "dist-tags": {},
        "info": {"version": "1"},
        "releases": {"1": [{"packagetype": "wheel"}]},
    }
    _resolve_errors = [
        _error_of(F.resolve_npm, _npm_url),
        _error_of(F.resolve_pypi, "https://user:ghp_tok@files.example/pkg==2.0"),
        _error_of(F.resolve_pypi, "https://user:ghp_tok@files.example/pkg"),
    ]
finally:
    F.http_get_json = _saved_json
check(
    "resolve errors repeat an npm or PyPI spec without its userinfo",
    _resolve_errors
    == [
        "could not resolve npm version for 'https://registry.example/pkg.tgz' "
        "(resolved=None)",
        "version 2.0 not found on PyPI for https://files.example/pkg",
        "no source distribution (sdist) published for https://files.example/pkg 1",
    ],
)


# --- network errors are escaped, clipped ValueErrors --------------------------
class _Resp:
    def __init__(self, chunks):
        self._chunks = list(chunks)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n):
        return self._chunks.pop(0) if self._chunks else b""


def _http_error(*args, **kwargs):
    raise HTTPError(
        "https://registry.invalid/pkg",
        404,
        "Not\x1b[2J\x9bFound " + "x" * 1000,
        {},
        None,
    )


_saved_urlopen = F.urlopen
try:
    F.urlopen = lambda req, timeout: _Resp([b"12345678"] * 3)
    _got = F.http_get("https://files.invalid/a.tgz")
    _cap = _error_of(F.http_get, "https://files.invalid/a.tgz", 10)
    _bad_url = _error_of(F.http_get, "nota\x1burl")
    F.urlopen = _http_error
    _http = _error_of(F.http_get, "https://registry.invalid/pkg")
    _mdir = Path(tempfile.mkdtemp(prefix="fetch-main-"))
    _saved_argv = sys.argv
    sys.argv = [
        "fetch_source.py",
        "--npm",
        "pkg@1.0.0",
        "--fetch",
        "--dest",
        str(_mdir),
    ]
    _merr = io.StringIO()
    try:
        with (
            contextlib.redirect_stderr(_merr),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            F.main()
        _mcode = 0
    except SystemExit as exc:
        _mcode = exc.code
    finally:
        sys.argv = _saved_argv
        shutil.rmtree(_mdir, ignore_errors=True)
finally:
    F.urlopen = _saved_urlopen
check(
    "http_get returns the body and stops past the size cap",
    _got == b"12345678" * 3
    and _cap == "download exceeded 10 bytes: https://files.invalid/a.tgz",
)
check(
    "http_get: a bad URL is an escaped ValueError",
    _bad_url.startswith("cannot download nota\\x1burl: ") and "\x1b" not in _bad_url,
)
check(
    "http_get: an HTTP error's reason phrase is escaped and clipped",
    _http.startswith(
        "cannot download https://registry.invalid/pkg: HTTP Error 404: "
        "Not\\x1b[2J\\x9bFound "
    )
    and _http.endswith("...")
    and len(_http) < 400,
)
check(
    "main: an HTTP error from the registry is one escaped line",
    _mcode == 1
    and _merr.getvalue().count("\n") == 1
    and "\\x1b[2J\\x9b" in _merr.getvalue()
    and not any(ch in _merr.getvalue() for ch in "\x1b\x9b"),
)

# --- resolver layer with a stubbed registry (no network) --------------------
_saved = F.http_get_json
try:
    F.http_get_json = lambda url: {
        "versions": {
            "1.2.3": {
                "dist": {"tarball": "https://r/x-1.2.3.tgz", "integrity": "sha512-AAA"}
            }
        },
        "dist-tags": {"latest": "1.2.3"},
    }
    r = F.resolve_npm("pkg@1.2.3")
    check(
        "resolve_npm exact binds version",
        r["resolved_version"] == "1.2.3" and r["pin_is_exact"],
    )
    r = F.resolve_npm("pkg@latest")
    check(
        "resolve_npm dist-tag not exact",
        r["resolved_version"] == "1.2.3" and not r["pin_is_exact"],
    )

    F.http_get_json = lambda url: {
        "info": {"version": "2.0.0"},
        "releases": {
            "2.0.0": [
                {
                    "packagetype": "sdist",
                    "url": "https://f/x-2.0.0.tar.gz",
                    "digests": {"sha256": "dead"},
                }
            ]
        },
    }
    r = F.resolve_pypi("pkg==2.0.0")
    check(
        "resolve_pypi exact binds version",
        r["resolved_version"] == "2.0.0" and r["pin_is_exact"],
    )
    _raised = False
    try:
        F.resolve_pypi(
            "pkg==9.9.9"
        )  # missing exact must NOT silently fall back to latest
    except ValueError:
        _raised = True
    check("resolve_pypi missing exact raises (no silent fallback)", _raised)
finally:
    F.http_get_json = _saved


# --- registry metadata of the wrong shape is a one-line ValueError ----------
def _npm_dist(dist):
    return {"dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {"dist": dist}}}


def _pypi_sdist(**fields):
    sdist = {"packagetype": "sdist", "url": "https://f/x-1.tar.gz", **fields}
    return {"info": {"version": "1"}, "releases": {"1": [sdist]}}


def _resolve_error(fn, meta):
    F.http_get_json = lambda url: meta
    try:
        fn("pkg")
    except ValueError as exc:
        return str(exc)
    except Exception as exc:  # a traceback in real use
        return f"{type(exc).__name__}: {exc}"
    return None


_saved = F.http_get_json
try:
    _url = "https://r/x-1.0.0.tgz"
    for _label, _fn, _meta, _expected in (
        (
            "npm versions",
            F.resolve_npm,
            {"versions": ["1"]},
            "versions must be an object",
        ),
        (
            "npm dist-tags",
            F.resolve_npm,
            {"dist-tags": ["latest"]},
            "dist-tags must be an object",
        ),
        (
            "an npm dist-tag",
            F.resolve_npm,
            {"dist-tags": {"latest": ["1.0.0"]}},
            "a dist-tag's version must be a string",
        ),
        (
            "an npm version entry",
            F.resolve_npm,
            {"dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": "x"}},
            "the resolved version's entry must be an object",
        ),
        ("npm dist", F.resolve_npm, _npm_dist("x"), "dist must be an object"),
        (
            "an npm tarball",
            F.resolve_npm,
            _npm_dist({"tarball": 5}),
            "dist.tarball must be a string",
        ),
        (
            "an npm integrity",
            F.resolve_npm,
            _npm_dist({"tarball": _url, "integrity": 5}),
            "dist.integrity must be a string",
        ),
        (
            "an npm shasum",
            F.resolve_npm,
            _npm_dist({"tarball": _url, "shasum": ["x"]}),
            "dist.shasum must be a string",
        ),
        ("PyPI info", F.resolve_pypi, {"info": []}, "info must be an object"),
        (
            "a PyPI info.version",
            F.resolve_pypi,
            {"info": {"version": ["1"]}},
            "info.version must be a string",
        ),
        (
            "PyPI releases",
            F.resolve_pypi,
            {"releases": []},
            "releases must be an object",
        ),
        (
            "PyPI release files",
            F.resolve_pypi,
            {"info": {}, "urls": "x"},
            "a release's files must be a list",
        ),
        (
            "a PyPI release file",
            F.resolve_pypi,
            {"info": {"version": "1"}, "releases": {"1": ["x"]}},
            "each release file must be an object",
        ),
        (
            "a PyPI sdist url",
            F.resolve_pypi,
            _pypi_sdist(url=5),
            "the sdist's url must be a string",
        ),
        (
            "PyPI digests",
            F.resolve_pypi,
            _pypi_sdist(digests="z"),
            "the sdist's digests must be an object",
        ),
        (
            "a PyPI sha256 digest",
            F.resolve_pypi,
            _pypi_sdist(digests={"sha256": 5}),
            "the sdist's sha256 digest must be a string",
        ),
    ):
        check(
            f"registry: {_label} of the wrong shape is a one-line ValueError",
            _resolve_error(_fn, _meta) == f"registry response: {_expected}",
        )

    # Null optional fields still resolve, as before.
    F.http_get_json = lambda url: _npm_dist(
        {"tarball": _url, "integrity": None, "shasum": None}
    )
    _npm_nulls = F.resolve_npm("pkg")
    F.http_get_json = lambda url: {
        "info": {"version": None},
        "releases": {},
        "urls": [{"packagetype": "sdist", "url": "https://f/x.zip", "digests": None}],
    }
    _pypi_nulls = F.resolve_pypi("pkg")
    check(
        "registry: null optional fields resolve as before",
        (_npm_nulls["artifact_url"], _npm_nulls["integrity"], _npm_nulls["shasum"])
        == (_url, "", "")
        and (_pypi_nulls["artifact_url"], _pypi_nulls["archive_kind"])
        == ("https://f/x.zip", "zip")
        and _pypi_nulls["integrity"] == "",
    )

    # main reports it as one line.
    F.http_get_json = lambda url: {"versions": []}
    _mdir = Path(tempfile.mkdtemp(prefix="fetch-main-"))
    _saved_argv = sys.argv
    sys.argv = [
        "fetch_source.py",
        "--npm",
        "pkg@1.0.0",
        "--fetch",
        "--dest",
        str(_mdir),
    ]
    _merr = io.StringIO()
    try:
        with (
            contextlib.redirect_stderr(_merr),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            F.main()
        _mcode = 0
    except SystemExit as exc:
        _mcode = exc.code
    finally:
        sys.argv = _saved_argv
        shutil.rmtree(_mdir, ignore_errors=True)
    check(
        "main: registry metadata of the wrong shape exits 1 with one line",
        _mcode == 1
        and _merr.getvalue()
        == "Error: registry response: versions must be an object\n",
    )
finally:
    F.http_get_json = _saved

# A URL that isn't a string is named through str(), not a TypeError.
check(
    "http_get: a URL that isn't a string is an escaped ValueError",
    _error_of(F.http_get, 5).startswith("cannot download 5: "),
)
check(
    "fetch_and_extract: an artifact URL that isn't a string is refused",
    _error_of(
        F.fetch_and_extract,
        {"artifact_url": 5, "ecosystem": "npm"},
        Path(tempfile.gettempdir()) / "unused",
    )
    == "no artifact URL resolved",
)

# ----------------------------------------------------------------------------
fails = [n for n, ok in _results if not ok]
for n, ok in _results:
    print(("PASS " if ok else "FAIL ") + n)
print(f"\n{len(_results) - len(fails)}/{len(_results)} checks passed")
if fails:
    print("FAILURES: " + ", ".join(fails))
    sys.exit(1)
