#!/usr/bin/env python3
"""
Validate a servicemap.json file against the schema requirements.
Reports errors, warnings, optional offline evidence/drift verification,
and summary statistics.

Usage:
    python validate_servicemap.py <path-to-servicemap.json> \
        [--check-evidence [--repo PATH] [--repo-name NAME] [--strict]]
"""

from __future__ import annotations

import argparse
import bisect
import errno
import hashlib
import json
import math
import os
import re
import reprlib
import shutil
import stat
import subprocess
import sys
import unicodedata
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

MAX_MAP_BYTES = 50 * 1024 * 1024
# Nesting allowed after parsing. The fixture map nests 6 levels; on Python 3.14
# json.loads accepts around 100k, which later crashes repr() and string
# formatting with RecursionError.
MAX_MAP_DEPTH = 256
MAX_EVIDENCE_FILE_BYTES = 2 * 1024 * 1024
MAX_MOVE_SCAN_LINES = 50_000
MAX_MOVE_SCAN_SPAN = 500
MAX_MOVE_SCAN_WORK = 2_000_000
MAX_TOTAL_MOVE_SCAN_WORK = 2_000_000
MAX_TOTAL_EXACT_HASH_LINES = 2_000_000
# Digits allowed per schema_version segment. int() refuses strings over 4300
# digits with ValueError, so an unbounded segment would crash the validator.
MAX_SEMVER_SEGMENT_DIGITS = 16
# Characters of an untrusted value that _clip repeats in a message.
MAX_CLIP_CHARS = 64
# Characters of the report header's "Repository:" line, which lists every name.
MAX_REPO_LABEL_CHARS = 256
# Longest component path vld8 checks accepts (vld8.findings.MAX_PATH_LENGTH).
MAX_REPO_PATH_CHARS = 1024

VALID_COMPONENT_TYPES = {
    "service",
    "app",
    "library",
    "infrastructure",
    "pipeline",
    "datastore",
    "external",
}
VALID_CONNECTION_TYPES = {
    "http",
    "grpc",
    "graphql",
    "websocket",
    "queue",
    "pubsub",
    "database",
    "cache",
    "storage",
    "library",
    "infrastructure",
    "event",
    "process",
    "ipc",
    "file",
}
VALID_PROCESS_VIA = {"sudo", "launchd", "exec", "shell"}
VALID_PROCESS_ENVIRONMENTS = {"inherited", "constructed"}
VALID_IPC_CHANNELS = {"unix_socket", "stdio", "pipe", "signal"}
VALID_FILE_MODES = {"read", "write", "read_write", "append", "lock", "watch"}
VALID_AUTH_MECHANISMS = {
    "jwt",
    "api_key",
    "oauth2",
    "session",
    "mtls",
    "basic",
    "none",
    "unknown",
}
VALID_AUTHZ_TYPES = {"rbac", "abac", "acl", "scope", "none", "unknown"}
ID_PREFIXES = {
    "service": "svc-",
    "app": "app-",
    "library": "lib-",
    "infrastructure": "infra-",
    "pipeline": "pipeline-",
    "datastore": "datastore-",
    "external": "ext-",
}

SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
# Characters that hide text or change how it reads: controls, format
# characters (bidi controls, zero-width spaces, tag characters), surrogates,
# line and paragraph separators, and the rest of Unicode 16's
# Default_Ignorable_Code_Point ranges, inclusive. These two are vld8's
# checks.HIDDEN_CATEGORIES and checks.IGNORABLE_RANGES, which this standalone
# script can't import; tests/test_servicemap.py holds them equal.
_ESCAPED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})
_IGNORABLE_RANGES = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)
# What a component path may not hold beyond controls and surrogates: bidi
# controls and tag characters. vld8.findings.PATH_REFUSED_RANGES, which this
# standalone script can't import; tests/test_servicemap.py holds them equal.
_PATH_REFUSED_RANGES = (
    (0x061C, 0x061C),
    (0x200E, 0x200F),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
    (0xE0000, 0xE007F),
)
FINDING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CVE reference", re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)),
    ("CWE reference", re.compile(r"\bCWE-\d+\b", re.IGNORECASE)),
    (
        "security/code finding phrasing",
        re.compile(
            r"\b(?:sql injection|command injection|path traversal|hardcoded secret"
            r"|security finding|vulnerability|unauthenticated access"
            r"|privilege escalation"
            r"|arbitrary code execution)\b",
            re.IGNORECASE,
        ),
    ),
    ("finding severity tag", re.compile(r"(?:^|\s)(?:CRITICAL|HIGH|ISSUE|CONCERN):")),
)

errors: list[str] = []
warnings: list[str] = []


@dataclass
class ValidationResult:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    evidence_checked: bool = False
    evidence_counts: dict[str, int] = field(default_factory=dict)
    evidence_details: list[str] = field(default_factory=list)


def sanitize_terminal(text: str) -> str:
    """Strip ANSI escape sequences and escape characters that could forge output.

    A backslash becomes ``\\\\``, so input can't pass for an escape. Controls,
    and the characters that hide text or change how it reads (_ESCAPED_CATEGORIES
    and _IGNORABLE_RANGES: bidi controls, zero-width and tag characters, lone
    UTF-16 surrogates, which can't be encoded for output, line separators), become
    ``\\xNN``, ``\\uNNNN`` or ``\\UNNNNNNNN``.
    """
    cleaned = ANSI_ESCAPE_RE.sub("", text)
    out: list[str] = []
    for ch in cleaned:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif " " <= ch <= "~":
            # Printable ASCII, most of any map: skip the category lookup.
            out.append(ch)
        elif unicodedata.category(ch) in _ESCAPED_CATEGORIES or any(
            lo <= code <= hi for lo, hi in _IGNORABLE_RANGES
        ):
            if code <= 0xFF:
                out.append(f"\\x{code:02x}")
            elif code <= 0xFFFF:
                out.append(f"\\u{code:04x}")
            else:
                out.append(f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _nests_deeper_than(value: object, max_depth: int) -> bool:
    """True if ``value`` nests objects and arrays more than ``max_depth`` deep.

    The top-level container is level 1. The walk keeps one iterator per open
    container, so its memory grows with the depth, not the size, and it can't
    hit the recursion limit.
    """
    if not isinstance(value, (dict, list)):
        return False
    stack = [iter(value.values() if isinstance(value, dict) else value)]
    while stack:
        if len(stack) > max_depth:
            return True
        for child in stack[-1]:
            if isinstance(child, (dict, list)):
                stack.append(iter(child.values() if isinstance(child, dict) else child))
                break
        else:
            stack.pop()
    return False


def _clip(value: object, limit: int = MAX_CLIP_CHARS) -> str:
    """At most ``limit`` characters of a map value, to repeat in a message."""
    text = value if isinstance(value, str) else reprlib.repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _is_non_empty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_safe_rel_posix(path_str: str) -> bool:
    if not path_str or "\x00" in path_str:
        return False
    if (
        path_str.startswith(("/", "\\"))
        or "\\" in path_str
        or DRIVE_PREFIX_RE.match(path_str)
    ):
        return False
    parts = path_str.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _repo_path_error(path: str) -> str | None:
    """Why vld8 checks refuses ``path`` as a repo-relative path, or None.

    The rules of vld8.findings._validate_repo_relative_path, which this
    standalone script can't import; tests/test_servicemap.py holds them equal.
    """
    if len(path) > MAX_REPO_PATH_CHARS:
        return f"is longer than {MAX_REPO_PATH_CHARS} characters"
    if any(
        ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ch in "\u2028\u2029" for ch in path
    ):
        return "has a control character"
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in path):
        return "has an unpaired UTF-16 surrogate"
    if not path.isascii() and any(
        lo <= ord(ch) <= hi for ch in path for lo, hi in _PATH_REFUSED_RANGES
    ):
        return "has a bidi control or tag character"
    if "\\" in path:
        return "has a backslash"
    if path.startswith("/") or path.endswith("/"):
        return "starts or ends with '/'"
    if DRIVE_PREFIX_RE.match(path):
        return "starts with a drive prefix"
    if any(seg in ("", ".", "..") for seg in path.split("/")):
        return "has an empty, '.' or '..' segment"
    return None


def hash_lines(lines: list[str]) -> str:
    """Compute deterministic SHA-256 over LF-joined source lines."""
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def _parse_schema_version(sv: object) -> tuple[int, int, int] | None:
    """Return (major, minor, patch) tuple, or None if unparseable."""
    if not isinstance(sv, str) or not sv:
        return None
    parts = sv.split(".")
    if len(parts) != 3 or not all(
        p.isascii() and p.isdigit() and len(p) <= MAX_SEMVER_SEGMENT_DIGITS
        for p in parts
    ):
        return None
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def _is_valid_iso_timestamp(value: object) -> tuple[bool, str]:
    """(ok, reason). The reason holds the raw value, clipped: each caller escapes
    the whole message once, so an escape added here would be escaped again."""
    if not isinstance(value, str):
        return False, f"must be a string, got {type(value).__name__}"
    # Normalize trailing 'z' to 'Z'; Python 3.14 rejects date-only 'YYYY-MM-DDZ'.
    normalized = value[:-1] + "Z" if value.endswith("z") else value
    try:
        datetime.fromisoformat(normalized)
        return True, ""
    except ValueError:
        return False, f"is not a valid ISO 8601 timestamp: {_clip(value)}"


def check_iso_timestamp(value: object, field_name: str) -> bool:
    ok, reason = _is_valid_iso_timestamp(value)
    if not ok:
        errors.append(f"ERROR: {sanitize_terminal(f'{field_name} {reason}')}")
    return ok


def _validate_confidence(value: object, context: str) -> str | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return f"confidence in {context} must be a number, got {type(value).__name__}"
    if not math.isfinite(value) or value < 0.0 or value > 1.0:
        return f"confidence in {context} must be 0.0–1.0, got {value}"
    return None


def check_confidence(value: object, context: str) -> None:
    err = _validate_confidence(value, context)
    if err is not None:
        errors.append(f"ERROR: {sanitize_terminal(err)}")


def _declared_repos(data: dict, is_v1_1_plus: bool) -> list[str]:
    if is_v1_1_plus:
        repos = data.get("repositories")
        if not isinstance(repos, list):
            return []
        return [
            r["name"]
            for r in repos
            if isinstance(r, dict) and _is_non_empty_str(r.get("name"))
        ]
    repo = data.get("repository")
    if isinstance(repo, dict) and _is_non_empty_str(repo.get("name")):
        return [repo["name"]]
    return []


# Copies of vld8/checks.py's _inside, _search_path and the variables its
# _scrubbed_git_env drops, since this script runs on its own; tests hold them
# equal. git runs in the repository, so an empty or relative PATH entry, or one
# inside the repository, would find a git it ships, and a GIT_DIR or the like
# from the caller would point git at another repository.
_GIT_SCRUBBED_ENV_VARS = frozenset(
    {
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_CONFIG",
        "GIT_DIR",
        "GIT_GLOB_PATHSPECS",
        "GIT_GRAFT_FILE",
        "GIT_ICASE_PATHSPECS",
        "GIT_IMPLICIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_INTERNAL_SUPER_PREFIX",
        "GIT_LITERAL_PATHSPECS",
        "GIT_NOGLOB_PATHSPECS",
        "GIT_NO_REPLACE_OBJECTS",
        "GIT_OBJECT_DIRECTORY",
        "GIT_PREFIX",
        "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE",
        "GIT_WORK_TREE",
    }
)


def _inside(entry: str, root: Path) -> bool:
    """True if the directory ``entry`` lies inside ``root``, or can't be resolved."""
    try:
        resolved = Path(os.path.realpath(entry, strict=os.path.ALLOW_MISSING))
    except OSError:
        return True
    if resolved.is_relative_to(root):
        return True
    # A spelling of the root in another case, on a case-insensitive filesystem.
    try:
        root_st = os.stat(root)
    except OSError:
        return False
    for parent in (resolved, *resolved.parents):
        try:
            st = os.stat(parent)
        except OSError:
            continue
        if (st.st_dev, st.st_ino) == (root_st.st_dev, root_st.st_ino):
            return True
    return False


def _search_path(target: Path | None = None) -> str:
    """PATH without its empty or relative entries, nor any inside ``target``."""
    entries = [d for d in os.get_exec_path() if os.path.isabs(d)]
    if target is not None:
        root = target.resolve()
        entries = [d for d in entries if not _inside(d, root)]
    return os.pathsep.join(entries)


def _git_origin_repo_name(repo_root: Path) -> str | None:
    if not (repo_root / ".git").exists():
        return None
    search = _search_path(repo_root)
    git = shutil.which("git", path=search)
    if git is None:
        return None
    env = {k: v for k, v in os.environ.items() if k not in _GIT_SCRUBBED_ENV_VARS}
    env["PATH"] = search
    try:
        proc = subprocess.run(
            # safe.bareRepository: a tracked directory laid out as a bare
            # repository is never used as one.
            [
                git,
                "-c",
                "safe.bareRepository=explicit",
                "-C",
                str(repo_root),
                "remote",
                "get-url",
                "origin",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            env=env,
            stdin=subprocess.DEVNULL,
        )
    except OSError, subprocess.SubprocessError:
        return None
    if proc.returncode != 0:
        return None
    return _repo_name_from_url(proc.stdout)


def _repo_name_from_url(url: str) -> str | None:
    """The repository name at the end of a remote URL, without ``.git``."""
    url = url.strip().rstrip("/")
    if not url:
        return None
    tail = url.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    if tail.endswith(".git"):
        tail = tail[:-4]
    return tail or None


def resolve_repo_name(
    data: dict,
    is_v1_1_plus: bool,
    repo_root: Path,
    explicit_name: str | None = None,
    origin_lookup: Callable[[Path], str | None] = _git_origin_repo_name,
) -> str | None:
    """The map's name for the checkout at ``repo_root``, or None if unsure.

    ``origin_lookup`` names the repository its origin remote points at;
    `vld8 map hash` passes one that runs git as vld8's other commands do.
    """
    if explicit_name is not None:
        stripped = explicit_name.strip()
        return stripped or None
    declared = _declared_repos(data, is_v1_1_plus)
    origin_name = origin_lookup(repo_root)
    if origin_name and origin_name in declared:
        return origin_name
    dir_name = repo_root.name
    if dir_name in declared:
        return dir_name
    if len(declared) == 1:
        return declared[0]
    return None


class _Validator:
    def __init__(self) -> None:
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.evidence_refs: list[tuple[str, dict]] = []

    def error(self, msg: str) -> None:
        self.errors.append(f"ERROR: {sanitize_terminal(msg)}")

    def warn(self, msg: str) -> None:
        self.warnings.append(f"WARN: {sanitize_terminal(msg)}")

    def check_iso_timestamp(self, value: object, field_name: str) -> bool:
        ok, reason = _is_valid_iso_timestamp(value)
        if not ok:
            self.error(f"{field_name} {reason}")
        return ok

    def check_confidence(self, value: object, context: str) -> None:
        err = _validate_confidence(value, context)
        if err is not None:
            self.error(err)

    def check_findings_text(self, item: dict, ctx: str) -> None:
        for field_name in ("notes", "description"):
            val = item.get(field_name)
            texts: list[str] = []
            if isinstance(val, str):
                texts.append(val)
            elif isinstance(val, list):
                texts.extend(x for x in val if isinstance(x, str))
            for text in texts:
                for label, pattern in FINDING_PATTERNS:
                    if pattern.search(text):
                        self.warn(
                            f"{ctx}.{field_name} looks like a finding ({label}); "
                            "keep findings out of the service map"
                        )
                        break

    def validate_mounts(self, mounts: object, ctx: str) -> None:
        if not isinstance(mounts, list):
            self.error(f"{ctx}.mounts must be a list")
            return
        allowed_keys = {"source", "target", "read_only"}
        for idx, mount in enumerate(mounts):
            mctx = f"{ctx}.mounts[{idx}]"
            if not isinstance(mount, dict):
                self.error(f"{mctx} must be an object")
                continue
            unknown = set(mount) - allowed_keys
            if unknown:
                self.error(f"{mctx} has unknown field(s): {', '.join(sorted(unknown))}")
            for req in ("source", "target"):
                if not _is_non_empty_str(mount.get(req)):
                    self.error(f"{mctx}.{req} must be a non-empty string")
            if "read_only" in mount and not isinstance(mount["read_only"], bool):
                self.error(f"{mctx}.read_only must be a boolean")

    def _check_enum(
        self,
        value: object,
        valid: set[str],
        label: str,
        *,
        warn_only: bool = False,
        kind_label: str = "value",
    ) -> bool:
        if not isinstance(value, str):
            self.error(f"{label} must be a string, got {type(value).__name__}")
            return False
        if value not in valid:
            if warn_only:
                self.warn(f"{label}: unknown {kind_label} '{value}'")
            else:
                self.error(f"{label} must be one of {sorted(valid)}, got '{value}'")
            return False
        return True

    def check_component_paths(self, comp: dict, ctx: str) -> None:
        """Error on each path vld8 checks would refuse, as it reads them: the
        string ``path``, ``root_path`` and ``paths[]`` entries, each stripped of
        surrounding whitespace and trailing '/', with "" and "." skipped."""
        found: list[tuple[str, str]] = []
        for key in ("path", "root_path"):
            if isinstance(comp.get(key), str):
                found.append((key, comp[key]))
        if isinstance(comp.get("paths"), list):
            found.extend(
                (f"paths[{i}]", p)
                for i, p in enumerate(comp["paths"])
                if isinstance(p, str)
            )
        for key, raw in found:
            cleaned = raw.strip().rstrip("/")
            if cleaned in ("", "."):
                continue
            reason = _repo_path_error(cleaned)
            if reason is not None:
                self.error(
                    f"{ctx}.{key} '{_clip(raw)}' {reason}; vld8 checks needs a "
                    "path relative to the repository root"
                )

    def validate_evidence_list(
        self,
        evidence: object,
        ctx: str,
        *,
        known_repos: set[str] | None = None,
    ) -> None:
        if not isinstance(evidence, list):
            self.error(f"{ctx}.evidence must be a list")
            return
        for idx, entry in enumerate(evidence):
            ectx = f"{ctx}.evidence[{idx}]"
            if not isinstance(entry, dict):
                self.error(f"{ectx} must be an object")
                continue
            valid_entry = True
            repo_val = entry.get("repo")
            if not _is_non_empty_str(repo_val):
                self.error(f"{ectx}.repo must be a non-empty string")
                valid_entry = False
            elif known_repos is not None and repo_val not in known_repos:
                self.error(
                    f"{ectx}.repo '{repo_val}' does not match any declared repository"
                )
                valid_entry = False
            file_val = entry.get("file")
            if not isinstance(file_val, str) or not _is_safe_rel_posix(file_val):
                self.error(
                    f"{ectx}.file must be a safe repo-relative POSIX path "
                    "without '..' or leading '/'"
                )
                valid_entry = False
            lines_val = entry.get("lines")
            if (
                not isinstance(lines_val, list)
                or len(lines_val) != 2
                or not _is_strict_int(lines_val[0])
                or not _is_strict_int(lines_val[1])
                or lines_val[0] < 1
                or lines_val[1] < lines_val[0]
            ):
                self.error(f"{ectx}.lines must be [start, end] with 1 <= start <= end")
                valid_entry = False
            sha_val = entry.get("sha256")
            if not isinstance(sha_val, str) or not SHA256_RE.match(sha_val):
                self.error(f"{ectx}.sha256 must be a 64-character lowercase hex digest")
                valid_entry = False
            if valid_entry:
                self.evidence_refs.append((ectx, entry))

    def validate_component(
        self,
        comp: object,
        idx: int,
        all_ids: set[str],
        is_v1_1_plus: bool = False,
        known_repos: set[str] | None = None,
    ) -> None:
        ctx = f"components[{idx}]"
        if not isinstance(comp, dict):
            self.error(f"{ctx} must be an object")
            return

        required = [
            "id",
            "name",
            "type",
            "confidence",
            "discovery_method",
            "last_crawled",
            "stub",
        ]
        if is_v1_1_plus:
            required.append("source_repo")
        for fld in required:
            if fld not in comp:
                self.error(f"{ctx} missing required field: {fld}")

        raw_id = comp.get("id")
        comp_id = raw_id if _is_non_empty_str(raw_id) else f"<unknown-{idx}>"
        ctx = f"component '{comp_id}'"

        if _is_non_empty_str(raw_id):
            if raw_id in all_ids:
                self.error(f"{ctx}: duplicate component ID")
            all_ids.add(raw_id)
        elif "id" in comp:
            self.error(f"{ctx}: id must be a non-empty string")

        comp_type = comp.get("type")
        if "type" in comp:
            self._check_enum(comp_type, VALID_COMPONENT_TYPES, f"{ctx} type")

        if (
            isinstance(comp_type, str)
            and comp_type in ID_PREFIXES
            and _is_non_empty_str(raw_id)
        ):
            expected_prefix = ID_PREFIXES[comp_type]
            if not comp_id.startswith(expected_prefix):
                self.warn(
                    f"{ctx}: ID should start with '{expected_prefix}' "
                    f"for type '{comp_type}'"
                )

        if "confidence" in comp:
            self.check_confidence(comp["confidence"], ctx)

        if "last_crawled" in comp:
            self.check_iso_timestamp(comp["last_crawled"], f"{ctx}.last_crawled")

        if comp.get("stub"):
            if "stub_reason" not in comp:
                self.error(f"{ctx}: stub=true requires stub_reason")
            conf = comp.get("confidence", 1)
            if (
                not isinstance(conf, bool)
                and isinstance(conf, (int, float))
                and conf > 0.3
            ):
                self.warn(f"{ctx}: stub with confidence > 0.3 is unusual")

        if comp.get("stale") and "stale_since" not in comp:
            self.error(f"{ctx}: stale=true requires stale_since")

        if not comp.get("stub") and comp_type != "external":
            if not comp.get("path"):
                self.warn(f"{ctx}: non-stub, non-external component should have a path")
            self.check_component_paths(comp, ctx)

        if is_v1_1_plus and known_repos is not None and "source_repo" in comp:
            sr = comp["source_repo"]
            if sr is not None and (not isinstance(sr, str) or sr not in known_repos):
                self.error(f"{ctx}: source_repo '{sr}' does not match repositories[]")
            if sr is None and not comp.get("stub"):
                self.warn(f"{ctx}: source_repo is null but component is not a stub")

        if comp_type in ("service", "app"):
            endpoints = comp.get("endpoints", [])
            if not isinstance(endpoints, list):
                self.error(f"{ctx}.endpoints must be a list")
            else:
                for i, ep in enumerate(endpoints):
                    ep_ctx = f"{ctx}.endpoints[{i}]"
                    if not isinstance(ep, dict):
                        self.error(f"{ep_ctx} must be an object")
                        continue
                    for fld in ("method", "path", "public", "confidence"):
                        if fld not in ep:
                            self.error(f"{ep_ctx} missing required field: {fld}")
                    if "confidence" in ep:
                        self.check_confidence(ep["confidence"], ep_ctx)
                    if "authentication" in ep:
                        auth = ep["authentication"]
                        if isinstance(auth, dict):
                            mech = auth.get("mechanism")
                            if mech is not None and mech != "":
                                self._check_enum(
                                    mech,
                                    VALID_AUTH_MECHANISMS,
                                    f"{ep_ctx}.authentication.mechanism",
                                    warn_only=True,
                                    kind_label="auth mechanism",
                                )
                        else:
                            self.error(f"{ep_ctx}.authentication must be an object")
                    if "authorization" in ep:
                        authz = ep["authorization"]
                        if isinstance(authz, dict):
                            authz_type = authz.get("type")
                            if authz_type is not None and authz_type != "":
                                self._check_enum(
                                    authz_type,
                                    VALID_AUTHZ_TYPES,
                                    f"{ep_ctx}.authorization.type",
                                    warn_only=True,
                                    kind_label="authz type",
                                )
                        else:
                            self.error(f"{ep_ctx}.authorization must be an object")
                    self.check_findings_text(ep, ep_ctx)

        if isinstance(comp.get("env_vars"), list):
            for i, ev in enumerate(comp["env_vars"]):
                if isinstance(ev, dict):
                    self.check_findings_text(ev, f"{ctx}.env_vars[{i}]")

        if comp_type == "datastore":
            for fld in ("engine", "shared", "consumers"):
                if fld not in comp:
                    self.error(f"{ctx}: datastore missing required field '{fld}'")

        if comp_type == "external":
            for fld in ("vendor", "category", "consumers"):
                if fld not in comp:
                    self.error(
                        f"{ctx}: external component missing required field '{fld}'"
                    )

        self.check_findings_text(comp, ctx)

        if "evidence" in comp:
            self.validate_evidence_list(comp["evidence"], ctx, known_repos=known_repos)

    def validate_connection(
        self,
        conn: object,
        idx: int,
        component_ids: set[str],
        *,
        known_repos: set[str] | None = None,
        conn_ids: set[str] | None = None,
    ) -> None:
        ctx = f"connections[{idx}]"
        if not isinstance(conn, dict):
            self.error(f"{ctx} must be an object")
            return

        for fld in (
            "id",
            "source",
            "target",
            "type",
            "async",
            "confidence",
            "discovery_method",
        ):
            if fld not in conn:
                self.error(f"{ctx} missing required field: {fld}")

        raw_id = conn.get("id")
        conn_id = raw_id if _is_non_empty_str(raw_id) else f"<unknown-conn-{idx}>"
        ctx = f"connection '{conn_id}'"
        if _is_non_empty_str(raw_id):
            if conn_ids is not None:
                if raw_id in conn_ids:
                    self.error(f"{ctx}: duplicate connection ID")
                conn_ids.add(raw_id)
        elif "id" in conn:
            self.error(f"{ctx}: id must be a non-empty string")

        conn_type = conn.get("type")
        if "type" in conn:
            self._check_enum(conn_type, VALID_CONNECTION_TYPES, f"{ctx} type")

        source = conn.get("source")
        target = conn.get("target")
        if "source" in conn and (
            not isinstance(source, str) or not source or source not in component_ids
        ):
            self.error(f"{ctx}: source '{source}' does not match any component ID")
        if "target" in conn and (
            not isinstance(target, str) or not target or target not in component_ids
        ):
            self.error(f"{ctx}: target '{target}' does not match any component ID")

        if "confidence" in conn:
            self.check_confidence(conn["confidence"], ctx)

        if conn_type == "process":
            self._validate_process_connection(conn, ctx)
        elif conn_type == "ipc":
            self._validate_ipc_connection(conn, ctx)
        elif conn_type == "file":
            self._validate_file_connection(conn, ctx)
        elif conn_type == "http":
            if (
                "via" in conn
                and conn["via"] is not None
                and not _is_non_empty_str(conn["via"])
            ):
                self.error(f"{ctx}.via must be a non-empty string")
        elif conn_type == "infrastructure":
            if "mounts" in conn:
                self.validate_mounts(conn["mounts"], ctx)

        self.check_findings_text(conn, ctx)

        if "evidence" in conn:
            self.validate_evidence_list(conn["evidence"], ctx, known_repos=known_repos)

    def _validate_process_connection(self, conn: dict, ctx: str) -> None:
        for fld in ("program", "as_user", "via", "environment", "passes"):
            if fld not in conn:
                self.error(f"{ctx}: process connection missing required field '{fld}'")
        if "program" in conn and not _is_non_empty_str(conn["program"]):
            self.error(f"{ctx}.program must be a non-empty string")
        if "as_user" in conn and not _is_non_empty_str(conn["as_user"]):
            self.error(f"{ctx}.as_user must be a non-empty string")
        if "via" in conn:
            self._check_enum(conn.get("via"), VALID_PROCESS_VIA, f"{ctx}.via")
        if "environment" in conn:
            self._check_enum(
                conn.get("environment"),
                VALID_PROCESS_ENVIRONMENTS,
                f"{ctx}.environment",
            )
        if "passes" in conn:
            passes = conn["passes"]
            if not isinstance(passes, dict):
                self.error(f"{ctx}.passes must be an object")
            else:
                unknown = set(passes) - {"argv", "stdin"}
                if unknown:
                    unknown_str = ", ".join(sorted(unknown))
                    self.error(f"{ctx}.passes has unknown field(s): {unknown_str}")
                if "argv" in passes and passes["argv"] is not None:
                    argv = passes["argv"]
                    if not isinstance(argv, list) or not all(
                        isinstance(a, str) for a in argv
                    ):
                        self.error(f"{ctx}.passes.argv must be a list of strings")
                if "stdin" in passes and passes["stdin"] is not None:
                    stdin = passes["stdin"]
                    ok_stdin = isinstance(stdin, str) or (
                        isinstance(stdin, list)
                        and all(isinstance(s, str) for s in stdin)
                    )
                    if not ok_stdin:
                        self.error(
                            f"{ctx}.passes.stdin must be a string or list of strings"
                        )
        if "mounts" in conn:
            self.validate_mounts(conn["mounts"], ctx)

    def _validate_ipc_connection(self, conn: dict, ctx: str) -> None:
        for fld in ("channel", "channel_auth"):
            if fld not in conn:
                self.error(f"{ctx}: ipc connection missing required field '{fld}'")
        if "channel" in conn:
            self._check_enum(conn.get("channel"), VALID_IPC_CHANNELS, f"{ctx}.channel")
        if "channel_auth" in conn and not _is_non_empty_str(conn["channel_auth"]):
            self.error(f"{ctx}.channel_auth must be a non-empty string")

    def _validate_file_connection(self, conn: dict, ctx: str) -> None:
        for fld in ("path_expr", "mode"):
            if fld not in conn:
                self.error(f"{ctx}: file connection missing required field '{fld}'")
        if "path_expr" in conn and not _is_non_empty_str(conn["path_expr"]):
            self.error(f"{ctx}.path_expr must be a non-empty string")
        if "mode" in conn:
            self._check_enum(conn.get("mode"), VALID_FILE_MODES, f"{ctx}.mode")

    def validate_metadata(
        self,
        meta: object,
        components: list,
        connections: list,
        is_v1_1_plus: bool = False,
    ) -> None:
        ctx = "metadata"
        if not isinstance(meta, dict):
            self.error("metadata must be an object")
            return

        required = [
            "total_components",
            "total_connections",
            "total_stubs",
            "component_counts",
            "low_confidence_components",
            "shared_datastores",
            "unauthenticated_public_endpoints",
            "unmonitored_services",
        ]
        if is_v1_1_plus:
            required.append("repo_staleness")
        for fld in required:
            if fld not in meta:
                self.error(f"{ctx} missing required field: {fld}")

        staleness = meta.get("repo_staleness")
        if is_v1_1_plus and "repo_staleness" in meta:
            if not isinstance(staleness, list):
                self.error(f"{ctx}.repo_staleness must be an array")
                staleness = []
            for i, entry in enumerate(staleness):
                ectx = f"{ctx}.repo_staleness[{i}]"
                if not isinstance(entry, dict):
                    self.error(f"{ectx} must be an object")
                    continue
                for fld in ("repo", "last_crawled", "components", "age_days"):
                    if fld not in entry:
                        self.error(f"{ectx} missing required field: {fld}")
                if "last_crawled" in entry:
                    self.check_iso_timestamp(
                        entry["last_crawled"], f"{ectx}.last_crawled"
                    )

        if meta.get("total_components") != len(components):
            self.warn(
                f"{ctx}: total_components ({meta.get('total_components')}) != "
                f"actual component count ({len(components)})"
            )
        if meta.get("total_connections") != len(connections):
            self.warn(
                f"{ctx}: total_connections ({meta.get('total_connections')}) != "
                f"actual connection count ({len(connections)})"
            )

        actual_stubs = sum(
            1 for c in components if isinstance(c, dict) and c.get("stub")
        )
        if meta.get("total_stubs") != actual_stubs:
            stubs_val = meta.get("total_stubs")
            self.warn(f"{ctx}: total_stubs ({stubs_val}) != actual ({actual_stubs})")

        if "component_counts" in meta:
            comp_counts = meta["component_counts"]
            if not isinstance(comp_counts, dict):
                self.error(f"{ctx}.component_counts must be an object")
            else:
                actual_counts = Counter(
                    c.get("type")
                    for c in components
                    if isinstance(c, dict) and isinstance(c.get("type"), str)
                )
                for comp_type, count in comp_counts.items():
                    if actual_counts.get(comp_type, 0) != count:
                        self.warn(
                            f"{ctx}: component_counts.{comp_type} ({count}) != "
                            f"actual ({actual_counts.get(comp_type, 0)})"
                        )

    def validate(self, data: object) -> bool:
        """Validate map structure; returns True when schema_version is 1.1+."""
        if not isinstance(data, dict):
            self.error(f"root must be a JSON object, got {type(data).__name__}")
            return False

        sv = data.get("schema_version", "")
        parsed = _parse_schema_version(sv)
        if "schema_version" in data and parsed is None:
            self.error(
                f"schema_version must be semver (e.g., '1.0.0'), got '{_clip(sv)}'"
            )

        is_v1_1_plus = parsed is not None and (parsed[0], parsed[1]) >= (1, 1)
        repo_field = "repositories" if is_v1_1_plus else "repository"

        for fld in (
            "schema_version",
            "generated_at",
            repo_field,
            "components",
            "connections",
            "metadata",
        ):
            if fld not in data:
                self.error(f"Missing required root field: {fld}")

        self.check_findings_text(data, "root")

        known_repos: set[str] | None = None
        if is_v1_1_plus and isinstance(data.get("repositories"), list):
            known_repos = {
                r["name"]
                for r in data["repositories"]
                if isinstance(r, dict) and _is_non_empty_str(r.get("name"))
            }
        elif (
            not is_v1_1_plus
            and isinstance(data.get("repository"), dict)
            and _is_non_empty_str(data["repository"].get("name"))
        ):
            known_repos = {data["repository"]["name"]}

        if "generated_at" in data:
            self.check_iso_timestamp(data["generated_at"], "generated_at")

        if is_v1_1_plus:
            repos = data.get("repositories", [])
            if not isinstance(repos, list):
                self.error("repositories must be an array")
            elif not repos:
                self.error("repositories must contain at least one entry")
            else:
                seen_names: set[str] = set()
                for i, repo in enumerate(repos):
                    rctx = f"repositories[{i}]"
                    if not isinstance(repo, dict):
                        self.error(f"{rctx} must be an object")
                        continue
                    if "name" not in repo or not _is_non_empty_str(repo.get("name")):
                        self.error(f"{rctx}.name is required")
                    else:
                        if repo["name"] in seen_names:
                            self.error(f"{rctx}.name '{repo['name']}' is duplicated")
                        seen_names.add(repo["name"])
                    if "monorepo" not in repo:
                        self.error(f"{rctx}.monorepo is required")
                    if "last_crawled" not in repo:
                        self.error(f"{rctx}.last_crawled is required")
                    else:
                        self.check_iso_timestamp(
                            repo["last_crawled"], f"{rctx}.last_crawled"
                        )
                    self.check_findings_text(repo, rctx)
        else:
            repo = data.get("repository", {})
            if not isinstance(repo, dict):
                self.error("repository must be an object")
            else:
                if "name" not in repo or not _is_non_empty_str(repo.get("name")):
                    self.error("repository.name is required")
                if "monorepo" not in repo:
                    self.error("repository.monorepo is required")
                self.check_findings_text(repo, "repository")

        raw_components = data.get("components", [])
        if not isinstance(raw_components, list):
            self.error("components must be an array")
            components: list = []
        else:
            components = raw_components

        component_ids: set[str] = set()
        for i, comp in enumerate(components):
            self.validate_component(
                comp,
                i,
                component_ids,
                is_v1_1_plus=is_v1_1_plus,
                known_repos=known_repos,
            )

        raw_connections = data.get("connections", [])
        if not isinstance(raw_connections, list):
            self.error("connections must be an array")
            connections: list = []
        else:
            connections = raw_connections

        conn_ids: set[str] = set()
        for i, conn in enumerate(connections):
            self.validate_connection(
                conn,
                i,
                component_ids,
                known_repos=known_repos,
                conn_ids=conn_ids,
            )

        if "metadata" in data:
            self.validate_metadata(
                data["metadata"], components, connections, is_v1_1_plus=is_v1_1_plus
            )

        return is_v1_1_plus


def _in_git_dir(parts: list[str] | tuple[str, ...]) -> bool:
    """True if a path with these parts lies in a .git directory, in any case."""
    return any(part.casefold() == ".git" for part in parts)


def _safe_read_evidence_lines(
    repo_root: Path,
    rel_posix: str,
    cache: dict[str, tuple[str, list[str] | None]],
) -> tuple[str, list[str] | None]:
    if rel_posix in cache:
        return cache[rel_posix]

    # Nothing under a .git directory, the repo's own or a nested one's, is
    # read: it is git's data, not the repository's code. The test ignores
    # case, as a case-insensitive filesystem does.
    if _in_git_dir(rel_posix.split("/")):
        res = ("gitdir", None)
        cache[rel_posix] = res
        return res

    cur = repo_root
    for part in rel_posix.split("/"):
        cur = cur / part
        try:
            st = cur.lstat()
        except FileNotFoundError:
            res = ("missing", None)
            cache[rel_posix] = res
            return res
        except OSError:
            res = ("unreadable", None)
            cache[rel_posix] = res
            return res
        if stat.S_ISLNK(st.st_mode):
            try:
                resolved_link = cur.resolve()
            except OSError, RuntimeError:
                res = ("escape", None)
                cache[rel_posix] = res
                return res
            if not resolved_link.is_relative_to(repo_root):
                res = ("escape", None)
                cache[rel_posix] = res
                return res

    try:
        resolved = cur.resolve()
        st = resolved.stat()
    except FileNotFoundError:
        res = ("missing", None)
        cache[rel_posix] = res
        return res
    except OSError, RuntimeError:
        res = ("unreadable", None)
        cache[rel_posix] = res
        return res

    if not resolved.is_relative_to(repo_root):
        res = ("escape", None)
        cache[rel_posix] = res
        return res
    if _in_git_dir(resolved.relative_to(repo_root).parts):
        res = ("gitdir", None)
        cache[rel_posix] = res
        return res
    # A device, socket or FIFO is reported without ever being opened.
    if not stat.S_ISREG(st.st_mode):
        res = ("nonregular", None)
        cache[rel_posix] = res
        return res

    # Then open the checked path and check the descriptor too, in case the file
    # was swapped after the stat. O_NONBLOCK keeps a FIFO from blocking the
    # open, O_NOFOLLOW refuses a symlink at the last component, and fstat sees
    # the file that is read.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(resolved, flags)
    except FileNotFoundError:
        res = ("missing", None)
        cache[rel_posix] = res
        return res
    except OSError as exc:
        res = ("escape" if exc.errno == errno.ELOOP else "unreadable", None)
        cache[rel_posix] = res
        return res
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            res = ("nonregular", None)
            cache[rel_posix] = res
            return res
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(MAX_EVIDENCE_FILE_BYTES + 1)
    except OSError:
        res = ("unreadable", None)
        cache[rel_posix] = res
        return res
    finally:
        if fd != -1:
            os.close(fd)

    if len(raw) > MAX_EVIDENCE_FILE_BYTES:
        res = ("oversized", None)
        cache[rel_posix] = res
        return res

    res = ("ok", raw.decode("utf-8", errors="replace").splitlines())
    cache[rel_posix] = res
    return res


def _find_moved_range(
    lines: list[str],
    start: int,
    end: int,
    target_sha: str,
    *,
    rel_file: str = "",
    move_cache: dict[tuple[str, int], dict[str, list[int]]] | None = None,
    move_budget: list[int] | None = None,
) -> tuple[tuple[int, int] | None, str | None]:
    span = end - start + 1
    if span <= 0 or span > len(lines):
        return None, None
    if len(lines) > MAX_MOVE_SCAN_LINES:
        return None, f"move scan skipped (file exceeds {MAX_MOVE_SCAN_LINES} lines)"
    if span > MAX_MOVE_SCAN_SPAN:
        return (
            None,
            f"move scan skipped (span {span} exceeds {MAX_MOVE_SCAN_SPAN} lines)",
        )
    windows = len(lines) - span + 1
    if windows * span > MAX_MOVE_SCAN_WORK:
        return (
            None,
            f"move scan skipped (exceeds {MAX_MOVE_SCAN_WORK} line-window budget)",
        )
    index_key = (rel_file, span)
    if move_cache is not None and index_key in move_cache:
        digest_index = move_cache[index_key]
    else:
        work = windows * span
        if move_budget is not None and move_budget[0] + work > MAX_TOTAL_MOVE_SCAN_WORK:
            return (
                None,
                "move scan skipped (exceeds cumulative "
                f"{MAX_TOTAL_MOVE_SCAN_WORK} line-window budget)",
            )
        digest_index = {}
        for idx in range(0, windows):
            digest = hash_lines(lines[idx : idx + span])
            digest_index.setdefault(digest, []).append(idx)
        if move_budget is not None:
            move_budget[0] += work
        if move_cache is not None:
            move_cache[index_key] = digest_index
    matches = digest_index.get(target_sha)
    if not matches:
        return None, None
    target_idx = start - 1
    pos = bisect.bisect_left(matches, target_idx)
    candidates = []
    if pos > 0:
        candidates.append(matches[pos - 1])
    if pos < len(matches):
        candidates.append(matches[pos])
    best_idx = min(candidates, key=lambda idx: (abs(idx - target_idx), idx))
    return (best_idx + 1, best_idx + span), None


def _run_evidence_checks(
    validator: _Validator,
    data: dict,
    is_v1_1_plus: bool,
    repo_path: Path,
    repo_name: str | None,
    strict: bool,
) -> tuple[dict[str, int], list[str]]:
    counts = {
        "verified": 0,
        "moved": 0,
        "changed": 0,
        "missing": 0,
        "unverifiable": 0,
        "error": 0,
    }
    details: list[str] = []

    try:
        repo_root = repo_path.resolve()
    except OSError:
        validator.error(f"evidence check repo path could not be resolved: {repo_path}")
        return counts, details

    if not repo_root.is_dir():
        validator.error(f"evidence check repo path is not a directory: {repo_root}")
        return counts, details

    declared = _declared_repos(data, is_v1_1_plus)
    current_repo = resolve_repo_name(
        data, is_v1_1_plus, repo_root, explicit_name=repo_name
    )
    if validator.evidence_refs:
        if current_repo is None:
            msg = (
                "could not determine a single repo name for this checkout; "
                "pass --repo-name NAME to verify citations"
            )
            if strict:
                validator.error(msg)
            else:
                validator.warn(msg)
        elif repo_name is not None and declared and current_repo not in declared:
            msg = f"--repo-name '{current_repo}' does not match any declared repository"
            if strict:
                validator.error(msg)
            else:
                validator.warn(msg)

    cache: dict[str, tuple[str, list[str] | None]] = {}
    exact_cache: dict[tuple[str, int, int], str] = {}
    exact_budget = 0
    move_cache: dict[tuple[str, int], dict[str, list[int]]] = {}
    move_budget = [0]
    for ctx, entry in validator.evidence_refs:
        cite_repo = entry["repo"]
        rel_file = entry["file"]
        start, end = entry["lines"]
        expected_sha = entry["sha256"]

        if current_repo is None or cite_repo != current_repo:
            counts["unverifiable"] += 1
            details.append(
                sanitize_terminal(
                    f"UNVERIFIABLE: {ctx} ({cite_repo}:{rel_file}:{start}-{end}; "
                    f"checked repo is {current_repo or 'unknown'})"
                )
            )
            continue

        status, file_lines = _safe_read_evidence_lines(repo_root, rel_file, cache)
        if status == "escape":
            counts["error"] += 1
            validator.error(
                f"{ctx}: path '{rel_file}' escapes repository root via symlink"
            )
            continue
        if status == "gitdir":
            counts["error"] += 1
            validator.error(f"{ctx}: path '{rel_file}' is in a .git directory")
            continue
        if status == "missing":
            counts["missing"] += 1
            msg = f"{ctx}: cited file '{rel_file}' not found (lines {start}-{end})"
            if strict:
                validator.error(msg)
            else:
                validator.warn(msg)
            continue
        if status != "ok" or file_lines is None:
            counts["error"] += 1
            msg = f"{ctx}: cited file '{rel_file}' is {status}"
            if strict:
                validator.error(msg)
            else:
                validator.warn(msg)
            continue

        if end <= len(file_lines):
            exact_key = (rel_file, start, end)
            if exact_key in exact_cache:
                actual_sha = exact_cache[exact_key]
            else:
                span = end - start + 1
                if exact_budget + span > MAX_TOTAL_EXACT_HASH_LINES:
                    counts["error"] += 1
                    msg = (
                        f"{ctx}: exact evidence verification skipped "
                        f"(exceeds cumulative {MAX_TOTAL_EXACT_HASH_LINES} "
                        f"hashed-line budget)"
                    )
                    if strict:
                        validator.error(msg)
                    else:
                        validator.warn(msg)
                    continue
                actual_sha = hash_lines(file_lines[start - 1 : end])
                exact_budget += span
                exact_cache[exact_key] = actual_sha
            if actual_sha == expected_sha:
                counts["verified"] += 1
                continue

        moved, skip_reason = _find_moved_range(
            file_lines,
            start,
            end,
            expected_sha,
            rel_file=rel_file,
            move_cache=move_cache,
            move_budget=move_budget,
        )
        if moved is not None:
            counts["moved"] += 1
            details.append(
                sanitize_terminal(
                    f"MOVED: {ctx} ({rel_file} lines [{start}, {end}] "
                    f"-> [{moved[0]}, {moved[1]}])"
                )
            )
            continue

        counts["changed"] += 1
        if end > len(file_lines):
            msg = (
                f"{ctx}: cited range {rel_file}:{start}-{end} exceeds file length "
                f"({len(file_lines)} lines)"
            )
        else:
            msg = f"{ctx}: cited lines {rel_file}:{start}-{end} changed (hash mismatch)"
        if skip_reason:
            msg = f"{msg} ({skip_reason})"
        if strict:
            validator.error(msg)
        else:
            validator.warn(msg)

    return counts, details


# Credentials a crawl could copy into the map from a connection string or a
# configuration file: a URL's userinfo password, and a password setting such as
# ADO.NET's `Password=…`, compose's `POSTGRES_PASSWORD: …` or JSON's
# `"password": "…"`, quoted or not. A comparison (`==`) isn't a setting. A value
# that names where the secret comes from doesn't count (_names_no_secret), and
# neither does a URL whose "host" is an image digest (`docker://a:3.18@sha256:…`).
URL_PASSWORD_RE = re.compile(
    r"(?<![A-Za-z0-9+.\-])[A-Za-z][A-Za-z0-9+.\-]*://[^\s/?#@:]*:([^\s/?#@]+)@"
    r"(?![a-z0-9]+:[0-9A-Fa-f]{32,})"
)
PASSWORD_SETTING_RE = re.compile(
    r"(?<![\w-])(?:[\w-]*[_-])?(?:password|passwd|pwd)[\"']?\s*(?:=>|=(?!=)|:(?!:))\s*"
    r"(?:\"([^\"\n]*)\"|'([^'\n]*)'|([^\s;&,'\"}]+))",
    re.IGNORECASE,
)
# A map field whose own name ends in one of these holds a password.
PASSWORD_KEY_RE = re.compile(r"(?:password|passwd|pwd)\Z", re.IGNORECASE)
# A value that names where a secret comes from rather than holding it: an
# environment variable or constant (`DB_PASSWORD`), an accessor
# (`settings.DB_PASSWORD`, `process.env.DB_PASSWORD`), or a boolean.
REFERENCE_RE = re.compile(
    r"[A-Z_][A-Z0-9_]*|[A-Za-z_]\w*(?:\.\w+)+|(?i:true|false|yes|no|on|off|none|null)"
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
# Where a token may start: not after a letter, digit, `_` or `-`, except right
# after an attached short option (`-k`) or a percent-escape (`%20`, `%3D`). No
# token's run of characters can then start inside another's, so the token
# patterns run in linear time.
TOKEN_GUARD = r"(?:(?<![\w-])|(?<=(?<![\w-])-[A-Za-z])|(?<=%[0-9A-Fa-f]{2}))"
# Live-token shapes: the ones mcp-review/analyze_mcp.py's _SECRET_VALUE_RE
# masks, split by kind. The scripts run standalone, so each keeps its own copy,
# and tests/test_servicemap.py checks that the two agree. The `sk-` and JWT
# shapes carry the guard themselves, as mcp-review needs it for them too. Here
# every shape gets it, so the `sk-` in `svc-task-runner` isn't one. An `sk-`
# key may have dashed parts (`sk-proj-…`), and ends in a run of 20 or more
# characters, which a kebab-case name such as `sk-prod-database` doesn't have.
TOKEN_SHAPES: tuple[tuple[str, str], ...] = (
    ("GitHub token", r"gh[opusr]_|github_pat_"),
    ("Slack token", r"xox[baprs]-"),
    ("secret key", TOKEN_GUARD + r"sk-(?:[A-Za-z0-9_]+-)*[A-Za-z0-9_]{20,}"),
    ("AWS access key ID", r"AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}"),
    ("Google API key", r"AIza[0-9A-Za-z_\-]{10,}"),
    ("JSON Web Token", TOKEN_GUARD + r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\."),
)
TOKEN_PATTERNS = tuple(
    (kind, re.compile(f"{TOKEN_GUARD}(?:{shape})")) for kind, shape in TOKEN_SHAPES
)
CREDENTIAL_ADVICE = (
    "name the secret by where it is read from, such as an environment variable, "
    "not by its value"
)


def _names_no_secret(value: str) -> bool:
    """True for a value that holds no secret.

    That is an empty value; a variable, template, format verb or redaction
    mark (`${DB_PASSWORD}`, `{{ … }}`, `%s`, `%(db)s`, `#{db}`, `<…>`, `***`);
    a path; a call or subscript (`os.getenv(…)`, `os.environ[…]`); or a
    reference or boolean (REFERENCE_RE).
    """
    return (
        not value
        or value.startswith(("$", "{", "<", "*", "[", "/", "~", "%", "#{"))
        or "(" in value
        or "[" in value
        or REFERENCE_RE.fullmatch(value) is not None
    )


def credential_kind(text: str) -> str | None:
    """The kind of credential ``text`` seems to hold, or None."""
    if any(not _names_no_secret(m[1]) for m in URL_PASSWORD_RE.finditer(text)):
        return "URL with a password"
    for m in PASSWORD_SETTING_RE.finditer(text):
        if not _names_no_secret(m[m.lastindex]):
            return "password setting"
    if PRIVATE_KEY_RE.search(text):
        return "private key"
    for kind, pattern in TOKEN_PATTERNS:
        if pattern.search(text):
            return kind
    return None


def _check_credentials(validator: _Validator, data: object) -> None:
    """Warn about each string in the map that looks like a credential.

    The map is read by reviews, PR descriptions and other repos, so a secret in
    it spreads. The warning names the field and the kind, never the text. A
    field is named by its path through field names and list indexes, not by an
    id or a name, which could hold the credential themselves; a field name that
    looks like one is warned about at its object and called ``<field>`` below
    it. A field whose own name ends in password, passwd or pwd is warned about
    when it holds a value that _names_no_secret passes over. Like
    _nests_deeper_than, the walk keeps one iterator per open
    container, and it goes no deeper than main() allows.
    """

    def members(value: dict | list, path: str):
        if isinstance(value, list):
            yield from (
                (f"{path}[{idx}]", child, "") for idx, child in enumerate(value)
            )
            return
        for key, child in value.items():
            name = _clip(str(key))
            kind = credential_kind(str(key))
            if kind:
                where = path or "the map's root"
                validator.warn(
                    f"a field name in {where} looks like a credential ({kind}); "
                    f"{CREDENTIAL_ADVICE}"
                )
                name = "<field>"
            yield (f"{path}.{name}" if path else name), child, str(key)

    stack = [members(data, "")] if isinstance(data, (dict, list)) else []
    while stack:
        for path, child, key in stack[-1]:
            if isinstance(child, str):
                kind = credential_kind(child)
                if not kind and PASSWORD_KEY_RE.search(key):
                    kind = None if _names_no_secret(child) else "password field"
                if kind:
                    validator.warn(
                        f"{path} looks like a credential ({kind}); {CREDENTIAL_ADVICE}"
                    )
            elif isinstance(child, (dict, list)) and len(stack) < MAX_MAP_DEPTH:
                stack.append(members(child, path))
                break
        else:
            stack.pop()


def validate_map(
    data: object,
    *,
    check_evidence: bool = False,
    repo_path: Path | None = None,
    repo_name: str | None = None,
    strict: bool = False,
) -> ValidationResult:
    """Validate a parsed service map and optionally verify evidence hashes offline."""
    validator = _Validator()
    is_v1_1_plus = validator.validate(data)
    _check_credentials(validator, data)
    res = ValidationResult(errors=validator.errors, warnings=validator.warnings)

    if check_evidence and isinstance(data, dict):
        if repo_path is None:
            validator.error(
                "--repo is required when calling validate_map with check_evidence=True"
            )
        else:
            counts, details = _run_evidence_checks(
                validator, data, is_v1_1_plus, repo_path, repo_name, strict
            )
            res.evidence_checked = True
            res.evidence_counts = counts
            res.evidence_details = details

    return res


def validate(data: object) -> None:
    """Validate ``data`` and populate module-level ``errors`` and ``warnings``."""
    res = validate_map(data)
    errors[:] = res.errors
    warnings[:] = res.warnings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate a servicemap.json file against the vld8 schema.",
    )
    parser.add_argument(
        "map_path",
        metavar="path-to-servicemap.json",
        help="Path to the servicemap.json file to validate.",
    )
    parser.add_argument(
        "--check-evidence",
        action="store_true",
        help="Verify evidence[] SHA-256 line hashes offline against a local checkout.",
    )
    parser.add_argument(
        "--repo",
        metavar="PATH",
        default=None,
        help=(
            "Repository root to verify evidence against "
            "(default: directory containing the map; requires --check-evidence)."
        ),
    )
    parser.add_argument(
        "--repo-name",
        metavar="NAME",
        default=None,
        help=(
            "Override the repository name matched against evidence[].repo "
            "(requires --check-evidence)."
        ),
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help=(
            "Treat changed or missing evidence citations as errors "
            "(requires --check-evidence)."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.check_evidence:
        if args.strict:
            parser.error("--strict requires --check-evidence")
        if args.repo is not None:
            parser.error("--repo requires --check-evidence")
        if args.repo_name is not None:
            parser.error("--repo-name requires --check-evidence")
    if args.repo is not None and not args.repo.strip():
        parser.error("--repo must not be empty")
    if args.repo_name is not None and not args.repo_name.strip():
        parser.error("--repo-name must not be empty")

    path = Path(args.map_path)
    safe_p = sanitize_terminal(str(path))
    # Open first, then check the open descriptor: O_NONBLOCK keeps a FIFO from
    # blocking the open, and fstat sees the file that is read, not whatever the
    # path names by then.
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        print(f"FATAL: File not found: {safe_p}")
        return 2
    except OSError as exc:
        # strerror, not str(exc): str() repeats the path, already repr()-escaped.
        detail = sanitize_terminal(exc.strerror or str(exc))
        print(f"FATAL: Cannot open {safe_p}: {detail}")
        return 2

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            print(f"FATAL: Not a regular file: {safe_p}")
            return 2
        if st.st_size > MAX_MAP_BYTES:
            print(
                f"FATAL: Map file is {st.st_size} bytes, over the "
                f"{MAX_MAP_BYTES}-byte limit"
            )
            return 2
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(MAX_MAP_BYTES + 1)
    except OSError as exc:
        detail = sanitize_terminal(exc.strerror or str(exc))
        print(f"FATAL: Cannot read {safe_p}: {detail}")
        return 2
    finally:
        if fd != -1:
            os.close(fd)

    if len(raw) > MAX_MAP_BYTES:
        print(f"FATAL: Map file exceeds {MAX_MAP_BYTES} byte limit")
        return 2

    too_deep = f"FATAL: Invalid JSON: nested too deeply (over {MAX_MAP_DEPTH} levels)"
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        print(f"FATAL: Invalid JSON: {sanitize_terminal(str(exc))}")
        return 2
    except RecursionError:
        print(too_deep)
        return 2
    if _nests_deeper_than(data, MAX_MAP_DEPTH):
        print(too_deep)
        return 2

    repo_root = Path(args.repo) if args.repo else path.resolve().parent
    res = validate_map(
        data,
        check_evidence=args.check_evidence,
        repo_path=repo_root,
        repo_name=args.repo_name,
        strict=args.strict,
    )
    errors[:] = res.errors
    warnings[:] = res.warnings

    if not isinstance(data, dict):
        for err in res.errors:
            print(f"  {err}")
        return 1

    raw_components = data.get("components", [])
    components = raw_components if isinstance(raw_components, list) else []
    raw_connections = data.get("connections", [])
    connections = raw_connections if isinstance(raw_connections, list) else []
    dict_components = [c for c in components if isinstance(c, dict)]

    stubs = [c for c in dict_components if c.get("stub")]
    low_conf = [
        c
        for c in dict_components
        if not isinstance(c.get("confidence"), bool)
        and isinstance(c.get("confidence", 1), (int, float))
        and c.get("confidence", 1) < 0.5
    ]
    type_counts = Counter(
        c.get("type") for c in dict_components if isinstance(c.get("type"), str)
    )

    sv_parsed = _parse_schema_version(data.get("schema_version", ""))
    is_v1_1 = sv_parsed is not None and (sv_parsed[0], sv_parsed[1]) >= (1, 1)
    if is_v1_1:
        repos = data.get("repositories", [])
        if isinstance(repos, list) and repos:
            repo_label = (
                ", ".join(
                    _clip(r.get("name", "?")) for r in repos if isinstance(r, dict)
                )
                or "MISSING"
            )
        else:
            repo_label = "MISSING"
    else:
        repo = data.get("repository", {})
        repo_label = (
            _clip(repo.get("name", "MISSING")) if isinstance(repo, dict) else "MISSING"
        )
    repo_label = sanitize_terminal(_clip(repo_label, MAX_REPO_LABEL_CHARS))

    print(f"\n{'=' * 60}")
    print("  servicemap.json Validation Report")
    print(f"{'=' * 60}")
    sv_safe = sanitize_terminal(_clip(data.get("schema_version", "MISSING")))
    ga_safe = sanitize_terminal(_clip(data.get("generated_at", "MISSING")))
    print(f"  Schema version: {sv_safe}")
    print(f"  Generated at:   {ga_safe}")
    print(f"  Repository:     {repo_label}")
    print(f"{'=' * 60}")
    print(f"\n  Components: {len(components)}")
    for t, count in sorted(type_counts.items()):
        print(f"    {sanitize_terminal(t)}: {count}")
    print(f"  Connections: {len(connections)}")
    print(f"  Stubs (TODOs): {len(stubs)}")
    print(f"  Low confidence (<0.5): {len(low_conf)}")

    if res.evidence_checked:
        ec = res.evidence_counts
        print("\n  Evidence Verification:")
        print(
            f"    verified={ec.get('verified', 0)} moved={ec.get('moved', 0)} "
            f"changed={ec.get('changed', 0)} missing={ec.get('missing', 0)} "
            f"unverifiable={ec.get('unverifiable', 0)} error={ec.get('error', 0)}"
        )
        for line in res.evidence_details:
            print(f"    {line}")

    if res.errors:
        print(f"\n  ERRORS: {len(res.errors)}")
        for err in res.errors:
            print(f"    {err}")

    if res.warnings:
        print(f"\n  WARNINGS: {len(res.warnings)}")
        for warn in res.warnings:
            print(f"    {warn}")

    if not res.errors and not res.warnings:
        print("\n  ✓ All checks passed!")

    print()
    return 1 if res.errors else 0


if __name__ == "__main__":
    sys.exit(main())
