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
import os
import re
import reprlib
import shutil
import stat
import subprocess
import sys
import unicodedata
from collections import Counter
from collections.abc import Callable, Sequence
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
# Characters of one message, its values already clipped, kept before escaping.
MAX_MESSAGE_CHARS = 512
# Errors, warnings and evidence detail lines kept and printed; past this many
# of a kind, the rest are only counted.
MAX_MESSAGES = 1000
# Characters of a field's path a credential warning repeats, start and end kept.
MAX_FIELD_PATH_CHARS = 256
# Distinct component types the report summary lists by name.
MAX_SUMMARY_TYPES = 20
# Characters of the report header's "Repository:" line, which lists every name.
MAX_REPO_LABEL_CHARS = 256
# Longest component path vld8 checks accepts (vld8.findings.MAX_PATH_LENGTH).
MAX_REPO_PATH_CHARS = 1024
# Longest component label vld8's review commands use, once stripped
# (vld8.findings.MAX_IDENTIFIER_LENGTH).
MAX_COMPONENT_LABEL_CHARS = 128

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
    # How many more of each there were past MAX_MESSAGES, counted, not kept.
    errors_omitted: int = 0
    warnings_omitted: int = 0
    details_omitted: int = 0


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


def _clip_middle(text: str, limit: int) -> str:
    """At most ``limit`` characters of ``text``, its start and end kept."""
    if len(text) <= limit:
        return text
    head = (limit - 3) // 2
    return f"{text[:head]}...{text[len(text) - (limit - 3 - head) :]}"


CREDENTIAL_WITHHELD = "<value withheld: looks like a credential>"


def _shown(value: object) -> str:
    """A map value as a message repeats it: clipped, and never a credential.

    A string that looks like a credential (credential_kind) is replaced by
    CREDENTIAL_WITHHELD; it is tested whole, so clipping can't hide what makes
    it one. A number, boolean or null is shown as it is, clipped; an object or
    array only by its type, since its strings could hold a credential.
    """
    if isinstance(value, str):
        return CREDENTIAL_WITHHELD if credential_kind(value) else _clip(value)
    if value is None or isinstance(value, (bool, int, float)):
        return _clip(value)
    return f"<{type(value).__name__}>"


def _is_non_empty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _hashable(value: object) -> bool:
    """True for a JSON scalar, which 2.0.1's validator could look up in a set."""
    return value is None or isinstance(value, (str, int, float))


def _falsy_scalar(value: object) -> bool:
    """True for a null, false, zero or empty string, which 2.0.1 skipped as unset."""
    return _hashable(value) and not value


# A leading "./" (or "././"), which names the same path; maps from 2.0.1's
# crawls have it. Not "./" alone, nor the "./" of ".//x", whose empty segment
# is still refused. A copy of vld8/checks.py's _LEADING_DOT_SLASH_RE, which
# tests/test_servicemap.py holds equal.
LEADING_DOT_SLASH_RE = re.compile(r"\A(?:\./)+(?=[^/])")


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


def _component_label_error(label: str) -> str | None:
    """Why vld8's review commands won't use ``label`` for a component, or None.

    A copy of vld8.checks.component_label_problem, which this standalone
    script can't import; tests/test_servicemap.py holds them equal.
    """
    if any(
        ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ch in "\u2028\u2029"
        for ch in label
    ):
        return "has a control character"
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in label):
        return "has an unpaired UTF-16 surrogate"
    if len(label.strip()) > MAX_COMPONENT_LABEL_CHARS:
        return f"is longer than {MAX_COMPONENT_LABEL_CHARS} characters"
    return None


def parse_map_text(text: str) -> tuple[object, list[str]]:
    """``text`` parsed as json.loads parses it, and what strict JSON refuses in it.

    A duplicate key (the last value wins, as in 2.0.1) and NaN or Infinity
    (read as floats) are listed, each kind once, for validate_map to report:
    another JSON reader may take a different value of a duplicated key. vld8's
    review commands read a map the same way (vld8.checks.parse_service_map).
    Raises what json.loads raises.
    """
    problems: list[str] = []

    def pairs(items: list[tuple[str, object]]) -> dict:
        obj: dict = {}
        for key, value in items:
            if key in obj and not any(p.startswith("duplicate") for p in problems):
                problems.append(f"duplicate key '{_shown(key)}'")
            obj[key] = value
        return obj

    def constant(token: str) -> float:
        if not any(p.startswith("non-standard") for p in problems):
            problems.append(f"non-standard constant {token}")
        return float(token)

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant), problems


def follows_rules_below_1_2(data: dict) -> bool:
    """Whether ``data`` declares a schema version below 1.2, so the rules 1.2
    added are warnings in it (see _Validator.refuse). 2.0.1 read an empty
    schema_version as none given, and the map as 1.0. vld8's review commands
    ask this too, so a map is legacy for them exactly when it is here."""
    sv = data.get("schema_version", "")
    version = _rules_version(sv)
    return (version is not None and version[:2] < (1, 2)) or (
        "schema_version" in data and not sv
    )


def hash_lines(lines: list[str]) -> str:
    """Compute deterministic SHA-256 over LF-joined source lines."""
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def split_lines(text: str) -> list[str]:
    """``text``'s lines, numbered as git, ``grep -n`` and ``cat -n`` number them.

    A line ends at "\\n" only, and a "\\r" at its end is dropped, so a CRLF
    file has the lines of its LF copy. A lone "\\r", a form feed, U+2028 and
    the other breaks str.splitlines() splits on stay inside their line. A
    final "\\n" ends the last line; it doesn't start an empty one.
    """
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines]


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


def _schema_version_2_0_1(sv: object) -> tuple[int, ...] | None:
    """The version 2.0.1's validator read from ``sv``, or None if it read none.

    It took three dot-separated runs of decimal digits in any script, of any
    length int() converts; it failed on a longer one.
    """
    if not isinstance(sv, str) or not sv:
        return None
    parts = sv.split(".")
    if len(parts) != 3 or not all(p.isdecimal() for p in parts):
        return None
    try:
        return tuple(int(p) for p in parts)
    except ValueError:
        return None


def _rules_version(sv: object) -> tuple[int, ...] | None:
    """The schema version whose rules a map follows, or None if unparseable.

    That is ``sv`` as semver; or, for a version below 1.2 that 2.0.1's
    validator read but semver refuses (digits in another script, a segment
    over MAX_SEMVER_SEGMENT_DIGITS digits), the version 2.0.1 read.
    """
    parsed = _parse_schema_version(sv)
    if parsed is not None:
        return parsed
    legacy = _schema_version_2_0_1(sv)
    return legacy if legacy is not None and legacy[:2] < (1, 2) else None


def _is_valid_iso_timestamp(value: object) -> tuple[bool, str]:
    """(ok, reason). The reason holds the raw value, clipped: each caller escapes
    the whole message once, so an escape added here would be escaped again."""
    if not isinstance(value, str):
        return False, f"must be a string, got {type(value).__name__}"
    # A lowercase "z" is refused, as 2.0.1 refused it; fromisoformat refuses it
    # too, and a date-only "YYYY-MM-DDZ". fromisoformat takes any one character
    # between the date and the time, a "Z" too, which 2.0.1 refused, as it read
    # every "Z" as "+00:00": so 2.0.1's reading must pass as well.
    try:
        datetime.fromisoformat(value)
    except ValueError:
        return False, f"is not a valid ISO 8601 timestamp: {_shown(value)}"
    if not _iso_timestamp_2_0_1(value):
        return False, f"is not a valid ISO 8601 timestamp: {_shown(value)}"
    return True, ""


def _iso_timestamp_2_0_1(value: object) -> bool:
    """True if 2.0.1's validator accepted ``value`` as a timestamp."""
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def check_iso_timestamp(value: object, field_name: str) -> bool:
    ok, reason = _is_valid_iso_timestamp(value)
    if not ok:
        errors.append(f"ERROR: {sanitize_terminal(f'{field_name} {reason}')}")
    return ok


def _validate_confidence(value: object, context: str) -> str | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return f"confidence in {context} must be a number, got {type(value).__name__}"
    # A chained comparison is exact for an int of any size, where a float
    # conversion would overflow, and false for NaN and infinities.
    if not 0.0 <= value <= 1.0:
        return f"confidence in {context} must be 0.0–1.0, got {_clip(value)}"
    return None


def _confidence_2_0_1(value: object) -> bool:
    """True if 2.0.1's validator accepted ``value`` as a confidence: it took a
    boolean as a number, and NaN, which compares false with both bounds."""
    return isinstance(value, (int, float)) and not (value < 0.0 or value > 1.0)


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
        self.errors_omitted = 0
        self.warnings_omitted = 0
        # (label, entry, whether it is a stale component's own evidence)
        self.evidence_refs: list[tuple[str, dict, bool]] = []
        # Whether the map declares a schema version below 1.2 (see refuse).
        self.legacy = False
        # Component ids and repository names as 2.0.1's validator collected
        # them, for the references it accepted.
        self.legacy_ids: set[object] = set()
        self.legacy_repos: set[object] = set()
        # Whether 2.0.1's report could sort the map's component types: it
        # failed on a null type beside a named one.
        self.legacy_types_sort = True

    def error(self, msg: str) -> None:
        if len(self.errors) >= MAX_MESSAGES:
            self.errors_omitted += 1
            return
        self.errors.append(f"ERROR: {sanitize_terminal(_clip(msg, MAX_MESSAGE_CHARS))}")

    def warn(self, msg: str) -> None:
        if len(self.warnings) >= MAX_MESSAGES:
            self.warnings_omitted += 1
            return
        self.warnings.append(
            f"WARN: {sanitize_terminal(_clip(msg, MAX_MESSAGE_CHARS))}"
        )

    def refuse(self, msg: str, *, ok_in_2_0_1: bool) -> None:
        """Report a failed check: an error, or a warning for a legacy map.

        Maps that validated under 2.0.1 keep validating: in a map that
        declares a schema version below 1.2, a value 2.0.1's validator
        accepted (``ok_in_2_0_1``) fails a rule 1.2 added, so it is a warning
        that says so. Schema 1.2 maps get the error.
        """
        if ok_in_2_0_1 and self.legacy:
            self.warn(f"{msg} (an error from schema 1.2)")
        else:
            self.error(msg)

    def check_iso_timestamp(self, value: object, field_name: str) -> bool:
        ok, reason = _is_valid_iso_timestamp(value)
        if not ok:
            self.refuse(
                f"{field_name} {reason}", ok_in_2_0_1=_iso_timestamp_2_0_1(value)
            )
        return ok

    def check_confidence(self, value: object, context: str) -> None:
        err = _validate_confidence(value, context)
        if err is not None:
            self.refuse(err, ok_in_2_0_1=_confidence_2_0_1(value))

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

    def validate_mounts(
        self, mounts: object, ctx: str, *, ok_in_2_0_1: bool = False
    ) -> None:
        if not isinstance(mounts, list):
            self.refuse(f"{ctx}.mounts must be a list", ok_in_2_0_1=ok_in_2_0_1)
            return
        allowed_keys = {"source", "target", "read_only"}
        for idx, mount in enumerate(mounts):
            mctx = f"{ctx}.mounts[{idx}]"
            if not isinstance(mount, dict):
                self.refuse(f"{mctx} must be an object", ok_in_2_0_1=ok_in_2_0_1)
                continue
            unknown = set(mount) - allowed_keys
            if unknown:
                names = ", ".join(_shown(name) for name in sorted(unknown)[:5])
                more = f" and {len(unknown) - 5} more" if len(unknown) > 5 else ""
                self.refuse(
                    f"{mctx} has unknown field(s): {names}{more}",
                    ok_in_2_0_1=ok_in_2_0_1,
                )
            for req in ("source", "target"):
                if not _is_non_empty_str(mount.get(req)):
                    self.refuse(
                        f"{mctx}.{req} must be a non-empty string",
                        ok_in_2_0_1=ok_in_2_0_1,
                    )
            if "read_only" in mount and not isinstance(mount["read_only"], bool):
                self.refuse(
                    f"{mctx}.read_only must be a boolean", ok_in_2_0_1=ok_in_2_0_1
                )

    def _check_enum(
        self,
        value: object,
        valid: set[str],
        label: str,
        *,
        warn_only: bool = False,
        kind_label: str = "value",
        ok_in_2_0_1: bool = False,
    ) -> bool:
        if not isinstance(value, str):
            self.refuse(
                f"{label} must be a string, got {type(value).__name__}",
                ok_in_2_0_1=ok_in_2_0_1,
            )
            return False
        if value not in valid:
            if warn_only:
                self.warn(f"{label}: unknown {kind_label} '{_shown(value)}'")
            else:
                self.refuse(
                    f"{label} must be one of {sorted(valid)}, got '{_shown(value)}'",
                    ok_in_2_0_1=ok_in_2_0_1,
                )
            return False
        return True

    def check_component_label(self, comp: dict, ctx: str) -> None:
        """Refuse the label vld8's review commands would leave the component
        out for: its name, else its id (_component_label_error). 2.0.1's
        validator didn't check it, so below schema 1.2 this is a warning."""
        for key in ("name", "id"):
            value = comp.get(key)
            if isinstance(value, str) and value.strip():
                reason = _component_label_error(value)
                if reason is not None:
                    self.refuse(
                        f"{ctx}: its {key} {reason}, so vld8's review commands "
                        "ignore the component",
                        ok_in_2_0_1=True,
                    )
                return

    def check_component_paths(self, comp: dict, ctx: str) -> None:
        """Refuse each path vld8 checks would refuse, as it reads them: the
        string ``path``, ``root_path`` and ``paths[]`` entries, each stripped of
        surrounding whitespace and trailing '/', then of a leading "./", which
        names the same path (LEADING_DOT_SLASH_RE, vld8 checks' own rule), with
        "" and "." skipped. 2.0.1's validator didn't check paths, so below
        schema 1.2 these are warnings."""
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
            cleaned = LEADING_DOT_SLASH_RE.sub("", raw.strip().rstrip("/"))
            if cleaned in ("", "."):
                continue
            reason = _repo_path_error(cleaned)
            if reason is not None:
                self.refuse(
                    f"{ctx}.{key} '{_shown(raw)}' {reason}; vld8 checks needs a "
                    "path relative to the repository root",
                    ok_in_2_0_1=True,
                )

    def validate_evidence_list(
        self,
        evidence: object,
        ctx: str,
        *,
        known_repos: set[str] | None = None,
        stale: bool = False,
    ) -> None:
        # 2.0.1's validator ignored evidence, so below 1.2 these are warnings.
        if not isinstance(evidence, list):
            self.refuse(f"{ctx}.evidence must be a list", ok_in_2_0_1=True)
            return
        for idx, entry in enumerate(evidence):
            ectx = f"{ctx}.evidence[{idx}]"
            if not isinstance(entry, dict):
                self.refuse(f"{ectx} must be an object", ok_in_2_0_1=True)
                continue
            problems: list[str] = []
            repo_val = entry.get("repo")
            if not _is_non_empty_str(repo_val):
                problems.append(f"{ectx}.repo must be a non-empty string")
            elif known_repos is not None and repo_val not in known_repos:
                problems.append(
                    f"{ectx}.repo '{_shown(repo_val)}' does not match any declared "
                    "repository"
                )
            # The rule component paths follow and `vld8 map hash` applies,
            # with a leading "./" dropped (_evidence_file).
            file_val = entry.get("file")
            if not isinstance(file_val, str):
                problems.append(f"{ectx}.file must be a string")
            elif (reason := _repo_path_error(_evidence_file(entry))) is not None:
                problems.append(
                    f"{ectx}.file {reason}; it must be a path relative to the "
                    "repository root"
                )
            lines_val = entry.get("lines")
            if (
                not isinstance(lines_val, list)
                or len(lines_val) != 2
                or not _is_strict_int(lines_val[0])
                or not _is_strict_int(lines_val[1])
                or lines_val[0] < 1
                or lines_val[1] < lines_val[0]
            ):
                problems.append(
                    f"{ectx}.lines must be [start, end] with 1 <= start <= end"
                )
            sha_val = entry.get("sha256")
            if not isinstance(sha_val, str) or not SHA256_RE.match(sha_val):
                problems.append(
                    f"{ectx}.sha256 must be a 64-character lowercase hex digest"
                )
            for problem in problems:
                self.refuse(problem, ok_in_2_0_1=True)
            if not problems:
                self.evidence_refs.append((ectx, entry, stale))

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
        ctx = f"component '{_shown(comp_id)}'"
        comp_type = comp.get("type")

        # A repeated id is an error whatever its form, as in 2.0.1, which
        # compared every id it could hold in a set (so 0 repeats false).
        if "id" in comp and _hashable(raw_id):
            if raw_id in self.legacy_ids and _is_non_empty_str(raw_id):
                self.error(f"{ctx}: duplicate component ID")
            elif raw_id in self.legacy_ids:
                self.error(
                    f"components[{idx}]: duplicate component ID '{_shown(raw_id)}'"
                )
            self.legacy_ids.add(raw_id)
        if _is_non_empty_str(raw_id):
            all_ids.add(raw_id)
        elif "id" in comp:
            # 2.0.1 took any string id, and any other scalar while it didn't
            # check the id against its type's prefix.
            self.refuse(
                f"{ctx}: id must be a non-empty string",
                ok_in_2_0_1=isinstance(raw_id, str)
                or (
                    _hashable(raw_id)
                    and not (_hashable(comp_type) and comp_type in ID_PREFIXES)
                ),
            )

        if "type" in comp:
            self._check_enum(
                comp_type,
                VALID_COMPONENT_TYPES,
                f"{ctx} type",
                ok_in_2_0_1=_falsy_scalar(comp_type) and self.legacy_types_sort,
            )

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
            self.check_component_label(comp, ctx)
            self.check_component_paths(comp, ctx)

        if is_v1_1_plus and known_repos is not None and "source_repo" in comp:
            sr = comp["source_repo"]
            if sr is not None and (not isinstance(sr, str) or sr not in known_repos):
                self.refuse(
                    f"{ctx}: source_repo '{_shown(sr)}' does not match repositories[]",
                    ok_in_2_0_1=_hashable(sr) and sr in self.legacy_repos,
                )
            if sr is None and not comp.get("stub"):
                self.warn(f"{ctx}: source_repo is null but component is not a stub")

        if comp_type in ("service", "app"):
            endpoints = comp.get("endpoints", [])
            if not isinstance(endpoints, list):
                # 2.0.1 looped over an empty object or string without a word.
                self.refuse(
                    f"{ctx}.endpoints must be a list",
                    ok_in_2_0_1=isinstance(endpoints, (dict, str)) and not endpoints,
                )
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
                                    ok_in_2_0_1=_hashable(mech) or not mech,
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
                                    ok_in_2_0_1=_hashable(authz_type) or not authz_type,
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
            self.validate_evidence_list(
                comp["evidence"],
                ctx,
                known_repos=known_repos,
                stale=comp.get("stale") is True,
            )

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
        ctx = f"connection '{_shown(conn_id)}'"
        # 2.0.1 checked neither a connection's id nor its uniqueness.
        if _is_non_empty_str(raw_id):
            if conn_ids is not None:
                if raw_id in conn_ids:
                    self.refuse(f"{ctx}: duplicate connection ID", ok_in_2_0_1=True)
                conn_ids.add(raw_id)
        elif "id" in conn:
            self.refuse(f"{ctx}: id must be a non-empty string", ok_in_2_0_1=True)

        conn_type = conn.get("type")
        if "type" in conn:
            self._check_enum(
                conn_type,
                VALID_CONNECTION_TYPES,
                f"{ctx} type",
                ok_in_2_0_1=not conn_type,
            )
            # 1.2 added these types, which 2.0.1 refused.
            if self.legacy and conn_type in ("process", "ipc", "file"):
                self.error(
                    f"{ctx} type '{conn_type}' is new in schema 1.2; declare "
                    'schema_version "1.2.0" to use it'
                )

        # 2.0.1 skipped an empty endpoint, and matched one against every id
        # it had collected.
        for end_name in ("source", "target"):
            end = conn.get(end_name)
            if end_name in conn and (
                not isinstance(end, str) or not end or end not in component_ids
            ):
                self.refuse(
                    f"{ctx}: {end_name} '{_shown(end)}' does not match any "
                    "component ID",
                    ok_in_2_0_1=not end or (_hashable(end) and end in self.legacy_ids),
                )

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
                self.refuse(f"{ctx}.via must be a non-empty string", ok_in_2_0_1=True)
        elif conn_type == "infrastructure":
            if "mounts" in conn:
                self.validate_mounts(conn["mounts"], ctx, ok_in_2_0_1=True)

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
                    unknown_str = ", ".join(
                        _shown(name) for name in sorted(unknown)[:5]
                    )
                    if len(unknown) > 5:
                        unknown_str += f" and {len(unknown) - 5} more"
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
                # 2.0.1 skipped the entries' check for anything but a list.
                self.refuse(f"{ctx}.repo_staleness must be an array", ok_in_2_0_1=True)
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
                f"{ctx}: total_components ({_shown(meta.get('total_components'))}) "
                f"!= actual component count ({len(components)})"
            )
        if meta.get("total_connections") != len(connections):
            self.warn(
                f"{ctx}: total_connections ({_shown(meta.get('total_connections'))}) "
                f"!= actual connection count ({len(connections)})"
            )

        actual_stubs = sum(
            1 for c in components if isinstance(c, dict) and c.get("stub")
        )
        if meta.get("total_stubs") != actual_stubs:
            stubs_val = _shown(meta.get("total_stubs"))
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
                            f"{ctx}: component_counts.{_shown(comp_type)} "
                            f"({_shown(count)}) != actual "
                            f"({actual_counts.get(comp_type, 0)})"
                        )

    def validate(self, data: object) -> bool:
        """Validate map structure; returns True when schema_version is 1.1+."""
        if not isinstance(data, dict):
            self.error(f"root must be a JSON object, got {type(data).__name__}")
            return False

        sv = data.get("schema_version", "")
        version = _rules_version(sv)
        # Below 1.2, the rules 1.2 added are warnings (see refuse).
        self.legacy = follows_rules_below_1_2(data)
        if "schema_version" in data and _parse_schema_version(sv) is None:
            self.refuse(
                f"schema_version must be semver (e.g., '1.0.0'), got '{_shown(sv)}'",
                ok_in_2_0_1=version is not None or not sv,
            )

        is_v1_1_plus = version is not None and version[:2] >= (1, 1)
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
            self.legacy_repos = {
                r["name"]
                for r in data["repositories"]
                if isinstance(r, dict) and "name" in r and _hashable(r["name"])
            }
        elif (
            not is_v1_1_plus
            and isinstance(data.get("repository"), dict)
            and _is_non_empty_str(data["repository"].get("name"))
        ):
            known_repos = {data["repository"]["name"]}

        if isinstance(data.get("components"), list):
            try:
                sorted(
                    Counter(
                        c.get("type") for c in data["components"] if isinstance(c, dict)
                    ).items()
                )
            except TypeError:
                self.legacy_types_sort = False

        if "generated_at" in data:
            self.check_iso_timestamp(data["generated_at"], "generated_at")

        if is_v1_1_plus:
            repos = data.get("repositories", [])
            if not isinstance(repos, list):
                self.error("repositories must be an array")
            elif not repos:
                self.error("repositories must contain at least one entry")
            else:
                seen_names: set[object] = set()
                for i, repo in enumerate(repos):
                    rctx = f"repositories[{i}]"
                    if not isinstance(repo, dict):
                        self.error(f"{rctx} must be an object")
                        continue
                    name = repo.get("name")
                    if "name" not in repo:
                        self.error(f"{rctx}.name is required")
                    else:
                        # A repeated name is an error whatever its form, as
                        # in 2.0.1.
                        if _hashable(name):
                            if name in seen_names:
                                self.error(
                                    f"{rctx}.name '{_shown(name)}' is duplicated"
                                )
                            seen_names.add(name)
                        if not _is_non_empty_str(name):
                            # 2.0.1 took an empty name; its report failed to
                            # list one that wasn't a string.
                            self.refuse(
                                f"{rctx}.name must be a non-empty string",
                                ok_in_2_0_1=isinstance(name, str),
                            )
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
                if "name" not in repo:
                    self.error("repository.name is required")
                elif not _is_non_empty_str(repo["name"]):
                    # 2.0.1 checked only that the name was there.
                    self.refuse(
                        "repository.name must be a non-empty string", ok_in_2_0_1=True
                    )
                if "monorepo" not in repo:
                    self.error("repository.monorepo is required")
                self.check_findings_text(repo, "repository")

        # 2.0.1 looped over an empty object or string as over an empty array.
        raw_components = data.get("components", [])
        if not isinstance(raw_components, list):
            self.refuse(
                "components must be an array",
                ok_in_2_0_1=isinstance(raw_components, (dict, str))
                and not raw_components,
            )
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
            self.refuse(
                "connections must be an array",
                ok_in_2_0_1=isinstance(raw_connections, (dict, str))
                and not raw_connections,
            )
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


def _repo_relative(path: Path, root: Path) -> Path | None:
    """The resolved ``path`` relative to ``root``, or None when it lies outside.

    The root is found among ``path`` and its parents by file identity, so a
    spelling of it in another case still counts. A copy of
    vld8.checks.repo_relative, which this standalone script can't import;
    tests/test_servicemap.py holds the evidence reader to vld8's rule.
    """
    if path.is_relative_to(root):
        return path.relative_to(root)
    try:
        root_st = os.stat(root)
    except OSError:
        return None
    for parent in (path, *path.parents):
        try:
            st = os.stat(parent)
        except OSError:
            continue
        if (st.st_dev, st.st_ino) == (root_st.st_dev, root_st.st_ino):
            return path.relative_to(parent)
    return None


def _names_git(parent: Path, name: str) -> bool:
    """True if ``name`` in the directory ``parent`` is that directory's .git.

    By name, ignoring case, and by file identity, which is exact whatever a
    filesystem ignores in a name (HFS+ ignores a zero-width joiner, for one).
    A copy of vld8.checks._names_git (see _repo_relative).
    """
    if name.casefold() == ".git":
        return True
    try:
        git = os.stat(parent / ".git")
        return os.path.samestat(os.stat(parent / name), git)
    except OSError:
        return False


def _laid_out_as_git_dir(path: Path) -> bool:
    """True if git would open the directory ``path`` as a git directory.

    It holds a ``HEAD`` that isn't a directory, and ``objects`` and ``refs``
    or a ``commondir``, each asked for by name and of any type. A copy of
    vld8.checks._laid_out_as_git_dir (see _repo_relative).
    """
    try:
        head = os.lstat(path / "HEAD")
    except OSError, ValueError:
        return False
    if stat.S_ISDIR(head.st_mode):
        return False
    return os.path.lexists(path / "commondir") or (
        os.path.lexists(path / "objects") and os.path.lexists(path / "refs")
    )


def _evidence_file(entry: dict) -> str:
    """An evidence entry's string ``file``, without a leading "./", which
    names the same path (LEADING_DOT_SLASH_RE), as in a component path."""
    return LEADING_DOT_SLASH_RE.sub("", entry["file"])


def _evidence_target(
    repo_root: Path, rel_posix: str
) -> tuple[str, Path | None, tuple[int, int] | None]:
    """Where the evidence file ``rel_posix`` leads in ``repo_root``, unread.

    ("ok", the file with every symlink resolved, its (st_dev, st_ino)), or a
    status and two Nones: "gitdir" for a file in a .git directory, the repo's
    own or a nested one's, however the path spells it, or in another
    directory git would open as one (_laid_out_as_git_dir); "escape" for one
    outside ``repo_root``; "missing"; "nonregular" for a directory, device,
    socket or FIFO, which is never opened; or "unreadable". Links are
    followed as vld8's resolve_links and in_repo_tree follow them: realpath
    resolves every link or fails, where Path.resolve() would stop at the
    first part it can't stat and keep the rest as text.
    """
    if _in_git_dir(rel_posix.split("/")):
        return "gitdir", None, None
    try:
        resolved = Path(
            os.path.realpath(repo_root / rel_posix, strict=os.path.ALLOW_MISSING)
        )
    except OSError, ValueError:
        # A link loop, a name too long, or one the filesystem can't encode.
        return "unreadable", None, None
    rel = _repo_relative(resolved, repo_root)
    if rel is None:
        return "escape", None, None
    parent = repo_root
    for name in rel.parts:
        here = parent / name
        if _names_git(parent, name) or _laid_out_as_git_dir(here):
            return "gitdir", None, None
        parent = here
    try:
        st = os.stat(resolved)
    except FileNotFoundError:
        return "missing", None, None
    except OSError, ValueError:
        return "unreadable", None, None
    if not stat.S_ISREG(st.st_mode):
        return "nonregular", None, None
    return "ok", resolved, (st.st_dev, st.st_ino)


def _read_evidence_file(
    path: Path, identity: tuple[int, int]
) -> tuple[str, bytes | None]:
    """("ok", the bytes) of the file _evidence_target found, or (status, None).

    The open and the descriptor are checked too, in case the file was swapped
    after the stat. O_NONBLOCK keeps a FIFO from blocking the open, O_NOFOLLOW
    refuses a symlink at the last component ("escape"), and fstat sees the
    file that is read: one that isn't a regular file is "nonregular", and one
    that isn't the file ``identity`` (st_dev, st_ino) names, swapped in since
    the stat, "swapped". A file over MAX_EVIDENCE_FILE_BYTES is "oversized";
    one gone is "missing"; any other failure "unreadable".
    """
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | nofollow
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return "missing", None
    except OSError as exc:
        return ("escape" if exc.errno == errno.ELOOP else "unreadable"), None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "nonregular", None
        # Where there is no O_NOFOLLOW (Windows), os.stat may not give the
        # identity fstat gives for the same file, so there is nothing to
        # compare.
        if nofollow and (st.st_dev, st.st_ino) != identity:
            return "swapped", None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(MAX_EVIDENCE_FILE_BYTES + 1)
    except OSError:
        return "unreadable", None
    finally:
        if fd != -1:
            os.close(fd)
    if len(raw) > MAX_EVIDENCE_FILE_BYTES:
        return "oversized", None
    return "ok", raw


def _safe_read_evidence_lines(
    repo_root: Path,
    rel_posix: str,
    cache: dict[str, tuple[str, list[str] | None]],
) -> tuple[str, list[str] | None]:
    """("ok", the lines) of the evidence file ``rel_posix``, or (status, None).

    The lines are split_lines() of the file decoded as UTF-8, a bad byte
    replaced. The statuses are _evidence_target's and _read_evidence_file's.
    The result is kept in ``cache`` by ``rel_posix``.
    """
    if rel_posix in cache:
        return cache[rel_posix]
    status, path, identity = _evidence_target(repo_root, rel_posix)
    raw = None
    if path is not None and identity is not None:
        status, raw = _read_evidence_file(path, identity)
    res = (
        (status, split_lines(raw.decode("utf-8", errors="replace")))
        if raw is not None
        else (status, None)
    )
    cache[rel_posix] = res
    return res


def _find_moved_range(
    lines: list[str],
    start: int,
    end: int,
    target_sha: str,
    *,
    move_cache: dict[int, dict[str, list[int]]] | None = None,
    move_budget: list[int] | None = None,
    wanted: set[str] | None = None,
) -> tuple[tuple[int, int] | None, str | None]:
    """The range of ``span`` lines nearest ``start`` whose hash is ``target_sha``.

    ((start, end), None) when one is found; (None, reason) when the scan is
    skipped for a limit; else (None, None). The index of window digests is
    kept in ``move_cache`` by span, so the cache serves one file's ``lines``;
    given ``wanted``, the digests every lookup of that span will ask for, it
    holds only those.
    """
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
    if move_cache is not None and span in move_cache:
        digest_index = move_cache[span]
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
            if wanted is None or digest in wanted:
                digest_index.setdefault(digest, []).append(idx)
        if move_budget is not None:
            move_budget[0] += work
        if move_cache is not None:
            move_cache[span] = digest_index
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


# The counter each evidence outcome adds to, where it isn't the status itself.
_OUTCOME_COUNT = {
    "budget": "error",
    "escape": "error",
    "gitdir": "error",
    "unreadable": "error",
    "nonregular": "error",
    "oversized": "error",
    "swapped": "error",
}


def _evidence_report(
    ctx: str, entry: dict, status: str, info: object, current_repo: str | None
) -> tuple[str | None, str | None, bool]:
    """(detail line, message, whether the message is always an error) for one
    evidence entry's outcome in _run_evidence_checks."""
    rel = _shown(entry["file"])
    start, end = entry["lines"]
    if status == "verified":
        return None, None, False
    if status == "unverifiable":
        checked = _shown(current_repo) if current_repo else "unknown"
        return (
            f"UNVERIFIABLE: {ctx} ({_shown(entry['repo'])}:{rel}:{start}-{end}; "
            f"checked repo is {checked})",
            None,
            False,
        )
    if status == "moved":
        new_start, new_end = info  # type: ignore[misc]
        return (
            f"MOVED: {ctx} ({rel} lines [{start}, {end}] -> [{new_start}, {new_end}])",
            None,
            False,
        )
    if status == "escape":
        return None, f"{ctx}: path '{rel}' escapes repository root via symlink", True
    if status == "gitdir":
        return None, f"{ctx}: path '{rel}' is in a .git directory", True
    if status == "missing":
        return None, f"{ctx}: cited file '{rel}' not found (lines {start}-{end})", False
    if status == "swapped":
        return None, f"{ctx}: cited file '{rel}' changed while being read", False
    if status == "budget":
        return (
            None,
            f"{ctx}: exact evidence verification skipped (exceeds cumulative "
            f"{MAX_TOTAL_EXACT_HASH_LINES} hashed-line budget)",
            False,
        )
    if status == "changed":
        file_len, skip_reason = info  # type: ignore[misc]
        if end > file_len:
            msg = (
                f"{ctx}: cited range {rel}:{start}-{end} exceeds file length "
                f"({file_len} lines)"
            )
        else:
            msg = f"{ctx}: cited lines {rel}:{start}-{end} changed (hash mismatch)"
        if skip_reason:
            msg = f"{msg} ({skip_reason})"
        return None, msg, False
    return None, f"{ctx}: cited file '{rel}' is {status}", False


def _check_file_evidence(
    lines: list[str],
    entries: list[dict],
    exact_budget: list[int],
    move_budget: list[int],
) -> list[tuple[str, object]]:
    """(status, info) for each of one file's evidence entries, in their order.

    "verified"; "budget" past the cumulative hashed-line budget; "moved" with
    the new (start, end); or "changed" with the file's length and why the
    move scan was skipped, if it was. A range is hashed once per file. Window
    digests are kept only where they match a digest the file's entries cite,
    and only while the file is checked.
    """
    outcomes: list[tuple[str, object] | None] = [None] * len(entries)
    exact: dict[tuple[int, int], str] = {}
    to_scan: list[int] = []
    for i, entry in enumerate(entries):
        start, end = entry["lines"]
        if end <= len(lines):
            if (start, end) not in exact:
                span = end - start + 1
                if exact_budget[0] + span > MAX_TOTAL_EXACT_HASH_LINES:
                    outcomes[i] = ("budget", None)
                    continue
                exact[start, end] = hash_lines(lines[start - 1 : end])
                exact_budget[0] += span
            if exact[start, end] == entry["sha256"]:
                outcomes[i] = ("verified", None)
                continue
        to_scan.append(i)
    wanted: dict[int, set[str]] = {}
    for i in to_scan:
        start, end = entries[i]["lines"]
        wanted.setdefault(end - start + 1, set()).add(entries[i]["sha256"])
    move_cache: dict[int, dict[str, list[int]]] = {}
    for i in to_scan:
        start, end = entries[i]["lines"]
        moved, skip_reason = _find_moved_range(
            lines,
            start,
            end,
            entries[i]["sha256"],
            move_cache=move_cache,
            move_budget=move_budget,
            wanted=wanted[end - start + 1],
        )
        outcomes[i] = (
            ("moved", moved)
            if moved is not None
            else ("changed", (len(lines), skip_reason))
        )
    return outcomes  # type: ignore[return-value]


def _run_evidence_checks(
    validator: _Validator,
    data: dict,
    is_v1_1_plus: bool,
    repo_path: Path,
    repo_name: str | None,
    strict: bool,
) -> tuple[dict[str, int], list[str], int]:
    """(counts, detail lines, detail lines omitted) for the map's evidence.

    Each distinct file is read once, however many paths or links name it, and
    its lines are dropped once its entries are checked, so memory holds one
    file at a time. The outcomes are reported in map order. Under ``strict``,
    drift is an error, except in a stale component's own evidence, which the
    crawl keeps as it was so the drift stays visible: that stays a warning.
    """
    counts = {
        "verified": 0,
        "moved": 0,
        "changed": 0,
        "missing": 0,
        "unverifiable": 0,
        "error": 0,
    }
    details: list[str] = []
    details_omitted = 0

    try:
        repo_root = repo_path.resolve()
    except OSError:
        validator.error(f"evidence check repo path could not be resolved: {repo_path}")
        return counts, details, details_omitted

    if not repo_root.is_dir():
        validator.error(f"evidence check repo path is not a directory: {repo_root}")
        return counts, details, details_omitted

    declared = _declared_repos(data, is_v1_1_plus)
    current_repo = resolve_repo_name(
        data, is_v1_1_plus, repo_root, explicit_name=repo_name
    )
    refs = validator.evidence_refs
    if refs:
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
            msg = (
                f"--repo-name '{_shown(current_repo)}' does not match any declared "
                "repository"
            )
            if strict:
                validator.error(msg)
            else:
                validator.warn(msg)

    outcomes: list[tuple[str, object]] = [("unverifiable", None)] * len(refs)
    targets: dict[str, tuple[str, Path | None, tuple[int, int] | None]] = {}
    by_file: dict[tuple[int, int], list[int]] = {}
    for i, (_, entry, _) in enumerate(refs):
        if current_repo is None or entry["repo"] != current_repo:
            continue
        rel = _evidence_file(entry)
        if rel not in targets:
            targets[rel] = _evidence_target(repo_root, rel)
        status, _, identity = targets[rel]
        if identity is None:
            outcomes[i] = (status, None)
        else:
            by_file.setdefault(identity, []).append(i)

    exact_budget = [0]
    move_budget = [0]
    for identity, indices in by_file.items():
        path = targets[_evidence_file(refs[indices[0]][1])][1]
        assert path is not None
        status, raw = _read_evidence_file(path, identity)
        if raw is None:
            for i in indices:
                outcomes[i] = (status, None)
            continue
        lines = split_lines(raw.decode("utf-8", errors="replace"))
        del raw
        checked = _check_file_evidence(
            lines, [refs[i][1] for i in indices], exact_budget, move_budget
        )
        for i, outcome in zip(indices, checked, strict=True):
            outcomes[i] = outcome
        del lines

    for (ctx, entry, stale), (status, info) in zip(refs, outcomes, strict=True):
        counts[_OUTCOME_COUNT.get(status, status)] += 1
        detail, msg, always_error = _evidence_report(
            ctx, entry, status, info, current_repo
        )
        if detail is not None:
            if len(details) < MAX_MESSAGES:
                details.append(sanitize_terminal(_clip(detail, MAX_MESSAGE_CHARS)))
            else:
                details_omitted += 1
        if msg is None:
            continue
        if always_error or (strict and not stale):
            validator.error(msg)
        elif strict:
            validator.warn(
                f"{msg} (a stale component's evidence, kept as it was, so --strict "
                "reports it as a warning)"
            )
        else:
            validator.warn(msg)

    return counts, details, details_omitted


# Credentials a crawl could copy into the map from a connection string, a
# configuration file or a request: a URL's userinfo password; a setting named
# for a password, secret, token or key, such as ADO.NET's `Password=…`,
# compose's `POSTGRES_PASSWORD: …`, `api_key=…`, `client_secret: …` or JSON's
# `"password": "…"`, quoted or not; and an `Authorization: Bearer …` value. A
# comparison (`==`) isn't a password setting. A value that names where the
# secret comes from doesn't count (_names_no_secret), and neither does a URL
# whose "host" is an image digest (`docker://a:3.18@sha256:…`).
URL_PASSWORD_RE = re.compile(
    r"(?<![A-Za-z0-9+.\-])[A-Za-z][A-Za-z0-9+.\-]*://[^\s/?#@:]*:([^\s/?#@]+)@"
    r"(?![a-z0-9]+:[0-9A-Fa-f]{32,})"
)
# The names a setting or field ends in when it holds a password, and when it
# holds a secret, token or key (`client_secret`, `auth_token`,
# `aws_secret_access_key`, Azure's `AccountKey` and `SharedAccessKey`).
PASSWORD_NAME = r"(?:password|passwd|pwd)"
SECRET_NAME = (
    r"(?:secret|token|(?:api|access|secret|private|account|sharedaccess)[_-]?key)"
)


def _setting_re(name: str, sep: str, bare: str) -> re.Pattern[str]:
    """A setting whose name ends in ``name``, then ``sep``, and its value: up to
    a quote, or ``bare`` unquoted. A name right after `${` is a variable's, as
    in compose's `${DB_PASSWORD:-…}`, not a setting."""
    return re.compile(
        r"(?<![\w-])(?<!\$\{)(?P<name>(?:[\w-]*[_-])?" + name + r")[\"']?\s*"
        r"(?P<sep>" + sep + r")\s*"
        r"(?:\"(?P<dq>[^\"\n]*)\"|'(?P<sq>[^'\n]*)'|(?P<bare>" + bare + r"))",
        re.IGNORECASE,
    )


# Each is searched on its own, so a secret setting passed over, as a value
# that names no secret is, can't hide a password setting inside its value
# (`token: "a password=…"`). A comparison (`==`) isn't a password setting, and
# Go's and make's `:=`, and make's `?=` and `+=`, set one, as `=` does. An
# unquoted value ends at whitespace, a `,`, `}` or quote, and a password's at a
# `;` or `&` too. A secret's value runs on through a query string's later
# parameters, which the key test judges one by one (_looks_like_key). It may
# start with `=`, as a Django key may: only a value that looks like a key
# counts there, so a comparison passes anyway.
PASSWORD_SETTING_RE = _setting_re(
    PASSWORD_NAME, r"=>|:=|\?=|\+=|=(?!=)|:(?!:)", r"[^\s;&,'\"}]+"
)
SECRET_SETTING_RE = _setting_re(SECRET_NAME, r"=>|:=|\?=|\+=|=|:(?!:)", r"[^\s,'\"}]+")
# A setting or map field whose own name ends in one of these holds a password.
PASSWORD_KEY_RE = re.compile(PASSWORD_NAME + r"\Z", re.IGNORECASE)
# A map field whose own name ends in one of these holds a secret.
SECRET_KEY_RE = re.compile(SECRET_NAME + r"\Z", re.IGNORECASE)
# What makes a secret's value look like a generated key (_looks_like_key). The
# rule was chosen by measurement: tests/test_servicemap.py's key benchmark
# holds it to its recall bar and its list of values that must pass.
#
# The value splits into words at whitespace. A word is a key when it starts
# with a known key prefix (Django's `django-insecure-`, Google's `ya29.` and
# `GOCSPX-`, SendGrid's `SG.`, Mailgun's `key-`, Okta's 42-character `00…`).
# A Django secret key, as get_random_secret_key() makes it, is 50 characters
# from DJANGO_KEY_RE's alphabet, which has `&`, `#` and `=` but no `;`, so a
# part of a word between `;`s that is 50 such characters is a key when
# DJANGO_KEY_SYMBOLS or more of its characters are DJANGO_KEY_MARKS, as all but
# about one Django key in 1,700 are, unless it reads as a query string
# (KEY_QUERY_RE: two or more `&name=value`, no other `=` and no `#`), as about
# one in 6,700 does.
#
# A word splits at each `&&`, a shell's next command, into pieces, and a
# piece's first `#` starts its fragment. A piece is a query string when each
# `&`, `;` and `&amp;` in it (KEY_PARAM_RE), and its fragment's `#`, starts a
# parameter: `name=value`, the name percent-escaped or not and perhaps with
# `[…]` after it (KEY_PARAM_NAME_RE: `page[size]=20`, `page%5Bsize%5D=20`); or,
# when another is `name=value`, a flag of letters, `_` and `-` alone
# (KEY_FLAG_RE: `&debug`), so a key of letters, digits and symbols, which has
# no `=`, isn't cut at a `&` or `#`. When a fragment isn't parameters
# (`#/orders/42`, `#L10-L20`) but the rest of its piece is a query string
# (_key_query), the fragment is left out, so an id in it (`#/orders/<UUID>`)
# can't pass for a key, nor is a key standing alone there judged. A query
# string's first parameter is judged on its own, and of the others only the
# value of a secret's (one whose name SECRET_KEY_RE matches, or Azure's
# signature, `sig`), so a URL or a reference in a later parameter can't hide
# the first one's key, and an id in one can't pass for a key. Any other piece
# is judged whole. What is judged is passed over when it names where a secret
# is kept: when it starts with a secret store's scheme (KEY_STORE_RE: `arn:`,
# `vault:`, Azure's `@Microsoft.KeyVault(`, …) or a URL's, percent-encoded or
# not (KEY_URL_RE: `https://…`, `s3://…`, `https%3A%2F%2F…`; `base64://…` is
# Laravel's `base64:` key, not a URL), is a variable (KEY_VARIABLE_RE:
# `$TOKEN`, `${TOKEN}`), or holds a digest (KEY_DIGEST_RE: `…@sha256:…`); and
# when it is a Kubernetes pod's name (KEY_POD_RE) whose name before its pod's
# suffix isn't a key (_key_run), as a Databricks token's `dapi…` before its
# `-2` is. Otherwise it is a key when it holds a UUID, starts with a known key
# prefix, or doesn't read as words (_key_run), a percent-escape (`%2F`)
# counting there as one character between segments. About one Django key in
# 6,600 is missed in all.
KEY_STORE_RE = re.compile(
    r"(?:arn|vault|ssm|sm|secretsmanager|gcp|gcpsm|azure|azurekv|keyvault|env|file"
    r"|k8s|kubernetes):|@microsoft\.keyvault\(",
    re.IGNORECASE,
)
KEY_URL_RE = re.compile(
    r"(?!base64:)[A-Za-z][A-Za-z0-9+.\-]*(?:://|%3A%2F%2F)", re.IGNORECASE
)
KEY_ESCAPE_RE = re.compile(r"%[0-9A-Fa-f]{2}")
KEY_DIGEST_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:sha1|sha256|sha384|sha512|md5):", re.IGNORECASE
)
KEY_VARIABLE_RE = re.compile(r"\$(?:\{\w+\}|\w+)")
KEY_PARAM_RE = re.compile(r"&amp;|[&;]")
KEY_PARAM_NAME_RE = re.compile(
    r"(?:[\w.$\-]|%[0-9A-Fa-f]{2})+(?:\[(?:[\w.$\-]|%[0-9A-Fa-f]{2})*\])*="
)
KEY_FLAG_RE = re.compile(r"[A-Za-z_\-]+")
# A Deployment's pod (`orders-api-7c9f8d6b54-x2k4p`: its pod template's hash
# and 5 more characters, from an alphabet with no vowels, nor 0, 1 or 3), or a
# StatefulSet's (`postgres-0`).
KEY_POD_RE = re.compile(
    r"(?P<name>[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)"
    r"-(?:[bcdfghjklmnpqrstvwxz2456789]{6,10}-[bcdfghjklmnpqrstvwxz2456789]{5}"
    r"|[0-9]{1,5})"
)
DJANGO_KEY_RE = re.compile(r"[a-z0-9!@#$%^&*(\-_=+)]{50}")
DJANGO_KEY_MARKS = frozenset("!@#$%^*()")
DJANGO_KEY_SYMBOLS = 2
KEY_QUERY_RE = re.compile(r"[^&#=]*(?:&[\w.$\-]+=[^&#=]*){2,}")
KEY_UUID_RE = re.compile(
    r"(?<![0-9A-Za-z])[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}"
    r"-[0-9A-Fa-f]{12}(?![0-9A-Za-z])"
)
KEY_PREFIX_RE = re.compile(
    r"django-insecure-.|ya29\.[\w-]{20}|GOCSPX-[\w-]{20}|SG\.[\w-]{16,}\.[\w-]{16}"
    r"|key-[0-9a-z]{32}|00[\w-]{40}(?![\w-])"
)
# A key of KEY_RUN or more characters may mix three or more kinds of these
# with KEY_SYMBOL_CHARS or more letters and digits, as a password manager's
# keys with symbols and Django's do. Parentheses count as one kind, so a call
# (`f(a=b)`) has two at most.
KEY_SYMBOLS = frozenset("!#$%^&*=+@")
KEY_SYMBOL_CHARS = 12
# A word splits into segments of letters and digits, and a segment into pieces
# at each change between upper case, lower case and digits, a capital starting
# a lower-case word staying with it (`DbPassword2026`: `Db`, `Password`,
# `2026`).
KEY_SEGMENT_RE = re.compile(r"[A-Za-z0-9]+")
KEY_PIECE_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
KEY_HEX_RE = re.compile(r"[0-9a-f]+|[0-9A-F]+")
KEY_UPPER_RE = re.compile(r"[A-Z]")
KEY_LOWER_RE = re.compile(r"[a-z]")
# A mixed-case key of KEY_RUN or more characters has a digit or one of these
# (base64's `+`, `/` and `=`, url-safe base64's `-`, and `~`). Not a `.`,
# which a dotted accessor (`cfg.Stripe.ApiKey`) has.
KEY_MARK_RE = re.compile(r"[0-9+/=~\-]")
# A key holds a stretch of segments that don't read as words, with one other
# character between each two of them: KEY_RUN or more letters and digits, or,
# when it has capitals and lower case, KEY_RUN or more characters counting
# those between them and one at the word's start or end (a pod name's
# lower-case `66b6c48dd5-4jw2p` is neither); or, in a word of KEY_RUN or more
# characters with both cases, a KEY_MARK_RE and at most one other character
# for every KEY_SHORT_SPACING letters and digits, half of its letters and
# digits, as a short key with a segment that happens to read as words still
# does; or, in a word with KEY_LONG or more letters and digits and at most one
# other character for every KEY_LONG_SPACING of them, two fifths of them. `=`
# padding at the end doesn't count as a character for either share.
KEY_RUN = 16
KEY_SHORT_SPACING = 4
KEY_LONG = 32
KEY_LONG_SPACING = 8
# A segment whose pieces are shorter than this on average doesn't read as
# words: camelCase and path names (`OrdersServicePassword2`) are made of words,
# where a random key's pieces are a character or two long.
WORD_PIECE_MEAN = 3.5
# A piece of words has a vowel, and no run this long without one.
WORD_CONSONANT_RUN = 6
# A capitals-only piece this long or shorter is an acronym (`HTTPS`), which
# needs no vowel.
WORD_ACRONYM = 5
VOWELS = frozenset("aeiouyAEIOUY")
# Pairs of letters that no English word holds, less those common in software
# names (`sql`, `json`, `recv`, `kvm`, `jsx`), checked in lower case: a piece
# of letters with one doesn't read as a word.
RARE_PAIRS = frozenset(
    "bx cj cx fq gq gx hx jc jf jg jx jz kx pz qb qc qd qf qg qh qj qk qm qp qv qw"
    " qx qy qz vh vj vq vt vw vx wx xj zj zq zx".split()
)
# One word of prose after `name:`, with more to follow, as in "password: hashed
# with bcrypt" or "pwd: current working directory": a description, not a value.
PROSE_WORD_RE = re.compile(r"[A-Za-z]+")
PROSE_NEXT_RE = re.compile(r"[ \t]+[A-Za-z]")
BEARER_RE = re.compile(r"(?<![\w-])bearer[ \t]+([A-Za-z0-9._~+/\-]+=*)", re.IGNORECASE)
# Azure Service Bus's and Event Hubs' `SharedAccessSignature sr=…&sig=…`, in an
# Authorization header or a connection string, and a storage connection
# string's `SharedAccessSignature=sv=…&sig=…`.
SHARED_ACCESS_SIGNATURE_RE = re.compile(
    r"(?<![\w-])SharedAccessSignature(?:[ \t]+|[ \t]*[=:][ \t]*)([^\s'\",;}]+)",
    re.IGNORECASE,
)
# An Azure shared access signature's own `sig=`, in a URL, query string or
# connection string under any name: base64 of a 32-byte HMAC, or url-safe
# base64 in a Logic Apps or Power Automate trigger URL, percent-escaped or not,
# so SAS_SIGNATURE_CHARS or more characters of both cases.
SAS_SIGNATURE_RE = re.compile(r"(?<![\w-])sig=((?:[A-Za-z0-9+/_-]|%2[BbFf])+)")
SAS_SIGNATURE_CHARS = 40
# A value that names where a secret comes from rather than holding it: an
# environment variable or constant (`DB_PASSWORD`), an accessor
# (`settings.DB_PASSWORD`, `process.env.DB_PASSWORD`), or a boolean.
REFERENCE_RE = re.compile(
    r"[A-Z_][A-Z0-9_]*|[A-Za-z_]\w*(?:\.\w+)+|(?i:true|false|yes|no|on|off|none|null)"
)
# In a URL's userinfo an all-caps or dotted word is a password, not a
# reference. What names none there: a variable (`${DB_PASSWORD}`,
# `$DB_PASSWORD`), an environment variable's name with an underscore
# (`DB_PASSWORD`), or a placeholder word (`password`, `secret`, `xxx`).
URL_PLACEHOLDER_RE = re.compile(
    r"\$(?:\{[^}]*\}|[A-Z_][A-Z0-9_]*)|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+"
    r"|(?i:pass(?:word|wd)?|pwd|secret|changeme|x{3,})"
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
# Where a token may start: not after a letter, digit, `_` or `-`, except right
# after an attached short option (`-k`) or a percent-escape (`%20`, `%3D`). No
# token's run of characters can then start inside another's, so the token
# patterns run in linear time.
TOKEN_GUARD = r"(?:(?<![\w-])|(?<=(?<![\w-])-[A-Za-z])|(?<=%[0-9A-Fa-f]{2}))"
# The same, but a token may also start right after a `-`, as in `conn-ghp_…`.
# The fixed-prefix shapes use it: only the `sk-` and JWT shapes, which a
# kebab-case name could otherwise contain, need TOKEN_GUARD.
PREFIX_GUARD = r"(?:(?<!\w)|(?<=(?<![\w-])-[A-Za-z])|(?<=%[0-9A-Fa-f]{2}))"
# Live-token shapes: the ones mcp-review/analyze_mcp.py's _SECRET_VALUE_RE
# masks, split by kind. The scripts run standalone, so each keeps its own copy,
# and tests/test_servicemap.py checks that the two agree. The `sk-` and JWT
# shapes carry TOKEN_GUARD themselves, and the Stripe shape PREFIX_GUARD, as
# mcp-review needs them too (`network_test_integration` holds `rk_test_…`).
# Here every shape gets a guard, so the `sk-` in `svc-task-runner` isn't one. An
# `sk-` key may have dashed parts (`sk-proj-…`), and ends in a run of 20 or
# more characters, which a kebab-case name such as `sk-prod-database` doesn't
# have.
TOKEN_SHAPES: tuple[tuple[str, str], ...] = (
    ("GitHub token", r"gh[opusr]_|github_pat_"),
    ("Slack token", r"xox[baprs]-"),
    ("secret key", TOKEN_GUARD + r"sk-(?:[A-Za-z0-9_]+-)*[A-Za-z0-9_]{20,}"),
    ("AWS access key ID", r"AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}"),
    ("Google API key", r"AIza[0-9A-Za-z_\-]{10,}"),
    ("JSON Web Token", TOKEN_GUARD + r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\."),
    ("GitLab token", r"glpat-[0-9A-Za-z_\-]{20,}"),
    ("Stripe secret key", PREFIX_GUARD + r"[rs]k_(?:live|test)_[0-9A-Za-z]{10,}"),
    ("SendGrid API key", r"SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}"),
    ("Google OAuth access token", r"ya29\.[0-9A-Za-z_\-]{20,}"),
)
TOKEN_PATTERNS = tuple(
    (
        kind,
        re.compile(
            shape
            if shape.startswith((TOKEN_GUARD, PREFIX_GUARD))
            else f"{PREFIX_GUARD}(?:{shape})"
        ),
    )
    for kind, shape in TOKEN_SHAPES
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


def _url_password_names_no_secret(value: str) -> bool:
    """True for a URL userinfo password that holds no secret: empty, a
    template, format verb or redaction mark, a call, or URL_PLACEHOLDER_RE."""
    return (
        not value
        or value.startswith(("{", "<", "*", "[", "%", "#{"))
        or "(" in value
        or URL_PLACEHOLDER_RE.fullmatch(value) is not None
    )


def _piece_reads_as_word(piece: str) -> bool:
    """True unless ``piece`` holds one of RARE_PAIRS, or is four or more letters
    with no vowel, or with a run of WORD_CONSONANT_RUN consonants. A
    capitals-only piece of up to WORD_ACRONYM letters is an acronym, which
    needs neither."""
    if not piece.isalpha():
        return True
    if piece.isupper() and len(piece) <= WORD_ACRONYM:
        return True
    lower = piece.lower()
    if any(lower[i : i + 2] in RARE_PAIRS for i in range(len(lower) - 1)):
        return False
    if len(piece) < 4:
        return True
    run = 0
    vowel = False
    for ch in piece:
        if ch in VOWELS:
            vowel, run = True, 0
        else:
            run += 1
            if run >= WORD_CONSONANT_RUN:
                return False
    return vowel


def _segment_reads_as_words(segment: str) -> bool:
    """True if ``segment``, a run of letters and digits, reads as words or a
    number rather than as part of a key.

    One of one to three characters does when it is two or three letters of one
    case with a vowel (`api`, `us`, `IF`). A longer one does when it is all
    digits, a number; or when it isn't hex in one case with a digit in it
    (`7f9c8d6b5`) and its pieces (KEY_PIECE_RE) are WORD_PIECE_MEAN or more
    characters long on average, it doesn't start with digits before letters
    (`3des`), no digits sit between letters except a version's
    (`DbV2Credentials`), no two pieces of a mixed-case segment are capitals
    only (`HTTPToHTTPS`), no single capital comes before letters (`ATimer`),
    and each piece reads as a word (_piece_reads_as_word).
    """
    if len(segment) < 4:
        return (
            len(segment) >= 2
            and segment.isalpha()
            and (segment.islower() or segment.isupper())
            and any(ch in "aeiouAEIOU" for ch in segment)
        )
    if segment.isdigit():
        return True
    if (
        len(segment) >= 8
        and KEY_HEX_RE.fullmatch(segment)
        and any(ch.isdigit() for ch in segment)
    ):
        return False
    pieces = KEY_PIECE_RE.findall(segment)
    if len(segment) < WORD_PIECE_MEAN * len(pieces):
        return False
    if pieces[0].isdigit():
        return False
    if any(
        pieces[i][0].isdigit() and pieces[i - 1] not in ("v", "V")
        for i in range(1, len(pieces) - 1)
    ):
        return False
    if not segment.isupper() and sum(p.isupper() and len(p) > 1 for p in pieces) > 1:
        return False
    if any(
        len(pieces[i]) == 1 and pieces[i].isupper() and pieces[i + 1].isalpha()
        for i in range(len(pieces) - 1)
    ):
        return False
    return all(_piece_reads_as_word(piece) for piece in pieces)


def _key_run(word: str) -> bool:
    """True if ``word`` mixes three or more kinds of KEY_SYMBOLS with
    KEY_SYMBOL_CHARS or more letters and digits; or if its
    segments of letters and digits that don't read as words
    (_segment_reads_as_words) make the stretch, or the share of a short or long
    key, that the comment above KEY_RUN gives."""
    if len(word) < KEY_RUN:
        return False
    segments = list(KEY_SEGMENT_RE.finditer(word))
    chars = sum(len(m[0]) for m in segments)
    if (
        chars >= KEY_SYMBOL_CHARS
        and len(KEY_SYMBOLS.intersection(word)) + ("(" in word or ")" in word) >= 3
    ):
        return True
    keyish = 0
    start = None
    last_end = 0
    run = 0
    upper = lower = False
    for m in segments:
        if _segment_reads_as_words(m[0]):
            start = None
        else:
            keyish += len(m[0])
            if start is None or m.start() - last_end > 1:
                start = 0 if m.start() == 1 else m.start()
                run = 0
                upper = lower = False
            run += len(m[0])
            upper = upper or KEY_UPPER_RE.search(m[0]) is not None
            lower = lower or KEY_LOWER_RE.search(m[0]) is not None
            stop = len(word) if m.end() == len(word) - 1 else m.end()
            if run >= KEY_RUN or (upper and lower and stop - start >= KEY_RUN):
                return True
        last_end = m.end()
    others = len(word.rstrip("=")) - chars
    if (
        chars + others >= KEY_RUN
        and others * KEY_SHORT_SPACING <= chars
        and 2 * keyish >= chars
        and KEY_UPPER_RE.search(word)
        and KEY_LOWER_RE.search(word)
        and KEY_MARK_RE.search(word)
    ):
        return True
    return (
        chars >= KEY_LONG
        and others * KEY_LONG_SPACING <= chars
        and 5 * keyish >= 2 * chars
    )


def _key_judged(value: str) -> bool:
    """True if ``value``, a word or a parameter of one, looks like a key: it
    isn't passed over and holds a UUID, starts with a known key prefix, or
    doesn't read as words, as the comment above KEY_STORE_RE describes."""
    if (
        KEY_STORE_RE.match(value)
        or KEY_URL_RE.match(value)
        or KEY_VARIABLE_RE.fullmatch(value)
        or KEY_DIGEST_RE.search(value)
        or ((pod := KEY_POD_RE.fullmatch(value)) and not _key_run(pod["name"]))
    ):
        return False
    return bool(
        KEY_PREFIX_RE.match(value)
        or KEY_UUID_RE.search(value)
        or _key_run(KEY_ESCAPE_RE.sub("%", value))
    )


def _key_query(params: list[str]) -> bool:
    """True if ``params``, the parameters after a piece's first, make it a
    query string: each is `name=value` or a flag, and one is `name=value`."""
    flags = [param for param in params if not KEY_PARAM_NAME_RE.match(param)]
    return len(flags) < len(params) and all(
        KEY_FLAG_RE.fullmatch(flag) for flag in flags
    )


def _looks_like_key(value: str) -> bool:
    """True if a word of ``value`` looks like a generated API key, token or
    client secret, as the comment above KEY_STORE_RE describes."""
    for word in value.split():
        if KEY_PREFIX_RE.match(word) or any(
            DJANGO_KEY_RE.fullmatch(part)
            and sum(ch in DJANGO_KEY_MARKS for ch in part) >= DJANGO_KEY_SYMBOLS
            and not KEY_QUERY_RE.fullmatch(part)
            for part in word.split(";")
        ):
            return True
        for piece in word.split("&&"):
            query, fragment, rest = piece.partition("#")
            first, *params = KEY_PARAM_RE.split(query)
            if fragment:
                fragment_params = KEY_PARAM_RE.split(rest)
                if not _key_query(params) or _key_query(params + fragment_params):
                    params += fragment_params
            if params and not _key_query(params):
                first, params = piece, []
            if _key_judged(first):
                return True
            for param in params:
                name, _, param_value = param.partition("=")
                if (
                    param_value
                    and (SECRET_KEY_RE.search(name) or name == "sig")
                    and _key_judged(param_value)
                ):
                    return True
    return False


def _setting_values(pattern: re.Pattern[str], text: str):
    """Each match of the setting ``pattern`` in ``text``, and its value.

    After a quoted value the search goes on from the value's start, so a
    setting inside a value passed over is still seen (`password: "${X} or
    password=…"`). The search only moves forward, and a quoted value ends at
    its quote, so no character is searched more than twice.
    """
    pos = 0
    while (m := pattern.search(text, pos)) is not None:
        if m["dq"] is not None:
            yield m, m["dq"]
            pos = m.start("dq")
        elif m["sq"] is not None:
            yield m, m["sq"]
            pos = m.start("sq")
        else:
            yield m, m["bare"]
            pos = m.end()


def credential_kind(text: str) -> str | None:
    """The kind of credential ``text`` seems to hold, or None."""
    if any(
        not _url_password_names_no_secret(m[1]) for m in URL_PASSWORD_RE.finditer(text)
    ):
        return "URL with a password"
    for m, value in _setting_values(PASSWORD_SETTING_RE, text):
        if _names_no_secret(value):
            continue
        if (
            m["sep"] == ":"
            and m["bare"] is not None
            and PROSE_WORD_RE.fullmatch(value)
            and PROSE_NEXT_RE.match(text, m.end())
        ):
            continue
        return "password setting"
    # A key is a key even where it reads as an accessor (`ya29.…`, `SG.….…`)
    # or holds a `(`, so the key test comes first, and is the only one.
    for _, value in _setting_values(SECRET_SETTING_RE, text):
        if _looks_like_key(value):
            return "secret setting"
    if PRIVATE_KEY_RE.search(text):
        return "private key"
    for kind, pattern in TOKEN_PATTERNS:
        if pattern.search(text):
            return kind
    for m in BEARER_RE.finditer(text):
        if _looks_like_key(m[1]):
            return "bearer token"
    for m in SHARED_ACCESS_SIGNATURE_RE.finditer(text):
        if _looks_like_key(m[1]):
            return "shared access signature"
    for m in SAS_SIGNATURE_RE.finditer(text):
        signature = KEY_ESCAPE_RE.sub("+", m[1])
        if (
            len(signature) >= SAS_SIGNATURE_CHARS
            and KEY_UPPER_RE.search(signature)
            and KEY_LOWER_RE.search(signature)
        ):
            return "shared access signature"
    return None


def _check_credentials(validator: _Validator, data: object) -> None:
    """Warn about each string in the map that looks like a credential.

    The map is read by reviews, PR descriptions and other repos, so a secret in
    it spreads. The warning names the field and the kind, never the text. A
    field is named by its path through field names and list indexes, not by an
    id or a name, which could hold the credential themselves; a field name that
    looks like one is warned about at its object and called ``<field>`` below
    it. A field whose own name ends in password, passwd or pwd is warned about
    unless its value holds no secret (_names_no_secret: it is empty, or names
    where the password comes from), and one named for a secret, token or key
    (SECRET_KEY_RE) when its value looks like a generated key
    (_looks_like_key). Like _nests_deeper_than, the walk keeps one iterator
    per open container, and it goes no deeper than main() allows.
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
                where = _clip_middle(path, MAX_FIELD_PATH_CHARS) or "the map's root"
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
                if not kind and SECRET_KEY_RE.search(key) and _looks_like_key(child):
                    kind = "secret field"
                elif (
                    not kind
                    and PASSWORD_KEY_RE.search(key)
                    and not _names_no_secret(child)
                ):
                    kind = "password field"
                if kind:
                    validator.warn(
                        f"{_clip_middle(path, MAX_FIELD_PATH_CHARS)} looks like a "
                        f"credential ({kind}); {CREDENTIAL_ADVICE}"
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
    json_problems: Sequence[str] = (),
) -> ValidationResult:
    """Validate a parsed service map and optionally verify evidence hashes offline.

    ``json_problems`` are parse_map_text's, for the text ``data`` was read from.
    """
    validator = _Validator()
    is_v1_1_plus = validator.validate(data)
    for problem in json_problems:
        # 2.0.1 read such a map with json.loads, so below 1.2 it is a warning.
        validator.refuse(
            f"the JSON has a {problem}; vld8's review commands refuse one from "
            "schema 1.2",
            ok_in_2_0_1=True,
        )
    _check_credentials(validator, data)
    res = ValidationResult(errors=validator.errors, warnings=validator.warnings)

    if check_evidence and isinstance(data, dict):
        if repo_path is None:
            validator.error(
                "--repo is required when calling validate_map with check_evidence=True"
            )
        else:
            counts, details, omitted = _run_evidence_checks(
                validator, data, is_v1_1_plus, repo_path, repo_name, strict
            )
            res.evidence_checked = True
            res.evidence_counts = counts
            res.evidence_details = details
            res.details_omitted = omitted

    res.errors_omitted = validator.errors_omitted
    res.warnings_omitted = validator.warnings_omitted
    return res


def validate(data: object) -> None:
    """Validate ``data`` and populate module-level ``errors`` and ``warnings``."""
    res = validate_map(data)
    errors[:] = res.errors
    warnings[:] = res.warnings


def _print_capped(lines: list[str], omitted: int, indent: str) -> None:
    """Print each line, then how many more past MAX_MESSAGES weren't kept."""
    for line in lines:
        print(f"{indent}{line}")
    if omitted:
        print(f"{indent}... and {omitted} more not shown")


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
            "Treat changed or missing evidence citations as errors, except in a "
            "stale component's evidence, which stays a warning "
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
        data, json_problems = parse_map_text(raw.decode("utf-8"))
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
        json_problems=json_problems,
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

    sv_parsed = _rules_version(data.get("schema_version", ""))
    is_v1_1 = sv_parsed is not None and sv_parsed[:2] >= (1, 1)
    if is_v1_1:
        repos = data.get("repositories", [])
        if isinstance(repos, list) and repos:
            repo_label = (
                ", ".join(
                    _shown(r.get("name", "?")) for r in repos if isinstance(r, dict)
                )
                or "MISSING"
            )
        else:
            repo_label = "MISSING"
    else:
        repo = data.get("repository", {})
        repo_label = (
            _shown(repo.get("name", "MISSING")) if isinstance(repo, dict) else "MISSING"
        )
    repo_label = sanitize_terminal(_clip(repo_label, MAX_REPO_LABEL_CHARS))

    print(f"\n{'=' * 60}")
    print("  servicemap.json Validation Report")
    print(f"{'=' * 60}")
    sv_safe = sanitize_terminal(_shown(data.get("schema_version", "MISSING")))
    ga_safe = sanitize_terminal(_shown(data.get("generated_at", "MISSING")))
    print(f"  Schema version: {sv_safe}")
    print(f"  Generated at:   {ga_safe}")
    print(f"  Repository:     {repo_label}")
    print(f"{'=' * 60}")
    print(f"\n  Components: {len(components)}")
    shown_types = sorted(type_counts.items())
    for t, count in shown_types[:MAX_SUMMARY_TYPES]:
        print(f"    {sanitize_terminal(_shown(t))}: {count}")
    if len(shown_types) > MAX_SUMMARY_TYPES:
        print(f"    ... and {len(shown_types) - MAX_SUMMARY_TYPES} more types")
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
        _print_capped(res.evidence_details, res.details_omitted, "    ")

    if res.errors:
        print(f"\n  ERRORS: {len(res.errors) + res.errors_omitted}")
        _print_capped(res.errors, res.errors_omitted, "    ")

    if res.warnings:
        print(f"\n  WARNINGS: {len(res.warnings) + res.warnings_omitted}")
        _print_capped(res.warnings, res.warnings_omitted, "    ")

    if not res.errors and not res.warnings:
        print("\n  ✓ All checks passed!")

    print()
    return 1 if res.errors else 0


if __name__ == "__main__":
    sys.exit(main())
