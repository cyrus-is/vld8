"""Review report builder, verifier, merger, and renderer (vld8 review report).

Implements Findings Contract v1 verification, candidate accounting, citation
verification against the reviewed tree's git objects (or, when the repository
doesn't have that tree, the files on disk), rubric enforcement, deterministic
code/model merging, prior disposition tracking, verdict/lens assessment, and
Markdown / JSON / SARIF 2.1.0 rendering using only the Python standard library.
"""

import copy
import errno
import functools
import json
import math
import os
import re
import stat
import sys
import urllib.parse
from collections import OrderedDict
from pathlib import Path
from typing import Any

from . import __version__, checks, findings

SCHEMA_VERSION = findings.SCHEMA_VERSION
SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"
VALID_FORMATS = frozenset({"md", "json", "sarif"})

MAX_CANDIDATES_COUNT = 10_000
MAX_UNRULED_COUNT = 10_000
MAX_COVERAGE_NODES = 10_000
MAX_COVERAGE_DEPTH = 6
MAX_CITED_FILE_BYTES = 5 * 1024 * 1024
MAX_CITED_FILE_LINES = 200_000
MAX_CACHE_BYTES = 64 * 1024 * 1024
MAX_CACHE_ENTRIES = 10_000
MAX_TREE_SINGLE_READS = 1_000
_NOT_FETCHED = (
    "cited file's contents aren't in this partial clone, and vld8 fetches nothing"
)

LENS_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("production-reliability", "Production Reliability"),
    ("correctness", "Correctness"),
    ("data-integrity", "Data Integrity"),
    ("error-handling", "Error Handling"),
    ("architecture", "Architecture"),
    ("operability", "Operability"),
    ("performance", "Performance"),
    ("maintainability", "Maintainability"),
)

SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "ISSUE": 2,
    "MEDIUM": 3,
    "CONCERN": 4,
    "LOW": 5,
    "INFO": 6,
}

_PREPARE_DOC_KEYS = frozenset(
    {
        "schemaVersion",
        "lens",
        "treeId",
        "partial",
        "candidates",
        "codeFindings",
        "unruled",
        "coverage",
        "riskList",
        "packet",
    }
)
_CANDIDATE_KEYS = frozenset(
    {
        "candidateId",
        "file",
        "lineStart",
        "lineEnd",
        "checkId",
        "rule",
        "reason",
        "quote",
        "classProposal",
    }
)
_CLASS_PROPOSAL_EXTRA_KEYS = frozenset({"classFingerprint"})

_ANSI_FULL_RE = findings._ANSI_RE


# checks.is_hidden_char, remembered per character: each call reads the
# character's category and scans the ignorable ranges.
_is_hidden_char = functools.lru_cache(maxsize=1 << 16)(checks.is_hidden_char)


def _sanitize_text(
    value: Any,
    *,
    allow_newlines: bool = False,
    escape_backslash: bool = False,
    max_len: int | None = None,
) -> str:
    """Strip ANSI escapes and escape every hidden character.

    A character checks.is_hidden_char flags (a control, a bidi or other format
    character, a separator, a surrogate, a Default_Ignorable code point)
    becomes ``\\xNN``, ``\\uNNNN`` or ``\\UNNNNNNNN``, as in
    findings._safe_label. Tabs and newlines are kept with ``allow_newlines``,
    else each becomes a space. ``escape_backslash`` turns a backslash into
    ``\\\\``, so untrusted prose can't pass for one of those escapes. It is
    off by default: quoted code and other content stays verbatim, and text
    built from _safe_label pieces is already escaped. With ``max_len``, longer
    output ends in "..." and is cut between escapes, never inside one.
    """
    text = value if isinstance(value, str) else str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _ANSI_FULL_RE.sub(" ", text)
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\" if escape_backslash else ch)
        elif 0x20 <= code < 0x7F:
            out.append(ch)
        elif ch in ("\n", "\t"):
            out.append(ch if allow_newlines else " ")
        elif not _is_hidden_char(ch):
            out.append(ch)
        elif code <= 0xFF:
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    if max_len is not None and sum(map(len, out)) > max_len:
        budget = max_len - 3
        kept = 0
        for piece in out:
            if budget < len(piece):
                break
            budget -= len(piece)
            kept += 1
        return "".join(out[:kept]) + "..."
    return "".join(out)


def _md_escape_inline(value: Any, *, escape_backslash: bool = True) -> str:
    """Sanitize untrusted text for single-line Markdown prose.

    Pass ``escape_backslash=False`` for text that is already escaped, such as
    an error message built from _safe_label pieces. ``&`` is escaped too, so a
    character reference such as ``&#x202e;`` can't bring back a character
    _sanitize_text escaped.
    """
    cleaned = _sanitize_text(
        value, allow_newlines=False, escape_backslash=escape_backslash
    )
    return (
        cleaned.replace("\\", "\\\\")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("*", "\\*")
        .replace("_", "\\_")
        .replace("`", "\\`")
        .replace("~", "\\~")
    )


def _md_escape_cell(value: Any, *, escape_backslash: bool = True) -> str:
    """Sanitize untrusted text for a Markdown table cell (see _md_escape_inline)."""
    return _md_escape_inline(value, escape_backslash=escape_backslash).replace(
        "|", "&#124;"
    )


_MD_BLOCK_START_RE = re.compile(r"(?:[#+-]|\d{1,9}(?=[.)]))")


def _md_list_text(text: str) -> str:
    """Escaped inline text that starts a list item, kept from starting a block.

    A leading ``#``, ``-``, ``+`` or ``1.`` would make a heading or a nested
    list; ``>``, ``*``, backticks and ``~`` are already escaped.
    """
    text = text.lstrip(" ")
    match = _MD_BLOCK_START_RE.match(text)
    if match is None:
        return text
    if text[0].isdigit():
        end = match.end()
        return f"{text[:end]}\\{text[end:]}"
    return f"\\{text}"


def _md_code_span(value: Any, *, in_table: bool = False) -> str:
    """Wrap text in a backtick inline span safe against inner backticks."""
    cleaned = _sanitize_text(value, allow_newlines=False)
    if in_table:
        cleaned = re.sub(r"(\\*)\|", lambda m: (m.group(1) * 2) + r"\|", cleaned)
    max_ticks = max((len(m.group(0)) for m in re.finditer(r"`+", cleaned)), default=0)
    fence = "`" * (max_ticks + 1)
    if cleaned.startswith("`") or cleaned.endswith("`"):
        return f"{fence} {cleaned} {fence}"
    return f"{fence}{cleaned}{fence}"


def _md_fence(value: Any, lang: str = "") -> str:
    """Wrap code in a fenced block with more backticks than any inner run."""
    cleaned = _sanitize_text(value, allow_newlines=True).rstrip("\n")
    max_ticks = max((len(m.group(0)) for m in re.finditer(r"`+", cleaned)), default=0)
    fence = "`" * max(3, max_ticks + 1)
    safe_lang = re.sub(r"[^A-Za-z0-9_+-]", "", lang)
    return f"{fence}{safe_lang}\n{cleaned}\n{fence}"


def _read_bounded_json_dict(
    path: str | Path,
    *,
    label: str,
    max_bytes: int = findings.MAX_FINDINGS_BYTES,
) -> dict[str, Any]:
    """Safely open, size-check, UTF-8 decode, and parse a JSON object file."""
    target = Path(path)
    safe_name = findings._safe_label(target.name or str(target))
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags)
    except (OSError, ValueError) as exc:
        if getattr(exc, "errno", None) == errno.ELOOP:
            raise findings.FindingsError(
                f"{label} file {safe_name} must not be a symlink"
            ) from exc
        detail = findings._safe_label(getattr(exc, "strerror", None) or str(exc))
        raise findings.FindingsError(
            f"cannot open {label} file {safe_name}: {detail}"
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise findings.FindingsError(
                f"{label} path is not a regular file: {safe_name}"
            )
        if st.st_size > max_bytes:
            raise findings.FindingsError(
                f"{label} file {safe_name} ({st.st_size} bytes) "
                f"exceeds max {max_bytes} bytes"
            )
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(max_bytes + 1)
    except OSError as exc:
        detail = findings._safe_label(exc.strerror or str(exc))
        raise findings.FindingsError(
            f"cannot read {label} file {safe_name}: {detail}"
        ) from exc
    finally:
        if fd != -1:
            os.close(fd)

    if len(raw) > max_bytes:
        raise findings.FindingsError(
            f"{label} file {safe_name} exceeds max {max_bytes} bytes"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise findings.FindingsError(
            f"{label} file {safe_name} is not valid UTF-8: {exc}"
        ) from exc

    try:
        data = json.loads(
            text,
            object_pairs_hook=findings._reject_duplicate_keys,
            parse_constant=findings._reject_json_constant,
        )
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise findings.FindingsError(f"invalid JSON in {safe_name}: {exc}") from exc

    if not isinstance(data, dict):
        raise findings.FindingsError(f"{label} file {safe_name} must contain an object")
    return data


def _validate_bounded_value(
    value: Any,
    prefix: str,
    errors: list[str],
    *,
    depth: int = 0,
    budget: list[int] | None = None,
) -> None:
    """Validate bounded JSON data for coverage/unruled payloads."""
    if budget is None:
        budget = [0]
    budget[0] += 1
    if budget[0] > MAX_COVERAGE_NODES:
        if budget[0] == MAX_COVERAGE_NODES + 1:
            errors.append(f"{prefix}: structure exceeds max {MAX_COVERAGE_NODES} nodes")
        return
    if depth > MAX_COVERAGE_DEPTH:
        errors.append(f"{prefix}: nesting depth exceeds max {MAX_COVERAGE_DEPTH}")
        return

    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            errors.append(f"{prefix}: non-finite float is not allowed")
        return
    if isinstance(value, str):
        if len(value) > findings.MAX_LONG_TEXT_LENGTH:
            errors.append(
                f"{prefix}: string length {len(value)} exceeds max "
                f"{findings.MAX_LONG_TEXT_LENGTH}"
            )
        elif "\x00" in value:
            errors.append(f"{prefix}: NUL byte is not allowed")
        elif findings._has_surrogate(value):
            errors.append(f"{prefix}: unpaired UTF-16 surrogates are not allowed")
        return
    if isinstance(value, list):
        if len(value) > MAX_UNRULED_COUNT:
            errors.append(
                f"{prefix}: array length {len(value)} exceeds max {MAX_UNRULED_COUNT}"
            )
            return
        for idx, item in enumerate(value):
            _validate_bounded_value(
                item, f"{prefix}[{idx}]", errors, depth=depth + 1, budget=budget
            )
        return
    if isinstance(value, dict):
        if len(value) > MAX_UNRULED_COUNT:
            errors.append(
                f"{prefix}: object key count {len(value)} exceeds max "
                f"{MAX_UNRULED_COUNT}"
            )
            return
        for key, val in value.items():
            if not isinstance(key, str) or not key:
                errors.append(f"{prefix}: object keys must be non-empty strings")
                continue
            if len(key) > findings.MAX_IDENTIFIER_LENGTH:
                errors.append(
                    f"{prefix}.{findings._safe_label(key)}: key exceeds max length"
                )
                continue
            if findings._has_control_char(key) or findings._has_surrogate(key):
                errors.append(
                    f"{prefix}.{findings._safe_label(key)}: unsafe characters in key"
                )
                continue
            _validate_bounded_value(
                val,
                f"{prefix}.{findings._safe_label(key)}",
                errors,
                depth=depth + 1,
                budget=budget,
            )
        return
    errors.append(f"{prefix}: unsupported type {type(value).__name__}")


def _validate_class_proposal(value: Any, prefix: str, errors: list[str]) -> None:
    """Validate candidate.classProposal matching Findings Contract v1 class shape."""
    if not isinstance(value, dict):
        errors.append(f"{prefix}: expected object, got {type(value).__name__}")
        return
    allowed = findings._CLASS_KEYS | _CLASS_PROPOSAL_EXTRA_KEYS
    findings._check_unknown_keys(value, allowed, prefix, errors)
    inner = {k: v for k, v in value.items() if k != "classFingerprint"}
    findings._validate_finding_class(inner, prefix, errors)
    if "classFingerprint" in value and value["classFingerprint"] is not None:
        findings._validate_sha256(
            value["classFingerprint"], f"{prefix}.classFingerprint", errors
        )


def _validate_candidate(
    value: Any,
    prefix: str,
    seen_ids: set[str],
    errors: list[str],
) -> None:
    if not isinstance(value, dict):
        errors.append(f"{prefix}: expected object, got {type(value).__name__}")
        return
    findings._check_unknown_keys(value, _CANDIDATE_KEYS, prefix, errors)
    if "candidateId" not in value:
        errors.append(f"{prefix}.candidateId: missing required property")
    elif findings._validate_identifier(
        value["candidateId"], f"{prefix}.candidateId", errors
    ):
        cid = value["candidateId"]
        if cid in seen_ids:
            errors.append(
                f"{prefix}.candidateId: duplicate candidateId "
                f"{findings._safe_label(cid)}"
            )
        seen_ids.add(cid)

    if "file" in value and value["file"] is not None:
        findings._validate_repo_relative_path(value["file"], f"{prefix}.file", errors)
    range_subset = {
        k: value[k]
        for k in ("lineStart", "lineEnd")
        if k in value and value[k] is not None
    }
    if range_subset:
        findings._validate_line_range(range_subset, prefix, errors)
    if "checkId" in value and value["checkId"] is not None:
        findings._validate_identifier(value["checkId"], f"{prefix}.checkId", errors)
    if "rule" in value and value["rule"] is not None:
        findings._validate_non_blank_text(value["rule"], f"{prefix}.rule", errors)
    if "reason" in value and value["reason"] is not None:
        findings._validate_non_blank_text(value["reason"], f"{prefix}.reason", errors)
    if "quote" in value and value["quote"] is not None:
        findings._validate_non_blank_text(
            value["quote"],
            f"{prefix}.quote",
            errors,
            max_len=findings.MAX_LONG_TEXT_LENGTH,
            verbatim=True,
        )
    if "classProposal" in value and value["classProposal"] is not None:
        _validate_class_proposal(
            value["classProposal"], f"{prefix}.classProposal", errors
        )


def validate_prepare_doc(data: Any) -> list[str]:
    """Validate a parsed prepare.json document against the prepare contract."""
    if not isinstance(data, dict):
        return [f"prepare: expected JSON object, got {type(data).__name__}"]

    errors: list[str] = []
    findings._check_unknown_keys(data, _PREPARE_DOC_KEYS, "prepare", errors)

    if "schemaVersion" in data and data["schemaVersion"] != SCHEMA_VERSION:
        errors.append(
            f"prepare.schemaVersion: expected {SCHEMA_VERSION!r}, "
            f"got {findings._safe_label(data['schemaVersion'])}"
        )

    prep_lens: str | None = None
    if "lens" in data and data["lens"] is not None:
        if findings._validate_enum(
            data["lens"], "prepare.lens", findings.VALID_LENSES, errors
        ):
            prep_lens = data["lens"]

    if "treeId" in data and data["treeId"] is not None:
        findings._validate_tree_id(data["treeId"], "prepare.treeId", errors)

    if "partial" in data and not isinstance(data["partial"], bool):
        errors.append(
            f"prepare.partial: expected boolean, got {type(data['partial']).__name__}"
        )

    if "candidates" in data:
        candidates = data["candidates"]
        if not isinstance(candidates, list):
            errors.append(
                f"prepare.candidates: expected array, got {type(candidates).__name__}"
            )
        elif len(candidates) > MAX_CANDIDATES_COUNT:
            errors.append(
                f"prepare.candidates: length {len(candidates)} exceeds max "
                f"{MAX_CANDIDATES_COUNT}"
            )
        else:
            seen_ids: set[str] = set()
            for idx, item in enumerate(candidates):
                _validate_candidate(item, f"candidates[{idx}]", seen_ids, errors)

    if "codeFindings" in data:
        code_findings = data["codeFindings"]
        if not isinstance(code_findings, list):
            errors.append(
                "prepare.codeFindings: expected array, got "
                f"{type(code_findings).__name__}"
            )
        elif len(code_findings) > findings.MAX_FINDINGS_COUNT:
            errors.append(
                f"prepare.codeFindings: length {len(code_findings)} exceeds max "
                f"{findings.MAX_FINDINGS_COUNT}"
            )
        else:
            for idx, item in enumerate(code_findings):
                item_errs = findings.validate_finding(
                    item,
                    prefix=f"codeFindings[{idx}]",
                    expected_lens=prep_lens,
                )
                errors.extend(item_errs)
                if isinstance(item, dict) and item.get("source") != "code":
                    errors.append(
                        f"codeFindings[{idx}].source: must be 'code' in prepare.json"
                    )

    if "unruled" in data:
        unruled = data["unruled"]
        if not isinstance(unruled, list):
            errors.append(
                f"prepare.unruled: expected array, got {type(unruled).__name__}"
            )
        elif len(unruled) > MAX_UNRULED_COUNT:
            errors.append(
                f"prepare.unruled: length {len(unruled)} exceeds max "
                f"{MAX_UNRULED_COUNT}"
            )
        else:
            budget = [0]
            for idx, item in enumerate(unruled):
                if isinstance(item, str):
                    findings._validate_non_blank_text(item, f"unruled[{idx}]", errors)
                elif isinstance(item, dict):
                    _validate_bounded_value(
                        item, f"unruled[{idx}]", errors, budget=budget
                    )
                else:
                    errors.append(
                        f"unruled[{idx}]: expected string or object, "
                        f"got {type(item).__name__}"
                    )

    if "coverage" in data and data["coverage"] is not None:
        cov = data["coverage"]
        if not isinstance(cov, (dict, list)):
            errors.append(
                f"prepare.coverage: expected object or array, got {type(cov).__name__}"
            )
        else:
            _validate_bounded_value(cov, "prepare.coverage", errors)

    if "riskList" in data and data["riskList"] is not None:
        risk_list = data["riskList"]
        if not isinstance(risk_list, list):
            errors.append(
                f"prepare.riskList: expected array, got {type(risk_list).__name__}"
            )
        else:
            _validate_bounded_value(risk_list, "prepare.riskList", errors)

    if "packet" in data and data["packet"] is not None:
        packet = data["packet"]
        if not isinstance(packet, dict):
            errors.append(
                f"prepare.packet: expected object, got {type(packet).__name__}"
            )
        else:
            _validate_bounded_value(packet, "prepare.packet", errors)

    return errors


def load_prepare_file(
    path: str | Path,
    *,
    max_bytes: int = findings.MAX_FINDINGS_BYTES,
) -> dict[str, Any]:
    """Safely load and validate a prepare.json file."""
    data = _read_bounded_json_dict(path, label="prepare", max_bytes=max_bytes)
    errors = validate_prepare_doc(data)
    if errors:
        raise findings.FindingsValidationError(errors)
    return data


def _split_lines_deterministic(text: str) -> list[str]:
    """Split text on LF/CRLF/CR only so Unicode line separators stay on-line."""
    if not text:
        return []
    unified = text.replace("\r\n", "\n").replace("\r", "\n")
    if unified.endswith("\n"):
        unified = unified[:-1]
    return unified.split("\n")


def _cat_file(
    repo_root: Path, mode: str, names: list[str], *, max_stdout_bytes: int
) -> bytes:
    """``git cat-file <mode>`` on ``names``, one per line, fetching nothing.

    GIT_NO_LAZY_FETCH makes a partial clone report an object it lacks as
    missing, so what a findings file cites can't make git download anything.
    """
    argv, env = checks.git_command(
        repo_root, "cat-file", mode, env={**os.environ, "GIT_NO_LAZY_FETCH": "1"}
    )
    return checks._run_command(
        argv,
        cwd=repo_root,
        env=env,
        stdin="".join(f"{name}\n" for name in names).encode("utf-8"),
        max_stdout_bytes=max_stdout_bytes,
    )


def _batch_check(
    repo_root: Path, names: list[str]
) -> list[tuple[str, str, int] | None]:
    """(oid, type, size) for each name, or None for one git reports missing."""
    out = _cat_file(
        repo_root,
        "--batch-check",
        names,
        max_stdout_bytes=sum(len(name) + 100 for name in names),
    )
    lines = out.split(b"\n")
    if len(lines) != len(names) + 1 or lines[-1]:
        raise checks.ChecksError("unexpected git cat-file --batch-check output")
    infos: list[tuple[str, str, int] | None] = []
    for line in lines[:-1]:
        fields = line.decode("utf-8", "replace").split(" ")
        if (
            len(fields) == 3
            and checks._GIT_OID_RE.match(fields[0])
            and fields[2].isdigit()
        ):
            infos.append((fields[0], fields[1], int(fields[2])))
        else:
            infos.append(None)
    return infos


def _batch_read(repo_root: Path, objects: list[tuple[str, int]]) -> list[bytes | None]:
    """The contents of each (oid, size), or None for one git reports missing."""
    out = _cat_file(
        repo_root,
        "--batch",
        [oid for oid, _ in objects],
        max_stdout_bytes=sum(size + 100 for _, size in objects),
    )
    contents: list[bytes | None] = []
    pos = 0
    for oid, size in objects:
        end = out.find(b"\n", pos)
        if end < 0:
            raise checks.ChecksError("truncated git cat-file --batch output")
        header = out[pos:end].split(b" ")
        pos = end + 1
        if len(header) == 3 and header[0] == oid.encode() and header[2] == b"%d" % size:
            contents.append(out[pos : pos + size])
            pos += size + 1
        elif len(header) == 2 and header[1] == b"missing":
            contents.append(None)
        else:
            raise checks.ChecksError("unexpected git cat-file --batch output")
    return contents


def _tree_entries(raw: bytes, oid_bytes: int) -> dict[bytes, tuple[bytes, str]]:
    """A raw tree object's entries: name -> (mode, oid)."""
    entries: dict[bytes, tuple[bytes, str]] = {}
    pos = 0
    try:
        while pos < len(raw):
            space = raw.index(b" ", pos)
            nul = raw.index(b"\0", space)
            oid = raw[nul + 1 : nul + 1 + oid_bytes]
            if len(oid) != oid_bytes:
                raise ValueError("short object id")
            entries[raw[space + 1 : nul]] = (raw[pos:space], oid.hex())
            pos = nul + 1 + oid_bytes
    except ValueError as exc:
        raise checks.ChecksError(f"malformed git tree object: {exc}") from exc
    return entries


def _size_chunks(
    items: list[tuple[str, str, int]], limit: int = MAX_CACHE_BYTES
) -> list[list[tuple[str, str, int]]]:
    """Split (name, oid, size) items into runs whose sizes add up to ``limit``."""
    chunks: list[list[tuple[str, str, int]]] = []
    total = 0
    for item in items:
        if not chunks or total + item[2] > limit:
            chunks.append([])
            total = 0
        chunks[-1].append(item)
        total += item[2]
    return chunks


def _tree_in_repo(repo_root: Path, tree_id: str) -> bool:
    """Whether the repository at ``repo_root`` has ``tree_id`` as a tree.

    False when git reports it missing, or it isn't a tree. Raises ChecksError
    when git itself fails, such as outside a repository it will work in.
    """
    info = _batch_check(repo_root, [tree_id])[0]
    return info is not None and info[1] == "tree"


def _work_tree_top(repo_root: Path) -> Path:
    """The top level of the working tree ``repo_root`` is in.

    git says whether there is one, but the directory it names follows the
    repository's own ``core.worktree``, which can name any directory; the
    files are read under the checkout that holds ``repo_root`` instead (see
    :func:`checks.checkout_root`), or, for a directory in that checkout's
    .git such as a submodule's git directory, under its working tree when it
    lies in the checkout (see :func:`checks.own_worktree_top`).
    """
    argv, env = checks.git_command(repo_root, "rev-parse", "--show-toplevel")
    out = checks._run_command(argv, cwd=repo_root, env=env)
    top = os.fsdecode(out).strip()
    if not top:
        raise checks.ChecksError("git rev-parse --show-toplevel printed nothing")
    checkout = checks.checkout_root(repo_root)
    if checkout is None:
        raise checks.ChecksError("--repo is in no directory that holds a .git")
    try:
        return checks.own_worktree_top(repo_root, Path(top).resolve(strict=True))
    except OSError, RuntimeError, checks.ChecksError:
        return checkout


class _RepoFileCache:
    """Bounded file reader & citation verifier for the reviewed files.

    With ``tree_id``, a tree _tree_in_repo found in the repository, each cited
    file is read as a git object at that tree: only a regular blob counts, so a
    symlink, submodule or directory there isn't followed, nothing is written to
    disk, and nothing is fetched. prefetch reads many files in a few git calls;
    a file read on its own, uncached, costs a few, so at most
    ``MAX_TREE_SINGLE_READS`` are.

    Without it, files are read under ``repo_root`` with a strict symlink
    policy: every path component inside ``repo_root`` must be a non-symlink,
    ``O_NOFOLLOW`` is passed when supported, the resolved path must stay
    relative to ``repo_root``, and the open fd must refer to a regular file
    within ``MAX_CITED_FILE_BYTES``.
    """

    def __init__(self, repo_root: Path, *, tree_id: str | None = None) -> None:
        self.repo_root = repo_root.resolve()
        self.tree_id = tree_id
        self._single_reads_left = MAX_TREE_SINGLE_READS
        self._cache: OrderedDict[str, tuple[str, list[str] | None, str | None, int]] = (
            OrderedDict()
        )
        self._cached_bytes = 0

    def _remember(
        self,
        rel_file: str,
        status: str,
        lines: list[str] | None,
        reason: str | None,
        size: int,
    ) -> tuple[str, list[str] | None, str | None]:
        if rel_file in self._cache:
            _, _, _, old_size = self._cache.pop(rel_file)
            self._cached_bytes -= old_size
        while self._cache and (
            len(self._cache) >= MAX_CACHE_ENTRIES
            or self._cached_bytes + size > MAX_CACHE_BYTES
        ):
            _, (_, _, _, evicted_size) = self._cache.popitem(last=False)
            self._cached_bytes -= evicted_size
        if size <= MAX_CACHE_BYTES:
            self._cache[rel_file] = (status, lines, reason, size)
            self._cached_bytes += size
        return (status, lines, reason)

    def get_lines(self, rel_file: str) -> tuple[str, list[str] | None, str | None]:
        if rel_file in self._cache:
            status, lines, reason, size = self._cache.pop(rel_file)
            self._cache[rel_file] = (status, lines, reason, size)
            return (status, lines, reason)
        if self.tree_id is not None:
            if self._single_reads_left <= 0:
                return self._remember(
                    rel_file,
                    "error",
                    None,
                    f"cannot read {rel_file}: more than {MAX_TREE_SINGLE_READS} "
                    "files were read from the reviewed tree one at a time",
                    0,
                )
            self._single_reads_left -= 1
            self._read_tree_files([rel_file], self.tree_id)
            entry = self._cache.get(rel_file)
            if entry is None:
                return ("error", None, f"cannot read {rel_file} from the reviewed tree")
            return entry[:3]

        parts = rel_file.split("/")
        dir_flags = (
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        )
        file_flags = (
            os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        )
        dir_fd = -1
        fd = -1
        try:
            dir_fd = os.open(str(self.repo_root), dir_flags)
            cur = self.repo_root
            for part in parts[:-1]:
                cur = cur / part
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                except FileNotFoundError:
                    return self._remember(
                        rel_file, "error", None, f"cited file not found: {rel_file}", 0
                    )
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        return self._remember(
                            rel_file,
                            "error",
                            None,
                            f"cited path traverses symlink: {rel_file}",
                            0,
                        )
                    detail = findings._safe_label(exc.strerror or str(exc))
                    return self._remember(
                        rel_file, "error", None, f"cannot stat {rel_file}: {detail}", 0
                    )
                os.close(dir_fd)
                dir_fd = next_fd

            cur = cur / parts[-1]
            try:
                resolved = cur.resolve()
            except (OSError, RuntimeError) as exc:
                detail = findings._safe_label(str(exc), escape_backslash=False)
                return self._remember(
                    rel_file, "error", None, f"cannot resolve {rel_file}: {detail}", 0
                )
            if not resolved.is_relative_to(self.repo_root):
                return self._remember(
                    rel_file,
                    "error",
                    None,
                    f"cited path escapes repository root: {rel_file}",
                    0,
                )

            try:
                fd = os.open(parts[-1], file_flags, dir_fd=dir_fd)
            except FileNotFoundError:
                return self._remember(
                    rel_file, "error", None, f"cited file not found: {rel_file}", 0
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    return self._remember(
                        rel_file,
                        "error",
                        None,
                        f"cited path traverses symlink: {rel_file}",
                        0,
                    )
                detail = findings._safe_label(exc.strerror or str(exc))
                return self._remember(
                    rel_file, "error", None, f"cannot open {rel_file}: {detail}", 0
                )
            os.close(dir_fd)
            dir_fd = -1

            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return self._remember(
                    rel_file,
                    "error",
                    None,
                    f"cited path is not a regular file: {rel_file}",
                    0,
                )
            if st.st_size > MAX_CITED_FILE_BYTES:
                return self._remember(
                    rel_file,
                    "error",
                    None,
                    f"cited file {rel_file} exceeds max {MAX_CITED_FILE_BYTES} bytes",
                    0,
                )
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                raw = handle.read(MAX_CITED_FILE_BYTES + 1)
        except OSError as exc:
            detail = findings._safe_label(exc.strerror or str(exc))
            return self._remember(
                rel_file, "error", None, f"cannot read {rel_file}: {detail}", 0
            )
        finally:
            if fd != -1:
                os.close(fd)
            if dir_fd != -1:
                os.close(dir_fd)

        if len(raw) > MAX_CITED_FILE_BYTES:
            return self._remember(
                rel_file,
                "error",
                None,
                f"cited file {rel_file} exceeds max {MAX_CITED_FILE_BYTES} bytes",
                0,
            )
        return self._remember_text(rel_file, raw)

    def prefetch(self, rel_files: list[str]) -> None:
        """Read ``rel_files`` from the reviewed tree together, ahead of the checks."""
        if self.tree_id is None:
            return
        wanted = sorted({rel for rel in rel_files if rel not in self._cache})
        for start in range(0, len(wanted), MAX_CACHE_ENTRIES):
            self._read_tree_files(
                wanted[start : start + MAX_CACHE_ENTRIES], self.tree_id
            )

    def _read_tree_files(self, rel_files: list[str], tree_id: str) -> None:
        """Cache each of ``rel_files`` as a regular blob at ``tree_id``, or an error.

        The directories are looked up and read as tree objects, then the blobs'
        sizes and contents are read, each step in one ``git cat-file`` call
        (contents in runs of at most MAX_CACHE_BYTES).
        """
        done: set[str] = set()

        def fail(rel: str, reason: str) -> None:
            self._remember(rel, "error", None, reason, 0)
            done.add(rel)

        try:
            dirs = sorted({rel.rpartition("/")[0] for rel in rel_files})
            infos = _batch_check(
                self.repo_root, [f"{tree_id}:{d}" if d else tree_id for d in dirs]
            )
            trees = [
                (d, info[0], info[2])
                for d, info in zip(dirs, infos, strict=True)
                if info is not None and info[1] == "tree"
            ]
            listings: dict[str, dict[bytes, tuple[bytes, str]]] = {}
            for chunk in _size_chunks(trees):
                raws = _batch_read(
                    self.repo_root, [(oid, size) for _, oid, size in chunk]
                )
                for (d, _, _), raw in zip(chunk, raws, strict=True):
                    if raw is not None:
                        listings[d] = _tree_entries(raw, len(tree_id) // 2)
            blobs: dict[str, str] = {}
            for rel in rel_files:
                d, _, name = rel.rpartition("/")
                mode, oid = listings.get(d, {}).get(name.encode("utf-8"), (b"", ""))
                if mode in (b"100644", b"100755"):
                    blobs[rel] = oid
                else:
                    fail(
                        rel,
                        "cited file not found, or not a regular file, in the "
                        f"reviewed tree: {rel}",
                    )
            oids = sorted(set(blobs.values()))
            sizes = (
                dict(zip(oids, _batch_check(self.repo_root, oids), strict=True))
                if oids
                else {}
            )
            pending: list[tuple[str, str, int]] = []
            for rel, oid in blobs.items():
                info = sizes[oid]
                if info is None:
                    fail(rel, f"{_NOT_FETCHED}: {rel}")
                elif info[2] > MAX_CITED_FILE_BYTES:
                    fail(
                        rel,
                        f"cited file {rel} exceeds max {MAX_CITED_FILE_BYTES} bytes",
                    )
                else:
                    pending.append((rel, oid, info[2]))
            for chunk in _size_chunks(pending):
                raws = _batch_read(
                    self.repo_root, [(oid, size) for _, oid, size in chunk]
                )
                for (rel, _, _), raw in zip(chunk, raws, strict=True):
                    if raw is None:
                        fail(rel, f"{_NOT_FETCHED}: {rel}")
                    else:
                        self._remember_text(rel, raw)
                        done.add(rel)
        except checks.ChecksError as exc:
            detail = checks.safe_error_text(str(exc), escape_backslash=False)
            for rel in rel_files:
                if rel not in done:
                    fail(rel, f"cannot read {rel} from the reviewed tree: {detail}")

    def _remember_text(
        self, rel_file: str, raw: bytes
    ) -> tuple[str, list[str] | None, str | None]:
        text = raw.decode("utf-8", errors="replace")
        lines = _split_lines_deterministic(text)
        if len(lines) > MAX_CITED_FILE_LINES:
            return self._remember(
                rel_file,
                "error",
                None,
                f"cited file {rel_file} exceeds max {MAX_CITED_FILE_LINES} lines",
                0,
            )
        return self._remember(rel_file, "ok", lines, None, len(raw))

    def read_region(self, rel_file: str, line_start: int, line_end: int) -> str | None:
        """Read normalized line slice if valid, or None on error."""
        status, lines, _ = self.get_lines(rel_file)
        if status != "ok" or lines is None:
            return None
        if line_start < 1 or line_end < line_start or line_end > len(lines):
            return None
        slice_text = "\n".join(lines[line_start - 1 : line_end])
        if "\x00" in slice_text:
            return None
        return slice_text

    def verify_site_ref(
        self,
        site: dict[str, Any],
        *,
        require_quote: bool,
    ) -> str | None:
        """Return None if valid, else human-readable failure reason."""
        rel_file = site["file"]
        line_start = site["lineStart"]
        line_end = site["lineEnd"]
        quote = site.get("quote")

        status, lines, err_reason = self.get_lines(rel_file)
        if status != "ok" or lines is None:
            return err_reason or f"cannot read {rel_file}"
        if line_start < 1 or line_end < line_start or line_end > len(lines):
            return (
                f"line range {line_start}-{line_end} out of bounds "
                f"(file has {len(lines)} lines)"
            )
        if quote is None:
            return "missing required quote" if require_quote else None
        return _verify_quote_in_lines(lines, line_start, line_end, quote)

    def verify_finding_citations(
        self,
        finding: dict[str, Any],
        finding_index: int,
    ) -> list[dict[str, Any]]:
        """Verify primary citation, class.fixSite, and every class.sites[] entry."""
        failures: list[dict[str, Any]] = []
        check_id = finding["checkId"]

        primary_err = self.verify_site_ref(finding, require_quote=True)
        if primary_err is not None:
            failures.append(
                {
                    "findingIndex": finding_index,
                    "checkId": check_id,
                    "location": "primary",
                    "file": finding["file"],
                    "lineStart": finding["lineStart"],
                    "lineEnd": finding["lineEnd"],
                    "reason": primary_err,
                }
            )

        cls = finding.get("class")
        if isinstance(cls, dict):
            fix_site = cls["fixSite"]
            fix_err = self.verify_site_ref(fix_site, require_quote=False)
            if fix_err is not None:
                failures.append(
                    {
                        "findingIndex": finding_index,
                        "checkId": check_id,
                        "location": "class.fixSite",
                        "file": fix_site["file"],
                        "lineStart": fix_site["lineStart"],
                        "lineEnd": fix_site["lineEnd"],
                        "reason": fix_err,
                    }
                )
            for idx, site in enumerate(cls["sites"]):
                site_err = self.verify_site_ref(site, require_quote=False)
                if site_err is not None:
                    failures.append(
                        {
                            "findingIndex": finding_index,
                            "checkId": check_id,
                            "location": f"class.sites[{idx}]",
                            "file": site["file"],
                            "lineStart": site["lineStart"],
                            "lineEnd": site["lineEnd"],
                            "reason": site_err,
                        }
                    )
        return failures


def _split_indent(trimmed_line: str) -> tuple[str, str]:
    """Split a right-trimmed line into leading whitespace and stripped body."""
    body = trimmed_line.lstrip(" \t")
    return trimmed_line[: len(trimmed_line) - len(body)], body


def _indent_delta(prev_indent: str, cur_indent: str) -> tuple[str, str]:
    """Return relative indent delta invariant under uniform block indentation."""
    prefix_len = len(os.path.commonprefix([prev_indent, cur_indent]))
    return prev_indent[prefix_len:], cur_indent[prefix_len:]


def _dedent_line_tokens(
    trimmed_lines: list[str],
) -> list[tuple[str, tuple[str, str] | None]]:
    """Tokenize right-trimmed lines by body and relative indent to prior line."""
    tokens: list[tuple[str, tuple[str, str] | None]] = []
    last_ne_indent: str | None = None
    for line in trimmed_lines:
        if line == "":
            tokens.append(("", None))
            continue
        indent, body = _split_indent(line)
        rel_ws = (
            None if last_ne_indent is None else _indent_delta(last_ne_indent, indent)
        )
        tokens.append((body, rel_ws))
        last_ne_indent = indent
    return tokens


def _has_dedent_window_match(
    trimmed_cited: list[str],
    quote_lines: list[str],
    norm_quote: str,
) -> bool:
    """Linear-time O(L + Q) KMP check for a uniformly indented multi-line quote."""
    q_tokens = _dedent_line_tokens(quote_lines)
    c_tokens = _dedent_line_tokens(trimmed_cited)
    pat = q_tokens[1:]
    m = len(pat)
    first_body = q_tokens[0][0]

    lps = [0] * m
    length = 0
    idx = 1
    while idx < m:
        if pat[idx] == pat[length]:
            length += 1
            lps[idx] = length
            idx += 1
        elif length > 0:
            length = lps[length - 1]
        else:
            lps[idx] = 0
            idx += 1

    j = 0
    for i in range(1, len(c_tokens)):
        tok = c_tokens[i]
        while j > 0 and tok != pat[j]:
            j = lps[j - 1]
        if tok == pat[j]:
            j += 1
            if j == m:
                offset = i - m
                if c_tokens[offset][0] == first_body:
                    span = len(quote_lines)
                    window = "\n".join(trimmed_cited[offset : offset + span])
                    if findings.normalize_code_region(window) == norm_quote:
                        return True
                j = lps[j - 1]
    return False


def _verify_quote_in_lines(
    lines: list[str],
    line_start: int,
    line_end: int,
    quote: str,
) -> str | None:
    """Verify normalized quote matches cited lines[line_start-1 : line_end]."""
    try:
        norm_quote = findings.normalize_code_region(quote)
    except ValueError as exc:
        return f"invalid quote: {exc}"
    if not norm_quote:
        return "quote must not be empty or whitespace-only"

    cited = lines[line_start - 1 : line_end]
    cited_raw = "\n".join(cited)
    if "\x00" in cited_raw:
        return "cited source lines contain NUL byte"

    norm_cited = findings.normalize_code_region(cited_raw)
    if norm_cited == norm_quote:
        return None

    quote_lines = norm_quote.split("\n")
    if len(quote_lines) == 1:
        needle = quote_lines[0]
        if any(needle in ln.rstrip(" \t") for ln in cited):
            return None
        return f"quote not found in cited lines {line_start}-{line_end}"

    trimmed_lines = [ln.rstrip(" \t") for ln in cited]
    trimmed_cited = "\n".join(trimmed_lines)
    if norm_quote in trimmed_cited:
        return None

    span = len(quote_lines)
    if span <= len(trimmed_lines) and _has_dedent_window_match(
        trimmed_lines, quote_lines, norm_quote
    ):
        return None

    return f"quote does not match cited lines {line_start}-{line_end}"


def _is_active(finding: dict[str, Any]) -> bool:
    """Return True if a finding is neither suppressed nor closed/disputed."""
    return not finding.get("suppressed", False) and finding.get("disposition") not in {
        "closed",
        "disputed",
    }


def _is_blocking(finding: dict[str, Any]) -> bool:
    """Return True if an active finding triggers REQUEST CHANGES (#51, #126).

    Under ``code`` lens, only an active ``ISSUE`` with ``blocking=True`` blocks;
    a ``CONCERN`` never triggers ``REQUEST CHANGES`` even if ``blocking=True``.
    Under ``security``/``mcp`` lenses, any active finding with ``blocking=True``
    triggers ``REQUEST CHANGES``.
    """
    if not _is_active(finding):
        return False
    if not finding.get("blocking", False):
        return False
    if finding["lens"] == "code":
        return finding["severity"] == "ISSUE"
    return True


def _finding_sort_key(finding: dict[str, Any]) -> tuple[Any, ...]:
    return (
        SEVERITY_RANK[finding["severity"]],
        not bool(finding["blocking"]),
        bool(finding.get("suppressed", False)),
        finding["file"],
        finding["lineStart"],
        finding["lineEnd"],
        finding["checkId"],
        finding["fingerprint"],
    )


def _extract_model_candidate_ids(finding: dict[str, Any]) -> set[str]:
    ids = set(finding.get("candidateIds", []))
    cls = finding.get("class")
    if isinstance(cls, dict):
        for site in cls.get("sites", []):
            cid = site.get("candidateId")
            if cid is not None:
                ids.add(cid)
    return ids


def _attach_class_proposal(
    finding: dict[str, Any],
    candidates_by_id: dict[str, dict[str, Any]],
    file_cache: _RepoFileCache | None,
) -> None:
    """Attach code's candidate classProposal when the finding has no class."""
    if finding.get("class") is not None:
        return
    for cid in sorted(finding.get("candidateIds", [])):
        cand = candidates_by_id.get(cid)
        if not cand or cand.get("classProposal") is None:
            continue
        proposal = copy.deepcopy(cand["classProposal"])
        cfp = proposal.pop("classFingerprint", None)
        if cfp is None:
            cfp = finding.get("classFingerprint")
        if cfp is None:
            fix_site = proposal["fixSite"]
            region = fix_site.get("quote")
            if region is None and file_cache is not None:
                region = file_cache.read_region(
                    fix_site["file"], fix_site["lineStart"], fix_site["lineEnd"]
                )
            if region is None or not findings.normalize_code_region(region):
                region = finding["quote"]
            cfp = findings.compute_class_fingerprint(
                finding["checkId"], fix_site["file"], region
            )
        finding["class"] = proposal
        finding["classFingerprint"] = cfp
        return


def _site_identity(
    finding: dict[str, Any],
) -> tuple[str, str, int, int, str, str]:
    """Return site-specific identity key scoped by lens, file, line, check, fp."""
    return (
        finding["lens"],
        finding["file"],
        finding["lineStart"],
        finding["lineEnd"],
        finding["checkId"],
        finding["fingerprint"],
    )


def _merge_pair(
    cf: dict[str, Any],
    mf: dict[str, Any],
    *,
    merge_errors: list[str] | None = None,
) -> dict[str, Any]:
    """Merge a matched code finding and model/override finding."""
    merged = copy.deepcopy(mf)
    merged["source"] = "code" if mf.get("source") == "code" else "both"
    merged["fingerprint"] = cf["fingerprint"]

    if merged.get("category") is None and cf.get("category") is not None:
        merged["category"] = cf["category"]

    if merged.get("basis") is None and cf.get("basis") is not None:
        merged["basis"] = cf["basis"]

    if merged.get("proof") is None and cf.get("proof") is not None:
        merged["proof"] = copy.deepcopy(cf["proof"])

    if merged.get("class") is None and cf.get("class") is not None:
        merged["class"] = copy.deepcopy(cf["class"])
        if cf.get("classFingerprint") is not None:
            merged["classFingerprint"] = cf["classFingerprint"]
    elif (
        merged.get("classFingerprint") is None
        and cf.get("classFingerprint") is not None
    ):
        merged["classFingerprint"] = cf["classFingerprint"]

    if merged.get("recommendation") is None and cf.get("recommendation") is not None:
        merged["recommendation"] = cf["recommendation"]

    if merged.get("package") is None and cf.get("package") is not None:
        merged["package"] = cf["package"]
        merged["version"] = cf.get("version")
    elif (
        merged.get("package") == cf.get("package")
        and merged.get("version") is None
        and cf.get("version") is not None
    ):
        merged["version"] = cf["version"]

    merged_cids = sorted(
        set(cf.get("candidateIds", [])) | set(mf.get("candidateIds", []))
    )
    if merged_cids:
        merged["candidateIds"] = merged_cids

    suppressed = bool(mf.get("suppressed", False) or cf.get("suppressed", False))
    merged["suppressed"] = suppressed
    if merged.get("reason") is None and cf.get("reason") is not None:
        merged["reason"] = cf["reason"]

    if merged.get("disposition") == "closed":
        if merge_errors is not None:
            merge_errors.append(
                f"--findings: cannot close prepare codeFinding "
                f"{findings._safe_label(cf['checkId'])} at "
                f"{findings._safe_label(cf['file'])}:"
                f"{cf['lineStart']}-{cf['lineEnd']} with disposition 'closed'; "
                "use 'disputed' or 'suppressed' with a reason"
            )
        if cf.get("disposition") is not None:
            merged["disposition"] = cf["disposition"]
        else:
            merged.pop("disposition", None)
    elif merged.get("disposition") is None and cf.get("disposition") is not None:
        merged["disposition"] = cf["disposition"]

    if cf["lens"] == mf["lens"] and (
        SEVERITY_RANK[cf["severity"]] < SEVERITY_RANK[mf["severity"]]
    ):
        merged["severity"] = cf["severity"]

    if merged.get("disposition") in ("disputed", "closed") or suppressed:
        merged["blocking"] = False
    elif cf["lens"] == "code" and mf["lens"] == "code":
        merged["blocking"] = merged["severity"] == "ISSUE"
    else:
        merged["blocking"] = bool(cf.get("blocking") or mf.get("blocking"))

    return merged


def _ranges_overlap(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return a["lineStart"] <= b["lineEnd"] and b["lineStart"] <= a["lineEnd"]


def _normalize_blocking(findings_list: list[dict[str, Any]]) -> None:
    """Normalize finding['blocking'] consistently after downgrades and merging."""
    for item in findings_list:
        if not _is_active(item):
            item["blocking"] = False
        elif item["lens"] == "code":
            item["blocking"] = item["severity"] == "ISSUE"
        else:
            item["blocking"] = bool(item.get("blocking", False))


def _merge_findings(
    prepare_code_findings: list[dict[str, Any]],
    model_findings: list[dict[str, Any]],
    model_code_findings: list[dict[str, Any]],
    candidates_by_id: dict[str, dict[str, Any]],
    file_cache: _RepoFileCache | None,
    *,
    has_prepare: bool = False,
) -> tuple[list[dict[str, Any]], int, int, int, list[str], set[int]]:
    """Merge code findings and verified model findings deterministically.

    Returns ``(merged_findings, code_count, model_count, both_count,
    merge_errors, rejected_input_ids)``.
    """
    merge_errors: list[str] = []
    rejected_input_ids: set[int] = set()

    code_by_site: dict[tuple[str, str, int, int, str, str], int] = {}
    code_list: list[dict[str, Any]] = []
    from_prepare: list[bool] = []
    for item in sorted(
        (copy.deepcopy(x) for x in prepare_code_findings),
        key=_finding_sort_key,
    ):
        key = _site_identity(item)
        if key not in code_by_site:
            code_by_site[key] = len(code_list)
            code_list.append(item)
            from_prepare.append(True)

    # Map verified source=='code' overrides onto prepare codeFindings by exact
    # site first, then unambiguous (lens, file, checkId, fingerprint).
    code_by_lfcf: dict[tuple[str, str, str, str], list[int]] = {}
    for ci, cf in enumerate(code_list):
        lfcf_key = (cf["lens"], cf["file"], cf["checkId"], cf["fingerprint"])
        code_by_lfcf.setdefault(lfcf_key, []).append(ci)

    occupied_code_sites = set(code_by_site)
    extra_with_orig_id = sorted(
        ((id(item), copy.deepcopy(item)) for item in model_code_findings),
        key=lambda pair: (
            _finding_sort_key(pair[1]),
            json.dumps(pair[1], sort_keys=True, ensure_ascii=False),
        ),
    )

    matched_prepare_indices: set[int] = set()
    remaining_after_exact: list[tuple[int, dict[str, Any]]] = []
    for orig_id, extra_copy in extra_with_orig_id:
        skey = _site_identity(extra_copy)
        ci = code_by_site.get(skey)
        if ci is not None and ci not in matched_prepare_indices:
            matched_prepare_indices.add(ci)
            code_list[ci] = _merge_pair(
                code_list[ci], extra_copy, merge_errors=merge_errors
            )
        else:
            remaining_after_exact.append((orig_id, extra_copy))

    unmatched_extras: list[tuple[int, dict[str, Any]]] = []
    for orig_id, extra_copy in remaining_after_exact:
        lfcf_candidates = [
            idx
            for idx in code_by_lfcf.get(
                (
                    extra_copy["lens"],
                    extra_copy["file"],
                    extra_copy["checkId"],
                    extra_copy["fingerprint"],
                ),
                [],
            )
            if idx not in matched_prepare_indices
        ]
        if len(lfcf_candidates) == 1:
            ci = lfcf_candidates[0]
            matched_prepare_indices.add(ci)
            code_list[ci] = _merge_pair(
                code_list[ci], extra_copy, merge_errors=merge_errors
            )
            occupied_code_sites.add(_site_identity(code_list[ci]))
        else:
            unmatched_extras.append((orig_id, extra_copy))

    for orig_id, extra_copy in unmatched_extras:
        skey = _site_identity(extra_copy)
        if skey in occupied_code_sites:
            rejected_input_ids.add(orig_id)
            merge_errors.append(
                f"--findings: duplicate source 'code' finding "
                f"{findings._safe_label(extra_copy['checkId'])} at "
                f"{findings._safe_label(extra_copy['file'])}:"
                f"{extra_copy['lineStart']}-{extra_copy['lineEnd']}"
            )
        else:
            occupied_code_sites.add(skey)
            code_list.append(extra_copy)
            from_prepare.append(False)

    # Sort code_list along with from_prepare flags consistently.
    paired_code = sorted(
        zip(code_list, from_prepare, strict=True),
        key=lambda pair: _finding_sort_key(pair[0]),
    )
    code_list = [pair[0] for pair in paired_code]
    from_prepare = [pair[1] for pair in paired_code]

    model_with_orig_id = sorted(
        ((id(item), copy.deepcopy(item)) for item in model_findings),
        key=lambda pair: _finding_sort_key(pair[1]),
    )
    model_orig_ids = [orig_id for orig_id, _ in model_with_orig_id]
    model_list = [item for _, item in model_with_orig_id]

    used_code: set[int] = set()
    used_model: set[int] = set()
    pairs: list[tuple[int, int]] = []

    # Pass 1a: 1-to-1 exact (lens, file, lineStart, lineEnd, checkId, fp) match.
    code_by_exact: dict[tuple[str, str, int, int, str, str], list[int]] = {}
    for ci, cf in enumerate(code_list):
        if from_prepare[ci] or not has_prepare:
            code_by_exact.setdefault(_site_identity(cf), []).append(ci)
    model_by_exact: dict[tuple[str, str, int, int, str, str], list[int]] = {}
    for mi, mf in enumerate(model_list):
        model_by_exact.setdefault(_site_identity(mf), []).append(mi)
    for key in sorted(set(code_by_exact) & set(model_by_exact)):
        c_idxs = [ci for ci in code_by_exact[key] if ci not in used_code]
        m_idxs = [mi for mi in model_by_exact[key] if mi not in used_model]
        if len(c_idxs) == 1 and len(m_idxs) == 1:
            ci, mi = c_idxs[0], m_idxs[0]
            used_code.add(ci)
            used_model.add(mi)
            pairs.append((ci, mi))

    # Pass 1b: 1-to-1 remaining (lens, file, checkId, fingerprint) match.
    code_by_lfcf_rem: dict[tuple[str, str, str, str], list[int]] = {}
    for ci, cf in enumerate(code_list):
        if ci not in used_code and (from_prepare[ci] or not has_prepare):
            code_by_lfcf_rem.setdefault(
                (cf["lens"], cf["file"], cf["checkId"], cf["fingerprint"]), []
            ).append(ci)
    model_by_lfcf_rem: dict[tuple[str, str, str, str], list[int]] = {}
    for mi, mf in enumerate(model_list):
        if mi not in used_model:
            model_by_lfcf_rem.setdefault(
                (mf["lens"], mf["file"], mf["checkId"], mf["fingerprint"]), []
            ).append(mi)
    for key in sorted(set(code_by_lfcf_rem) & set(model_by_lfcf_rem)):
        c_idxs = code_by_lfcf_rem[key]
        m_idxs = model_by_lfcf_rem[key]
        if len(c_idxs) == 1 and len(m_idxs) == 1:
            ci, mi = c_idxs[0], m_idxs[0]
            used_code.add(ci)
            used_model.add(mi)
            pairs.append((ci, mi))

    # Pass 2: exact (lens, file, lineStart, lineEnd, checkId).
    model_by_site: dict[tuple[str, str, int, int, str], list[int]] = {}
    for mi, mf in enumerate(model_list):
        if mi in used_model:
            continue
        key = (mf["lens"], mf["file"], mf["lineStart"], mf["lineEnd"], mf["checkId"])
        model_by_site.setdefault(key, []).append(mi)
    for ci, cf in enumerate(code_list):
        if ci in used_code or (has_prepare and not from_prepare[ci]):
            continue
        key = (cf["lens"], cf["file"], cf["lineStart"], cf["lineEnd"], cf["checkId"])
        matches = [mi for mi in model_by_site.get(key, []) if mi not in used_model]
        if matches:
            mi = matches[0]
            used_code.add(ci)
            used_model.add(mi)
            pairs.append((ci, mi))

    # Pass 3: unambiguous 1-to-1 overlapping range on (lens, file, checkId).
    code_by_lfc: dict[tuple[str, str, str], list[int]] = {}
    for ci, cf in enumerate(code_list):
        if ci not in used_code and (from_prepare[ci] or not has_prepare):
            code_by_lfc.setdefault((cf["lens"], cf["file"], cf["checkId"]), []).append(
                ci
            )
    model_by_lfc: dict[tuple[str, str, str], list[int]] = {}
    for mi, mf in enumerate(model_list):
        if mi not in used_model:
            model_by_lfc.setdefault((mf["lens"], mf["file"], mf["checkId"]), []).append(
                mi
            )
    for key in sorted(set(code_by_lfc) & set(model_by_lfc)):
        c_idxs = code_by_lfc[key]
        m_idxs = model_by_lfc[key]
        if len(c_idxs) == 1 and len(m_idxs) == 1:
            ci, mi = c_idxs[0], m_idxs[0]
            if _ranges_overlap(code_list[ci], model_list[mi]):
                used_code.add(ci)
                used_model.add(mi)
                pairs.append((ci, mi))

    merged_out: list[dict[str, Any]] = []
    for ci, mi in pairs:
        merged_out.append(
            _merge_pair(
                code_list[ci],
                model_list[mi],
                merge_errors=merge_errors if from_prepare[ci] else None,
            )
        )
    for ci, cf in enumerate(code_list):
        if ci not in used_code:
            merged_out.append(cf)
    for mi, mf in enumerate(model_list):
        if mi not in used_model:
            if has_prepare and mf.get("source") == "both":
                rejected_input_ids.add(model_orig_ids[mi])
                merge_errors.append(
                    f"--findings: source 'both' finding "
                    f"{findings._safe_label(mf['checkId'])} at "
                    f"{findings._safe_label(mf['file'])}:"
                    f"{mf['lineStart']}-{mf['lineEnd']} has no matching prepare "
                    "codeFinding"
                )
                continue
            merged_out.append(mf)

    for item in merged_out:
        _attach_class_proposal(item, candidates_by_id, file_cache)
    _normalize_blocking(merged_out)

    code_count = sum(1 for item in merged_out if item["source"] in ("code", "both"))
    model_count = sum(1 for item in merged_out if item["source"] in ("model", "both"))
    both_count = sum(1 for item in merged_out if item["source"] == "both")
    return (
        merged_out,
        code_count,
        model_count,
        both_count,
        merge_errors,
        rejected_input_ids,
    )


def _mark_recurring(
    current_findings: list[dict[str, Any]],
    prior_findings: list[dict[str, Any]],
) -> None:
    """Tag current findings as 'recurring' when classFingerprint matches prior."""
    prior_cfps = {
        pf["classFingerprint"]
        for pf in prior_findings
        if pf.get("classFingerprint") is not None
    }
    for item in current_findings:
        cfp = item.get("classFingerprint")
        if cfp is not None and cfp in prior_cfps:
            if item.get("disposition") in (None, "open"):
                item["disposition"] = "recurring"


def _compute_prior_dispositions(
    current_findings: list[dict[str, Any]],
    prior_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Summarize each prior finding's status across the current run.

    Status rules per prior finding (sorted deterministically):
    1. ``"disputed"`` if matched in current findings with ``disposition == "disputed"``
       (exact ``fingerprint`` match first, or ``classFingerprint`` match), or if the
       prior finding itself already carried ``"disputed"`` and no active current
       finding matches it.
    2. ``"open"`` if an active current finding shares its exact ``fingerprint``.
    3. ``"partly-closed"`` if its exact ``fingerprint`` is gone/inactive, yet an
       active current finding shares its ``classFingerprint``.
    4. ``"closed"`` otherwise.
    """
    sorted_prior = sorted(
        (copy.deepcopy(pf) for pf in prior_findings),
        key=_finding_sort_key,
    )
    dispositions: list[dict[str, Any]] = []
    for pf in sorted_prior:
        pf_fp = pf["fingerprint"]
        pf_cfp = pf.get("classFingerprint")
        pf_disp = pf.get("disposition")

        fp_matches = [f for f in current_findings if f["fingerprint"] == pf_fp]
        cfp_matches = (
            [f for f in current_findings if f.get("classFingerprint") == pf_cfp]
            if pf_cfp is not None
            else []
        )

        disputed_fp = [f for f in fp_matches if f.get("disposition") == "disputed"]
        active_fp = [f for f in fp_matches if _is_active(f)]
        active_cfp = [f for f in cfp_matches if _is_active(f)]
        disputed_cfp = [f for f in cfp_matches if f.get("disposition") == "disputed"]

        reason: str | None = None
        if disputed_fp:
            status = "disputed"
            reason = disputed_fp[0].get("reason")
            matched = sorted({f["fingerprint"] for f in disputed_fp})
        elif active_fp:
            status = "open"
            matched = sorted({f["fingerprint"] for f in active_fp})
        elif active_cfp:
            status = "partly-closed"
            matched = sorted({f["fingerprint"] for f in active_cfp})
        elif disputed_cfp:
            status = "disputed"
            reason = disputed_cfp[0].get("reason")
            matched = sorted({f["fingerprint"] for f in disputed_cfp})
        elif pf_disp == "disputed":
            status = "disputed"
            reason = pf.get("reason")
            matched = []
        else:
            status = "closed"
            matched = []

        entry: dict[str, Any] = {
            "fingerprint": pf_fp,
            "classFingerprint": pf_cfp,
            "checkId": pf["checkId"],
            "file": pf["file"],
            "lineStart": pf["lineStart"],
            "lineEnd": pf["lineEnd"],
            "priorDisposition": pf_disp,
            "disposition": status,
            "matchedFingerprints": matched,
        }
        if reason is not None:
            entry["reason"] = reason
        dispositions.append(entry)

    return dispositions


def _apply_rubric_downgrades(
    findings_list: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], set[int]]:
    """Downgrade ISSUEs lacking a rubric basis to CONCERN (blocking=False)."""
    downgraded_ids: set[int] = set()
    for item in findings_list:
        if item["severity"] == "ISSUE" and item.get("basis") is None:
            item["severity"] = "CONCERN"
            item["blocking"] = False
            downgraded_ids.add(id(item))
    return findings_list, downgraded_ids


def _build_downgrade_records(
    sorted_findings: list[dict[str, Any]],
    downgraded_ids: set[int],
) -> tuple[list[dict[str, Any]], set[int]]:
    records: list[dict[str, Any]] = []
    downgraded_numbers: set[int] = set()
    for idx, item in enumerate(sorted_findings, start=1):
        if id(item) in downgraded_ids:
            downgraded_numbers.add(idx)
            records.append(
                {
                    "findingNumber": idx,
                    "fingerprint": item["fingerprint"],
                    "checkId": item["checkId"],
                    "file": item["file"],
                    "lineStart": item["lineStart"],
                    "lineEnd": item["lineEnd"],
                    "fromSeverity": "ISSUE",
                    "toSeverity": "CONCERN",
                    "toBlocking": False,
                    "reason": (
                        "ISSUE has no evidence basis; downgraded to CONCERN "
                        "per rubric rule"
                    ),
                }
            )
    return records, downgraded_numbers


def _compute_lens_assessment(
    sorted_findings: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Compute the 8-row Lens Assessment table citing only Finding numbers or '—'."""
    rows: list[dict[str, Any]] = []
    for slug, display_name in LENS_CATEGORIES:
        active_items: list[tuple[int, dict[str, Any]]] = [
            (idx, item)
            for idx, item in enumerate(sorted_findings, start=1)
            if _is_active(item) and item.get("category") == slug
        ]
        if any(
            item["severity"] in {"ISSUE", "CRITICAL", "HIGH"}
            for _, item in active_items
        ):
            rating = "ISSUE"
        elif active_items:
            rating = "CONCERN"
        else:
            rating = "PASS"
        nums = [idx for idx, _ in active_items]
        notes = ", ".join(f"Finding {num}" for num in nums) if nums else "—"
        rows.append(
            {
                "category": slug,
                "lens": display_name,
                "rating": rating,
                "findingNumbers": nums,
                "notes": notes,
            }
        )
    return rows


def _unruled_sort_key(item: Any) -> tuple[int, str, str]:
    if isinstance(item, str):
        return (0, item, "")
    cid = str(item.get("candidateId") or "")
    return (1, cid, json.dumps(item, sort_keys=True, ensure_ascii=False))


def _has_errors(errors: dict[str, list[Any]]) -> bool:
    return any(bool(items) for items in errors.values())


def _unsafe_paths_left_out(unruled: list[Any]) -> int | None:
    """Files prepare left out for their names, or None when it left out none.

    prepare.json records them as ``unsafe-path`` unruled entries.
    """
    entries = [
        item
        for item in unruled
        if isinstance(item, dict) and item.get("kind") == "unsafe-path"
    ]
    if not entries:
        return None
    return sum(
        item["omittedCount"]
        for item in entries
        if findings._is_strict_int(item.get("omittedCount"))
    )


def _compute_verdict_and_exit(
    sorted_findings: list[dict[str, Any]],
    errors: dict[str, list[Any]],
    *,
    unsafe_left_out: int | None = None,
) -> tuple[str, int, str | None]:
    """The verdict, the exit code, and why APPROVE was withheld, if it was."""
    has_blocking = any(_is_blocking(item) for item in sorted_findings)
    has_err = _has_errors(errors)
    reason: str | None = None
    if has_blocking:
        verdict = "REQUEST CHANGES"
    elif has_err:
        verdict = "INCOMPLETE"
    elif unsafe_left_out is not None:
        # A file nobody reviewed can't be approved.
        verdict = "INCOMPLETE"
        reason = (
            f"{unsafe_left_out} file(s) with a name vld8 won't print were left "
            "out of the review, so it can't approve"
        )
    else:
        verdict = "APPROVE"

    if has_err or reason is not None:
        exit_code = 2
    elif has_blocking:
        exit_code = 1
    else:
        exit_code = 0
    return verdict, exit_code, reason


def _citation_reader(
    repo_root: Path,
    tree_id: Any,
    errors: dict[str, list[Any]],
    warnings: list[str],
) -> _RepoFileCache | None:
    """The reader for citations under ``--prepare``: its tree, else the disk.

    The reviewed tree is read when ``--repo`` has it. When git reports it
    missing, or ``tree_id`` isn't a git object id, the files on disk under the
    working tree's top level are read instead, with a warning. When git itself
    fails, that's an input error and None is returned.
    """
    if not isinstance(tree_id, str) or not checks._GIT_OID_RE.match(tree_id):
        warnings.append(
            "--prepare names no git tree; citations were checked against the "
            "files on disk under --repo"
        )
        return _RepoFileCache(repo_root)
    try:
        if _tree_in_repo(repo_root, tree_id):
            return _RepoFileCache(repo_root, tree_id=tree_id)
        top = _work_tree_top(repo_root)
    except checks.ChecksError as exc:
        detail = checks.safe_error_text(str(exc), escape_backslash=False)
        errors["inputErrors"].append(
            f"--repo: cannot look up the reviewed tree {tree_id}: {detail}"
        )
        return None
    warnings.append(
        f"the reviewed tree {tree_id} isn't in --repo; citations were checked "
        "against the files on disk"
    )
    return _RepoFileCache(top)


def _cited_files(
    model_findings: list[dict[str, Any]],
    code_findings: list[dict[str, Any]],
    candidates_by_id: dict[str, dict[str, Any]],
) -> list[str]:
    """Every file the findings cite, and the fix sites of their class proposals."""
    paths: set[str] = set()
    for item in model_findings:
        paths.add(item["file"])
        cls = item.get("class")
        if isinstance(cls, dict):
            paths.add(cls["fixSite"]["file"])
            paths.update(site["file"] for site in cls["sites"])
    for item in (*model_findings, *code_findings):
        for cid in item.get("candidateIds", []):
            proposal = candidates_by_id.get(cid, {}).get("classProposal")
            if isinstance(proposal, dict):
                paths.add(proposal["fixSite"]["file"])
    return sorted(paths)


def build_report(
    *,
    findings_path: str | Path | None,
    prepare_path: str | Path | None = None,
    prior_path: str | Path | None = None,
    repo_path: str | Path = ".",
) -> dict[str, Any]:
    """Load inputs, verify citations/accounting/rubric, merge, and build report."""
    errors: dict[str, list[Any]] = {
        "inputErrors": [],
        "validationErrors": [],
        "badCitations": [],
        "unaccountedCandidates": [],
        "conflictingCandidates": [],
        "unknownCandidates": [],
    }

    # 1. Load --prepare independently so codeFindings survive --findings errors.
    prepare_doc: dict[str, Any] | None = None
    prepare_code_findings: list[dict[str, Any]] = []
    candidates_by_id: dict[str, dict[str, Any]] = {}
    partial = False
    unruled: list[Any] = []
    coverage: Any = None

    if prepare_path is not None:
        try:
            prepare_doc = load_prepare_file(prepare_path)
            prepare_code_findings = list(prepare_doc.get("codeFindings", []))
            for cand in prepare_doc.get("candidates", []):
                candidates_by_id[cand["candidateId"]] = cand
            partial = bool(prepare_doc.get("partial", False))
            unruled = sorted(prepare_doc.get("unruled", []), key=_unruled_sort_key)
            coverage = prepare_doc.get("coverage")
        except findings.FindingsValidationError as exc:
            errors["validationErrors"].extend(f"--prepare: {err}" for err in exc.errors)
        except findings.FindingsError as exc:
            errors["inputErrors"].append(f"--prepare: {exc}")

    # 2. Load --findings independently.
    model_doc: dict[str, Any] | None = None
    if findings_path is None:
        errors["inputErrors"].append("--findings: path is required")
    else:
        try:
            model_doc = findings.load_findings_file(findings_path)
        except findings.FindingsValidationError as exc:
            errors["validationErrors"].extend(
                f"--findings: {err}" for err in exc.errors
            )
        except findings.FindingsError as exc:
            errors["inputErrors"].append(f"--findings: {exc}")

    # 3. Load --prior independently.
    prior_doc: dict[str, Any] | None = None
    if prior_path is not None:
        try:
            prior_doc = findings.load_findings_file(prior_path)
        except findings.FindingsValidationError as exc:
            errors["validationErrors"].extend(f"--prior: {err}" for err in exc.errors)
        except findings.FindingsError as exc:
            errors["inputErrors"].append(f"--prior: {exc}")

    # 4. Cross-document consistency checks when both prepare and findings loaded.
    if prepare_doc is not None and model_doc is not None:
        prep_lens = prepare_doc.get("lens")
        mod_lens = model_doc.get("lens")
        if prep_lens is not None and mod_lens is not None and prep_lens != mod_lens:
            errors["validationErrors"].append(
                f"lens mismatch: --prepare has {prep_lens!r}, "
                f"--findings has {mod_lens!r}"
            )
        prep_tree = prepare_doc.get("treeId")
        mod_tree = model_doc.get("treeId")
        if prep_tree is not None and mod_tree is not None and prep_tree != mod_tree:
            errors["validationErrors"].append(
                f"treeId mismatch: --prepare has {prep_tree!r}, "
                f"--findings has {mod_tree!r}"
            )

    # 5. Validate --repo directory & verify ALL citations from --findings.
    file_cache: _RepoFileCache | None = None
    repo_valid = False
    unavailable = "cannot verify citation: --repo is unavailable"
    warnings: list[str] = []
    try:
        repo_str = os.fspath(repo_path)
        if not repo_str.strip() or "\x00" in repo_str:
            raise OSError("empty or invalid --repo path")
        resolved_repo = Path(repo_str).resolve()
        if not resolved_repo.is_dir():
            errors["inputErrors"].append(
                f"--repo is not an existing directory: {findings._safe_label(repo_str)}"
            )
        elif prepare_doc is None:
            file_cache = _RepoFileCache(resolved_repo)
            repo_valid = True
        else:
            file_cache = _citation_reader(
                resolved_repo, prepare_doc.get("treeId"), errors, warnings
            )
            if file_cache is None:
                unavailable = (
                    "cannot verify citation: the reviewed tree can't be read "
                    "from --repo"
                )
            else:
                file_cache.prefetch(
                    _cited_files(
                        model_doc.get("findings", []) if model_doc else [],
                        prepare_code_findings,
                        candidates_by_id,
                    )
                )
                repo_valid = True
    except (OSError, ValueError, TypeError) as exc:
        errors["inputErrors"].append(
            "--repo cannot be resolved: "
            f"{findings._safe_label(str(exc), escape_backslash=False)}"
        )

    verified_findings: list[dict[str, Any]] = []
    verified_model_findings: list[dict[str, Any]] = []
    model_code_findings: list[dict[str, Any]] = []
    dismissals: list[dict[str, Any]] = []
    if model_doc is not None:
        dismissals = sorted(
            (copy.deepcopy(d) for d in model_doc.get("dismissals", [])),
            key=lambda d: (d["candidateId"], d["reason"]),
        )
        for idx, item in enumerate(model_doc.get("findings", [])):
            if not repo_valid or file_cache is None:
                errors["badCitations"].append(
                    {
                        "findingIndex": idx,
                        "checkId": item["checkId"],
                        "location": "primary",
                        "file": item["file"],
                        "lineStart": item["lineStart"],
                        "lineEnd": item["lineEnd"],
                        "reason": unavailable,
                    }
                )
                continue
            cit_errs = file_cache.verify_finding_citations(item, idx)
            if cit_errs:
                errors["badCitations"].extend(cit_errs)
                continue
            verified_findings.append(item)
            if item["source"] == "code":
                model_code_findings.append(item)
            else:
                verified_model_findings.append(item)

    errors["badCitations"].sort(
        key=lambda e: (
            e["findingIndex"],
            e["location"],
            e["file"],
            e["lineStart"],
            e["lineEnd"],
            e["reason"],
        )
    )

    # 6. Merge code & verified findings, enforce rules, apply prior & downgrades.
    (
        merged_findings,
        code_count,
        model_count,
        both_count,
        merge_errors,
        rejected_finding_ids,
    ) = _merge_findings(
        prepare_code_findings,
        verified_model_findings,
        model_code_findings,
        candidates_by_id,
        file_cache,
        has_prepare=prepare_doc is not None,
    )
    errors["validationErrors"].extend(merge_errors)

    # 7. Candidate accounting when --prepare and --findings both loaded cleanly.
    if prepare_doc is not None and model_doc is not None:
        declared_ids = set(candidates_by_id)
        ruled_ids: set[str] = set()
        for item in verified_findings:
            if id(item) not in rejected_finding_ids:
                ruled_ids |= _extract_model_candidate_ids(item)
        dismissed_ids = {d["candidateId"] for d in dismissals}
        errors["conflictingCandidates"] = sorted(ruled_ids & dismissed_ids)
        errors["unknownCandidates"] = sorted((ruled_ids | dismissed_ids) - declared_ids)
        errors["unaccountedCandidates"] = sorted(
            declared_ids - (ruled_ids | dismissed_ids)
        )

    if prior_doc is not None:
        _mark_recurring(merged_findings, prior_doc["findings"])

    merged_findings, downgraded_ids = _apply_rubric_downgrades(merged_findings)
    _normalize_blocking(merged_findings)
    sorted_findings = sorted(merged_findings, key=_finding_sort_key)
    downgrades, downgraded_numbers = _build_downgrade_records(
        sorted_findings, downgraded_ids
    )

    if prior_doc is not None:
        prior_dispositions = _compute_prior_dispositions(
            sorted_findings, prior_doc["findings"]
        )
    else:
        prior_dispositions = []

    lens_assessment = _compute_lens_assessment(sorted_findings)
    verdict, exit_code, verdict_reason = _compute_verdict_and_exit(
        sorted_findings, errors, unsafe_left_out=_unsafe_paths_left_out(unruled)
    )

    doc_lens = (
        model_doc.get("lens")
        if model_doc is not None and model_doc.get("lens") is not None
        else (prepare_doc.get("lens") if prepare_doc is not None else None)
    )
    doc_tree_id = (
        model_doc.get("treeId")
        if model_doc is not None and model_doc.get("treeId") is not None
        else (prepare_doc.get("treeId") if prepare_doc is not None else None)
    )

    report: dict[str, Any] = {
        "schemaVersion": SCHEMA_VERSION,
        "lens": doc_lens,
        "treeId": doc_tree_id,
        "verdict": verdict,
        "verdictReason": verdict_reason,
        "exitCode": exit_code,
        "findings": sorted_findings,
        "codeFindingsCount": code_count,
        "modelFindingsCount": model_count,
        "mergedCount": both_count,
        "downgrades": downgrades,
        "dismissals": dismissals,
        "priorDispositions": prior_dispositions,
        "lensAssessment": lens_assessment,
        "errors": errors,
        "partial": partial,
        "unruled": unruled,
        "coverage": coverage,
        "_meta": {
            "hasPrior": prior_doc is not None,
            "hasPrepare": prepare_doc is not None,
            "downgradedNumbers": sorted(downgraded_numbers),
            "warnings": warnings,
        },
    }
    return report


def public_json_payload(report: dict[str, Any]) -> dict[str, Any]:
    """Return the public camelCase JSON report dict (without internal metadata)."""
    return {k: v for k, v in report.items() if k != "_meta"}


def _sanitize_json_value(value: Any) -> Any:
    """Recursively sanitize untrusted strings before JSON serialization."""
    if isinstance(value, str):
        return _sanitize_text(value, allow_newlines=True)
    if isinstance(value, list):
        return [_sanitize_json_value(item) for item in value]
    if isinstance(value, dict):
        return {
            (
                _sanitize_text(k, allow_newlines=False) if isinstance(k, str) else k
            ): _sanitize_json_value(v)
            for k, v in value.items()
        }
    return value


def render_json(report: dict[str, Any]) -> str:
    """Render report as deterministic, formatted camelCase JSON."""
    return (
        json.dumps(
            _sanitize_json_value(public_json_payload(report)),
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )


def _error_messages(errors: dict[str, list[Any]]) -> list[str]:
    """Flatten structured error buckets into sanitized diagnostic strings."""
    msgs: list[str] = []
    for err in errors.get("inputErrors", []):
        msgs.append(_sanitize_text(err))
    for err in errors.get("validationErrors", []):
        msgs.append(_sanitize_text(err))
    for cit in errors.get("badCitations", []):
        msgs.append(
            "bad citation at findings"
            f"[{cit['findingIndex']}] ({_sanitize_text(cit['checkId'])}, "
            f"{_sanitize_text(cit['location'])} {_sanitize_text(cit['file'])}:"
            f"{cit['lineStart']}-{cit['lineEnd']}): {_sanitize_text(cit['reason'])}"
        )
    for cid in errors.get("unaccountedCandidates", []):
        msgs.append(f"unaccounted candidate: {_sanitize_text(cid)}")
    for cid in errors.get("conflictingCandidates", []):
        msgs.append(
            f"conflicting candidate (both ruled and dismissed): {_sanitize_text(cid)}"
        )
    for cid in errors.get("unknownCandidates", []):
        msgs.append(f"unknown candidate (not in --prepare): {_sanitize_text(cid)}")
    return msgs


def _format_site_range(site: dict[str, Any]) -> str:
    start, end = site["lineStart"], site["lineEnd"]
    span = f"{start}" if start == end else f"{start}-{end}"
    return f"{site['file']}:{span}"


def render_markdown(report: dict[str, Any]) -> str:
    """Render report as escaped, GitHub-safe Markdown."""
    meta = report.get("_meta", {})
    downgraded_nums = set(meta.get("downgradedNumbers", []))
    errors = report["errors"]
    findings_list = report["findings"]
    active_count = sum(1 for f in findings_list if _is_active(f))
    blocking_count = sum(1 for f in findings_list if _is_blocking(f))

    lines: list[str] = [
        "### Verdict",
        "",
        f"**Verdict:** {_md_escape_inline(report['verdict'])} "
        f"(exit code {report['exitCode']})"
        + (
            f": {_md_escape_inline(report['verdictReason'])}"
            if report.get("verdictReason")
            else ""
        ),
        "",
    ]

    if _has_errors(errors):
        lines.extend(["### Errors", ""])
        for msg in _error_messages(errors):
            lines.append(f"- {_md_escape_inline(msg, escape_backslash=False)}")
        lines.append("")

    lines.extend(
        [
            "### Summary",
            "",
            f"- **Findings:** {len(findings_list)} total "
            f"({active_count} active, {blocking_count} blocking)",
            f"- **Sources:** {report['codeFindingsCount']} code-backed, "
            f"{report['modelFindingsCount']} model-backed, "
            f"{report['mergedCount']} merged (`both`)",
            f"- **Downgrades:** {len(report['downgrades'])}",
            f"- **Dismissals:** {len(report['dismissals'])}",
        ]
    )
    if report["partial"]:
        lines.append("- **Coverage status:** partial (candidates capped by budget)")
    lines.append("")

    lines.extend(["### Findings", ""])
    if not findings_list:
        lines.append("No findings.")
        lines.append("")
    else:
        for idx, item in enumerate(findings_list, start=1):
            loc = _md_code_span(_format_site_range(item))
            cid = _md_code_span(item["checkId"])
            lines.append(f"#### Finding {idx}: {loc} ({cid})")
            lines.append("")
            cat = item.get("category")
            lens_str = (
                f"{item['lens']} ({_md_escape_inline(cat)})"
                if cat is not None
                else item["lens"]
            )
            disp = item.get("disposition") or "open"
            if item.get("suppressed"):
                disp = f"{disp} (suppressed)"
            lines.append(f"- **Source:** {item['source']}")
            lines.append(f"- **Lens:** {lens_str}")
            lines.append(f"- **Severity:** {item['severity']}")
            lines.append(f"- **Basis:** {item.get('basis') or 'none'}")
            lines.append(f"- **Blocking:** {'yes' if item['blocking'] else 'no'}")
            lines.append(f"- **Disposition:** {_md_escape_inline(disp)}")
            if idx in downgraded_nums:
                lines.append(
                    "- **Downgrade:** Original rating was ISSUE without basis; "
                    "downgraded to CONCERN (non-blocking)."
                )
            if item.get("reason") is not None:
                lines.append(f"- **Reason:** {_md_escape_inline(item['reason'])}")
            lines.append(f"- **Claim:** {_md_escape_inline(item['claim'])}")
            lines.append(f"- **Evidence:** {_md_escape_inline(item['evidence'])}")
            proof = item.get("proof")
            if isinstance(proof, dict):
                p_parts = [f"{proof['kind']} ({proof['status']})"]
                if proof.get("target") is not None:
                    p_parts.append(f"target {_md_code_span(proof['target'])}")
                if proof.get("command") is not None:
                    p_parts.append(f"command {_md_code_span(proof['command'])}")
                if proof.get("detail") is not None:
                    p_parts.append(_md_escape_inline(proof["detail"]))
                lines.append(f"- **Proof:** {'; '.join(p_parts)}")
            cls = item.get("class")
            if isinstance(cls, dict):
                fix_loc = _md_code_span(_format_site_range(cls["fixSite"]))
                closes = cls["closes"]
                lines.append(
                    f"- **Class:** {_md_escape_inline(cls['rule'])} — "
                    f"fix site {fix_loc}, closes {closes['closed']}/{closes['total']}"
                )
            if item.get("package") is not None:
                pkg = _md_code_span(item["package"])
                ver = (
                    f" {_md_code_span(item['version'])}"
                    if item.get("version") is not None
                    else ""
                )
                lines.append(f"- **Package:** {pkg}{ver}")
            if item.get("recommendation") is not None:
                lines.append(
                    f"- **Recommendation:** {_md_escape_inline(item['recommendation'])}"
                )
            lines.append("- **Quote:**")
            lines.append("")
            lines.append(_md_fence(item["quote"]))
            lines.append("")

    if report["dismissals"]:
        lines.extend(["### Dismissals", ""])
        lines.append("| Candidate | Reason |")
        lines.append("|---|---|")
        for d in report["dismissals"]:
            lines.append(
                f"| {_md_code_span(d['candidateId'], in_table=True)} | "
                f"{_md_escape_cell(d['reason'])} |"
            )
        lines.append("")

    if meta.get("hasPrior"):
        lines.extend(["### Prior Findings", ""])
        if not report["priorDispositions"]:
            lines.append("No prior findings.")
        else:
            lines.append("| Site | Check | Prior | Status | Notes |")
            lines.append("|---|---|---|---|---|")
            for p in report["priorDispositions"]:
                site = _md_code_span(_format_site_range(p), in_table=True)
                chk = _md_code_span(p["checkId"], in_table=True)
                prior_d = _md_escape_cell(p.get("priorDisposition") or "open")
                status = _md_escape_cell(p["disposition"])
                note = _md_escape_cell(p.get("reason") or "—")
                lines.append(f"| {site} | {chk} | {prior_d} | {status} | {note} |")
        lines.append("")

    lines.extend(["### Lens Assessment", ""])
    lines.append("| Lens | Rating | Notes |")
    lines.append("|---|---|---|")
    for row in report["lensAssessment"]:
        lines.append(
            f"| {_md_escape_cell(row['lens'])} | "
            f"{_md_escape_cell(row['rating'])} | "
            f"{_md_escape_cell(row['notes'])} |"
        )
    lines.append("")

    if report["partial"] or report["unruled"] or report["coverage"] is not None:
        lines.extend(["### Check Performance", ""])
        if report["partial"]:
            lines.append("- **Partial run:** yes")
        if report["unruled"]:
            lines.append(f"- **Unruled items ({len(report['unruled'])}):**")
            for u in report["unruled"]:
                if isinstance(u, str):
                    rendered = _md_list_text(_md_escape_inline(u))
                else:
                    # JSON's own escapes are already unambiguous.
                    rendered = _md_escape_inline(
                        json.dumps(u, sort_keys=True, ensure_ascii=False),
                        escape_backslash=False,
                    )
                lines.append(f"  - {rendered}")
        if report["coverage"] is not None:
            cov_json = json.dumps(
                report["coverage"], indent=2, sort_keys=True, ensure_ascii=False
            )
            lines.append("- **Coverage:**")
            lines.append("")
            lines.append(_md_fence(cov_json, lang="json"))
        lines.append("")

    return "\n".join(lines)


def _sarif_level(finding: dict[str, Any]) -> str:
    if _is_blocking(finding) or finding["severity"] in {
        "ISSUE",
        "CRITICAL",
        "HIGH",
    }:
        return "error"
    if finding["severity"] in {"CONCERN", "MEDIUM"}:
        return "warning"
    return "note"


def render_sarif(report: dict[str, Any]) -> str:
    """Render report as SARIF 2.1.0 JSON with safe control-char sanitization."""
    meta = report.get("_meta", {})
    downgraded_nums = set(meta.get("downgradedNumbers", []))
    findings_list = report["findings"]

    rules: list[dict[str, Any]] = []
    rule_index_by_id: dict[str, int] = {}
    for item in sorted(findings_list, key=lambda f: f["checkId"]):
        cid = item["checkId"]
        if cid in rule_index_by_id:
            continue
        rule_index_by_id[cid] = len(rules)
        rules.append(
            {
                "id": cid,
                "shortDescription": {"text": _sanitize_text(item["claim"])},
                "properties": {"lens": item["lens"]},
            }
        )

    results: list[dict[str, Any]] = []
    for idx, item in enumerate(findings_list, start=1):
        msg_parts = [_sanitize_text(item["claim"])]
        if idx in downgraded_nums:
            msg_parts.append(
                "Note: Original rating was ISSUE without basis; downgraded to CONCERN."
            )
        msg_parts.append(f"Evidence: {_sanitize_text(item['evidence'])}")
        if item.get("recommendation") is not None:
            msg_parts.append(
                f"Recommendation: {_sanitize_text(item['recommendation'])}"
            )

        partial_fps: dict[str, str] = {"vld8/finding/v1": item["fingerprint"]}
        if item.get("classFingerprint") is not None:
            partial_fps["vld8/class/v1"] = item["classFingerprint"]

        props: dict[str, Any] = {
            "lens": item["lens"],
            "source": item["source"],
            "basis": item.get("basis"),
            "blocking": item["blocking"],
            "disposition": item.get("disposition"),
        }
        if idx in downgraded_nums:
            props["downgradedFrom"] = "ISSUE"
        if item.get("reason") is not None:
            props["reason"] = _sanitize_text(item["reason"])

        result_obj: dict[str, Any] = {
            "ruleId": item["checkId"],
            "ruleIndex": rule_index_by_id[item["checkId"]],
            "level": _sarif_level(item),
            "message": {"text": " ".join(msg_parts)},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": urllib.parse.quote(item["file"], safe="/"),
                            "uriBaseId": "%SRCROOT%",
                        },
                        "region": {
                            "startLine": item["lineStart"],
                            "endLine": item["lineEnd"],
                            "snippet": {
                                "text": _sanitize_text(
                                    item["quote"], allow_newlines=True
                                )
                            },
                        },
                    }
                }
            ],
            "partialFingerprints": partial_fps,
            "properties": props,
        }
        if item.get("suppressed"):
            result_obj["suppressions"] = [
                {
                    "kind": "external",
                    "justification": _sanitize_text(item.get("reason") or ""),
                }
            ]
        results.append(result_obj)

    notifications = [
        {"level": "error", "message": {"text": msg}}
        for msg in _error_messages(report["errors"])
    ]
    has_err = _has_errors(report["errors"])

    sarif_doc = {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vld8",
                        "semanticVersion": str(__version__),
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": not has_err,
                        "toolExecutionNotifications": notifications,
                    }
                ],
                "properties": {
                    "verdict": report["verdict"],
                    "exitCode": report["exitCode"],
                },
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n"


def render_report(report: dict[str, Any], fmt: str) -> str:
    """Render report dictionary in ``md``, ``json``, or ``sarif`` format."""
    if fmt == "md":
        return render_markdown(report)
    if fmt == "json":
        return render_json(report)
    if fmt == "sarif":
        return render_sarif(report)
    raise ValueError(f"unsupported format: {fmt!r}")


def run_report(
    *,
    findings_path: str | Path | None,
    prepare_path: str | Path | None = None,
    prior_path: str | Path | None = None,
    repo_path: str | Path = ".",
    fmt: str = "md",
    out_path: str | Path | None = None,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    """Execute ``vld8 review report`` end-to-end and return exit code (0/1/2)."""
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr

    if fmt not in VALID_FORMATS:
        print(
            f"ERROR: unsupported --format {findings._safe_label(fmt)}; "
            "expected md, json, or sarif",
            file=err_stream,
        )
        return 2

    report = build_report(
        findings_path=findings_path,
        prepare_path=prepare_path,
        prior_path=prior_path,
        repo_path=repo_path,
    )
    rendered = render_report(report, fmt)

    if out_path is not None:
        try:
            checks.atomic_write_bytes(Path(out_path), rendered.encode("utf-8"))
        except (OSError, ValueError) as exc:
            detail = findings._safe_label(getattr(exc, "strerror", None) or str(exc))
            print(
                f"ERROR: cannot write report to "
                f"{findings._safe_label(str(out_path))}: {detail}",
                file=err_stream,
            )
            return 2
    else:
        out_stream.write(rendered)
        if hasattr(out_stream, "flush"):
            out_stream.flush()

    for msg in report["_meta"]["warnings"]:
        print(f"WARNING: {_sanitize_text(msg)}", file=err_stream)
    if report["exitCode"] == 2:
        for msg in _error_messages(report["errors"]):
            print(f"ERROR: {msg}", file=err_stream)

    return int(report["exitCode"])
