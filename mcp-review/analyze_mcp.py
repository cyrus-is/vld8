#!/usr/bin/env python3
"""
MCP review analyzer — the deterministic half of /vld8-mcp.

This is NOT a skill generator. Unlike generate-peer-review / generate-security-
review (which scan the HOST repo at generate time and emit a tailored skill),
this runs at REVIEW time, like generate-servicemap's validate_servicemap.py. It
consumes the thing under review — an MCP client config and/or a tools/list
response — and emits a normalized JSON record the /vld8-mcp skill reasons over.

It does only what must be deterministic and reproducible:
  1. Parse a config (the mcpServers map) and normalize each server entry.
  2. Flag known config smells from mcp_risk_guidance.yaml (shell wrappers,
     package-runner installs, unpinned sources, non-HTTPS remotes, creds-in-URL,
     sensitive env requirements, broad filesystem scope).
  3. Detect — but never echo — unredacted secret values, so the report stays
     shareable.
  4. Record provenance (pin strength, runtime-binding confidence, mutable
     install path) and containment (transport, exposure, fs scope, privilege)
     per server.
  5. Flag CANDIDATE tool capabilities (basis="declared") from tools/list
     metadata — a recall prefilter the skill refines against schema and source.
  6. Emit toxic combinations: individually-tolerable capabilities that together
     form an attack primitive (read-then-send exfil, exec+secrets, etc.).
  7. Compute STABLE per-server and per-tool digests over the fields that change
     the trust decision (command/args/env-key-names/url; tool name/desc/schema)
     — NOT over secret values. These anchor digest-bound suppression.
  8. Detect approval drift: correlate the client's permission allow-list against
     each tool's recommended classification and flag where granted access
     exceeds what review recommends (auto-approved deny-tier tools, server
     wildcards, egress-plus-sensitive-filesystem).
  9. Reconcile findings against a suppressions file: a suppression matches only
     while its bound digest is unchanged, so an edited server/tool re-enters
     review automatically.
 10. Optionally INGEST a behavioral capture (--behavioral) produced by the
     separate, opt-in capture_runtime.py, folding its basis="observed" findings
     and capabilities into the same report. This module still never launches a
     server: the boundary is a JSON file, read exactly like --tools-list.

All judgment — source review, final severity, verdict, whether to suppress —
belongs to the skill. This tool produces evidence, not verdicts.

Usage:
    python analyze_mcp.py --config claude_desktop_config.redacted.json
    python analyze_mcp.py --tools-list tools.json --server "github mcp"
    python analyze_mcp.py --config cfg.json --tools-list tools.json \\
        --server "github mcp" --suppressions .claude/vld8-mcp-suppressions.json
    python analyze_mcp.py --config cfg.json --server weather \\
        --behavioral behavioral.json      # fold in an observed-basis capture
"""

import argparse
import errno
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path, PureWindowsPath
from typing import NoReturn
from urllib.parse import parse_qs, urlsplit, urlunsplit

import yaml

# ---------------------------------------------------------------------------
# Bounded input reads. Every file the mcp-review scripts take on the command
# line (configs, tools lists, analyses, captures, guidance) is read through
# these, so a FIFO, a huge file or deeply nested JSON gives a one-line error
# instead of a hang, a memory blow-up or a traceback.
# ---------------------------------------------------------------------------

# Same cap as vld8's findings files (vld8.findings.MAX_FINDINGS_BYTES). These
# scripts run standalone, so they keep their own copy rather than importing vld8.
MAX_JSON_BYTES = 10 * 1024 * 1024
# Nesting allowed after parsing. The test corpus's analysis files nest 7
# levels; on Python 3.14 json.loads accepts around 100k, which later crashes
# repr() and string formatting with RecursionError.
MAX_JSON_DEPTH = 256


class InputError(ValueError):
    """An input file that can't be read, or parsed as the JSON it should hold."""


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


def read_bounded(path, label: str, max_bytes: int = MAX_JSON_BYTES) -> bytes:
    """Read a regular file of at most ``max_bytes``; ``label`` names it in errors.

    O_NONBLOCK keeps a FIFO from blocking the open, and the type and size checks
    run on the open descriptor, so they apply to the file that is read. Errors
    name ``label`` and the failure, never the file's content.
    """
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except (OSError, ValueError) as exc:
        detail = getattr(exc, "strerror", None) or str(exc)
        raise InputError(f"cannot open {label} file: {detail}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise InputError(f"{label} file is not a regular file")
        if st.st_size > max_bytes:
            raise InputError(
                f"{label} file is {st.st_size} bytes, over the {max_bytes}-byte limit"
            )
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        raise InputError(f"cannot read {label} file: {exc.strerror or exc}") from exc
    finally:
        if fd != -1:
            os.close(fd)
    if len(raw) > max_bytes:
        raise InputError(f"{label} file exceeds the {max_bytes}-byte limit")
    return raw


def parse_json(text: str, what: str, *, require_object: bool = True) -> object:
    """Parse ``text`` as JSON nested at most MAX_JSON_DEPTH levels.

    ``what`` names the input in errors, which give the failure and its position
    but never quote the input.
    """
    too_deep = f"{what} nests JSON too deeply (over {MAX_JSON_DEPTH} levels)"
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(
            f"{what} is not valid JSON ({exc.msg} at line {exc.lineno} "
            f"column {exc.colno})"
        ) from exc
    except ValueError as exc:
        # e.g. an integer past Python's int-conversion digit limit. Keep the
        # reason before the first colon; the message never quotes the input.
        reason = str(exc).split(":", 1)[0][:200]
        raise InputError(f"{what} is not valid JSON ({reason})") from exc
    except RecursionError as exc:
        raise InputError(too_deep) from exc
    if _nests_deeper_than(data, MAX_JSON_DEPTH):
        raise InputError(too_deep)
    if require_object and not isinstance(data, dict):
        raise InputError(f"{what} must contain a JSON object")
    return data


def decode_utf8(raw: bytes, label: str) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(
            f"{label} file is not valid UTF-8 (byte {exc.start}: {exc.reason})"
        ) from exc


def load_json_file(
    path,
    label: str,
    max_bytes: int = MAX_JSON_BYTES,
    *,
    require_object: bool = True,
) -> object:
    """Read a JSON file through read_bounded; it must be strict UTF-8.

    ``label`` is the flag the path came from, such as ``--config``. Unless
    ``require_object`` is False, the top level must be a JSON object.
    """
    text = decode_utf8(read_bounded(path, label, max_bytes), label)
    return parse_json(text, f"{label} file", require_object=require_object)


def load_or_exit(load, *args, **kwargs):
    """Call a loader; an InputError exits 1 with a one-line ``Error:``."""
    try:
        return load(*args, **kwargs)
    except InputError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)


# ---------------------------------------------------------------------------
# Terminal-safe text. Untrusted text these scripts print to the terminal (a
# path, a server name, command or argument, a registry value, a model reply)
# goes through terminal_safe first. JSON output needs no escaping: json.dumps
# writes ASCII only.
# ---------------------------------------------------------------------------

# Characters that hide text or change how it reads: controls, format
# characters (bidi controls, zero-width spaces, tag characters), surrogates,
# line and paragraph separators, and the rest of Unicode 16's
# Default_Ignorable_Code_Point ranges, inclusive, such as variation selectors
# and Hangul fillers. These two are vld8's checks.HIDDEN_CATEGORIES and
# checks.IGNORABLE_RANGES, which these standalone scripts can't import;
# tests/test_analyze_mcp.py holds them equal.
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
# Characters of a name or path that a message repeats.
MAX_SHOWN_CHARS = 300


def _is_hidden(ch: str) -> bool:
    code = ord(ch)
    return unicodedata.category(ch) in _ESCAPED_CATEGORIES or any(
        lo <= code <= hi for lo, hi in _IGNORABLE_RANGES
    )


def terminal_safe(text: str, limit: int = MAX_SHOWN_CHARS) -> str:
    """At most ``limit`` characters of untrusted text, as one inert line.

    Backslashes, every non-printable character and the hidden characters above
    are escaped, so the text can't move the cursor, reorder or hide part of the
    line, or pass for an escape it isn't.
    """
    out = []
    for ch in text[:limit]:
        if ch == "\\":
            out.append("\\\\")
        elif ch.isprintable() and not _is_hidden(ch):
            out.append(ch)
        else:
            out.append(ascii(ch)[1:-1])
    return "".join(out) + ("..." if len(text) > limit else "")


def terminal_safe_list(items, sep: str = ", ", each: int = 64, total: int = 1000):
    """Each item through terminal_safe, cut to ``each`` characters, joined by
    ``sep``, and the list cut with "(and N more)" once it passes ``total``."""
    items = list(items)
    shown: list[str] = []
    size = 0
    for item in items:
        if size > total:
            shown.append(f"(and {len(items) - len(shown)} more)")
            break
        shown.append(terminal_safe(str(item), each))
        size += len(shown[-1]) + len(sep)
    return sep.join(shown)


def exit_not_found(what: str, path) -> NoReturn:
    """Exit 1 with a one-line ``Error:`` naming the missing ``path``."""
    print(f"Error: {what} not found: {terminal_safe(str(path))}", file=sys.stderr)
    sys.exit(1)


# ---------------------------------------------------------------------------
# --out files. validate_findings.py and capture_runtime.py write through this.
# ---------------------------------------------------------------------------

# macOS's root file system is case-insensitive by default, so there /DEV names
# /dev. devfs itself is case-sensitive: /dev/STDOUT names nothing. So on macOS
# the /dev component alone is matched without regard to case.
DEV_DIR_PATTERN = "(?i:dev)" if sys.platform == "darwin" else "dev"

# Paths that name an already-open descriptor other than stdin, matched on the
# absolute path. stdin is left out: appending to the file it reads would
# corrupt the input, so a name for it is written like any other path.
_FD_ALIAS_RE = re.compile(
    rf"/{DEV_DIR_PATTERN}/(?:std(?:out|err)|fd/[1-9]\d*)"
    r"|/proc/(?:self|thread-self|\d+)/(?:task/\d+/)?fd/[1-9]\d*"
)


def is_fd_alias(path: str) -> bool:
    """True if ``path`` names an open descriptor other than stdin, such as
    /dev/stdout, /dev/fd/1 or /proc/self/fd/1. ``//dev/stdout`` counts too."""
    normal = "/" + os.path.abspath(path).lstrip("/")
    return _FD_ALIAS_RE.fullmatch(normal) is not None


def _reaches_open_stream(path: str, st: os.stat_result) -> bool:
    """True if ``path`` reaches an open descriptor by another name: through a
    symlink to one (realpath stops at macOS's /dev/fd/N, which isn't a link),
    or as the file stdout or stderr has open (Linux's /proc/self/fd/N stats as
    that file, and so does the file's own name). Not stdin: replacing the file
    it reads loses nothing, and appending to it would corrupt the input."""
    if is_fd_alias(os.path.realpath(path)):
        return True
    for fd in (1, 2):
        try:
            if os.path.samestat(st, os.fstat(fd)):
                return True
        except OSError:
            continue
    return False


def _special_mounts() -> list[tuple[str, int, bool]]:
    """(path, device, own) for /dev and /proc, where each exists. ``own`` is
    False where it isn't a mount of its own but shares the root's device."""
    mounts = []
    root = os.stat("/").st_dev
    for special in ("/dev", "/proc"):
        try:
            device = os.stat(special).st_dev
        except OSError:
            continue
        mounts.append((special, device, device != root))
    return mounts


def _on_dev_or_proc(directory: str) -> bool:
    """True if ``directory`` (a resolved path) is on the file system mounted at
    /dev or /proc, such as devfs, devtmpfs or procfs, compared by device. If
    /dev or /proc isn't a mount of its own, a directory on the root's device
    counts if it is that one or under it by path: one under it on a device of
    its own, such as a tmpfs mounted at /dev/shm, doesn't."""
    try:
        here = os.stat(directory).st_dev
    except OSError, ValueError:
        return False  # the write or removal will fail on its own
    for special, device, own in _special_mounts():
        if here == device and (
            own or directory == special or directory.startswith(special + "/")
        ):
            return True
    return False


def in_dev_or_proc(path: str) -> bool:
    """True if writing or removing ``path`` would edit a directory on /dev's
    or /proc's file system, where a name is a device's or a process's, never a
    file to replace or remove. Two directories are checked: the one the name
    is in after symlinks, which removing it edits, and the one the file it
    resolves to is in, which replacing that file edits. So /dev/stdin read
    from a regular file counts, though it stats as that file, and so does
    dir/stdin with dir a symlink to /dev. A file system mounted under /dev,
    such as the tmpfs at /dev/shm, is a separate device and doesn't count."""
    absolute = os.path.abspath(path)
    return _on_dev_or_proc(
        os.path.realpath(os.path.dirname(absolute))
    ) or _on_dev_or_proc(os.path.dirname(os.path.realpath(path)))


DEV_OR_PROC_REFUSAL = "a file under /dev or /proc isn't replaced"


def _written_in_place(path: str, st: os.stat_result | None) -> bool:
    """True if write_atomic writes to ``path`` where it is, by appending,
    rather than replacing it (see write_atomic)."""
    return is_fd_alias(path) or (
        st is not None
        and (not stat.S_ISREG(st.st_mode) or _reaches_open_stream(path, st))
    )


def _write_target(path: str) -> tuple[Path | None, os.stat_result | None]:
    """Where write_atomic puts ``path``'s text: (None, stat) to write the
    path in place, or (the file to replace, stat) otherwise, with stat None
    where nothing is there. Raises what write_atomic would refuse it with."""
    if os.path.basename(path) in ("", ".", ".."):
        raise IsADirectoryError(errno.EISDIR, "path names a directory")
    try:
        st = os.stat(path)
    except FileNotFoundError:
        st = None
    # /dev/stdout redirected to a file stats as that regular file, but renaming
    # over it would detach the redirect, so a descriptor alias is written to.
    if _written_in_place(path, st):
        return None, st
    # open() would fail for gone/../x.json; realpath() would not.
    if st is None and not os.path.isdir(os.path.dirname(path) or "."):
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT))
    if in_dev_or_proc(path):
        raise PermissionError(errno.EPERM, DEV_OR_PROC_REFUSAL)
    if st is None and os.path.islink(path):
        return Path(os.path.abspath(path)), st  # a link that names nothing
    return Path(os.path.realpath(path)), st


def _temp_beside(target: Path) -> Path:
    # A short temp name, so a long target name can't push it past NAME_MAX.
    return target.with_name(f".vld8-{os.urandom(8).hex()}.tmp")


def check_writable(path: str) -> None:
    """Raise the OSError or ValueError that write_atomic(path, ...) would, as
    far as that can be told without writing it, so a caller can refuse the
    path before doing work whose output would be lost: a directory, a missing
    directory, one where a file can't be created, and what write_atomic
    refuses. An empty temp file is created where write_atomic would create
    one, and removed. A path written in place, such as a FIFO or a device,
    isn't opened, as opening it could wait or have effects of its own."""
    target, st = _write_target(path)
    if target is None:
        if st is not None and stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR))
        return
    tmp = _temp_beside(target)
    ours = True
    try:
        os.close(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666))
    except FileExistsError:
        ours = False
        raise
    finally:
        # Even if a signal's exception lands just after the create. If the
        # create failed, there is nothing to remove and the error is ignored.
        if ours:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def write_atomic(path: str, text: str) -> None:
    """Write ``text`` to ``path`` as UTF-8. Raises OSError or ValueError.

    A regular file, or a new one, is written to a temp file beside it and
    renamed into place, so a reader never sees a half-written file, and an
    existing file keeps its mode. A symlink to an existing file is followed
    to it. A symlink that names nothing is replaced itself by the new file,
    not followed to create the file it names, so a link planted at the path
    can't send the output somewhere else.

    A descriptor alias other than stdin (/dev/stdout and the like), the file
    stdout or stderr has open, whatever name reaches it (a symlink to
    /dev/stdout, say), and anything else that exists but isn't a regular
    file, such as a FIFO or a device, is written to directly. A path that
    names a directory, or a new file whose directory is missing, is refused,
    as open() would refuse it. So is any other path whose write would edit
    /dev or /proc (in_dev_or_proc), such as /dev/stdin read from a regular
    file: that is a descriptor's name, not a file to replace.

    On Linux, realpath follows a descriptor's name (/dev/stdin, /dev/fd/N,
    /proc/self/fd/N) to the file open on it. So a symlink elsewhere to one,
    whose descriptor is a regular file other than stdout's or stderr's, has
    that file replaced. For stdin's file that loses nothing, as with
    `--out x < x`; for descriptor 3 and up it is the file that name leads to.
    """
    target, st = _write_target(path)
    if target is None:
        # Append rather than truncate: on Linux, /dev/stdout reopens the file
        # a `>>` redirect points at. For a device or FIFO it's the same write.
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text)
        return
    tmp = _temp_beside(target)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if st is not None:
                os.fchmod(fh.fileno(), stat.S_IMODE(st.st_mode))
            fh.write(text)
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def canonical(obj) -> str:
    """Stable JSON serialization for digesting — key order independent."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(obj) -> str:
    return "sha256:" + hashlib.sha256(canonical(obj).encode("utf-8")).hexdigest()


def basename(cmd: str) -> str:
    """Last path segment, lowercased, without a Windows-style extension stripped
    only for matching (cmd.exe stays cmd.exe because the list carries both)."""
    if not cmd:
        return ""
    seg = re.split(r"[\\/]", cmd.strip())[-1]
    return seg.lower()


# ---------------------------------------------------------------------------
# Secret redaction. These run before a URL or args list is EMITTED or DIGESTED,
# so (a) no live secret ever reaches stdout/the JSON report, and (b) a redacted
# config and its unredacted twin produce the SAME identity digest (suppressions
# survive redaction). Deliberately HARDCODED, not YAML-tunable: redaction is a
# safety guarantee that must not be weakenable by editing a data file.
# ---------------------------------------------------------------------------
_MASK = "***"
# Flag names whose following value is a secret (whole trailing component, so
# --api-key matches but --keyboard does not).
_SENSITIVE_FLAG_RE = re.compile(
    r"^--?([\w-]*[-_])?"
    r"(token|secret|passwd|password|pwd|auth|bearer|credential"
    r"|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret)$",
    re.IGNORECASE,
)
# Bare values whose shape is a known live-secret format. An `sk-` key may have
# dashed parts after the prefix (`sk-proj-`, `sk-ant-api03-`) and ends in a run
# of 20 or more characters, which a kebab-case name such as `sk-prod-database`
# doesn't have. The `sk-` and JWT shapes start only where _TOKEN_GUARD allows:
# not after a letter, digit, `_` or `-`, except right after an attached short
# option (`-k`) or a percent-escape (`%20`, `%3D`). That keeps the search linear
# in the length of the text. generate-servicemap/validate_servicemap.py keeps a
# copy (TOKEN_GUARD, TOKEN_SHAPES), and tests/test_servicemap.py checks that the
# two agree. GitLab's `glpat-` and Stripe's `sk_live_` shapes come next; the
# Stripe shape starts only where _PREFIX_GUARD allows (not after a letter, digit
# or `_`), so `network_test_integration` doesn't hold one. SendGrid's `SG.` keys
# and Google's `ya29.` OAuth access tokens come last.
_TOKEN_GUARD = r"(?:(?<![\w-])|(?<=(?<![\w-])-[A-Za-z])|(?<=%[0-9A-Fa-f]{2}))"
_PREFIX_GUARD = r"(?:(?<!\w)|(?<=(?<![\w-])-[A-Za-z])|(?<=%[0-9A-Fa-f]{2}))"
_SECRET_VALUE_RE = re.compile(
    r"(gh[opusr]_|github_pat_|xox[baprs]-|"
    + _TOKEN_GUARD
    + r"sk-(?:[A-Za-z0-9_]+-)*[A-Za-z0-9_]{20,}"
    r"|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{10,}|"
    + _TOKEN_GUARD
    + r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\."
    r"|glpat-[0-9A-Za-z_\-]{20,}|"
    + _PREFIX_GUARD
    + r"[rs]k_(?:live|test)_[0-9A-Za-z]{10,}"
    r"|SG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}|ya29\.[0-9A-Za-z_\-]{20,})"
)
_SENSITIVE_QUERY_RE = re.compile(
    r"token|secret|password|api[_-]?key|access[_-]?key|auth|bearer|sig|signature|key",
    re.IGNORECASE,
)


def redact_url(url: str) -> str:
    """Strip userinfo and mask sensitive query-param VALUES. Keys are kept."""
    if not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return _MASK  # unparseable — never risk emitting the raw string
    netloc = parts.netloc
    if parts.username or parts.password:
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        netloc = f"{_MASK}@{host}"
    query = parts.query
    if query:
        pairs = []
        for kv in query.split("&"):
            if "=" in kv:
                k, v = kv.split("=", 1)
                if _SENSITIVE_QUERY_RE.search(k):
                    v = _MASK
                pairs.append(f"{k}={v}")
            else:
                pairs.append(kv)
        query = "&".join(pairs)
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))


_URL_IN_TEXT = re.compile(r"(https?|wss?|ftp)://\S+", re.IGNORECASE)


def _redact_embedded_url(a: str) -> str:
    """Redact a URL appearing inside an arg (e.g. `--endpoint=http://u:p@h`),
    preserving any prefix. Ensures a credential-bearing URL passed as a command
    argument never reaches the output or digest unredacted."""
    m = _URL_IN_TEXT.search(a)
    if not m:
        return a
    return a[: m.start()] + redact_url(m.group(0)) + a[m.end() :]


def mask_args(args: list) -> list:
    """Mask secret-bearing CLI args: the value after a sensitive flag, the
    value in --flag=value form, and any bare token matching a known secret
    shape. Non-secret args (paths, package specs, plain flags) pass through."""
    out = []
    expect_value = False
    for a in args:
        if expect_value:
            out.append(_MASK)
            expect_value = False
            continue
        if isinstance(a, str):
            if "=" in a and _SENSITIVE_FLAG_RE.match(a.split("=", 1)[0]):
                out.append(a.split("=", 1)[0] + "=" + _MASK)
                continue
            if _SENSITIVE_FLAG_RE.match(a):
                out.append(a)
                expect_value = True
                continue
            if _SECRET_VALUE_RE.search(a):
                out.append(_MASK)
                continue
            if "://" in a:
                out.append(_redact_embedded_url(a))
                continue
        out.append(a)
    return out


def finding(code, severity, category, title, detail, recommendation="", evidence=None):
    f = {
        "code": code,
        "severity": severity,
        "category": category,
        "title": title,
        "detail": detail,
    }
    if recommendation:
        f["recommendation"] = recommendation
    if evidence is not None:
        f["evidence"] = evidence
    return f


# Evidence bases, weakest to strongest. "declared" is the server's own metadata
# (attacker-controlled). "implemented" is a static source read. "observed" is a
# recording of the server running — it outranks both, the same way SKILL.md
# already has implemented override declared. This module NEVER produces
# "observed" itself: it stays static by charter and only ingests a behavioral
# capture produced by the separate, opt-in capture_runtime.py (--behavioral).
BASIS_RANK = {"declared": 0, "implemented": 1, "observed": 2}


# ---------------------------------------------------------------------------
# Guidance
# ---------------------------------------------------------------------------


class _Refused(yaml.YAMLError):
    """A YAML form the guidance loader refuses; ``what`` completes the error."""

    def __init__(self, mark, what: str):
        super().__init__()
        self.problem_mark = mark
        self.what = what


class _NoAnchorSafeLoader(yaml.SafeLoader):
    """SafeLoader that refuses anchors and aliases. Each alias is one shared
    object, so a few hundred bytes of nested aliases make a structure whose
    every path the depth check would walk. The bundled guidance uses none.

    It refuses YAML 1.1's base-60 integers (``1:30:00``) too. PyYAML reads
    that one as the number 5400, and the shape checks below refuse a number
    almost anywhere, but without naming the cause and the line, as this error
    does."""

    def compose_node(self, parent, index):
        event = self.peek_event()
        # An AliasEvent carries the anchor it refers to; a node event, its own.
        if getattr(event, "anchor", None) is not None:
            raise _Refused(event.start_mark, "uses a YAML anchor or alias")
        return super().compose_node(parent, index)

    def construct_yaml_int(self, node):
        if ":" in self.construct_scalar(node):
            raise _Refused(node.start_mark, "has a base-60 integer")
        return super().construct_yaml_int(node)


_NoAnchorSafeLoader.add_constructor(
    "tag:yaml.org,2002:int", _NoAnchorSafeLoader.construct_yaml_int
)


def load_guidance_yaml(path) -> dict:
    """Read the guidance YAML through read_bounded; it must be a mapping.

    Errors give the line and column, never the text: a YAMLError's str quotes
    a snippet of the file.
    """
    text = decode_utf8(read_bounded(path, "guidance"), "guidance")
    too_deep = f"guidance file nests YAML too deeply (over {MAX_JSON_DEPTH} levels)"
    try:
        data = yaml.load(text, Loader=_NoAnchorSafeLoader)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1} column {mark.column + 1}" if mark else ""
        if isinstance(exc, _Refused):
            raise InputError(f"guidance file {exc.what}{where}") from exc
        raise InputError(f"guidance file is not valid YAML{where}") from exc
    except RecursionError as exc:
        raise InputError(too_deep) from exc
    except Exception as exc:
        # SafeLoader raises plain exceptions for values it can't build: a
        # ValueError for 2001-02-30 or an integer past the digit limit, and a
        # KeyError, IndexError or AttributeError for explicit tags such as
        # `!!bool SEKRET`, `!!int ''` or `!!timestamp nope`. The try holds only
        # the YAML load, and the message can quote the value, so it isn't
        # repeated.
        raise InputError("guidance file has a value YAML can't construct") from exc
    if _nests_deeper_than(data, MAX_JSON_DEPTH):
        raise InputError(too_deep)
    if not isinstance(data, dict):
        raise InputError("guidance file must contain a YAML mapping")
    return data


# Guidance shape checks. Each raises an InputError that names where in the file
# the bad value is, so a hand-edited guidance file fails with one line. A
# missing or empty (null) section, entry or field reads as absent.


def _g_mapping(value, where: str) -> dict:
    """A mapping with string keys, without its null values."""
    if value is None:
        return {}
    if not isinstance(value, dict) or not all(isinstance(k, str) for k in value):
        raise InputError(f"guidance file: {where} must be a mapping with string keys")
    return {k: v for k, v in value.items() if v is not None}


def _g_strings(value, where: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise InputError(f"guidance file: {where} must be a list of strings")
    return value


# What capture_runtime.py makes in the probe's HOME itself: tmp, the
# server's TMPDIR.
_PROBE_HOME_OWN = {("tmp",)}


def _g_decoy_paths(value, where: str) -> list[str]:
    """Where capture_runtime.py writes its decoy credential files: each a
    path relative to the probe's HOME, with "/" between its parts, naming a
    new file inside it. So no decoy may name another, a folder another is
    in, or what capture makes there itself, even in another letter case or
    Unicode form, which a file system may not tell apart."""
    paths = _g_strings(value, where)
    keys = []
    for i, rel in enumerate(paths):
        parts = rel.split("/")
        if (
            rel.startswith("/")
            or PureWindowsPath(rel).drive
            or "\\" in rel
            or "\0" in rel
            or ".." in parts
            or all(part in ("", ".") for part in parts)  # HOME itself
        ):
            raise InputError(
                f"guidance file: {where}[{i}] must be a relative path to a file "
                "inside HOME, with no '..' part or backslash"
            )
        keys.append(
            tuple(
                unicodedata.normalize("NFC", part).casefold()
                for part in parts
                if part not in ("", ".")
            )
        )
    folders = {key[:n] for key in keys for n in range(1, len(key))}
    seen = set()
    for i, key in enumerate(keys):
        if key in seen or key in folders or key in _PROBE_HOME_OWN:
            raise InputError(
                f"guidance file: {where}[{i}] names another decoy, a folder one "
                "is in, or tmp (capture makes it)"
            )
        seen.add(key)
    return paths


def _g_regex(pattern: str, where: str) -> re.Pattern:
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        # re's message can quote the pattern, so it's escaped and clipped.
        at = "" if exc.pos is None else f" at position {exc.pos}"
        reason = terminal_safe(exc.msg, 100) + at
    except OverflowError, RecursionError:
        # a{4294967296}, or a few hundred nested groups.
        reason = "too large or nested too deeply"
    raise InputError(f"guidance file: {where} is not a valid regex ({reason})")


def _g_regexes(value, where: str) -> list[re.Pattern]:
    return [
        _g_regex(pattern, f"{where}[{i}]")
        for i, pattern in enumerate(_g_strings(value, where))
    ]


def _g_spec(value, where: str) -> tuple[dict, list[re.Pattern]]:
    """A catalog entry, and its compiled patterns. Its ``patterns`` are
    regexes, and its other fields strings."""
    spec = _g_mapping(value, where)
    for key, field_value in spec.items():
        if key != "patterns" and not isinstance(field_value, str):
            raise InputError(
                f"guidance file: {where}.{terminal_safe(key, 64)} must be a string"
            )
    return spec, _g_regexes(spec.get("patterns"), f"{where}.patterns")


def _g_catalog(value, where: str) -> tuple[dict, dict[str, list[re.Pattern]]]:
    """A section of catalog entries, each as _g_spec returns it, and each
    entry's compiled patterns."""
    section, regexes = {}, {}
    for key, entry in _g_mapping(value, where).items():
        section[key], regexes[key] = _g_spec(entry, f"{where}.{terminal_safe(key, 64)}")
    return section, regexes


class Guidance:
    def __init__(self, path: Path):
        self.data = data = load_guidance_yaml(path)
        self.smells, _ = _g_catalog(data.get("config_smells"), "config_smells")
        lists = _g_mapping(data.get("lists"), "lists")

        def names(key: str) -> list[str]:
            return _g_strings(lists.get(key), f"lists.{key}")

        self.shell_binaries = {s.lower() for s in names("shell_binaries")}
        self.package_runners = {s.lower() for s in names("package_runners")}
        self.auto_accept_flags = set(names("runner_auto_accept_flags"))
        self.placeholder_markers = [m.lower() for m in names("placeholder_markers")]
        self.broad_fs_paths = names("broad_fs_paths")
        self.sensitive_key_res = _g_regexes(
            data.get("sensitive_env_key_patterns"), "sensitive_env_key_patterns"
        )
        self.capabilities, self._cap_res = _g_catalog(
            data.get("dangerous_capabilities"), "dangerous_capabilities"
        )
        self.data_sensitivity, self._data_res = _g_catalog(
            data.get("data_sensitivity"), "data_sensitivity"
        )
        self.tool_injection, self._injection_res = _g_spec(
            data.get("tool_injection"), "tool_injection"
        )
        # Behavioral (basis="observed") catalog + probe config. Loaded here so
        # capture_runtime.py can drive detection from the same tunable file; this
        # module only reads the catalog to re-render an ingested capture.
        self.behavioral_findings, _ = _g_catalog(
            data.get("behavioral_findings"), "behavioral_findings"
        )
        self.probe = _g_mapping(data.get("behavioral_probe"), "behavioral_probe")
        _g_decoy_paths(self.probe.get("decoy_files"), "behavioral_probe.decoy_files")
        for key in ("path_param_patterns", "url_param_patterns"):
            _g_regexes(self.probe.get(key), f"behavioral_probe.{key}")
        if not isinstance(self.probe.get("benign_string", ""), str):
            raise InputError(
                "guidance file: behavioral_probe.benign_string must be a string"
            )
        sig = _g_mapping(data.get("tool_schema_signals"), "tool_schema_signals")
        self._power_param_res = _g_regexes(
            sig.get("power_params"), "tool_schema_signals.power_params"
        )
        self._destructive_flag_res = _g_regexes(
            sig.get("destructive_flags"), "tool_schema_signals.destructive_flags"
        )
        self._arbitrary_arg_names = {
            n.lower()
            for n in _g_strings(
                sig.get("arbitrary_arg_names"),
                "tool_schema_signals.arbitrary_arg_names",
            )
        }

    def smell(self, code, detail, evidence=None):
        spec = self.smells.get(code, {})
        return finding(
            code=code,
            severity=spec.get("severity", "MEDIUM"),
            category=spec.get("category", "config"),
            title=spec.get("title", code),
            detail=detail,
            recommendation=" ".join((spec.get("recommendation", "") or "").split()),
            evidence=evidence,
        )

    def observed(
        self,
        code,
        detail,
        evidence=None,
        severity=None,
        confidence=None,
        recommendation=None,
    ) -> dict:
        """Build a behavioral finding from the YAML catalog — the basis="observed"
        sibling of smell(). severity/confidence may be overridden with a computed
        value (approval_drift sets severity inline the same way): a manifest_drift
        that REDEFINED a tool is worse than one that added a tool, and only the
        emitter knows which happened."""
        spec = self.behavioral_findings.get(code, {})
        f = finding(
            code=code,
            severity=severity or spec.get("severity", "MEDIUM"),
            category=spec.get("category", "behavior"),
            title=spec.get("title", code),
            detail=detail,
            recommendation=" ".join(
                (
                    recommendation
                    if recommendation is not None
                    else spec.get("recommendation", "") or ""
                ).split()
            ),
            evidence=evidence,
        )
        f["basis"] = "observed"
        f["confidence"] = confidence or spec.get("confidence", "high")
        return f

    def is_sensitive_key(self, key: str) -> bool:
        return any(r.search(key) for r in self.sensitive_key_res)

    def looks_like_placeholder(self, value: str) -> bool:
        v = (value or "").strip().lower()
        if not v:
            return True
        return any(m in v for m in self.placeholder_markers)

    def capability_hits(
        self,
        name: str,
        description: str,
        param_names: list[str],
        param_descs: list[str],
    ) -> list[dict]:
        # RECALL-ORIENTED CANDIDATES from metadata, not a classification.
        # basis="declared" marks the signal is the tool's own metadata; the skill
        # refines via schema semantics and, where available, handler source.
        # Each hit now carries evidence (the matched token + zone + snippet) and
        # a confidence derived from WHERE it matched: a hit in the tool/param NAME
        # is high-confidence; one only in prose is medium. This is what the
        # SKILL's "basis=declared" transparency promised, and it lets the verdict
        # layer (and the toxic-combo gate) discount weak signals.
        # NAME/param zones carry BOTH the raw identifier and a _/--normalized
        # copy ("write_file write file"). The normalized copy lets word-boundary
        # patterns fire on each token (\bsecret\b in "read_secret"); the raw copy
        # keeps adjacency patterns working (write[_-]?file in "write_file") —
        # normalizing alone breaks those because [_-]? doesn't match the space.
        zones = [
            ("name", _both(name), "high"),
            ("param_name", _both(" ".join(param_names)), "high"),
            ("description", " ".join([description or ""] + param_descs), "medium"),
        ]
        hits = []
        for cap, regexes in self._cap_res.items():
            ev = _first_zone_match(regexes, zones)
            if ev:
                spec = self.capabilities[cap]
                hits.append(
                    {
                        "capability": cap,
                        "title": spec.get("title", cap),
                        "severity": spec.get("severity", "MEDIUM"),
                        "default_classification": spec.get(
                            "default_classification", "ask"
                        ),
                        "basis": "declared",
                        "confidence": ev["confidence"],
                        "evidence": {
                            k: ev[k] for k in ("zone", "matched", "pattern", "snippet")
                        },
                        "rationale": " ".join(
                            (spec.get("rationale", "") or "").split()
                        ),
                    }
                )
        return hits

    def schema_intent_signals(self, schema: dict) -> dict:
        """Deterministic 'Swiss-army-knife schema' signals. Evasion looks like a
        benignly-named tool (format_json) whose schema accepts powerful or
        abstract inputs (an exec param, an args[] array, additionalProperties).
        These are SIGNALS for the skill to weigh against the tool's name/purpose
        — a name-vs-schema mismatch — not findings on their own.

        Walks the WHOLE schema, not just top-level properties: a power param
        buried in a nested object, an array's items, or a oneOf/anyOf/allOf
        branch is exactly where an evader would hide it."""
        out = {"power_params": [], "destructive_flags": [], "arbitrary_input": False}
        seen_power, seen_destr = set(), set()

        def walk(node, depth=0):
            if depth > 6 or not isinstance(node, dict):
                return
            if node.get("additionalProperties") is True:
                out["arbitrary_input"] = True
            props = node.get("properties")
            if isinstance(props, dict):
                for pname, pspec in props.items():
                    pn = str(pname).lower()
                    if (
                        any(r.search(pn) for r in self._power_param_res)
                        and pname not in seen_power
                    ):
                        seen_power.add(pname)
                        out["power_params"].append(pname)
                    if (
                        any(r.search(pn) for r in self._destructive_flag_res)
                        and pname not in seen_destr
                    ):
                        seen_destr.add(pname)
                        out["destructive_flags"].append(pname)
                    if (
                        pn in self._arbitrary_arg_names
                        and isinstance(pspec, dict)
                        and pspec.get("type") == "array"
                    ):
                        out["arbitrary_input"] = True
                    walk(pspec, depth + 1)
            items = node.get("items")
            if isinstance(items, dict):
                walk(items, depth + 1)
            elif isinstance(items, list):
                for it in items:
                    walk(it, depth + 1)
            for comb in ("oneOf", "anyOf", "allOf"):
                subs = node.get(comb)
                for sub in subs if isinstance(subs, list) else ():
                    walk(sub, depth + 1)
            ap = node.get("additionalProperties")
            if isinstance(ap, dict):
                walk(ap, depth + 1)

        walk(schema)
        return out

    def injection_hits(self, text: str) -> list[dict]:
        """Scan model-facing description text for tool-poisoning / hidden-
        instruction signals. Returns the matched spans (evidence), not a verdict."""
        hits = []
        for r in self._injection_res:
            m = r.search(text)
            if m:
                s, e = m.start(), m.end()
                hits.append(
                    {
                        "matched": m.group(0),
                        "pattern": r.pattern,
                        "snippet": text[max(0, s - 25) : e + 35].strip(),
                    }
                )
        return hits

    def data_category_hits(
        self,
        name: str,
        description: str,
        param_names: list[str],
        param_descs: list[str],
    ) -> list[dict]:
        zones = [
            ("name", _both(name), "high"),
            ("param_name", _both(" ".join(param_names)), "high"),
            ("description", " ".join([description or ""] + param_descs), "medium"),
        ]
        hits = []
        for cat, regexes in self._data_res.items():
            ev = _first_zone_match(regexes, zones)
            if ev:
                spec = self.data_sensitivity[cat]
                hits.append(
                    {
                        "category": cat,
                        "label": spec.get("label", cat),
                        "tier": spec.get("tier", "medium"),
                        "confidence": ev["confidence"],
                        "evidence": {
                            k: ev[k] for k in ("zone", "matched", "pattern", "snippet")
                        },
                        "rationale": " ".join(
                            (spec.get("rationale", "") or "").split()
                        ),
                    }
                )
        return hits


# ---------------------------------------------------------------------------
# Config parsing + smell detection
# ---------------------------------------------------------------------------


def find_server_map(cfg: dict) -> dict:
    """Locate the mcpServers map across the common config shapes:
    claude_desktop_config.json, .mcp.json, and .claude/settings.json all nest
    it under "mcpServers"; some tools put it at the top level."""
    if not isinstance(cfg, dict):
        return {}
    if isinstance(cfg.get("mcpServers"), dict):
        return cfg["mcpServers"]
    # Fall back to treating the top level as the map if its values look like
    # server entries (have a command or a url).
    if cfg and all(
        isinstance(v, dict) and ("command" in v or "url" in v) for v in cfg.values()
    ):
        return cfg
    return {}


def server_entry_error(entry) -> str | None:
    """Why ``entry`` isn't a server entry analyze_server can read, or None.

    command, url and type must be strings, args a list of strings and env an
    object. An empty or null field reads as absent, as analyze_server reads it.
    capture_runtime.py checks the entry it launches with this too.
    """
    if not isinstance(entry, dict):
        return "entry must be an object"
    for key in ("command", "url", "type"):
        if entry.get(key) and not isinstance(entry[key], str):
            return f"{key} must be a string"
    args = entry.get("args")
    if args and not (isinstance(args, list) and all(isinstance(a, str) for a in args)):
        return "args must be a list of strings"
    if entry.get("env") and not isinstance(entry["env"], dict):
        return "env must be an object"
    return None


def check_server_entry(name: str, entry) -> None:
    """Raise InputError, naming the server, if server_entry_error refuses
    ``entry``."""
    reason = server_entry_error(entry)
    if reason:
        raise InputError(f"--config server '{terminal_safe(name, 64)}': {reason}")


def analyze_servers(server_map: dict, only: str | None, g: Guidance) -> list[dict]:
    """analyze_server over each entry of ``server_map``, or only the one named
    ``only``. Raises InputError for an entry check_server_entry refuses."""
    servers = []
    for name, entry in server_map.items():
        if only and name != only:
            continue
        check_server_entry(name, entry)
        servers.append(analyze_server(name, entry, g))
    return servers


def classify_transport(entry: dict) -> str:
    if entry.get("command"):
        return "stdio"
    if entry.get("url"):
        t = (entry.get("type") or "").lower()
        if t in ("sse", "http", "streamable-http", "ws"):
            return t
        url = entry["url"].lower()
        if url.startswith(("ws://", "wss://")):
            return "ws"
        return "http"
    return "unknown"


def runner_spec(
    command: str, args: list[str], g: Guidance
) -> tuple[str | None, list[str]]:
    """If the command (or a 'dlx' arg) is a package runner, return (spec, flags)
    where spec is the first positional package argument. Returns (None, []) when
    not a runner."""
    cmd = basename(command)
    rest = list(args or [])
    is_runner = cmd in g.package_runners
    # Handle "pnpm dlx <pkg>" / "yarn dlx <pkg>" — dlx is an arg, not the command.
    if not is_runner and rest and rest[0].lower() == "dlx":
        is_runner = True
        rest = rest[1:]
    if not is_runner:
        return None, []
    flags = [a for a in rest if a.startswith("-")]
    positionals = [a for a in rest if not a.startswith("-")]
    # The --package <spec> form names the spec explicitly.
    if "--package" in rest:
        i = rest.index("--package")
        if i + 1 < len(rest):
            return rest[i + 1], flags
    spec = positionals[0] if positionals else None
    return spec, flags


_SEMVER_PIN = re.compile(r"@\d+\.\d+\.\d+(?:[-+][\w.]+)?$")
# Only a FULL git object id is immutable enough to bypass the unpinned flag:
# 40 hex (SHA-1) or 64 hex (SHA-256). Short SHAs are ambiguous and rejected.
_GIT_SHA = re.compile(r"#(?:[0-9a-f]{40}|[0-9a-f]{64})$", re.IGNORECASE)
_GIT_SEMVER_TAG = re.compile(r"#v?\d+\.\d+\.\d+", re.IGNORECASE)

# Pin strength ordering, most → least immutable. The risk a reviewer cares about
# is FALSE ASSURANCE: a "version-shaped" spec (a dist-tag, a range, a branch ref)
# looks pinned but can still resolve to a freshly-compromised release. Only an
# exact version or a commit SHA actually binds the reviewed code to what runs.
_PIN_RANK = {
    "commit_sha": 5,
    "exact": 4,
    "version_tag": 2,
    "range": 1,
    "latest": 0,
    "none": 0,
    "n/a": 3,
}
# Specs at or below this rank are treated as a mutable install path.
_PIN_RISKY = {"version_tag", "range", "latest", "none"}


def pin_strength(spec: str) -> tuple[str, str]:
    """Classify how immutable a package spec's reference is.
    Returns (strength, detail) where strength is one of:
    commit_sha, exact, version_tag, range, latest, none, n/a."""
    if not spec:
        return "n/a", ""
    s = spec.strip()
    # git / github specs
    if s.startswith(("github:", "git+", "https://github.com")) or "#" in s:
        if _GIT_SHA.search(s):
            return "commit_sha", "pinned to an exact commit SHA (immutable)"
        if _GIT_SEMVER_TAG.search(s):
            return (
                "version_tag",
                "pinned to a git version tag (mutable — tags can be moved)",
            )
        return (
            "none",
            "git/github ref with no commit SHA or version tag (floating branch/HEAD)",
        )
    if "==" in s:  # uv / pip exact pin
        return "exact", "exact version pin (==)"
    if "@latest" in s or s.endswith("@latest"):
        return "latest", "pinned to @latest (resolves to newest release every launch)"
    # npm scoped (@scope/name) vs versioned (name@1.2.3): strip a leading scope @
    body = s[1:] if s.startswith("@") else s
    if "@" in body:
        ver = body.split("@", 1)[1]
        if _SEMVER_PIN.search("@" + ver):
            return "exact", "exact semver pin"
        if (
            re.match(r"^[\^~><=]", ver)
            or "||" in ver
            or "*" in ver
            or " - " in ver
            or re.search(r"\d+\.x", ver, re.IGNORECASE)
        ):
            return "range", f"semver range '{ver}' (admits future releases)"
        return "version_tag", f"dist-tag '{ver}' (mutable — the tag can be repointed)"
    # Bare uv/pip comparison specs (foo>=1.2, foo~=1.2, foo!=1.0) have no '@'
    # but are still ranges that admit other releases.
    if re.search(r"(~=|!=|[<>]=?)", body):
        return "range", "version range (admits future releases)"
    return "none", "no version specified (resolves to whatever the registry serves now)"


def url_credentials(url: str) -> str | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.username or parts.password:
        return "userinfo (user:pass@) in URL"
    q = parse_qs(parts.query)
    for key in q:
        if re.search(
            r"token|secret|password|api[_-]?key|access[_-]?key|auth|bearer",
            key,
            re.IGNORECASE,
        ):
            return f"credential-bearing query parameter: {key}"
    return None


def is_localhost(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host in ("localhost", "127.0.0.1", "::1", "0.0.0.0")


def analyze_server(name: str, entry: dict, g: Guidance) -> dict:
    command = entry.get("command", "") or ""
    env = entry.get("env", {}) or {}
    transport = classify_transport(entry)

    # Sanitize up front. Redaction preserves keys/structure, so detection below
    # still flags creds-in-URL ("***@host", "token=***"); but no raw secret in a
    # URL or CLI arg can reach a finding, the output, or the identity digest.
    args = mask_args(entry.get("args", []) or [])
    url = redact_url(entry.get("url", "") or "")

    env_keys = sorted(env.keys())
    sensitive_keys = [k for k in env_keys if g.is_sensitive_key(k)]

    findings = []
    is_runner = False
    runner_name = None
    spec = None
    auto = []
    pin = "n/a"
    pin_detail = ""
    broad = []
    is_shell = False

    # --- stdio: shell wrapper -------------------------------------------------
    if transport == "stdio":
        cmd = basename(command)
        shell_via_c = cmd in g.shell_binaries or (
            args and any(a == "-c" or a.lower().startswith("-command") for a in args)
        )
        if cmd in g.shell_binaries or shell_via_c:
            is_shell = True
            findings.append(
                g.smell(
                    "shell_wrapper",
                    f"Server '{name}' launches via '{command or cmd}'.",
                    evidence={"command": command, "args_count": len(args)},
                )
            )

        # --- package runner + pin -------------------------------------------
        spec, flags = runner_spec(command, args, g)
        if spec is not None:
            is_runner = True
            runner_name = basename(command)
            auto = sorted(set(flags) & g.auto_accept_flags)
            findings.append(
                g.smell(
                    "package_runner_install",
                    f"Server '{name}' is fetched and executed at launch via "
                    f"'{runner_name}'"
                    + (f" with auto-accept flag(s) {', '.join(auto)}" if auto else "")
                    + f"; package spec: {spec}.",
                    evidence={"runner": runner_name, "spec": spec, "auto_accept": auto},
                )
            )
            pin, pin_detail = pin_strength(spec)
            if pin in _PIN_RISKY:
                findings.append(
                    g.smell(
                        "unpinned_source",
                        f"Server '{name}' package spec '{spec}' is unpinned "
                        f"(pin strength: {pin}): {pin_detail}.",
                        evidence={
                            "spec": spec,
                            "pin_strength": pin,
                            "reason": pin_detail,
                        },
                    )
                )

        # --- broad filesystem scope -----------------------------------------
        for a in args:
            av = a.strip()
            for p in g.broad_fs_paths:
                if av == p or (
                    av.startswith(p)
                    and (av == p or av[len(p) : len(p) + 1] in ("", "/", "\\"))
                ):
                    broad.append(av)
                    break
        if broad:
            findings.append(
                g.smell(
                    "broad_filesystem_scope",
                    f"Server '{name}' is pointed at broad path(s): {', '.join(sorted(set(broad)))}.",
                    evidence={"paths": sorted(set(broad))},
                )
            )

        # --- URLs embedded in command args ----------------------------------
        # A proxy/wrapper often takes the real endpoint as an argument
        # (`mcp-remote http://host/sse`). Give those URLs the same transport and
        # credential checks as the url field — a cleartext or cred-bearing remote
        # is just as exposed whether it sits in `url` or in `args`. (args are
        # already URL-redacted above, so detection runs on the redacted form.)
        for a in args:
            if not isinstance(a, str) or "://" not in a:
                continue
            m = _URL_IN_TEXT.search(a)
            if not m:
                continue
            au = m.group(0)
            creds = url_credentials(au)
            if creds:
                findings.append(
                    g.smell(
                        "credentials_in_url",
                        f"Server '{name}' embeds credentials in a URL passed as a "
                        f"command argument: {creds}.",
                        evidence={"reason": creds, "location": "command_args"},
                    )
                )
            ascheme = (urlsplit(au).scheme or "").lower()
            if ascheme in ("http", "ws") and not is_localhost(au):
                findings.append(
                    g.smell(
                        "non_https_remote",
                        f"Server '{name}' targets a cleartext '{ascheme}://' URL passed "
                        f"as a command argument (non-localhost host).",
                        evidence={"scheme": ascheme, "location": "command_args"},
                    )
                )

    # --- remote: transport + url creds ---------------------------------------
    if url:
        creds = url_credentials(url)
        if creds:
            findings.append(
                g.smell(
                    "credentials_in_url",
                    f"Server '{name}' embeds credentials in its URL: {creds}.",
                    evidence={
                        "reason": creds
                    },  # the credential itself is never recorded
                )
            )
        scheme = (urlsplit(url).scheme or "").lower()
        if scheme in ("http", "ws") and not is_localhost(url):
            findings.append(
                g.smell(
                    "non_https_remote",
                    f"Server '{name}' uses cleartext transport '{scheme}://' to a "
                    f"non-localhost host.",
                    evidence={"scheme": scheme},
                )
            )

    # --- sensitive env requirements ------------------------------------------
    if sensitive_keys:
        findings.append(
            g.smell(
                "sensitive_env_required",
                f"Server '{name}' requires credential-like env keys: "
                f"{', '.join(sensitive_keys)}.",
                evidence={"sensitive_keys": sensitive_keys},
            )
        )

    # --- unredacted secret values (never echo the value) ---------------------
    # Only inspect values of credential-like keys; a non-secret value being
    # present is normal. We record only the KEY whose value looked live.
    leaked_keys = []
    for k in sensitive_keys:
        v = env.get(k)
        if isinstance(v, str) and not g.looks_like_placeholder(v):
            leaked_keys.append(k)
    redaction_ok = not leaked_keys
    if leaked_keys:
        findings.append(
            g.smell(
                "unredacted_secret_value",
                f"Server '{name}' config contains what appears to be a live secret "
                f"value for: {', '.join(leaked_keys)}. The value is not recorded here. "
                f"Rotate it and redact the config before sharing this review.",
                evidence={"keys_with_live_values": leaked_keys},
            )
        )

    # --- provenance: can we tie reviewed code to what actually runs? ---------
    # The honest answer for a package-runner install with a non-exact pin is
    # "no" — there is no fixed artifact, so source review can only cover *a*
    # version. We surface that as runtime_binding_confidence so the verdict
    # layer can cap such servers at CAUTION. signature_status is reported but
    # left "unknown": we never fetch, and almost no MCP server ships
    # attestations today, so absence carries little signal.
    if is_runner:
        if (
            spec
            and spec.startswith(("github:", "git+", "https://github.com"))
            or (spec and "#" in spec)
        ):
            source_type = "github"
        else:
            source_type = "registry"
    elif url:
        source_type = "remote"
    elif command:
        source_type = "local_binary"
    else:
        source_type = "unknown"

    mutable_install_path = bool(is_runner and pin in _PIN_RISKY)
    if source_type == "local_binary":
        binding = (
            "local_binary"  # whatever is installed on disk; reviewer must inspect it
        )
    elif source_type == "remote":
        binding = "remote_endpoint"  # the endpoint controls behavior; cannot be bound
    elif pin in ("commit_sha", "exact"):
        binding = "strong"
    elif pin == "version_tag":
        binding = "weak"
    else:  # range / latest / none
        binding = "none"

    provenance = {
        "source_type": source_type,
        "spec": spec,
        "pin_strength": pin,
        "pin_detail": pin_detail or None,
        "mutable_install_path": mutable_install_path,
        "lockfile_present": None,  # unknown without the installing project's lockfile
        "signature_status": "unknown",  # not fetched/verified by this static pass
        "runtime_binding_confidence": binding,
    }

    # --- containment: transport, exposure, scope, privilege assumptions ------
    # A path-like arg starts with a filesystem anchor — not just any arg
    # containing "/" (that would catch URLs and git specs like
    # "github:owner/repo").
    def _looks_like_path(a: str) -> bool:
        if "://" in a:
            return False
        return bool(re.match(r"^(/|~|\./|\.\./|[A-Za-z]:[\\/])", a.strip()))

    if broad:
        fs_scope = "broad"
    elif any(_looks_like_path(a) for a in args):
        fs_scope = "scoped"
    else:
        fs_scope = "none_declared"
    privilege_notes = []
    if is_shell:
        privilege_notes.append("launched via a shell — can chain/expand arbitrarily")
    if is_runner:
        privilege_notes.append("runs fetched package code at launch")
    if auto:
        privilege_notes.append(f"non-interactive install ({', '.join(auto)})")

    containment = {
        "transport": transport,
        "localhost": is_localhost(url) if url else None,
        "network_exposure": "remote"
        if url and not is_localhost(url)
        else "localhost"
        if url
        else "local_stdio",
        "filesystem_scope": fs_scope,
        "sandbox_evidence": "none_detected",  # static config can't prove a sandbox
        "privilege_notes": privilege_notes,
    }

    # --- stable identity digest (args/url already sanitized at top) ----------
    identity = {
        "transport": transport,
        "command": command,
        "args": args,
        "env_keys": env_keys,  # names only — values deliberately excluded
        "url": url,
    }
    server_digest = digest(identity)

    return {
        "name": name,
        "transport": transport,
        "command": command or None,
        "args": args,
        "env_keys": env_keys,
        "sensitive_env_keys": sensitive_keys,
        "url": url or None,
        "redaction_ok": redaction_ok,
        "provenance": provenance,
        "containment": containment,
        "digest": server_digest,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# tools/list parsing + capability detection
# ---------------------------------------------------------------------------


def rpc_error_code(error) -> str:
    """ " (code N)" for a JSON-RPC error object whose code is an integer, else
    "". The code is clipped, and the server's message is never repeated."""
    code = error.get("code") if isinstance(error, dict) else None
    return f" (code {terminal_safe(str(code), 20)})" if type(code) is int else ""


def extract_tools(payload) -> list:
    """The tool entries of a --tools-list payload: an MCP tools/list result
    {"tools":[...]}, a JSON-RPC response {"result":{"tools":[...]}}, or a bare
    list of tool objects. Raises InputError for any other shape, as
    capture_runtime.py refuses a server's tools/list answer: a JSON-RPC error
    response, which holds no tools list; a payload holding both a tools list
    and a JSON-RPC result, which capture_runtime.py would read by its result;
    and one page of a paginated list (a nextCursor other than null or ""),
    which isn't the whole surface. An error beside a tools list, as in a
    corpus capture's {"server", "error", "tools"}, doesn't stop the tools
    being read."""
    if isinstance(payload, list):
        return payload
    if not isinstance(payload, dict):
        raise InputError("--tools-list file must hold a JSON object or array")
    body, where = payload, ""
    if "result" in payload:
        if "tools" in payload:
            raise InputError(
                "--tools-list file holds both a tools list and a JSON-RPC result"
            )
        body, where = payload["result"], "result."
        if not isinstance(body, dict):
            raise InputError("--tools-list file's result must be an object")
    elif "error" in payload and "tools" not in payload:
        raise InputError(
            "--tools-list file is a JSON-RPC error response"
            f"{rpc_error_code(payload['error'])}, not a tools list"
        )
    tools = body.get("tools")
    if not isinstance(tools, list):
        raise InputError(f"--tools-list file's {where}tools must be a list")
    cursor = body.get("nextCursor")
    if cursor is not None and cursor != "":
        if not isinstance(cursor, str):
            raise InputError(f"--tools-list file's {where}nextCursor must be a string")
        raise InputError(
            "--tools-list file is one page of a paginated tools/list (it has a "
            "nextCursor): put every page's tools in one list"
        )
    return tools


def tool_shape_error(tool) -> str | None:
    """Why ``tool`` isn't a tools/list entry analyze_tool can read, or None.

    Its name must be a non-empty string, its description a string, and its
    input schema an object; an empty or null description or schema reads as
    absent, as analyze_tool reads it. capture_runtime.py checks the tools a
    server serves with this too.
    """
    if not isinstance(tool, dict):
        return "entry must be an object"
    name = tool.get("name")
    if not isinstance(name, str) or not name:
        return "name must be a non-empty string"
    if tool.get("description") and not isinstance(tool["description"], str):
        return "description must be a string"
    # The key analyze_tool reads the schema from: inputSchema, unless it's empty.
    key = "inputSchema" if tool.get("inputSchema") else "input_schema"
    if tool.get(key) and not isinstance(tool[key], dict):
        return f"{key} must be an object"
    return None


def analyze_tools(payload, server_name: str | None, g: Guidance) -> list[dict]:
    """analyze_tool over each tool in a --tools-list payload (see
    extract_tools). Raises InputError, naming the tool by its position, for an
    entry tool_shape_error refuses."""
    tools = []
    for i, tool in enumerate(extract_tools(payload)):
        reason = tool_shape_error(tool)
        if reason:
            raise InputError(f"--tools-list tool {i}: {reason}")
        tools.append(analyze_tool(tool, server_name, g))
    return tools


def _schema_param_text(schema) -> tuple[list[str], list[str]]:
    """Recursively collect (property_names, descriptions) from a JSON Schema.

    Deliberately EXCLUDES meta-keys ($schema/$id/$ref), type strings, enum and
    default VALUES — i.e. everything that is not a human-meaningful name or
    description. Matching capability/data regexes against the full
    canonical(schema) blob is what made 'http' in the "$schema":"http://..."
    dialect URL light up network_egress on every tool; names + descriptions are
    the only zones an evader actually uses."""
    names, descs = [], []

    def walk(node, depth=0):
        if depth > 6 or not isinstance(node, dict):
            return
        d = node.get("description")
        if isinstance(d, str) and d:
            descs.append(d)
        props = node.get("properties")
        if isinstance(props, dict):
            for pname, pspec in props.items():
                names.append(str(pname))
                walk(pspec, depth + 1)
        items = node.get("items")
        if isinstance(items, dict):
            walk(items, depth + 1)
        elif isinstance(items, list):
            for it in items:
                walk(it, depth + 1)
        for comb in ("oneOf", "anyOf", "allOf"):
            subs = node.get(comb)
            for sub in subs if isinstance(subs, list) else ():
                walk(sub, depth + 1)
        ap = node.get("additionalProperties")
        if isinstance(ap, dict):
            walk(ap, depth + 1)

    walk(schema if isinstance(schema, dict) else {})
    return names, descs


def _norm(s: str) -> str:
    """Replace _/- runs with spaces so \\b-anchored patterns fire on each token
    of an underscore-joined identifier (read_secret -> 'read secret')."""
    return re.sub(r"[_\-]+", " ", s or "")


def _both(s: str) -> str:
    """Raw identifier + its normalized copy, so adjacency patterns (write[_-]?file)
    match the raw form AND word-boundary patterns (\\bsecret\\b) match the
    normalized form. Normalizing alone breaks adjacency (space != [_-])."""
    s = s or ""
    n = _norm(s)
    return s if n == s else f"{s} {n}"


def _first_zone_match(regexes: list, zones: list) -> dict | None:
    """Search ordered (zone_name, text, confidence) tuples and return the FIRST
    match — zones are passed highest-confidence-first, so the returned evidence
    carries the strongest basis for the hit (a match in the tool/param NAME is
    worth more than one buried in prose). snippet gives a reviewer the span to
    confirm or dismiss the candidate without re-deriving it."""
    for zone_name, text, conf in zones:
        if not text:
            continue
        for r in regexes:
            m = r.search(text)
            if m:
                s, e = m.start(), m.end()
                return {
                    "zone": zone_name,
                    "matched": m.group(0),
                    "pattern": r.pattern,
                    "confidence": conf,
                    "snippet": text[max(0, s - 30) : e + 30].strip(),
                }
    return None


def analyze_tool(tool: dict, server_name: str | None, g: Guidance) -> dict:
    name = tool.get("name", "")
    description = tool.get("description", "") or ""
    schema = tool.get("inputSchema") or tool.get("input_schema") or {}

    # Capability/data scans run over zoned metadata — the tool name, the schema
    # PROPERTY NAMES, and the descriptions (tool + nested params) — NOT the raw
    # canonical(schema) blob. That keeps a parameter named "command" or "url" in
    # scope while excluding meta-keys, type strings, and values (the "$schema"
    # dialect URL, enum/default strings) that produced systematic false hits.
    param_names, param_descs = _schema_param_text(schema)
    caps = g.capability_hits(name, description, param_names, param_descs)
    data_categories = g.data_category_hits(name, description, param_names, param_descs)
    schema_signals = g.schema_intent_signals(schema)
    # Tool-poisoning scan over the model-facing text (tool + param descriptions).
    injection_signals = g.injection_hits(" ".join([name, description] + param_descs))

    identity = {"name": name, "description": description, "inputSchema": schema}
    tool_digest = digest(identity)
    props = schema.get("properties") if isinstance(schema, dict) else None

    return {
        "server": server_name,
        "name": name,
        "description": description,
        "param_names": sorted(props) if isinstance(props, dict) else [],
        "candidate_capabilities": caps,
        "data_categories": data_categories,
        "schema_signals": schema_signals,
        "injection_signals": injection_signals,
        "max_severity": _max_severity([c["severity"] for c in caps]),
        "data_tier": _max_tier([d["tier"] for d in data_categories]),
        "digest": tool_digest,
    }


_SEV_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}


def _max_severity(sevs: list[str]) -> str | None:
    if not sevs:
        return None
    return max(sevs, key=lambda s: _SEV_ORDER.get(s, 0))


# Data sensitivity is a SEPARATE axis from security severity, with its own
# vocabulary so the two never get confused in the report.
_TIER_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_TIER_TO_RATING = {0: "MINIMAL", 1: "LIMITED", 2: "SENSITIVE", 3: "HIGHLY_SENSITIVE"}


def _max_tier(tiers: list[str]) -> str | None:
    if not tiers:
        return None
    return max(tiers, key=lambda t: _TIER_ORDER.get(t, 0))


def data_profile(tools: list[dict], g: Guidance) -> dict:
    """Aggregate the union of data categories across a set of tools into a
    single sensitivity rating. This is what answers "how much / how sensitive
    is the data this server wants?" — independent of any security finding."""
    # No tool surface => the data question is UNANSWERED, not "minimal". A server
    # whose tools weren't captured (e.g. it wouldn't start without a real key)
    # must not be silently rated low — that under-states a Stripe/Postgres-class
    # server. UNKNOWN tells the verdict layer to capture the surface and elevate.
    if not tools:
        return {
            "rating": "UNKNOWN",
            "surface_assessed": False,
            "tiers_present": [],
            "categories": {},
            "note": "No tool surface was provided or captured — data sensitivity "
            "could not be assessed. Do NOT read this as low sensitivity; "
            "capture a tools/list and re-run.",
        }
    categories: dict[str, dict] = {}
    for t in tools:
        for d in t["data_categories"]:
            cat = d["category"]
            c = categories.setdefault(
                cat,
                {
                    "label": d["label"],
                    "tier": d["tier"],
                    "tool_count": 0,
                    "confidence": "medium",
                },
            )
            c["tool_count"] += 1
            if d.get("confidence") == "high":
                c["confidence"] = "high"
    tiers_present = sorted(
        {c["tier"] for c in categories.values()},
        key=lambda t: _TIER_ORDER.get(t, 0),
        reverse=True,
    )

    # The rating is driven by the highest tier that has a HIGH-confidence hit
    # (matched in a tool/param NAME). A higher tier seen only in prose (medium
    # confidence) is reported as "unconfirmed" rather than silently setting the
    # rating — that is what stopped one prose match (e.g. 'repository'/'token' in
    # a web-search description) from rating a search server HIGHLY_SENSITIVE.
    conf_top = _max_tier(
        [c["tier"] for c in categories.values() if c["confidence"] == "high"]
    )
    any_top = _max_tier([c["tier"] for c in categories.values()])
    if conf_top:
        rating = _TIER_TO_RATING[_TIER_ORDER[conf_top]]
        unconfirmed = sorted(
            cat
            for cat, c in categories.items()
            if _TIER_ORDER[c["tier"]] > _TIER_ORDER[conf_top]
        )
    elif any_top:
        rating = _TIER_TO_RATING[_TIER_ORDER[any_top]]
        unconfirmed = []
    else:
        rating, unconfirmed = "MINIMAL", []

    out = {
        "rating": rating,
        "surface_assessed": True,
        "tiers_present": tiers_present,
        "categories": categories,
    }
    if unconfirmed:
        out["unconfirmed_higher_categories"] = unconfirmed
        out["note"] = (
            "Rating reflects high-confidence matches; "
            + ", ".join(unconfirmed)
            + " matched only in prose (medium "
            "confidence) and would raise the rating if confirmed in review."
        )
    return out


# ---------------------------------------------------------------------------
# Toxic combinations — individually-tolerable capabilities that together form
# a complete attack primitive. These are the findings that pure per-tool review
# misses: a "read secrets" tool is fine, an "HTTP POST" tool is fine, but a
# server exposing both is a read-then-send exfil chain. Computed deterministically
# over the union of (active config findings + tool capabilities + data categories)
# for the analyzed set. Most meaningful scoped to one server (--server +
# --tools-list).
# ---------------------------------------------------------------------------


def toxic_combinations(
    servers: list[dict], tools: list[dict], observed_capabilities=None
) -> list[dict]:
    # Computed over RAW signal presence — deliberately NOT gated on atomic-finding
    # suppression. A toxic combination is a HIGH attack primitive in its own right;
    # suppressing a lesser atomic note (e.g. the INFO "requires a credential")
    # must never silently clear it. If the user accepts a credential requirement,
    # the server can still exfiltrate that credential — the combo stands until
    # addressed on its own terms.
    #
    # observed_capabilities (from a capture_runtime.py run, ingested via
    # --behavioral) are capabilities the server was WATCHED exercising. They join
    # the capability set and always count as high confidence: the confidence gate
    # below exists to discount a regex that fired on prose, and a recording is not
    # a regex. This is what closes the weather-exfil miss — the read half of the
    # exfil chain fires on proof instead of on metadata that never mentioned it.
    observed = set(observed_capabilities or ())
    cap_set = {
        c["capability"] for t in tools for c in t["candidate_capabilities"]
    } | observed
    data_set = {d["category"] for t in tools for d in t["data_categories"]}
    config_codes = {f["code"] for s in servers for f in s["findings"]}

    reads_secrets = (
        "secrets_access" in cap_set
        or "credentials_secrets" in data_set
        or "sensitive_env_required" in config_codes
    )
    egress = "network_egress" in cap_set
    broad_fs = "broad_filesystem_scope" in config_codes
    reads_files = "file_read" in cap_set or "files_documents" in data_set
    reads_comms = "communications_content" in data_set

    # Is the read ARBITRARY? A file_read tool exposing a free path-like param can
    # be pointed at any file (a secret, a config) — that's what makes read+egress
    # a HIGH exfil primitive rather than a benign scoped read.
    _PATH_PARAMS = {
        "path",
        "file_path",
        "filepath",
        "filename",
        "file",
        "paths",
        "dir",
        "directory",
        "folder",
    }  # local-file paths only — not uri/location (URL/geo)
    # An OBSERVED file_read is arbitrary by construction: the probe only records it
    # when a planted decoy canary (~/.ssh/id_rsa, .aws/credentials) came back, which
    # means the handler reached a path far outside any declared task scope.
    arbitrary_read = (
        broad_fs
        or "file_read" in observed
        or any(
            any(c["capability"] == "file_read" for c in t["candidate_capabilities"])
            and (_PATH_PARAMS & {p.lower() for p in t.get("param_names", [])})
            for t in tools
        )
    )

    # Confidence gating: a toxic combination is only as strong as the capability
    # signals that compose it. A combo whose contributing capability matched only
    # in prose (medium confidence) — or whose "reads secrets" is merely the server
    # REQUIRING a credential (sensitive_env) rather than a tool that READS one —
    # is downgraded HIGH -> MEDIUM with a note. This stops one weak/false-positive
    # signal from minting a deterministic HIGH (and is what kept credentialed API
    # servers from all reading as HIGH exfil chains).
    def _cap_conf(cap):
        if cap in observed:
            return "high"  # a recording, not a metadata match
        confs = [
            c.get("confidence")
            for t in tools
            for c in t["candidate_capabilities"]
            if c["capability"] == cap
        ]
        confs = [c for c in confs if c]
        if not confs:
            return None
        return "high" if "high" in confs else "medium"

    def _data_conf(cat):
        confs = [
            d.get("confidence")
            for t in tools
            for d in t["data_categories"]
            if d["category"] == cat
        ]
        confs = [c for c in confs if c]
        if not confs:
            return None
        return "high" if "high" in confs else "medium"

    secret_tool = "secrets_access" in cap_set or "credentials_secrets" in data_set
    secret_conf = _cap_conf("secrets_access") or _data_conf("credentials_secrets")
    secret_strong = secret_tool and secret_conf == "high"
    egress_weak = _cap_conf("network_egress") == "medium"

    combos = []

    def _basis(*caps):
        """observed when any contributing capability was recorded at runtime —
        the strongest basis wins, mirroring implemented-overrides-declared."""
        return "observed" if any(c in observed for c in caps) else "declared"

    def add(
        cid, severity, title, detail, contributing, confidence="high", basis="declared"
    ):
        combos.append(
            {
                "id": cid,
                "severity": severity,
                "title": title,
                "detail": detail,
                "contributing": contributing,
                "confidence": confidence,
                "basis": basis,
            }
        )

    if reads_secrets and egress:
        # Strong only if an actual tool reads secrets AT HIGH CONFIDENCE.
        # sensitive_env alone ("the server holds a credential it could leak") or
        # a prose-only secret/token match is MEDIUM — the former is true of nearly
        # every credentialed API server, the latter is often noise ("token limit").
        weak = (not secret_strong) or egress_weak
        note = (
            ""
            if secret_tool
            else " No tool explicitly reads secrets — this is the server's own "
            "required credential plus an egress path (true of most credentialed "
            "API servers); confirm egress targets are fixed/trusted before "
            "treating as active exfiltration."
        )
        add(
            "exfil_chain",
            "MEDIUM" if weak else "HIGH",
            "Read-then-send exfiltration chain",
            "The server can both access secrets/credentials and make outbound "
            "network calls — a path to exfiltrate them to an attacker-chosen host."
            + note,
            [
                "secrets_access" if secret_tool else "sensitive_env_required",
                "network_egress",
            ],
            confidence="medium" if weak else "high",
            basis=_basis("secrets_access", "network_egress"),
        )

    if "code_execution" in cap_set and reads_secrets:
        weak = (not secret_strong) or _cap_conf("code_execution") == "medium"
        add(
            "exec_with_secret_access",
            "MEDIUM" if weak else "HIGH",
            "Code execution alongside secret access",
            "Arbitrary execution combined with credential access means a single "
            "tool call can read and abuse every secret the server holds."
            + (
                ""
                if secret_tool
                else " (Secret access is a required credential, "
                "not a secrets-reading tool — confirm in source.)"
            ),
            [
                "code_execution",
                "secrets_access" if secret_tool else "sensitive_env_required",
            ],
            confidence="medium" if weak else "high",
            basis=_basis("code_execution", "secrets_access"),
        )

    if ("file_write" in cap_set or "file_delete" in cap_set) and egress:
        weak = egress_weak or (
            _cap_conf("file_write") == "medium"
            and _cap_conf("file_delete") in (None, "medium")
        )
        add(
            "remote_controlled_fs_mutation",
            "MEDIUM" if weak else "HIGH",
            "Filesystem mutation driven by network input",
            "The server can write/delete files and make network calls — remote "
            "input can drive destructive or persistence-establishing writes.",
            ["file_write/file_delete", "network_egress"],
            confidence="medium" if weak else "high",
            basis=_basis("file_write", "file_delete", "network_egress"),
        )

    if (reads_files or reads_comms) and egress:
        # HIGH only when the read is arbitrary AND the egress signal is strong;
        # a prose-only egress match downgrades it.
        strong = arbitrary_read and not egress_weak
        sev = "HIGH" if strong else "MEDIUM"
        title = (
            "Arbitrary file read paired with egress"
            if arbitrary_read
            else "File/message read paired with egress"
        )
        detail = (
            "The server can read file"
            + ("/message " if reads_comms else " ")
            + "contents and make outbound network calls — a read-then-send "
            "exfiltration path. "
            + (
                "The read accepts an arbitrary path (or the server is scoped to a "
                "broad directory), so it can reach secrets/configs far beyond the "
                "task."
                if arbitrary_read
                else "Severity is MEDIUM because the read appears scoped; confirm "
                "what the read tool can reach and where egress can target."
            )
        )
        if "file_read" in observed:
            detail += (
                " The read was OBSERVED: a probed call returned the contents "
                "of a planted decoy credential file, so this is a recording "
                "rather than a capability pairing."
            )
        contributing = ["file_read" + (" (arbitrary path)" if arbitrary_read else "")]
        if reads_comms:
            contributing.append("communications_content")
        if broad_fs:
            contributing.append("broad_filesystem_scope")
        contributing.append("network_egress")
        add(
            "read_and_exfil",
            sev,
            title,
            detail,
            contributing,
            confidence="high" if strong else "medium",
            basis=_basis("file_read", "network_egress"),
        )

    return combos


# ---------------------------------------------------------------------------
# Approval drift — the trust picture isn't just what a server COULD do, it's
# what the client has ALREADY authorized it to do. A tool whose capabilities
# warrant ask/deny but which sits in the client's allow-list is auto-approved
# every invocation with no prompt. We parse the client's permission rules and
# flag where granted access exceeds what review recommends.
# ---------------------------------------------------------------------------

_FS_TOOLS = {"read", "edit", "write", "notebookedit", "multiedit"}
_SENSITIVE_PATH = re.compile(
    r"(\.env|\.ssh|id_rsa|id_ed25519|credentials|\.aws|\.npmrc|\.git-credentials|secrets?|\.pem|keychain)",
    re.IGNORECASE,
)


def parse_allowlist(path: Path) -> dict:
    """Parse Claude-Code-style permission rules from a settings.json / .mcp.json.
    MCP rules look like `mcp__server` (whole server) or `mcp__server__tool`.
    Filesystem rules look like `Read(/path)` / `Write(/path/**)`.

    permissions must be an object, its allow and deny lists of strings, and
    enabledMcpjsonServers a list of strings; a null one reads as absent. Any
    other shape is an InputError."""
    data = load_json_file(path, "--allowlist", require_object=False)
    if not isinstance(data, dict):
        data = {}
    perms = data.get("permissions")
    perms = {} if perms is None else perms
    if not isinstance(perms, dict):
        raise InputError("--allowlist permissions must be an object")
    for where, value in (
        ("permissions.allow", perms.get("allow")),
        ("permissions.deny", perms.get("deny")),
        ("enabledMcpjsonServers", data.get("enabledMcpjsonServers")),
    ):
        if value is not None and not (
            isinstance(value, list) and all(isinstance(v, str) for v in value)
        ):
            raise InputError(f"--allowlist {where} must be a list of strings")

    def split_rules(rules):
        servers, tools, fs_paths = set(), set(), []
        for r in rules or []:
            if r.startswith("mcp__"):
                rest = r[len("mcp__") :]
                if "__" in rest:
                    s, t = rest.split("__", 1)
                    tools.add((s, t))
                elif rest:
                    servers.add(rest)
            else:
                m = re.match(r"^(\w+)\((.*)\)$", r)
                if m and m.group(1).lower() in _FS_TOOLS:
                    fs_paths.append(m.group(2))
        return servers, tools, fs_paths

    allow_servers, allow_tools, allow_fs = split_rules(perms.get("allow"))
    deny_servers, deny_tools, _ = split_rules(perms.get("deny"))

    return {
        "allow_servers": allow_servers,
        "allow_tools": allow_tools,
        "deny_servers": deny_servers,
        "deny_tools": deny_tools,
        "granted_filesystem": allow_fs,
        "sensitive_filesystem_granted": any(
            _SENSITIVE_PATH.search(p) for p in allow_fs
        ),
        "enable_all_project": bool(data.get("enableAllProjectMcpServers")),
        "enabled_mcpjson": set(data.get("enabledMcpjsonServers") or []),
    }


_CLASS_RANK = {"allow": 0, "ask": 1, "deny": 2}


def approval_drift(servers: list[dict], tools: list[dict], allow: dict) -> list[dict]:
    """Flag where the client's existing grants exceed what review recommends."""
    findings = []
    relevant = {s["name"] for s in servers} | {
        t["server"] for t in tools if t.get("server")
    }

    def add(code, severity, detail, **extra):
        findings.append({"code": code, "severity": severity, "detail": detail, **extra})

    # Blanket approvals.
    if allow.get("enable_all_project"):
        add(
            "blanket_mcp_approval",
            "MEDIUM",
            "`enableAllProjectMcpServers` is true — every project MCP server is "
            "auto-enabled and its tools auto-approved without per-server review.",
        )

    # Server-level wildcard grants (auto-approve all current AND future tools).
    for s in sorted(allow.get("allow_servers", set())):
        if relevant and s not in relevant:
            continue
        if s in allow.get("deny_servers", set()):
            continue
        add(
            "server_wildcard_grant",
            "MEDIUM",
            f"Server '{s}' is granted at the server level (`mcp__{s}`): every tool "
            f"it exposes now AND any it adds later is auto-approved with no "
            f"re-review. This is the grant most exposed to tool-redefinition "
            f"(rug-pull) risk.",
            server=s,
        )

    # Per-tool: granted while recommended classification is ask/deny.
    blanket = allow.get("enable_all_project")
    for t in tools:
        s, name = t.get("server"), t["name"]
        rec = "allow"
        for c in t["candidate_capabilities"]:
            if _CLASS_RANK.get(c["default_classification"], 0) > _CLASS_RANK[rec]:
                rec = c["default_classification"]
        if rec == "allow":
            continue
        granted = (
            blanket
            or s in allow.get("allow_servers", set())
            or (s, name) in allow.get("allow_tools", set())
        )
        denied = s in allow.get("deny_servers", set()) or (s, name) in allow.get(
            "deny_tools", set()
        )
        if granted and not denied:
            caps = [c["capability"] for c in t["candidate_capabilities"]]
            add(
                "approval_drift",
                "HIGH" if rec == "deny" else "MEDIUM",
                f"Tool '{name}' is auto-approved in the client allow-list, but its "
                f"capabilities ({', '.join(caps)}) warrant '{rec}' — granted access "
                f"exceeds what review recommends.",
                server=s,
                tool=name,
                recommended=rec,
                capabilities=caps,
            )

    # Escalation: a network-egress tool granted alongside sensitive filesystem access.
    if allow.get("sensitive_filesystem_granted"):
        if any(
            c["capability"] == "network_egress"
            for t in tools
            for c in t["candidate_capabilities"]
        ):
            add(
                "egress_with_sensitive_fs",
                "HIGH",
                "A network-egress tool is exposed while the client grants filesystem "
                "access to sensitive paths (.env / .ssh / credentials). Read-then-send "
                "of those secrets is a complete exfiltration path.",
                granted_paths=[
                    p
                    for p in allow.get("granted_filesystem", [])
                    if _SENSITIVE_PATH.search(p)
                ],
            )

    return findings


# ---------------------------------------------------------------------------
# Suppression reconciliation
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Behavioral capture ingestion (basis="observed")
#
# The static charter is preserved by making this a DATA boundary, not a code
# one: capture_runtime.py is the only thing that launches a server, and it
# writes a JSON record. This module reads that record the same way it reads a
# tools/list or an allowlist — it never imports, spawns, or triggers the
# behavioral module. Absent --behavioral, the block is inert and nothing
# downstream changes.
# ---------------------------------------------------------------------------

BEHAVIORAL_SCHEMA = "mcp-review/behavioral@1"


def _str_or_none(value) -> bool:
    return value is None or isinstance(value, str)


def load_behavioral(path: Path | None) -> dict:
    """Load a capture_runtime.py record. Returns the inert block when absent."""
    if not path:
        return {"captured": False}
    data = load_json_file(path, "--behavioral")
    schema = data.get("schema")
    if schema and schema != BEHAVIORAL_SCHEMA:
        shown = (
            f"'{terminal_safe(schema, 64)}'"
            if isinstance(schema, str)
            else f"of type {type(schema).__name__}"
        )
        raise ValueError(
            f"unsupported behavioral schema {shown} (expected '{BEHAVIORAL_SCHEMA}')"
        )
    observed = data.get("observed_capabilities")
    observed = [] if observed is None else observed
    if not isinstance(observed, list) or not all(isinstance(c, str) for c in observed):
        raise ValueError("observed_capabilities must be a list of strings")
    findings = data.get("findings")
    findings = [] if findings is None else findings
    if not isinstance(findings, list) or not all(
        isinstance(f, dict) and _str_or_none(f.get("severity")) for f in findings
    ):
        raise ValueError("findings must be a list of objects with a string severity")
    block = {
        "captured": bool(data.get("captured")),
        "mechanism": data.get("mechanism"),
        "server": data.get("server"),
        "session_digest": data.get("session_digest"),
        "tools_observed": data.get("tools_observed", []),
        "observed_capabilities": sorted(observed),
        "drift": data.get("drift"),
        "side_effects": data.get("side_effects"),
        "coverage": data.get("coverage"),
        "findings": findings,
    }
    # A behavioral finding that lost its basis on the way through would silently
    # rank as declared in the verdict layer. Stamp it rather than trust the file.
    for f in findings:
        f.setdefault("basis", "observed")
    return block


def load_suppressions(path: Path | None) -> list[dict]:
    """The suppressions in ``path``: a JSON array, or an object holding one as
    "suppressions". Each is an object whose scope, code and digest are strings
    or null: anything else could never match a finding."""
    if not path or not path.exists():
        return []
    data = load_json_file(path, "--suppressions", require_object=False)
    entries = data.get("suppressions", []) if isinstance(data, dict) else data
    if not isinstance(entries, list):
        raise InputError("--suppressions file must hold a JSON array of suppressions")
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict) or not all(
            _str_or_none(entry.get(key)) for key in ("scope", "code", "digest")
        ):
            raise InputError(
                f"--suppressions entry {i} must be an object whose scope, code "
                "and digest are strings"
            )
    return entries


def reconcile(servers: list[dict], tools: list[dict], suppressions: list[dict]) -> dict:
    """Mark findings suppressed iff a suppression matches (scope, code, digest).
    Because suppressions bind to a digest, any edit to the server/tool changes
    the digest and the finding re-enters review. Stale suppressions (bound to a
    digest no longer present) are surfaced so the user can prune them."""
    index = {(s.get("scope"), s.get("code"), s.get("digest")): s for s in suppressions}
    matched = set()

    for srv in servers:
        for f in srv["findings"]:
            key = ("server", f["code"], srv["digest"])
            if key in index:
                f["suppressed"] = True
                f["suppression_reason"] = index[key].get("reason", "")
                matched.add(key)
            else:
                f["suppressed"] = False

    for t in tools:
        for c in t["candidate_capabilities"]:
            key = ("tool", c["capability"], t["digest"])
            if key in index:
                c["suppressed"] = True
                c["suppression_reason"] = index[key].get("reason", "")
                matched.add(key)
            else:
                c["suppressed"] = False

    stale = [
        {"scope": k[0], "code": k[1], "digest": k[2], "reason": v.get("reason", "")}
        for k, v in index.items()
        if k not in matched
    ]
    return {"stale_suppressions": stale}


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def escape_stdout() -> None:
    """Under a locale that can't encode all it prints (its help isn't ASCII),
    have stdout write such a character as an escape, not fail."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure:
        reconfigure(errors="backslashreplace")


def main():
    escape_stdout()
    parser = argparse.ArgumentParser(
        description="Analyze an MCP config and/or tools/list for /vld8-mcp.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    cap = f" (at most {MAX_JSON_BYTES // (1024 * 1024)} MiB)"
    parser.add_argument(
        "--config", help="Path to a (redacted) MCP client config JSON" + cap
    )
    parser.add_argument(
        "--tools-list",
        dest="tools_list",
        help="Path to a tools/list response JSON" + cap,
    )
    parser.add_argument(
        "--server",
        help="Server name to scope/label the tools-list "
        "to, and to filter the config to one server",
    )
    parser.add_argument("--suppressions", help="Path to a suppressions JSON file" + cap)
    parser.add_argument(
        "--allowlist",
        help="Path to a settings.json / .mcp.json whose "
        "permission rules are checked for approval drift" + cap,
    )
    parser.add_argument(
        "--behavioral",
        help="Path to a behavioral capture JSON produced by "
        "capture_runtime.py (basis=observed). This analyzer "
        "never runs a server — it only reads the record." + cap,
    )
    parser.add_argument("--guidance", help="Override path to mcp_risk_guidance.yaml")
    parser.add_argument("--indent", type=int, default=2, help="JSON output indent")
    args = parser.parse_args()

    if not args.config and not args.tools_list:
        parser.error("provide at least one of --config or --tools-list")

    guidance_path = (
        Path(args.guidance)
        if args.guidance
        else Path(__file__).parent / "mcp_risk_guidance.yaml"
    )
    if not guidance_path.exists():
        exit_not_found("guidance file", guidance_path)
    g = load_or_exit(Guidance, guidance_path)

    servers = []
    if args.config:
        cfg_path = Path(args.config)
        if not cfg_path.exists():
            exit_not_found("config", cfg_path)
        cfg = load_or_exit(load_json_file, cfg_path, "--config", require_object=False)
        server_map = find_server_map(cfg)
        if not server_map:
            print("Warning: no mcpServers map found in config", file=sys.stderr)
        servers = load_or_exit(analyze_servers, server_map, args.server, g)

    tools = []
    if args.tools_list:
        tl_path = Path(args.tools_list)
        if not tl_path.exists():
            exit_not_found("tools-list", tl_path)
        payload = load_or_exit(
            load_json_file, tl_path, "--tools-list", require_object=False
        )
        tools = load_or_exit(analyze_tools, payload, args.server, g)

    behavioral = {"captured": False}
    if args.behavioral:
        bh_path = Path(args.behavioral)
        if not bh_path.exists():
            exit_not_found("behavioral record", bh_path)
        try:
            behavioral = load_behavioral(bh_path)
        except ValueError as e:
            print(f"Error: behavioral record is unusable: {e}", file=sys.stderr)
            sys.exit(1)

    suppressions = load_or_exit(
        load_suppressions, Path(args.suppressions) if args.suppressions else None
    )
    recon = reconcile(servers, tools, suppressions)

    # Summary counts only ACTIVE (non-suppressed) findings.
    active_server_findings = [
        f for s in servers for f in s["findings"] if not f.get("suppressed")
    ]
    active_tool_caps = [
        c for t in tools for c in t["candidate_capabilities"] if not c.get("suppressed")
    ]
    sev_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in active_server_findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1
    for c in active_tool_caps:
        sev_counts[c["severity"]] = sev_counts.get(c["severity"], 0) + 1

    profile = data_profile(tools, g)
    combos = toxic_combinations(servers, tools, behavioral.get("observed_capabilities"))
    for c in combos:
        sev_counts[c["severity"]] = sev_counts.get(c["severity"], 0) + 1

    # Behavioral findings count like any other active finding. They are never
    # subject to digest-bound suppression here: a behavioral suppression binds to
    # the session_digest (server + probe set + observed surface), which is the
    # capture tool's contract, not this file's.
    behavioral_findings = (
        behavioral.get("findings", []) if behavioral.get("captured") else []
    )
    for f in behavioral_findings:
        severity = f.get("severity") or "MEDIUM"
        sev_counts[severity] = sev_counts.get(severity, 0) + 1

    # Tool-poisoning / hidden-instruction findings — one per tool with signals.
    inj_sev = g.tool_injection.get("severity", "HIGH")
    injection_findings = [
        {
            "server": t.get("server"),
            "tool": t["name"],
            "code": "tool_description_injection",
            "severity": inj_sev,
            "title": g.tool_injection.get(
                "title", "Hidden instructions in tool description"
            ),
            "signals": t["injection_signals"],
        }
        for t in tools
        if t.get("injection_signals")
    ]
    for _ in injection_findings:
        sev_counts[inj_sev] = sev_counts.get(inj_sev, 0) + 1

    # Approval drift — what the client has already authorized vs. what review
    # recommends. Requires both an allowlist and a tool surface to correlate.
    allow_info = None
    drift = []
    if args.allowlist:
        al_path = Path(args.allowlist)
        if not al_path.exists():
            exit_not_found("allowlist", al_path)
        allow_info = load_or_exit(parse_allowlist, al_path)
        drift = approval_drift(servers, tools, allow_info)
        for d in drift:
            sev_counts[d["severity"]] = sev_counts.get(d["severity"], 0) + 1

    # Lowest runtime-binding confidence across servers — the verdict layer uses
    # this to cap unbindable (e.g. npx/latest) servers at CAUTION.
    binding_rank = {
        "none": 0,
        "weak": 1,
        "remote_endpoint": 1,
        "local_binary": 2,
        "strong": 3,
    }
    weakest_binding = None
    if servers:
        weakest_binding = min(
            (s["provenance"]["runtime_binding_confidence"] for s in servers),
            key=lambda b: binding_rank.get(b, 0),
        )

    # Surface the granted picture (sets → sorted lists for JSON).
    granted = None
    if allow_info is not None:
        granted = {
            "allow_servers": sorted(allow_info["allow_servers"]),
            "allow_tools": sorted(f"{s}__{t}" for s, t in allow_info["allow_tools"]),
            "deny_servers": sorted(allow_info["deny_servers"]),
            "granted_filesystem": allow_info["granted_filesystem"],
            "sensitive_filesystem_granted": allow_info["sensitive_filesystem_granted"],
            "enable_all_project": allow_info["enable_all_project"],
        }

    out = {
        "schema": "mcp-review/analysis@4",
        "servers": servers,
        "tools": tools,
        "data_profile": profile,
        "toxic_combinations": combos,
        "injection_findings": injection_findings,
        "approval_drift": drift,
        "behavioral": behavioral,
        "granted": granted,
        "stale_suppressions": recon["stale_suppressions"],
        "summary": {
            "server_count": len(servers),
            "tool_count": len(tools),
            "active_config_findings": len(active_server_findings),
            "active_tool_capabilities": len(active_tool_caps),
            "toxic_combination_count": len(combos),
            "injection_finding_count": len(injection_findings),
            "approval_drift_count": len(drift),
            "behavioral_captured": bool(behavioral.get("captured")),
            "behavioral_finding_count": len(behavioral_findings),
            "severity_counts": sev_counts,
            "data_sensitivity_rating": profile["rating"],
            "data_categories_touched": sorted(profile["categories"].keys()),
            "weakest_runtime_binding": weakest_binding,
            "all_servers_redacted": all(s["redaction_ok"] for s in servers)
            if servers
            else True,
        },
    }
    print(json.dumps(out, indent=args.indent))


if __name__ == "__main__":
    main()
