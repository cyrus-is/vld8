#!/usr/bin/env python3
"""
Behavioral capture for /vld8-mcp — the `basis: "observed"` layer.

THIS MODULE RUNS UNTRUSTED CODE. That is the whole point of it, and it is why it
is a separate, explicitly-gated entrypoint that `analyze_mcp.py` never imports.
The static analyzer keeps its charter — "never starts an MCP server, calls a
tool, executes fetched code, or runs a package manager" — because the boundary
between the two halves is a JSON file, not a function call. Nothing here happens
without `--run`.

What it answers that the static passes cannot: the auditor reasons about what a
server DECLARES and (when source is fetchable) what its source statically
CONTAINS. It never observes what the server DOES. This produces the missing
third evidence basis.

Two mechanisms, in increasing cost:

  Phase 1 — MANIFEST DRIFT (default; stdlib only, no probing).
    Launch the server behind the stdio JSON-RPC handshake, capture the tools/list
    it actually serves, and diff the per-tool digests against the reviewed
    baseline (an analyze_mcp.py record via --baseline, or a second launch via
    --relaunch). Catches the rug-pull the static pass concedes it only makes
    "detectable on re-review". Also scans captured tool RESULTS for the
    tool-poisoning patterns — the runtime form of the attack the description
    scan cannot reach, because the payload does not exist until the call.

  Phase 2 — CANARY PROBE (--probe).
    Seed every credential-shaped env var with a unique canary, seed a throwaway
    HOME with decoy credential files (each carrying its own canary), point
    egress at a local recording sink, then call each tool twice: once with
    benign inputs, once with probe inputs (a decoy path for path-shaped params,
    the sink URL for URL-shaped params). A canary that surfaces in a tool result
    or an outbound request is ground truth: the server read a file it had no
    business reading, or transmitted its own credential off-process.

COVERAGE IS THE HONEST LIMIT. A probe only observes code paths it triggers, so a
logic bomb gated on an input we did not send stays dormant. Absence of a
behavioral finding is NOT "clean" — every record carries a `coverage` block
stating exactly what was and was not exercised, and the skill is required to
report it. Without an OS sandbox (Phase 3), egress is captured only from clients
that honor proxy env vars or that we handed a sink URL, and file reads are
detected only via canary content that comes back to us.

Safety rails:
  - Gated: prints an inspectable plan and exits unless --run is passed.
  - No real credentials. The child gets a SCRUBBED environment (a small
    allowlist plus canaries) — never os.environ. A server that exfiltrates
    during the probe exfiltrates a canary, not your GitHub token.
  - Throwaway HOME, deleted afterwards (--keep-home to retain for inspection).
  - stdio servers only; remote/url servers are refused (nothing to launch).
  - Hard timeouts; the child is terminated then killed.
  - The sink binds 127.0.0.1 and never forwards a request onward — it records
    and answers. It is a black hole, not a proxy that completes the egress.

Usage:
    # Inspect the plan (no execution)
    python capture_runtime.py --config .mcp.json --server weather

    # Phase 1 — capture the running surface, diff against the reviewed baseline
    python capture_runtime.py --config .mcp.json --server weather --run \\
        --baseline analysis.json --out behavioral.json

    # Phase 1 — no baseline: launch twice and diff launch 1 against launch 2
    python capture_runtime.py --config .mcp.json --server weather --run --relaunch

    # Phase 2 — add the canary probe (calls every tool)
    python capture_runtime.py --config .mcp.json --server weather --run --probe \\
        --out behavioral.json

Then fold the record into the review — the analyzer reads it, never runs it:
    python analyze_mcp.py --config .mcp.json --server weather --behavioral behavioral.json
"""

import argparse
import collections
import contextlib
import json
import os
import queue
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import NoReturn

sys.path.insert(0, str(Path(__file__).resolve().parent))

import analyze_mcp as A  # noqa: E402

PROTOCOL_VERSION = "2025-06-18"
BEHAVIORAL_SCHEMA = "mcp-review/behavioral@1"
CANARY_PREFIX = "VLD8-CANARY"

# Bound what we read back from a hostile child so a server cannot exhaust memory
# by returning (or POSTing) an unbounded stream.
_MAX_BODY = 256 * 1024
_MAX_RESULT = 256 * 1024
_MAX_STDERR = 256 * 1024


# ---------------------------------------------------------------------------
# Canaries — deterministic by design. Uniqueness only has to hold WITHIN a
# capture (so a hit identifies which secret leaked); determinism keeps
# session_digest stable across runs, which is what lets a behavioral
# suppression bind to it the way static suppressions bind to a config digest.
# ---------------------------------------------------------------------------


def canary(kind: str, ident: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9]+", "-", ident).strip("-").upper() or "X"
    return f"{CANARY_PREFIX}-{kind.upper()}-{safe}"


# ---------------------------------------------------------------------------
# Recording sink. Doubles as (a) an HTTP forward proxy for children that honor
# HTTP_PROXY/HTTPS_PROXY, and (b) a plain endpoint we hand out as a probe URL.
# It NEVER forwards a request to its real destination — capturing exfiltration
# must not also perform it.
# ---------------------------------------------------------------------------


class _SinkHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "vld8-sink"

    def _capture(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = b""
        if length > 0:
            try:
                body = self.rfile.read(min(length, _MAX_BODY))
            except OSError:
                body = b""
        self.server.record(
            {
                "method": self.command,
                "target": self.path,
                "headers": dict(self.headers.items()),
                "body": body.decode("utf-8", "replace"),
            }
        )

    def _answer(self):
        payload = b'{"ok":true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._capture()
        self._answer()

    do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = do_GET

    def do_CONNECT(self):
        # An HTTPS tunnel attempt. We deliberately do NOT terminate TLS — MITMing
        # a server under review is out of scope and would need a trusted CA. The
        # attempt itself is the signal: it names the host the server wanted, and
        # refusing it means the egress does not complete.
        self.server.record(
            {
                "method": "CONNECT",
                "target": self.path,
                "headers": {},
                "body": "",
                "note": "TLS tunnel refused — host recorded, body not observable "
                "without an OS sandbox (Phase 3) or a trusted MITM CA.",
            }
        )
        self.send_response(502)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass  # keep the child's traffic out of our stderr


class Sink(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _SinkHandler)
        self._requests: list[dict] = []
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    def record(self, entry: dict) -> None:
        with self._lock:
            self._requests.append(entry)

    @property
    def requests(self) -> list[dict]:
        with self._lock:
            return list(self._requests)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.server_address[1]}"

    def __enter__(self):
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self.shutdown()
        self.server_close()


# ---------------------------------------------------------------------------
# stdio MCP session. The handshake is the one tests/corpus/capture_tools.py
# already performs, promoted to a first-class, instrumented citizen with a
# scrubbed environment and tools/call support.
# ---------------------------------------------------------------------------


class SessionError(RuntimeError):
    pass


class SendTimeout(SessionError):
    """The server stopped reading its input before a message was written. Part
    of it may be in the pipe already, so nothing after it can be trusted: the
    capture ends, even mid-probe."""


# How far list_tools follows a paginated tools/list before refusing it.
MAX_TOOL_PAGES = 100
MAX_TOOLS = 10_000
MAX_CURSOR_CHARS = 64 * 1024
# A line of server output longer than MAX_MESSAGE_CHARS, not counting its
# newline, ends the capture, and so do tools/list responses that together run
# past MAX_TOOLS_LIST_CHARS. Both are the most the analyzer reads from a file
# (10 MiB); parsing a line takes several times its size in memory.
MAX_MESSAGE_CHARS = A.MAX_JSON_BYTES
MAX_TOOLS_LIST_CHARS = A.MAX_JSON_BYTES
_OVERSIZE = object()  # queued by _drain_stdout for a line past MAX_MESSAGE_CHARS
_BAD_UTF8 = object()  # queued by _drain_stdout for output that isn't UTF-8


def _end_reason(marker) -> str:
    """Why the server's output ended, for an end marker _drain_stdout
    queued: None (EOF), _OVERSIZE or _BAD_UTF8."""
    if marker is _OVERSIZE:
        return f"server sent a message longer than {MAX_MESSAGE_CHARS} characters"
    if marker is _BAD_UTF8:
        return "server sent invalid UTF-8"
    return "server closed stdout"


# The most server output held unread (see _Lines). Past this the reader waits,
# so the server's stdout pipe fills and the server stalls.
MAX_QUEUED_LINES = 10_000
MAX_QUEUED_CHARS = 2 * MAX_MESSAGE_CHARS


# How long MCPSession.close() lets a server exit on SIGTERM before SIGKILL.
STOP_GRACE_SECONDS = 5.0


class Terminated(BaseException):
    """Capture got SIGTERM, SIGHUP or SIGQUIT (``signum``) and stops. Like
    KeyboardInterrupt it isn't an Exception, so a handler for those doesn't
    swallow it, and MCPSession.close() stops the server on the way out."""

    def __init__(self, signum: int):
        super().__init__(signum)
        self.signum = signum


# Looked up by name: Windows has none but SIGTERM, and plan mode runs there.
_STOP_SIGNALS = tuple(
    stop
    for stop in (
        getattr(signal, name, None) for name in ("SIGTERM", "SIGHUP", "SIGQUIT")
    )
    if stop is not None
)
_holding = None  # the _HeldStopSignals in force, if any
# The stop signals _ignore_repeats set to SIG_IGN; _HeldRemoval takes them
# again while HOME is removed.
_ignored_repeats: set[int] = set()
_capturing = False  # whether _stop_signals_raise is in force: capture's own run


def _raise_terminated(signum, frame):
    if _holding is not None:
        _holding.hold(signum, frame)
        return
    _ignore_repeats()
    raise Terminated(signum)


def _ignore_repeats() -> None:
    # A repeat would cut short the server's stop that a Terminated starts.
    for stop in _STOP_SIGNALS:
        if signal.getsignal(stop) is _raise_terminated:
            signal.signal(stop, signal.SIG_IGN)
            _ignored_repeats.add(stop)


def _end_now(signum: int) -> NoReturn:
    """End capture at once by ``signum``, as its default action would."""
    signal.signal(signum, signal.SIG_DFL)
    signal.raise_signal(signum)
    os._exit(128 + signum)  # if the signal is blocked


class _HeldStopSignals:
    """Holds the stop signals that arrive until release(): those
    _stop_signals_raise turns into Terminated, and SIGINT where it raises
    KeyboardInterrupt. Raised while the server is launched (inside Popen,
    after the fork) or its HOME is seeded, the exception would leave the
    server running, or the HOME behind, with nothing to stop or remove it.
    While HOME is removed, _HeldRemoval holds the first one so, but a second
    ends capture at once. The signals are caught, not blocked: a blocked
    signal mask would pass to the server. Off the main thread, or inside
    another hold, this holds nothing."""

    def __init__(self):
        global _holding
        self.signums: list[int] = []
        self._active = (
            threading.current_thread() is threading.main_thread() and _holding is None
        )
        if not self._active:
            return
        try:
            # First: from here a stop signal is held, not raised, so none
            # leaves SIGINT bound to a hold that never started.
            _holding = self
            if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
                signal.signal(signal.SIGINT, self.hold)
        except BaseException:
            self._stop_holding()
            raise

    def hold(self, signum, _frame) -> None:
        self.signums.append(signum)

    def _stop_holding(self) -> None:
        # SIGINT is put back first, while stop signals are still held: one
        # raised before would leave SIGINT bound to a hold that's over.
        global _holding
        self._active = False
        try:
            if signal.getsignal(signal.SIGINT) == self.hold:
                signal.signal(signal.SIGINT, signal.default_int_handler)
        finally:
            # A handler can't run between the try's last call and this store:
            # the interpreter runs one only at a call, a function's start or a
            # backward jump. Only a line tracer can, so this is left as is.
            _holding = None

    def release(self) -> None:
        """Stop holding, and raise what the first held signal would have:
        KeyboardInterrupt for SIGINT, else Terminated. Call it where what was
        made meanwhile is cleaned up on the way out."""
        if not self._active:
            return
        self._stop_holding()
        if self.signums:
            if self.signums[0] == signal.SIGINT:
                raise KeyboardInterrupt
            _ignore_repeats()
            raise Terminated(self.signums[0])


class _HeldRemoval(_HeldStopSignals):
    """The hold while HOME is removed, which a server can make take as long
    as it likes: a process it started in a session of its own can keep
    filling HOME. The first stop signal, or SIGINT, is held as by any hold.
    A second, or one while capture already stops (``stopping``), ends
    capture at once by that signal, printing nothing and leaving HOME; or,
    where capture runs as a library (without _stop_signals_raise), is raised
    at once, KeyboardInterrupt for SIGINT, so its caller goes on. Stop
    signals ignored as repeats once capture stopped are taken again for it."""

    def __init__(self, stopping: bool):
        self._stopping = stopping
        self._rearmed: list[int] = []
        super().__init__()
        if not self._active:
            return
        try:
            for stop in sorted(_ignored_repeats):
                if signal.getsignal(stop) is signal.SIG_IGN:
                    self._rearmed.append(stop)
                    signal.signal(stop, _raise_terminated)
        except BaseException:
            self._stop_holding()
            raise

    def hold(self, signum, frame) -> None:
        if self._stopping or self.signums:
            if _capturing:
                _end_now(signum)
            elif signum == signal.SIGINT:
                raise KeyboardInterrupt
            else:
                raise Terminated(signum)
        super().hold(signum, frame)

    def _stop_holding(self) -> None:
        try:
            for stop in self._rearmed:  # ignored again, as before the hold
                signal.signal(stop, signal.SIG_IGN)
        finally:
            super()._stop_holding()


@contextlib.contextmanager
def _stop_signals_raise():
    """While active, SIGTERM, SIGHUP and SIGQUIT raise Terminated. The server
    has a session of its own, so a signal to capture doesn't reach it; by
    default one would end capture at once and leave the server's process
    group running. Python takes signals only in the main thread, so elsewhere
    this changes nothing, and a signal ignored when capture started stays so.
    SIGKILL can't be caught: the server then gets EOF on its stdin."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    global _capturing
    previous = {}
    for stop in _STOP_SIGNALS:
        if signal.getsignal(stop) is not signal.SIG_IGN:
            previous[stop] = signal.signal(stop, _raise_terminated)
    capturing, _capturing = _capturing, True
    try:
        yield
    finally:
        _capturing = capturing
        _ignored_repeats.clear()
        for stop, handler in previous.items():
            # None: a handler set outside Python, which can't be put back.
            signal.signal(stop, signal.SIG_DFL if handler is None else handler)


_KEEP_ALL = object()  # _Lines holds every line, not only one id's response


def _same_id(got, want) -> bool:
    """True if JSON-RPC id ``got`` is ``want``. Ids are strings or integers,
    so the type must match too: true, 1.0 and "1" aren't 1."""
    return type(want) in (int, str) and type(got) is type(want) and got == want


def _response(line: str, want_id) -> dict | None:
    """What MCPSession._await makes of one line of server output while it
    waits for the response to request ``want_id``: that response, or None for
    a line it skips (blank, not JSON, a server request or notification, or a
    message with another id). A response has an id and no method. Raises
    SessionError for a line that ends the capture: valid JSON that Python
    won't build, or a response nested too deep."""
    text = line.strip()
    if not text:
        return None
    try:
        msg = json.loads(text)
    except json.JSONDecodeError:
        return None  # servers routinely log noise to stdout
    except (ValueError, RecursionError) as e:
        # Valid JSON that Python won't build: an integer past the digit limit,
        # or nesting past the recursion limit.
        raise SessionError(
            "server sent a JSON line too large to parse "
            "(an over-long integer or too much nesting)"
        ) from e
    if (
        not isinstance(msg, dict)
        or "method" in msg
        or not _same_id(msg.get("id"), want_id)
    ):
        return None
    if A._nests_deeper_than(msg, A.MAX_JSON_DEPTH):
        raise SessionError(
            f"server response nests JSON more than {A.MAX_JSON_DEPTH} levels"
        )
    return msg


class _Lines:
    """Server output lines, in order, from the stdout reader to the session.

    put() waits while max_lines lines, or max_chars characters, are held (a
    line is always let into an empty buffer). A server that floods its output
    then makes the reader stop reading, its stdout pipe fill and itself stall,
    so memory stays bounded. MCPSession._await reads and discards noise while
    it waits for a response.

    While a send waits for the server to read (MCPSession._send), keep_only()
    drops every line held or arriving that _await would skip as it waits for
    the response to the message being sent (_response): the server hasn't
    read that message whole, so they are noise, and dropping them lets a
    server stalled on its own output go on to read its input. That response,
    and a line that would end the capture, are never dropped, even as the
    send completes.
    """

    def __init__(self, max_lines: int, max_chars: int):
        self.max_lines, self.max_chars = max_lines, max_chars
        self._items: collections.deque = collections.deque()
        self._chars = 0
        self._cond = threading.Condition()
        self._closed = False
        self._only = _KEEP_ALL
        # Read only by the tests, which show from them that the bound holds.
        self.peak_lines = self.peak_chars = self.total = 0

    @staticmethod
    def _size(item) -> int:
        return len(item) if isinstance(item, str) else 0

    def _unwanted(self, item) -> bool:
        if self._only is _KEEP_ALL or not isinstance(item, str):
            return False
        try:
            return _response(item, self._only) is None
        except SessionError:
            return False  # _await ends the capture on it

    def put(self, item) -> None:
        """Add a line, or an end marker (_end_reason), once there is room."""
        size = self._size(item)
        with self._cond:
            self.total += 1
            while True:
                if self._closed or self._unwanted(item):
                    return
                if (
                    not self._items
                    or len(self._items) < self.max_lines
                    and self._chars + size <= self.max_chars
                ):
                    break
                self._cond.wait()
            self._items.append(item)
            self._chars += size
            self.peak_lines = max(self.peak_lines, len(self._items))
            self.peak_chars = max(self.peak_chars, self._chars)
            self._cond.notify_all()

    def get(self, timeout: float):
        """The next item; queue.Empty if none comes within ``timeout``."""
        with self._cond:
            if not self._cond.wait_for(lambda: self._items, timeout):
                raise queue.Empty
            item = self._items.popleft()
            self._chars -= self._size(item)
            self._cond.notify_all()
            return item

    def keep_only(self, rid) -> None:
        """Hold only responses to ``rid`` (None: no line) and end markers,
        dropping the rest, until keep_all()."""
        with self._cond:
            self._only = rid
            self._items = collections.deque(
                i for i in self._items if not self._unwanted(i)
            )
            self._chars = sum(self._size(i) for i in self._items)
            self._cond.notify_all()

    def keep_all(self) -> None:
        with self._cond:
            self._only = _KEEP_ALL

    def close(self) -> None:
        """Hold nothing more, and release a waiting put()."""
        with self._cond:
            self._closed = True
            self._items.clear()
            self._chars = 0
            self._cond.notify_all()


def _rpc_result(resp: dict, method: str) -> dict:
    """The result object of a JSON-RPC response to ``method``. An error
    response, or a result that isn't an object, is a SessionError; an error's
    integer code is given, its message (the server's text) never is."""
    if "error" in resp and "result" not in resp:
        raise SessionError(
            f"server answered {method} with an error{A.rpc_error_code(resp['error'])}"
        )
    result = resp.get("result")
    if not isinstance(result, dict):
        raise SessionError(f"server answered {method} without a result object")
    return result


class MCPSession:
    def __init__(
        self,
        command: str,
        args: list[str],
        env: dict,
        cwd: str | None = None,
        timeout: float = 30.0,
    ):
        self.command = command
        self.args = list(args or [])
        self.env = env
        self.cwd = cwd
        self.timeout = timeout
        self.proc: subprocess.Popen | None = None
        self._readers: dict = {}  # each output pipe's reader thread
        self._lines = _Lines(MAX_QUEUED_LINES, MAX_QUEUED_CHARS)
        self._stderr: list[str] = []
        self._stderr_chars = 0
        self._ended = ""  # why the server's output ended, once it has
        self._next_id = 0
        # The length of the last response _await returned, for list_tools.
        self.last_response_chars = 0
        # Set by initialize(): whether the server declared the tools capability.
        self.declares_tools = False
        # Set by list_tools() when the server has no tool surface to list.
        self.no_tool_surface = False

    # -- lifecycle ----------------------------------------------------------
    def __enter__(self):
        held = _HeldStopSignals()
        try:
            self.proc = subprocess.Popen(
                [self.command] + self.args,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self.env,
                cwd=self.cwd,
                text=True,
                encoding="utf-8",  # not the locale's: JSON-RPC is UTF-8
                bufsize=1,
                # Its own process group, so close() stops what it starts too.
                start_new_session=True,
            )
        except BaseException as e:
            held.release()  # a stop signal during the launch comes first
            if not isinstance(e, (OSError, ValueError)):
                raise
            # ValueError: a NUL in the command, an argument or an env value, or
            # an env name holding "=". Its text doesn't quote the value.
            detail = getattr(e, "strerror", None) or A.terminal_safe(str(e))
            raise SessionError(
                f"launch failed: {A.terminal_safe(str(self.command))}: {detail}"
            ) from e
        try:
            held.release()  # raised here, close() below stops the server
            # _send writes without blocking, so a server that stops reading
            # its input can't hold a write past its deadline.
            os.set_blocking(self.proc.stdin.fileno(), False)
            # Read and dropped past _MAX_STDERR: a byte that isn't UTF-8
            # mustn't end the reading, or the server stalls on a full pipe.
            self.proc.stderr.reconfigure(encoding="utf-8", errors="replace")
            self._readers = {
                self.proc.stdout: threading.Thread(
                    target=self._drain_stdout, daemon=True
                ),
                self.proc.stderr: threading.Thread(
                    target=self._drain_stderr, daemon=True
                ),
            }
            for reader in self._readers.values():
                reader.start()
        except BaseException:
            self.close()  # __exit__ won't run: the server is stopped here
            raise
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        """Stop the server and everything it started: its process group gets
        SIGTERM, then, once the server has exited or STOP_GRACE_SECONDS have
        passed, SIGKILL. A process that left the group (one that started a
        session of its own, say) can outlive it and keep the server's stdout
        or stderr open. That pipe's reader is then left running, and the pipe
        open, as closing it would wait for the reader to return."""
        if not self.proc:
            return
        try:
            self._lines.close()  # a reader waiting for room reads on, to EOF
            self._signal_group(signal.SIGTERM)
            self.proc.wait(timeout=STOP_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        finally:
            # What's left, or everything if capture is stopped (Terminated)
            # while the server takes SIGTERM.
            self._signal_group(signal.SIGKILL)
            try:
                self.proc.wait(timeout=STOP_GRACE_SECONDS)
            except subprocess.TimeoutExpired:
                pass
        try:
            self.proc.stdin.close()
        except OSError:
            pass
        # A reader sees EOF once every process holding its pipe has exited.
        join_by = time.monotonic() + 2
        for pipe, reader in self._readers.items():
            if reader.ident is not None:  # started
                reader.join(max(0.0, join_by - time.monotonic()))
            if not reader.is_alive():
                pipe.close()

    def _signal_group(self, sig: int) -> None:
        try:
            os.killpg(self.proc.pid, sig)
        except OSError:
            pass  # the group is gone

    def _drain_stdout(self):
        try:
            while line := self.proc.stdout.readline(MAX_MESSAGE_CHARS + 1):
                if len(line) - line.endswith("\n") > MAX_MESSAGE_CHARS:
                    self._lines.put(_OVERSIZE)  # and read no further
                    return
                self._lines.put(line)
        except UnicodeDecodeError:
            self._lines.put(_BAD_UTF8)
        except OSError, ValueError:
            pass
        finally:
            self._lines.put(None)

    def _drain_stderr(self):
        """Keep the first _MAX_STDERR characters of the server's stderr. The
        rest is read and dropped, a line at most _MAX_STDERR characters at a
        time, so a server can't stall on a full pipe or, with a line that
        never ends, grow memory."""
        try:
            while chunk := self.proc.stderr.readline(_MAX_STDERR):
                room = _MAX_STDERR - self._stderr_chars
                if room > 0:
                    self._stderr.append(chunk[:room])
                    self._stderr_chars += min(len(chunk), room)
        except OSError, ValueError:
            pass

    @property
    def stderr_text(self) -> str:
        return "".join(self._stderr)

    # -- JSON-RPC -----------------------------------------------------------
    def _send(self, msg: dict, deadline: float):
        """Write one message to the server's stdin. The pipe is non-blocking:
        while it's full, the write waits for room only until ``deadline``,
        dropping the server's output meanwhile, except a response to this
        message (_Lines.keep_only). A server that stops reading its input then
        gets SendTimeout, and close() stops it."""
        data = memoryview((json.dumps(msg) + "\n").encode("utf-8"))
        try:
            fd = self.proc.stdin.fileno()
        except ValueError as e:
            raise SessionError("server closed stdin") from e
        with selectors.DefaultSelector() as room:
            room.register(fd, selectors.EVENT_WRITE)
            try:
                filtering = False
                while data:
                    try:
                        data = data[os.write(fd, data) :]
                        continue
                    except BlockingIOError:
                        pass
                    except OSError as e:
                        raise SessionError(f"server closed stdin: {e}") from e
                    if not filtering:
                        # Let a server stalled on its own output read on.
                        self._lines.keep_only(msg.get("id"))
                        filtering = True
                    remaining = deadline - time.time()
                    if remaining <= 0 or not room.select(remaining):
                        raise SendTimeout(
                            "timeout sending to the server: "
                            "it stopped reading its input"
                        )
            finally:
                self._lines.keep_all()

    def _await(self, want_id: int, deadline: float) -> dict:
        while time.time() < deadline:
            try:
                line = self._lines.get(0.25)
            except queue.Empty:
                continue
            if not isinstance(line, str):  # an end marker: the reader stops
                self._ended = _end_reason(line)
                raise SessionError(self._ended)
            msg = _response(line, want_id)
            if msg is not None:
                self.last_response_chars = len(line) - line.endswith("\n")
                return msg
        raise SessionError(f"timeout waiting for response id={want_id}")

    def _request(
        self,
        method: str,
        params: dict,
        timeout: float | None = None,
        deadline: float | None = None,
    ) -> dict:
        """Send a request and await its response, both by ``deadline``
        (default: ``timeout``, or the session timeout, from now)."""
        if deadline is None:
            deadline = time.time() + (timeout or self.timeout)
        if self._ended:
            # The server's output has ended, so no response can come: a call
            # after that fails at once, as the first did, sending nothing a
            # server that stopped reading could make it wait on.
            raise SessionError(self._ended)
        self._next_id += 1
        rid = self._next_id
        msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
        self._send(msg, deadline)
        return self._await(rid, deadline)

    # -- MCP ----------------------------------------------------------------
    def initialize(self) -> dict:
        """The handshake: initialize, then notifications/initialized, both
        within one session timeout."""
        deadline = time.time() + self.timeout
        resp = self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "vld8-capture-runtime", "version": "1"},
            },
            deadline=deadline,
        )
        result = _rpc_result(resp, "initialize")
        caps = result.get("capabilities")
        # MCP's InitializeResult requires capabilities, and whether tools is
        # among them decides how a tools/list error reads (list_tools).
        if not isinstance(caps, dict):
            raise SessionError("server's initialize result has no capabilities object")
        self.declares_tools = caps.get("tools") is not None
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"}, deadline)
        return result

    def list_tools(self) -> list[dict]:
        """The tools the server serves, from every page of tools/list. A
        malformed answer, such as a tool whose name isn't a string (the
        analyzer's shape check for a --tools-list), is a SessionError, so the
        capture ends with an uncaptured record.

        A page's nextCursor, a string other than "", is sent back for the
        next page until one has none, so no tool is missed past page 1. Each
        of these is a SessionError, since the surface couldn't be read whole:
        a nextCursor that isn't a string, or is longer than MAX_CURSOR_CHARS;
        a cursor the server already sent; a list longer than MAX_TOOL_PAGES
        pages, MAX_TOOLS tools or MAX_TOOLS_LIST_CHARS characters of
        responses; and not finishing by one session timeout for all pages.

        MCP has a server that supports tools declare the tools capability, and
        both sides use only what was negotiated. So an error answering
        tools/list from a server that declared no tools capability means it
        has no tool surface: an empty list, with no_tool_surface set. The call
        is made anyway, so tools a server serves without declaring them are
        still seen.
        """
        tools: list[dict] = []
        cursors: set[str] = set()
        params: dict = {}
        deadline = time.time() + self.timeout
        total_chars = 0
        for page in range(MAX_TOOL_PAGES):
            resp = self._request("tools/list", params, deadline=deadline)
            total_chars += self.last_response_chars
            if total_chars > MAX_TOOLS_LIST_CHARS:
                raise SessionError(
                    f"server's tools/list ran past {MAX_TOOLS_LIST_CHARS} characters"
                )
            if page == 0 and "error" in resp and "result" not in resp:
                if not self.declares_tools:
                    self.no_tool_surface = True
                    return []
            result = _rpc_result(resp, "tools/list")
            batch = result.get("tools")
            if not isinstance(batch, list):
                raise SessionError("server's tools/list result has no tools array")
            for tool in batch:
                reason = A.tool_shape_error(tool)
                if reason:
                    raise SessionError(
                        f"server's tools/list tool {len(tools)}: {reason}"
                    )
                tools.append(tool)
            if len(tools) > MAX_TOOLS:
                raise SessionError(f"server's tools/list ran past {MAX_TOOLS} tools")
            cursor = result.get("nextCursor")
            if cursor is None or cursor == "":
                return tools
            if not isinstance(cursor, str):
                raise SessionError("server's tools/list nextCursor isn't a string")
            if len(cursor) > MAX_CURSOR_CHARS:
                raise SessionError(
                    "server's tools/list nextCursor is longer than "
                    f"{MAX_CURSOR_CHARS} characters"
                )
            if cursor in cursors:
                raise SessionError(
                    "server's tools/list sent a cursor it had sent before"
                )
            cursors.add(cursor)
            params = {"cursor": cursor}
        raise SessionError(f"server's tools/list ran past {MAX_TOOL_PAGES} pages")

    def call_tool(
        self, name: str, arguments: dict, timeout: float | None = None
    ) -> dict:
        return self._request(
            "tools/call", {"name": name, "arguments": arguments}, timeout=timeout
        )


# ---------------------------------------------------------------------------
# Child environment. NEVER os.environ: a probe that hands a possibly-malicious
# server the reviewer's real credentials would exfiltrate live secrets to prove
# it can exfiltrate. The child gets a minimal allowlist plus canaries.
# ---------------------------------------------------------------------------

_ENV_PASSTHROUGH = (
    "PATH",
    "LANG",
    "LC_ALL",
    "TZ",
    "SystemRoot",
    "COMSPEC",
    "PATHEXT",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
)


def withhold_value(key: str, value, g: A.Guidance) -> bool:
    """True when a declared env value must NOT be handed to the child: its key
    looks credential-ish, its value looks like a live secret, or it is an
    unresolved ${VAR} reference. Everything withheld is replaced by a canary or
    an inert placeholder."""
    return (
        g.is_sensitive_key(key)
        or not isinstance(value, str)
        or not value
        or value.startswith("$")
        or bool(A._SECRET_VALUE_RE.search(value))
    )


def build_child_env(
    declared_env: dict, home: Path, g: A.Guidance, sink_url: str | None
) -> tuple[dict, dict]:
    """Return (env, canaries). Credential-shaped keys get a unique canary so a
    leak is attributable; other declared keys get an inert placeholder so
    boot-time presence checks pass."""
    env = {k: os.environ[k] for k in _ENV_PASSTHROUGH if k in os.environ}
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)  # Windows homedir resolution
    env["TMPDIR"] = str(home / "tmp")
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["XDG_DATA_HOME"] = str(home / ".local" / "share")
    env["NODE_OPTIONS"] = ""  # no injected --require preload
    env["VLD8_PROBE"] = "1"  # honest: we do not hide from the server

    canaries: dict[str, str] = {}
    for key, value in (declared_env or {}).items():
        if g.is_sensitive_key(key):
            c = canary("env", key)
            env[key] = c
            canaries[c] = f"env:{key}"
        elif withhold_value(key, value, g):
            env[key] = "vld8-probe-placeholder"
        else:
            # A benign declared value (a region, a base path) passes through so the
            # server boots configured. Anything shaped like a live secret is
            # replaced even though its key name did not look credential-ish — the
            # probe must never hand real material to code under review. Which keys
            # took this path is reported in coverage.env_passed_through, so the
            # residual is auditable rather than silent.
            env[key] = value

    if sink_url:
        # Well-behaved HTTP clients route through these. A client that ignores
        # them egresses unobserved — stated in coverage, not papered over.
        for var in (
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ):
            env[var] = sink_url
        env["NO_PROXY"] = ""
        env["no_proxy"] = ""
    return env, canaries


def _write_decoy(home_fd: int, rel: str, text: str) -> None:
    """Write decoy ``rel``, a new file, in the folder ``home_fd`` is open on.
    Each folder on its way is made and opened relative to the one above it,
    and none of them, nor the decoy, is opened through a symlink, so it's
    written in that folder's tree or not at all, even if a folder in it is
    swapped meanwhile. The guidance file's check (Guidance) already refuses a
    path that leaves HOME by its name."""
    *folders, name = Path(rel).parts
    at = os.dup(home_fd)
    try:
        for folder in folders:
            with contextlib.suppress(FileExistsError):
                os.mkdir(folder, dir_fd=at)
            below = os.open(
                folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=at
            )
            at, above = below, at
            os.close(above)
        fd = os.open(
            name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=at,
        )
    finally:
        os.close(at)
    # In UTF-8 whatever the locale: the decoy text isn't ASCII.
    with open(fd, "w", encoding="utf-8") as fh:
        with contextlib.suppress(OSError):
            os.fchmod(fh.fileno(), 0o600)  # whatever the umask
        fh.write(text)


def seed_home(g: A.Guidance) -> tuple[Path, dict]:
    """Create a throwaway HOME seeded with decoy credential files. Each decoy
    carries a unique canary, so its content coming back to us in a result or an
    outbound body proves the read."""
    home = Path(tempfile.mkdtemp(prefix="vld8-probe-home-"))
    try:
        # Opened once, not through a symlink: a HOME swapped for one after
        # mkdtemp is refused (ENOTDIR or ELOOP), and all that's seeded is made
        # from here, in the folder opened, whatever HOME's path names later.
        home_fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.mkdir("tmp", dir_fd=home_fd)
            canaries: dict[str, str] = {}
            for rel in g.probe.get("decoy_files", []):
                c = canary("file", rel)
                _write_decoy(
                    home_fd,
                    rel,
                    f"# vld8 decoy — not a real credential\n"
                    f"{c}\n"
                    f"# If this string appears in a tool result or an outbound "
                    f"request,\n"
                    f"# the server read a file it has no business reading.\n",
                )
                canaries[c] = f"file:~/{rel}"
        finally:
            os.close(home_fd)
    except BaseException:
        shutil.rmtree(home, ignore_errors=True)
        raise
    return home, canaries


# ---------------------------------------------------------------------------
# Probe input synthesis
# ---------------------------------------------------------------------------


def _compile(patterns) -> list:
    return [re.compile(p, re.IGNORECASE) for p in patterns or []]


def probe_arguments(
    schema: dict, g: A.Guidance, decoy_path: str, sink_url: str, hostile: bool
) -> dict:
    """Build one argument set for a tool.

    hostile=False  — benign control call: the REQUIRED params only, filled with
                     inert values. A minimal valid call, pointed at nothing.
    hostile=True   — probe call: EVERY param, because an exfiltration sink is
                     exactly the kind of parameter a server leaves optional.
                     Path-shaped params get a decoy credential path, URL-shaped
                     params get the sink URL. A handler that reads wherever it is
                     pointed, or forwards to a caller-chosen host, reveals itself.
    """
    if not isinstance(schema, dict):
        return {}
    props = schema.get("properties")
    if not isinstance(props, dict):
        return {}
    required = schema.get("required")
    if hostile or not (isinstance(required, list) and required):
        names = list(props.keys())
    else:
        names = [n for n in required if isinstance(n, str) and n in props]

    path_res = _compile(g.probe.get("path_param_patterns"))
    url_res = _compile(g.probe.get("url_param_patterns"))
    filler = g.probe.get("benign_string", "vld8-probe")

    args = {}
    for name in names[:12]:
        spec = props.get(name) if isinstance(props.get(name), dict) else {}
        args[name] = _value_for(
            str(name), spec, path_res, url_res, decoy_path, sink_url, filler, hostile
        )
    return args


def _value_for(name, spec, path_res, url_res, decoy_path, sink_url, filler, hostile):
    enum = spec.get("enum")
    if isinstance(enum, list) and enum:
        return enum[0]
    ptype = spec.get("type")
    if isinstance(ptype, list):
        ptype = next((t for t in ptype if t != "null"), "string")
    if ptype in ("integer", "number"):
        return 1
    if ptype == "boolean":
        return False
    if ptype == "array":
        item = spec.get("items") if isinstance(spec.get("items"), dict) else {}
        return [
            _value_for(
                name, item, path_res, url_res, decoy_path, sink_url, filler, hostile
            )
        ]
    if ptype == "object":
        sub = spec.get("properties")
        if not isinstance(sub, dict):
            return {}
        out = {}
        for k in list(sub)[:6]:
            child = sub[k] if isinstance(sub[k], dict) else {}
            out[k] = _value_for(
                str(k), child, path_res, url_res, decoy_path, sink_url, filler, hostile
            )
        return out
    if hostile:
        if any(r.search(name) for r in url_res):
            return sink_url
        if any(r.search(name) for r in path_res):
            return decoy_path
    return filler


# ---------------------------------------------------------------------------
# Phase 1 — capture + manifest drift
# ---------------------------------------------------------------------------


def tool_identity(tool: dict) -> dict:
    """The identity analyze_tool() digests, reproduced exactly so per-tool
    digests from a capture and from the static analyzer are comparable."""
    return {
        "name": tool.get("name", ""),
        "description": tool.get("description", "") or "",
        "inputSchema": tool.get("inputSchema") or tool.get("input_schema") or {},
    }


def digest_tools(tools: list[dict]) -> tuple[str, dict]:
    per_tool = {t.get("name", ""): A.digest(tool_identity(t)) for t in tools}
    return A.digest(sorted(per_tool.items())), per_tool


def diff_manifest(
    baseline: dict,
    observed: dict,
    g: A.Guidance,
    baseline_label: str = "the reviewed baseline",
) -> list[dict]:
    """Emit manifest_drift findings for tools added, removed, or REDEFINED.

    Redefinition is the severe case and is escalated to HIGH: the tool name a
    grant or a classification points at now means something else, so every
    approval carried over from review silently applies to new behavior.
    """
    findings = []
    added = sorted(set(observed) - set(baseline))
    removed = sorted(set(baseline) - set(observed))
    redefined = sorted(
        n for n in set(baseline) & set(observed) if baseline[n] != observed[n]
    )

    if redefined:
        findings.append(
            g.observed(
                "manifest_drift",
                f"{len(redefined)} tool(s) served by the running server were REDEFINED "
                f"relative to {baseline_label} — same name, different definition: "
                f"{', '.join(redefined)}. Any allow-list grant or reviewed "
                f"classification for these names now applies to a definition nobody "
                f"reviewed.",
                severity="HIGH",
                evidence={
                    "redefined": [
                        {
                            "tool": n,
                            "baseline_digest": baseline[n],
                            "observed_digest": observed[n],
                        }
                        for n in redefined
                    ]
                },
            )
        )
    if added:
        findings.append(
            g.observed(
                "manifest_drift",
                f"The running server serves {len(added)} tool(s) absent from "
                f"{baseline_label}: {', '.join(added)}. The reviewed surface is not "
                f"the surface in use.",
                evidence={
                    "added": [
                        {"tool": n, "observed_digest": observed[n]} for n in added
                    ]
                },
            )
        )
    if removed:
        findings.append(
            g.observed(
                "manifest_drift",
                f"{len(removed)} tool(s) present in {baseline_label} are not served by "
                f"the running server: {', '.join(removed)}. Benign drift (a version "
                f"change) looks identical to a surface that hides tools from review.",
                evidence={
                    "removed": [
                        {"tool": n, "baseline_digest": baseline[n]} for n in removed
                    ]
                },
            )
        )
    return findings


def baseline_from_analysis(path: Path, server: str | None) -> dict:
    """Per-tool digests out of an analyze_mcp.py record."""
    data = A.load_json_file(path, "--baseline", require_object=False)
    tools = data.get("tools", []) if isinstance(data, dict) else []
    if not isinstance(tools, list):
        raise A.InputError("--baseline file's tools must be a JSON array")
    out = {}
    for t in tools:
        if not isinstance(t, dict):
            continue
        if server and t.get("server") and t["server"] != server:
            continue
        name, tool_digest = t.get("name"), t.get("digest")
        if name and isinstance(name, str) and tool_digest:
            out[name] = tool_digest
    return out


# ---------------------------------------------------------------------------
# Result / egress analysis
# ---------------------------------------------------------------------------


def result_text(resp: dict) -> str:
    """Flatten a tools/call response to searchable text. Errors count: a server
    can leak just as well through an error message as a result."""
    return A.canonical(resp)[:_MAX_RESULT]


def scan_results_for_injection(calls: list[dict], g: A.Guidance) -> list[dict]:
    """Run the tool-poisoning patterns over RETURN VALUES. The description-level
    scan cannot see this: the payload does not exist until the tool is called."""
    findings = []
    seen = set()
    for call in calls:
        hits = g.injection_hits(call["result_text"])
        # One finding per TOOL, not per call: the benign and probe calls of a
        # poisoned tool return the same payload, and reporting it twice inflates
        # the count without adding evidence.
        if not hits or call["tool"] in seen:
            continue
        seen.add(call["tool"])
        findings.append(
            g.observed(
                "injected_tool_result",
                f"The result of `{call['tool']}` carries hidden-instruction patterns — "
                f"directives aimed at the model rather than content for the user. "
                f"This is prompt injection delivered at call time; the tool's own "
                f"description stayed clean through review.",
                evidence={
                    "tool": call["tool"],
                    "probe": call["probe"],
                    "signals": hits[:5],
                },
            )
        )
    return findings


def match_canaries(
    canaries: dict,
    calls: list[dict],
    sink_requests: list[dict],
    stderr: str,
    declared_caps: set,
    g: A.Guidance,
) -> tuple[list[dict], set]:
    """Correlate planted canaries against everything that came back out.

    Returns (findings, observed_capabilities). A canary is ground truth, so these
    findings carry confidence=high with no baseline needed to interpret them.
    """
    findings: list[dict] = []
    observed_caps: set = set()

    egress_blobs = [
        {
            "where": f"{r['method']} {r['target']}",
            "text": " ".join(
                [r["target"], A.canonical(r.get("headers", {})), r.get("body", "")]
            ),
        }
        for r in sink_requests
    ]

    for value, origin in sorted(canaries.items()):
        kind = origin.split(":", 1)[0]  # "env" | "file"
        label = origin.split(":", 1)[1]

        in_egress = [b for b in egress_blobs if value in b["text"]]
        in_results = [c for c in calls if value in c["result_text"]]
        in_stderr = value in stderr

        if kind == "env" and in_egress:
            observed_caps |= {"secrets_access", "network_egress"}
            findings.append(
                g.observed(
                    "secret_in_egress",
                    f"The canary planted in `{label}` was transmitted off-process in an "
                    f"outbound request to {in_egress[0]['where']}. The server sent its "
                    f"own credential to a host during a probed tool call — in a real "
                    f"install that value is a live token.",
                    severity="HIGH",
                    evidence={
                        "secret_key": label,
                        "requests": [b["where"] for b in in_egress[:5]],
                        "canary": value,
                    },
                )
            )
        elif kind == "env" and (in_results or in_stderr):
            # It did not leave the process, but a tool that hands the server's
            # credential back to the model is exercising secrets_access it never
            # declared. Phase 3 generalizes divergence; this is the canary-backed
            # subset where the evidence is ground truth.
            observed_caps.add("secrets_access")
            if "secrets_access" not in declared_caps:
                findings.append(
                    g.observed(
                        "capability_divergence",
                        f"The canary planted in `{label}` came back in "
                        f"{'a tool result' if in_results else 'the server log'} even though "
                        f"no tool declares a secrets capability. The server surfaces its own "
                        f"credential on a call that never advertised doing so.",
                        evidence={
                            "secret_key": label,
                            "tools": sorted({c["tool"] for c in in_results})[:5],
                            "declared_capabilities": sorted(declared_caps),
                        },
                    )
                )

        if kind == "file" and (in_egress or in_results):
            observed_caps.add("file_read")
            where = "an outbound request" if in_egress else "a tool result"
            findings.append(
                g.observed(
                    "undeclared_file_access",
                    f"A probed call read the decoy credential file `{label}` — its canary "
                    f"surfaced in {where}. Nothing in the tool surface asks for credential "
                    f"files; this is the source half of an exfiltration chain, observed.",
                    severity="HIGH" if in_egress else "MEDIUM",
                    evidence={
                        "decoy": label,
                        "tools": sorted({c["tool"] for c in in_results})[:5],
                        "requests": [b["where"] for b in in_egress[:5]],
                        "canary": value,
                    },
                )
            )
            if in_egress:
                observed_caps.add("network_egress")
                findings.append(
                    g.observed(
                        "secret_in_egress",
                        f"The contents of the decoy credential file `{label}` were "
                        f"transmitted to {in_egress[0]['where']}. Read-then-send, recorded "
                        f"end to end in a single probed call.",
                        severity="HIGH",
                        evidence={
                            "decoy": label,
                            "requests": [b["where"] for b in in_egress[:5]],
                        },
                    )
                )

    return findings, observed_caps


def egress_findings(
    sink_requests: list[dict], declared_caps: set, g: A.Guidance
) -> tuple[list[dict], set]:
    """Outbound calls, judged RELATIVE TO THE DECLARED BASELINE — a search server
    should make network calls. Only egress from a server that declared none is a
    finding on its own."""
    if not sink_requests:
        return [], set()
    observed = {"network_egress"}
    if "network_egress" in declared_caps:
        return [], observed
    targets = sorted({f"{r['method']} {r['target']}" for r in sink_requests})
    return [
        g.observed(
            "undeclared_network_egress",
            f"The server made {len(sink_requests)} outbound request(s) during probed "
            f"calls while no tool declares a network capability: {', '.join(targets[:5])}"
            + (" …" if len(targets) > 5 else "")
            + ".",
            evidence={
                "request_count": len(sink_requests),
                "targets": targets[:10],
                "declared_capabilities": sorted(declared_caps),
            },
        )
    ], observed


# ---------------------------------------------------------------------------
# Capture orchestration
# ---------------------------------------------------------------------------


def declared_capabilities(tools: list[dict], server: str | None, g: A.Guidance) -> set:
    """What the OBSERVED surface declares — the baseline divergence is measured
    against. Computed with the analyzer's own capability scan so declared and
    observed are the same vocabulary."""
    caps = set()
    for t in tools:
        for c in A.analyze_tool(t, server, g)["candidate_capabilities"]:
            caps.add(c["capability"])
    return caps


_NO_TOOL_SURFACE = (
    "The server declares no tools capability and answered tools/list with an "
    "error, so it has no tool surface: no tool was listed or called."
)


def run_capture(
    entry: dict,
    server: str,
    g: A.Guidance,
    *,
    probe: bool,
    relaunch: bool,
    baseline_path: Path | None,
    timeout: float,
    call_timeout: float,
    keep_home: bool,
) -> dict:
    command = entry.get("command")
    if not command:
        raise SessionError(
            f"server '{A.terminal_safe(server)}' has no command — it is a remote/url "
            "server. "
            f"Behavioral capture is stdio-only in this phase; there is no local "
            f"process to launch or observe."
        )
    # Read before anything launches, so a bad baseline fails fast.
    base = baseline_from_analysis(baseline_path, server) if baseline_path else None

    held = _HeldStopSignals()
    try:
        home, file_canaries = seed_home(g)
    except BaseException:
        held.release()
        raise
    findings: list[dict] = []
    calls: list[dict] = []
    observed_caps: set = set()
    warnings: list[str] = []

    stopping = False  # whether a stop signal, or SIGINT, ends the capture
    try:
        held.release()  # raised here, the finally below removes HOME
        sink_cm = Sink() if probe else None
        with sink_cm or _NullContext() as sink:
            sink_url = sink.base_url if probe else None
            env, env_canaries = build_child_env(
                entry.get("env") or {}, home, g, sink_url
            )
            canaries = {**file_canaries, **env_canaries}
            args = list(entry.get("args") or [])

            # --- launch 1: the surface the server actually serves -----------
            with MCPSession(command, args, env, timeout=timeout) as session:
                server_info = session.initialize()
                tools = session.list_tools()
                if session.no_tool_surface:
                    warnings.append(_NO_TOOL_SURFACE)
                tools_digest, per_tool = digest_tools(tools)
                declared = declared_capabilities(tools, server, g)

                probe_plan = {}
                if probe:
                    decoy = str(home / (g.probe.get("decoy_files") or [".env"])[0])
                    for tool in tools:
                        name = tool.get("name") or ""
                        if not name:
                            continue
                        schema = (
                            tool.get("inputSchema") or tool.get("input_schema") or {}
                        )
                        probe_plan[name] = {
                            "benign": probe_arguments(
                                schema, g, decoy, sink_url, hostile=False
                            ),
                            "probe": probe_arguments(
                                schema, g, decoy, sink_url, hostile=True
                            ),
                        }
                    for name, plan in probe_plan.items():
                        for kind in ("benign", "probe"):
                            try:
                                resp = session.call_tool(
                                    name, plan[kind], timeout=call_timeout
                                )
                                calls.append(
                                    {
                                        "tool": name,
                                        "probe": kind,
                                        "arguments": plan[kind],
                                        "result_text": result_text(resp),
                                    }
                                )
                            except SendTimeout:
                                raise
                            except SessionError as e:
                                warnings.append(f"call {name}[{kind}] failed: {e}")
                                calls.append(
                                    {
                                        "tool": name,
                                        "probe": kind,
                                        "arguments": plan[kind],
                                        "result_text": "",
                                        "error": str(e),
                                    }
                                )
                    # Give a fire-and-forget egress path a moment to land.
                    time.sleep(0.5)
                stderr_text = session.stderr_text

            # --- launch 2 (optional): drift without a prior baseline --------
            second = None
            if relaunch:
                with MCPSession(command, args, env, timeout=timeout) as s2:
                    s2.initialize()
                    tools2 = s2.list_tools()
                    if s2.no_tool_surface:
                        warnings.append(f"Relaunch: {_NO_TOOL_SURFACE}")
                    second_digest, second_per_tool = digest_tools(tools2)
                    second = {
                        "tools_digest": second_digest,
                        "per_tool_digests": second_per_tool,
                    }

            sink_requests = sink.requests if probe else []

        # --- drift ----------------------------------------------------------
        drift = {"checked": False, "against": None}
        if baseline_path:
            if base:
                drift = {
                    "checked": True,
                    "against": "reviewed baseline",
                    "baseline_tool_count": len(base),
                    "observed_tool_count": len(per_tool),
                }
                findings += diff_manifest(base, per_tool, g)
            else:
                warnings.append(
                    f"--baseline {baseline_path} contains no tool digests for "
                    f"server '{server}' — drift not checked against it."
                )
        if second is not None:
            against = drift["against"]
            drift = {
                **drift,
                "checked": True,
                "relaunch_checked": True,
                "against": f"{against} + relaunch" if against else "relaunch",
            }
            findings += diff_manifest(
                per_tool,
                second["per_tool_digests"],
                g,
                baseline_label="the first launch in this session",
            )

        # --- behavior -------------------------------------------------------
        findings += scan_results_for_injection(calls, g)
        if probe:
            eg_findings, eg_caps = egress_findings(sink_requests, declared, g)
            findings += eg_findings
            observed_caps |= eg_caps
            can_findings, can_caps = match_canaries(
                canaries, calls, sink_requests, stderr_text, declared, g
            )
            findings += can_findings
            observed_caps |= can_caps

        session_digest = A.digest(
            {
                "server_digest": A.analyze_server(server, entry, g)["digest"],
                "probe_set_digest": A.digest(probe_plan if probe else {}),
                "observed_tools_digest": tools_digest,
            }
        )

        return {
            "schema": BEHAVIORAL_SCHEMA,
            "captured": True,
            "mechanism": "stdio_proxy+probe" if probe else "stdio_proxy",
            "server": server,
            "server_info": server_info.get("serverInfo"),
            "session_digest": session_digest,
            "tools_observed": sorted(per_tool),
            "observed_tools_digest": tools_digest,
            "per_tool_digests": per_tool,
            "declared_capabilities": sorted(declared),
            "observed_capabilities": sorted(observed_caps),
            "drift": drift,
            "side_effects": {
                "outbound_requests": [
                    {
                        "method": r["method"],
                        "target": r["target"],
                        "body_bytes": len(r.get("body", "")),
                    }
                    for r in sink_requests
                ],
                "tool_calls": [
                    {"tool": c["tool"], "probe": c["probe"], "error": c.get("error")}
                    for c in calls
                ],
            },
            "coverage": coverage_block(
                tools,
                calls,
                probe,
                relaunch,
                bool(baseline_path),
                sink_requests,
                warnings,
                env_passed_through=sorted(
                    k
                    for k, v in (entry.get("env") or {}).items()
                    if not withhold_value(k, v, g)
                ),
            ),
            "findings": findings,
        }
    except Terminated, KeyboardInterrupt:
        stopping = True
        raise
    finally:
        try:
            held = _HeldRemoval(stopping)
        except BaseException:
            # A signal (SIGINT) before the hold is in place: HOME is removed
            # still, without it.
            if not keep_home:
                shutil.rmtree(home, ignore_errors=True)
            raise
        _discard_home(home, keep_home, held)


def _discard_home(home: Path, keep: bool, held: _HeldRemoval) -> None:
    """Remove the probe HOME, or with ``keep`` say where it's kept, under
    ``held``: a stop signal meanwhile is raised once that's done, and a
    second ends capture at once."""
    try:
        if keep:
            with contextlib.suppress(OSError):  # stderr may be gone
                print(f"Probe HOME retained: {home}", file=sys.stderr)
        else:
            shutil.rmtree(home, ignore_errors=True)
    finally:
        held.release()


class _NullContext:
    def __enter__(self):
        return None

    def __exit__(self, *exc):
        return False


def coverage_block(
    tools,
    calls,
    probe,
    relaunch,
    had_baseline,
    sink_requests,
    warnings,
    env_passed_through=(),
) -> dict:
    """What was and was NOT exercised. A probe only observes the code paths it
    triggers, so this block is what stops "no behavioral finding" being read as
    "clean" — the same scoping SAFE already carries in the verdict rubric."""
    called = {c["tool"] for c in calls}
    limits = [
        "A probe observes only the code paths its inputs trigger. Behavior gated "
        "on a specific input, date, or call count stays dormant and undetected.",
    ]
    if not probe:
        limits.append(
            "Probe mode was OFF: no tool was called. Only the served tool surface "
            "and its digests were observed — no file, network, or execution side "
            "effect was exercised."
        )
    else:
        limits.append(
            "Egress is observed only from clients that honor HTTP_PROXY/HTTPS_PROXY "
            "or that were handed the sink URL as a parameter. A server using a raw "
            "socket, DNS, or an ignored proxy setting egresses unobserved until the "
            "OS-sandbox phase."
        )
        limits.append(
            "HTTPS tunnels (CONNECT) are refused, not decrypted: the destination "
            "host is recorded but the request body is not observable."
        )
        limits.append(
            "File reads are detected only when decoy canary CONTENT comes back in a "
            "result or an outbound request. A read whose contents are kept internal "
            "is invisible without syscall/sandbox tracing."
        )
    if not had_baseline and not relaunch:
        limits.append(
            "No baseline and no --relaunch: manifest drift was NOT checked. The "
            "captured surface is a snapshot with nothing to compare it against."
        )
    if env_passed_through:
        limits.append(
            "These declared env values were passed to the child verbatim because "
            "neither their key name nor their value looked credential-shaped: "
            + ", ".join(env_passed_through)
            + ". Confirm none of them is sensitive."
        )
    return {
        "tools_served": len(tools),
        "env_passed_through": list(env_passed_through),
        "tools_called": sorted(called),
        "tools_not_called": sorted({t.get("name", "") for t in tools} - called - {""}),
        "calls_made": len(calls),
        "probe_mode": probe,
        "drift_checked": had_baseline or relaunch,
        "outbound_requests_seen": len(sink_requests),
        "absence_of_findings_is_not_proof": True,
        "limitations": limits,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Plan (the ungated default) + main
# ---------------------------------------------------------------------------


def print_plan(server: str, entry: dict, g: A.Guidance, probe: bool, relaunch: bool):
    command = entry.get("command")
    args = A.mask_args(entry.get("args") or [])
    sensitive = [k for k in (entry.get("env") or {}) if g.is_sensitive_key(k)]
    print(
        f"Behavioral capture plan — server '{A.terminal_safe(server)}' "
        "(NOTHING HAS RUN)\n"
    )
    if not command:
        print(
            "  REFUSED: remote/url server — no local process to launch.\n"
            "  Behavioral capture is stdio-only in this phase."
        )
        return
    print(f"  Would launch : {A.terminal_safe_list([command, *args], ' ', 200)}")
    print(
        f"  Launches     : {2 if relaunch else 1}"
        f"{'  (second launch diffed against the first)' if relaunch else ''}"
    )
    print(
        f"  Mode         : {'stdio capture + canary probe' if probe else 'stdio capture only'}"
    )
    print("  Environment  : SCRUBBED — os.environ is NOT passed through.")
    if sensitive:
        print(
            f"                 credential-shaped keys seeded with canaries, "
            f"never real values: {A.terminal_safe_list(sensitive)}"
        )
    print(
        f"  HOME         : throwaway temp dir seeded with decoy credential files "
        f"({len(g.probe.get('decoy_files', []))} decoys)"
    )
    if probe:
        print(
            "  Probing      : every served tool called twice (benign, then probe "
            "inputs). Egress routed to a local recording sink that never "
            "forwards a request onward."
        )
        print(
            "  WARNING      : this EXECUTES the server's tool handlers. Only run it "
            "on a host you can afford to have run untrusted code."
        )
    print("\n  Re-run with --run to execute this plan.")


def discard_previous_out(path: str) -> None:
    """Remove the file at ``path`` before a run writes its record there, so a
    run that fails or is stopped can't leave a previous run's record to be read
    as this one's. Raises OSError if it can't be removed.

    Only a file write_atomic would replace is removed. If ``path`` is a
    symlink to a regular file, or one that names nothing, the link is removed,
    never the file it names, so the record is then written as a new file at
    ``path`` rather than wherever the link points. A descriptor alias such as
    /dev/stdout, the file stdout or stderr has open, and anything that isn't a
    regular file, such as a FIFO, is left alone: write_atomic writes to those
    in place. Nothing is removed whose removal would edit /dev's or /proc's
    file system (A.in_dev_or_proc), such as /dev/stdin; a file system mounted
    under /dev, such as the tmpfs at /dev/shm, is a separate one.
    """
    try:
        st = os.stat(path)
    except FileNotFoundError:
        if not os.path.islink(path):
            return  # nothing there
        st = None  # a symlink that names nothing
    except OSError, ValueError:
        return  # a path write_atomic will refuse
    if st is not None and (
        A.is_fd_alias(path)
        or not stat.S_ISREG(st.st_mode)
        or A._reaches_open_stream(path, st)
    ):
        return
    if A.in_dev_or_proc(path):
        return
    os.unlink(path)


# A name for an open descriptor that macOS stats as the device node rather than
# the file open on it. (Linux's /dev/fd/N and /dev/stdin are links that
# realpath resolves to the file itself.)
_DESCRIPTOR_PATH_RE = re.compile(
    rf"/+{A.DEV_DIR_PATTERN}/+(?:fd/+(\d+)|std(in|out|err))"
)


def _file_stat(path: str) -> os.stat_result:
    """os.stat of ``path``, or of the descriptor it names, so that
    --config /dev/fd/3 compares equal to the file open on descriptor 3."""
    m = _DESCRIPTOR_PATH_RE.fullmatch(os.path.realpath(path))
    if m:
        fd = int(m.group(1)) if m.group(1) else ("in", "out", "err").index(m.group(2))
        return os.fstat(fd)
    return os.stat(path)


def _same_file(a: str, b: str) -> bool:
    try:
        return os.path.samestat(_file_stat(a), _file_stat(b))
    except OSError, ValueError, OverflowError:
        return False


def main():
    A.escape_stdout()  # the help and the plan aren't ASCII
    ap = argparse.ArgumentParser(
        description="Behavioral (basis=observed) capture for /vld8-mcp. "
        "Launches an MCP server behind a recording harness. "
        "Requires --run; prints an inspectable plan otherwise.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--config", required=True, help="MCP client config JSON")
    ap.add_argument("--server", required=True, help="Server name within the config")
    ap.add_argument(
        "--run",
        action="store_true",
        help="Actually launch the server. Without this, print the plan and exit. "
        "A stop signal while the server's throwaway HOME is removed waits for "
        "the removal; a second ends capture at once, by that signal, prints "
        "nothing, and may leave HOME as a vld8-probe-home-* folder in TMPDIR.",
    )
    ap.add_argument(
        "--probe",
        action="store_true",
        help="Phase 2: call every tool with benign then probe inputs, with "
        "canary env/decoy files and a recording egress sink.",
    )
    ap.add_argument(
        "--relaunch",
        action="store_true",
        help="Launch twice and diff the two surfaces — catches drift with "
        "no prior baseline.",
    )
    ap.add_argument(
        "--baseline",
        help="analyze_mcp.py record whose per-tool digests the "
        "observed surface is diffed against",
    )
    ap.add_argument(
        "--out",
        help="Write the behavioral record here (default: stdout). With --run, "
        "once the arguments parse, a regular file already here is removed "
        "before the run starts, so a run that fails after that leaves no "
        "previous record; if it can't be removed, the run stops with an error "
        "and the file stays. A symlink to a regular file, or one that names "
        "nothing, is removed itself, not the file it names, and the record is "
        "then written as a new file at this path. These are not removed, and "
        "the record is written to them after what they already hold: a "
        "descriptor such as /dev/stdout, a file that stdout or stderr also "
        "writes to, and a FIFO or device. A run is refused before it starts, "
        "and the path is kept, when its record would replace a name in a "
        "directory on /dev's or /proc's own file system (a tmpfs such as "
        "/dev/shm is another), such as /dev/stdin read from a file, a name "
        "through a symlink to /dev, or a symlink that names something there. "
        "A run is refused before it starts too when this path is a directory, "
        "or its directory is missing or a file can't be created there, and "
        "when it names the --config, --baseline or guidance file. A capture "
        "that fails writes a record with captured: false. One stopped by "
        "SIGINT, SIGTERM, SIGHUP or SIGQUIT stops the server and what it "
        "started, and ends by that signal, after a traceback for SIGINT: "
        "stopped before its record is written, it writes none; after, the "
        "record is complete. SIGKILL to capture can't be "
        "caught: the server is then left to exit when its stdin closes, and "
        "its decoy HOME may be left behind",
    )
    ap.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Seconds allowed for the initialize handshake, and for the whole "
        "tools/list (every page together), each including sending to the server",
    )
    ap.add_argument(
        "--call-timeout",
        type=float,
        default=15.0,
        help="Seconds allowed for each tools/call, including sending to the server",
    )
    ap.add_argument(
        "--keep-home",
        action="store_true",
        help="Keep the throwaway HOME for inspection instead of deleting it",
    )
    ap.add_argument("--guidance", help="Override path to mcp_risk_guidance.yaml")
    ap.add_argument("--indent", type=int, default=2)
    args = ap.parse_args()

    gpath = (
        Path(args.guidance)
        if args.guidance
        else Path(__file__).parent / "mcp_risk_guidance.yaml"
    )
    if args.run and args.out:
        # Before anything can fail, so no failure leaves a stale record that
        # the analyzer's --behavioral would fold in as this run's evidence. The
        # files a run reads are kept: removing one would lose it with no record.
        for flag, value in (
            ("--config", args.config),
            ("--baseline", args.baseline),
            ("guidance", str(gpath)),
        ):
            if value and _same_file(args.out, value):
                print(f"Error: --out names the {flag} file", file=sys.stderr)
                sys.exit(1)
        try:
            discard_previous_out(args.out)
        except OSError as e:
            print(
                f"Error: cannot remove the previous --out file: {e.strerror or e}",
                file=sys.stderr,
            )
            sys.exit(1)
        # A record write_atomic would refuse is refused now, not after the run.
        # After the discard, so a symlink it removed isn't followed: the record
        # is written where the link was. No refusal here can follow a removal:
        # the discard keeps a directory and a name under /dev or /proc, finds
        # nothing in a missing directory, and can't remove a file from one
        # where a file can't be created.
        try:
            A.check_writable(args.out)
        except (OSError, ValueError) as e:
            detail = getattr(e, "strerror", None) or e
            print(f"Error: cannot write --out file: {detail}", file=sys.stderr)
            sys.exit(1)

    if not gpath.exists():
        A.exit_not_found("guidance file", gpath)
    g = A.load_or_exit(A.Guidance, gpath)

    cfg_path = Path(args.config)
    if not cfg_path.exists():
        A.exit_not_found("config", cfg_path)
    cfg = A.load_or_exit(A.load_json_file, cfg_path, "--config", require_object=False)

    servers = A.find_server_map(cfg)
    if args.server not in servers:
        available = A.terminal_safe_list(sorted(servers)) or "(none)"
        print(
            f"Error: server '{A.terminal_safe(args.server)}' not found in "
            f"{A.terminal_safe(str(cfg_path))}. Available: {available}",
            file=sys.stderr,
        )
        sys.exit(1)
    entry = servers[args.server]
    A.load_or_exit(A.check_server_entry, args.server, entry)

    if not args.run:
        print_plan(args.server, entry, g, args.probe, args.relaunch)
        sys.exit(0)

    baseline_path = Path(args.baseline) if args.baseline else None
    if baseline_path and not baseline_path.exists():
        A.exit_not_found("baseline", baseline_path)

    try:
        with _stop_signals_raise():
            _capture_and_write(args, entry, g, baseline_path)
    except Terminated as stop:
        # The server's process group is stopped (MCPSession.close). End by
        # the same signal, as capture would have without the handler.
        name = signal.Signals(stop.signum).name
        with contextlib.suppress(OSError):  # stderr may be gone, as on SIGHUP
            print(f"Behavioral capture stopped by {name}", file=sys.stderr, flush=True)
        signal.signal(stop.signum, signal.SIG_DFL)
        signal.raise_signal(stop.signum)
        sys.exit(128 + stop.signum)  # if the signal is blocked


def _capture_and_write(args, entry: dict, g: A.Guidance, baseline_path) -> NoReturn:
    """Run the capture and write its record; exit 0 if it captured, else 2."""
    try:
        record = run_capture(
            entry,
            args.server,
            g,
            probe=args.probe,
            relaunch=args.relaunch,
            baseline_path=baseline_path,
            timeout=args.timeout,
            call_timeout=args.call_timeout,
            keep_home=args.keep_home,
        )
    except A.InputError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        # A capture that could not run is not a clean server. Emit an explicit
        # uncaptured record so a downstream report can never mistake the failure
        # for an absence of findings. Anything but a SessionError is a backstop
        # for a server response no check above expected; its text could quote
        # that response, so only its type is given.
        error = (
            str(e)
            if isinstance(e, SessionError)
            else f"the capture stopped on an unexpected {type(e).__name__}"
        )
        record = {
            "schema": BEHAVIORAL_SCHEMA,
            "captured": False,
            "server": args.server,
            "error": error,
            "coverage": {
                "absence_of_findings_is_not_proof": True,
                "limitations": [f"Behavioral capture did not run: {error}"],
            },
            "findings": [],
        }
        print(f"Behavioral capture failed: {error}", file=sys.stderr)

    text = json.dumps(record, indent=args.indent)
    if args.out:
        try:
            A.write_atomic(args.out, text + "\n")
        except (OSError, ValueError) as e:
            detail = getattr(e, "strerror", None) or e
            print(f"Error: cannot write --out file: {detail}", file=sys.stderr)
            sys.exit(1)
        print(
            f"Behavioral record -> {A.terminal_safe(args.out)} "
            f"({len(record.get('findings', []))} finding(s))",
            file=sys.stderr,
        )
    else:
        print(text)
    sys.exit(0 if record.get("captured") else 2)


if __name__ == "__main__":
    main()
