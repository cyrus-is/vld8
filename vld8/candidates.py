"""Candidate sites in changed Python code, listed with the stdlib parser (#125).

A candidate says where to look, never that something is wrong: the reviewer
rules on each one, and ``vld8 review report`` refuses output that leaves one
without a ruling (docs/plans/2026-11-24-code-first-engine.md, sections 5 and 8).

Given Python sources at the reviewed tree and the lines a change touches,
:func:`list_candidates` runs the checks in :data:`CHECKS` and keeps the sites
in those lines, those elsewhere in the functions the change touches, and those in
the callers of those functions.
:class:`Lister` does the same a file at a time, so a caller needn't hold every
tracked file.

The code under review may be hostile. It's parsed with ``ast`` and never
imported, compiled or run; every walk here is a loop or stops at a fixed depth,
so nesting can't exhaust the stack; each file may take a fixed number of steps;
and a source that can't be parsed, or takes too many, is named, not skipped. No
text taken from a literal or a comment is ever put in a candidate, since either
can hold a secret: a reason names only what vld8 saw and the code's own
identifiers, and a quote is left out when its lines hold either.
"""

from __future__ import annotations

import ast
import bisect
import builtins
import codecs
import functools
import gc
import hashlib
import io
import itertools
import json
import re
import sys
import tokenize
import unicodedata
import warnings
from array import array
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import checks, findings, paths

# A run lists at most this many candidates. One finding can name this many, so
# a class that covers every candidate still fits in one finding.
MAX_CANDIDATES = findings.MAX_CANDIDATE_IDS
# A quote is left out past these.
MAX_QUOTE_LINES = 10
MAX_QUOTE_CHARS = 1000
# Names given in one reason, and the characters shown of each.
MAX_NAMES_SHOWN = 3
MAX_NAME_CHARS = 64
# Steps followed through aliases, and the meanings kept for one name. Both stop
# a file whose aliases multiply from taking exponential time.
_MAX_ALIAS_DEPTH = 40
_MAX_MEANINGS = 16
# The attributes and calls followed in one dotted expression, the longest dotted
# name followed, and the longest name kept whole where there can be many of it:
# past any real one.
_MAX_CHAIN = 32
_MAX_DOTTED_CHARS = 1024
_MAX_NAME_CHARS = 500
# The largest source parsed, and the most parsed in a run: this much of the new
# versions, and as much again of the old ones. Only these bound the time Python's
# own parser takes, which for some sources is quadratic: one long f-string of this
# size took 5 seconds. A changed file is parsed twice and its old version once, so
# a run of nothing else took 9 minutes.
MAX_SOURCE_BYTES = 512 * 1024
MAX_PARSED_BYTES = 16 * 1024 * 1024
# The steps one file, and a run, may take once parsed; a run's old versions have
# as many again. The largest module in the standard library takes under 100,000,
# and as much of the library as a run parses about 5 million. A run that took
# all of the new versions' took 4 minutes and about 1 GB.
MAX_FILE_STEPS = 2_000_000
MAX_RUN_STEPS = 32_000_000
_LARGE_TREE_STEPS = 50_000
# Candidates past the limit that a run still names; the rest are counted.
MAX_OVER_LIMIT_NAMED = 100

PYTHON_SUFFIXES = (".py", ".pyw")


@dataclass(frozen=True)
class Check:
    """One check: what it lists, the question to rule on, and its blind spots."""

    check_id: str
    lists: str
    question: str
    cannot_see: str


LAUNCH = "py-launch-outside-input"
SECRET = "py-secret-in-failure-output"
DOUBLE = "py-double-ignores-arguments"
DEPARTURE = "py-pattern-departure"

CHECKS: tuple[Check, ...] = (
    Check(
        LAUNCH,
        "calls to subprocess, os.system, os.popen, os.exec*, os.spawn* and "
        "asyncio.create_subprocess_* with shell=True or a shell option that isn't "
        "a literal, or whose program or an argument isn't a literal",
        "Can input from outside the program reach the command, and if so, is it "
        "checked first?",
        "wrappers in other modules; values built by a caller; a launch named any "
        "way but by its import or a plain alias of it, such as through getattr, an "
        "attribute, a conditional expression or functools.partial; options passed "
        "as **kwargs; other launch APIs, such as os.posix_spawn",
    ),
    Check(
        SECRET,
        "each raise, log or print call inside an except, in a function whose frame "
        "holds a sensitive name (a parameter, a local, an attribute it reads, or a "
        "name it reads from an enclosing function); and, anywhere in such a "
        "function, each launch, log or print call passed such a name, and each "
        "raise of a value built from one; what the calls in a logger's chain are "
        "passed counts, as in log.bind(token=token).info(); traceback.print_* counts "
        "as a print call",
        "Can the secret reach this output, through the message, a chained "
        "exception, a traceback or the command line?",
        "secrets under ordinary names, including one read by a string key or from "
        "a module-level name; names taken for a count, a kind, a class or a "
        "connection, such as max_tokens, token_type, InvalidToken and a bare "
        "session; code outside any function; output by a caller; a secret given to a "
        "logger that is kept under a name and used later; a logger whose name "
        "doesn't end with log, logger or logging; output written another way, such "
        "as sys.stderr.write, warnings.warn or a response",
    ),
    Check(
        DOUBLE,
        "functions, lambdas and methods in test files that stand in for a real "
        "callable, take arguments and read none of them; one stands in when "
        "setattr, setitem or patch puts it or its class in place, when it or its "
        "class is passed by keyword (but not as a sort key or a mock's spec) or "
        "assigned to another object's attribute, or when its name or its class's "
        "starts or ends with fake, stub, dummy or mock",
        "Would the test still pass if the code under test passed the wrong arguments?",
        "doubles built by a library; fixtures, and doubles that come from other "
        "files; a double that reads some of its arguments and ignores the rest; one "
        "with an ordinary name that is passed by position, held in a dict or wrapped "
        "in another call; an object of a class with an ordinary name; a stand-in "
        "class's methods inherited from a base class; special methods other than "
        "__init__ and __call__",
    ),
    Check(
        DEPARTURE,
        "functions in one module or class that have the same outermost decorator as "
        "two or more siblings, but lack another decorator or an opening guard call "
        "that those siblings share; any verb of one router counts as the same "
        "decorator, and an opening guard is a first statement that calls a function or "
        "assigns what it returns, or an if whose whole test is the call, or not the "
        "call, and that ends in a raise, a return or a call",
        "Does this function need what its siblings have, or does it depart on purpose?",
        "patterns kept across files; decorators and guards from the standard "
        "library or pytest; guards applied by a framework, given as a "
        "parameter's default or a decorator's argument, or opened by with; a guard "
        "compared with something, joined to another test by and or or, or assigned "
        "with :=; a missing "
        "decorator that is the siblings' outermost one; a guard that is a method of "
        "a parameter or a local value; in test files, a guard whose result is "
        "assigned; functions registered by a call, a table or a naming convention, or "
        "defined inside another function",
    ),
)

# What the scope itself can't see, whichever check lists the site.
SCOPE_BLIND_SPOT = (
    "Python candidates are syntactic, and only from regular .py and .pyw files: "
    "sites the changed lines touch, sites elsewhere in the functions those lines "
    "change, and sites in callers of those functions. A caller is a function with a "
    "call in it that names a changed function, matched through its file's imports; "
    "outside any function, only the lines of such a call count. Not followed: a call "
    "through a re-export, an inherited method, an object passed in, or an object "
    "kept on an attribute, held in a list or dict, or opened by with; a function "
    "passed as a value, as in map(build, xs) or Depends(build); a function decorated "
    "with a changed decorator; a changed property; and a caller of a function the "
    "change removed. A site "
    "outside those functions isn't listed when the change alters only what reaches "
    "it, such as a module's constant or a class's attribute."
)

# --- What the checks match ---------------------------------------------------

_SUBPROCESS_CALLS = ("run", "call", "check_call", "check_output", "Popen")
_EXEC_KINDS = ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")


@dataclass(frozen=True)
class _Launch:
    """Where a launch's program and arguments are among its parameters."""

    positions: tuple[int, ...] | None  # None: every one from ``first`` on
    first: int = 0
    env_last: bool = False  # the last positional is the environment
    keywords: frozenset[str] = frozenset()
    shell_position: int | None = None


def _launches() -> dict[str, _Launch]:
    table: dict[str, _Launch] = {}
    for name in _SUBPROCESS_CALLS:
        # run() and the others hand their positionals to Popen(args, bufsize,
        # executable, stdin, stdout, stderr, preexec_fn, close_fds, shell).
        table[f"subprocess.{name}"] = _Launch(
            (0, 2), keywords=frozenset({"args", "executable"}), shell_position=8
        )
    for name in ("getoutput", "getstatusoutput"):
        table[f"subprocess.{name}"] = _Launch((0,), keywords=frozenset({"cmd"}))
    table["os.system"] = _Launch((0,), keywords=frozenset({"command"}))
    table["os.popen"] = _Launch((0,), keywords=frozenset({"cmd"}))
    names = frozenset({"path", "file", "args", "argv"})
    for kind in _EXEC_KINDS:
        for family, first in (("exec", 0), ("spawn", 1)):  # spawn*'s first is mode
            table[f"os.{family}{kind}"] = (
                _Launch(None, first=first, env_last=kind.endswith("e"))
                if kind.startswith("l")
                else _Launch((first, first + 1), keywords=names)
            )
    for module in ("asyncio", "asyncio.subprocess"):
        table[f"{module}.create_subprocess_exec"] = _Launch(
            None, keywords=frozenset({"program"})
        )
        table[f"{module}.create_subprocess_shell"] = _Launch(
            (0,), keywords=frozenset({"cmd"})
        )
    return table


LAUNCHES = _launches()

_LOG_METHODS = frozenset(
    {
        "debug",
        "info",
        "warning",
        "warn",
        "error",
        "critical",
        "fatal",
        "exception",
        "log",
    }
)
_LOG_RECEIVERS = frozenset({"log", "logger", "logging"})
_STAND_IN_WORDS = frozenset({"fake", "stub", "dummy", "mock"})
# Decorators and calls with these roots are the language's or the test
# runner's own; neither registers a function with the program nor guards one.
_PLUMBING_ROOTS = frozenset(sys.stdlib_module_names) | {"builtins", "pytest"}
_BUILTINS = frozenset(dir(builtins))
# One router's verbs register a function the same way.
_ROUTE_VERBS = frozenset(
    {"route", "get", "post", "put", "patch", "delete", "head", "options"}
)
_OPENING_CALL = "opening call"
_EVERY_NAME = "*"  # what locals() reads
# Keywords whose value isn't a stand-in: a sort key, what a mock is modelled on,
# and, in a call to patch, two of its own options.
_NOT_STAND_INS = frozenset({"key", "spec", "spec_set", "autospec"})
_PATCH_OPTIONS = _NOT_STAND_INS | {"create", "new_callable"}

_MAX_WORD_CHARS = 16  # more than any word in the two sets above
_WORD_BREAK_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
# A name as Python's tokenizer first reads one: any character past ASCII counts.
_IDENTIFIER_TOKEN_RE = re.compile(r"[A-Za-z_\x80-\U0010ffff][\w\x80-\U0010ffff]*")
_NEWLINE_RE = re.compile(r"\r\n|\r|\n")
_ODD_RE = re.compile(r"[^\t -~]")
# Codecs that read escapes outside strings, so a comment can hold code.
_ESCAPE_CODECS = frozenset({"unicode-escape", "raw-unicode-escape"})
# InvalidToken, but not API_TOKEN, TOKEN or apiToken.
_CLASS_NAME_RE = re.compile(r"_*[A-Z](?=[^_]*[a-z])[^_]*")
# In names split into words: how many tokens there are, and a session that is a
# connection to a database or a server. Neither is a secret's value.
_NOT_SECRET_RE = re.compile(
    r"(?<![^_])(?:max|min|num|input|output|total)_tokens?(?![^_])"
    r"|sessions?(?!_(?:id|key|token|cookie|secret)s?\d*(?![^_]))"
)
_COUNT_OR_KIND_RE = re.compile(r"_(?:count|type|error|limit|len)s?\Z")


def _end_words(name: str) -> tuple[str, str]:
    """``name``'s first and last words, lower-cased, as in ``fakeApi`` or ``_api_log``.

    Only its two ends are looked at, so a long name costs what a short one does. A
    word longer than any vld8 looks for comes back cut.
    """
    name = name.strip("_")
    first, last = (
        _WORD_BREAK_RE.sub("_", end).lower().split("_")
        for end in (name[:_MAX_WORD_CHARS], name[-_MAX_WORD_CHARS:])
    )
    return first[0], last[-1]


@functools.lru_cache(maxsize=1)
def _sensitive_name_re() -> re.Pattern[str]:
    """vld8's one list of sensitive names, as a pattern for a Python name.

    The list is the MCP review's, ``sensitive_env_key_patterns``, written for
    environment variables and matched anywhere in one. A Python name matches
    only where a pattern ends with a word of the name, plural or numbered
    included, so ``auth`` and ``token`` don't match ``author`` or
    ``tokenizer``. :func:`is_sensitive_name` leaves out the names that match but
    hold no secret.
    """
    guidance = checks._load_guidance(paths.MCP_GUIDANCE)
    patterns = guidance.get("sensitive_env_key_patterns")
    if (
        not isinstance(patterns, list)
        or not patterns
        or not all(isinstance(p, str) and p for p in patterns)
    ):
        raise checks.ChecksError(
            "the MCP guidance's sensitive_env_key_patterns must be a list of patterns"
        )
    return re.compile(rf"(?:{'|'.join(patterns)})s?\d*(?=_|\Z)")


def is_sensitive_name(name: str) -> bool:
    """Whether a Python name is one of vld8's sensitive names."""
    words = _WORD_BREAK_RE.sub("_", name).lower()
    if _COUNT_OR_KIND_RE.search(words):
        return False
    return _sensitive_name_re().search(_NOT_SECRET_RE.sub("", words)) is not None


def is_python_path(rel: str) -> bool:
    return rel.lower().endswith(PYTHON_SUFFIXES)


def is_package_file(rel: str) -> bool:
    return rel.rpartition("/")[2] == "__init__.py"


def is_test_path(rel: str) -> bool:
    """Whether ``rel`` is a test file, by its name or a folder it's in."""
    *dirs, name = rel.lower().split("/")
    stem = name.rsplit(".", 1)[0]
    return (
        stem.startswith("test_")
        or stem.endswith("_test")
        or stem in ("conftest", "tests")
        or any(part in ("test", "tests") for part in dirs)
    )


# --- Reading a source ----------------------------------------------------------


class UnreadableSource(ValueError):
    """A source ``ast`` can't parse, or one nested too deeply to walk."""


class RefusedEncoding(UnreadableSource):
    """A source in an encoding that _decode refuses, though Python may run it."""


class OutOfWork(Exception):
    """A file that took every step it may."""


class _Work:
    """Counts the steps one file takes, and stops it at ``limit``.

    Steps, not seconds: the same input gives the same output on a slow machine.
    """

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.used = 0

    def spend(self, steps: int = 1) -> None:
        self.used += steps
        if self.used > self.limit:
            raise OutOfWork


def _decode(raw: bytes) -> str:
    """Decode a source as Python would, from its BOM or coding comment.

    Refused, since each can hide code from every other reader: an encoding
    whose ASCII bytes don't read as ASCII, such as UTF-7; one that reads
    escapes outside strings; and a source that decodes to other line feeds than
    its bytes hold, whose lines git numbers another way.
    """
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    plain = bytes(range(128))
    try:
        codec = codecs.lookup(encoding)
        reads_ascii = codec.decode(plain)[0] == plain.decode("ascii")
    except Exception:  # noqa: BLE001 - codecs such as rot13 raise their own errors
        reads_ascii = False
    if not reads_ascii or codec.name.replace("_", "-") in _ESCAPE_CODECS:
        raise RefusedEncoding("unsupported source encoding")
    text = raw.decode(encoding)
    if text.count("\n") != raw.count(b"\n"):
        raise RefusedEncoding("the encoding adds or hides line feeds")
    return text


def _number_as_git_does(tree: ast.Module, text: str) -> None:
    """Give ``tree`` git's line numbers, which Python's differ from at a lone CR.

    Python ends a line there too; git, editors and ``vld8 review report`` only
    at LF.
    """
    if "\r" not in text.replace("\r\n", ""):
        return
    numbers = [0, 1]
    for match in _NEWLINE_RE.finditer(text):
        numbers.append(numbers[-1] + (match.group() != "\r"))
    for node in ast.walk(tree):  # A loop, not recursion.
        if hasattr(node, "lineno"):
            node.lineno = numbers[node.lineno]
            node.end_lineno = numbers[node.end_lineno]


def _parse(raw: bytes) -> tuple[ast.Module, str]:
    try:
        with warnings.catch_warnings():
            # An invalid escape's warning would print the reviewed code.
            warnings.simplefilter("ignore")
            text = _decode(raw)
            tree = ast.parse(text)
    except RefusedEncoding:
        raise
    except (SyntaxError, ValueError, LookupError, RecursionError, MemoryError) as exc:
        raise UnreadableSource(type(exc).__name__) from exc
    _number_as_git_does(tree, text)
    return tree, text


# --- Names and scopes ------------------------------------------------------------


class _Scope:
    """One scope's names. A function's also records what its frame holds."""

    def __init__(
        self, kind: str, node: ast.AST, parent: _Scope | None, own: str = ""
    ) -> None:
        self.kind = kind  # module, class, function, lambda or comprehension
        self.node = node
        self.parent = parent
        # The qualified name, and that name as it's kept wherever there can be
        # many of it: in front of what the scope holds, and in meanings and IDs.
        self.name = _qualified(parent.front, own) if parent is not None else ""
        self.front = _front(self.name)
        # The scope whose frame runs this code (a comprehension has none), and
        # the innermost and the outermost ``def`` it's in, if any.
        self.frame: _Scope = self
        self.function = self if kind == "function" else None
        self.outer = self.function
        if parent is not None:
            if kind == "comprehension":
                self.frame = parent.frame
            self.function = self.function or parent.function
            self.outer = parent.outer or self.outer
        self.start = _start_line(node) if kind == "function" else 1
        self.end = getattr(node, "end_lineno", 0)
        # What each name is bound to: a dotted name, a function's or a class's
        # scope, an expression it aliases with the scope that reads it, or None
        # for a value vld8 doesn't follow.
        self.bindings: dict[str, list[Any]] = {}
        self.elsewhere: dict[str, _Scope] = {}  # global and nonlocal names
        self.params: list[str] = []
        self.receiver = ""  # self or cls, whatever it's called
        self.values: set[str] = set()  # parameters and locals
        self.reads: set[str] = set()  # names read
        self.caught: set[str] = set()  # names read in an except clause's type
        self.attributes: set[str] = set()  # attributes read, not called
        self.called: set[str] = set()  # calls, as written
        self.dotted = ""  # the name from the repository's top level, once asked for

    def bind(self, name: str, meaning: Any) -> None:
        scope = self.elsewhere.get(name, self)
        scope.bindings.setdefault(name, []).append(meaning)


@dataclass(frozen=True, slots=True)
class _CallSite:
    node: ast.Call
    scope: _Scope
    in_except: bool


@dataclass(slots=True)
class _Site:
    """A candidate before its scope is known. ``key`` is what its ID rests on."""

    check_id: str
    start: int
    end: int
    column: int
    reason: str
    outer: _Scope | None  # the outermost function it's in, or is
    key: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Function:
    """A function in one version of a file."""

    name: str  # qualified
    owner: str  # the name of the scope it's in
    start: int  # its decorators included
    end: int
    digest: bytes  # of its text, from its first line to its last


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _digest(text: str) -> bytes:
    """A short hash, for what a run keeps for each of many functions."""
    return bytes.fromhex(_sha256(text)[:32])


def _front(name: str) -> str:
    """``name``, cut to end in its hash where it's past _MAX_NAME_CHARS.

    So each of a long name's many scopes is cheap to name, and two long names
    still differ.
    """
    if len(name) > _MAX_NAME_CHARS:
        name = f"{name[: _MAX_NAME_CHARS // 2]}~{_sha256(name)}"
    return name


def _qualified(front: str, own: str) -> str:
    """``own``'s name inside the scope that has ``front``; its own part is whole."""
    return f"{front}.{own}" if front and own else front or own


def _path_name(parts: Iterable[str]) -> str:
    """The qualified name of what ``parts`` lead to, from a module's top level."""
    return functools.reduce(lambda name, own: _qualified(_front(name), own), parts, "")


def _own(name: str) -> str:
    """The last part of a qualified name."""
    return name.rpartition(".")[2]


def _module_parts(rel: str) -> tuple[str, ...]:
    """The dotted path of a file's module, from the repository's top level."""
    parts = rel.rsplit(".", 1)[0].split("/")
    if parts[-1] == "__init__":
        parts.pop()
    return tuple(parts)


def _shown(name: str) -> str:
    return _escaped(name[: 4 * MAX_NAME_CHARS + 1])  # As much as it looks at.


@functools.lru_cache(maxsize=1024)
def _escaped(name: str) -> str:
    return checks.safe_error_text(name, max_len=MAX_NAME_CHARS)


def _listed(names: Iterable[str]) -> str:
    """Up to MAX_NAMES_SHOWN names, then how many more there are."""
    ordered = list(dict.fromkeys(names))
    shown = ", ".join(_shown(n) for n in ordered[:MAX_NAMES_SHOWN])
    more = len(ordered) - MAX_NAMES_SHOWN
    return f"{shown} and {more} more" if more > 0 else shown


def _text_of(expr: ast.expr) -> str | None:
    """A dotted name as written, such as ``self.log.error`` or ``get().run``."""
    parts: list[str] = []
    suffix = ""
    for _ in range(_MAX_CHAIN):
        if isinstance(expr, ast.Name):
            parts.append(expr.id + suffix)
            return ".".join(reversed(parts))
        if isinstance(expr, ast.Attribute):
            parts.append(expr.attr + suffix)
            suffix, expr = "", expr.value
        elif isinstance(expr, ast.Call):
            suffix, expr = "()" + suffix, expr.func
        else:
            return None
    return None


def _start_line(node: ast.AST) -> int:
    """A definition's first line, its decorators included."""
    return min([node.lineno, *(d.lineno for d in _decorators(node))])


# Where code stands in a ``try``: in an ``except``'s body, in the clause's type,
# or neither.
_PLAIN, _HANDLER, _CAUGHT = range(3)
_Todo = tuple[ast.AST, _Scope, int]


class _Reader:
    """Reads one source: its scopes, then the sites each check lists."""

    def __init__(self, rel: str, raw: bytes, work: _Work) -> None:
        tree, text = _parse(raw)
        self.rel = rel
        self.is_test = is_test_path(rel)
        self.spend = work.spend
        self.lines = [line.removesuffix("\r") for line in text.split("\n")]
        self.module = _Scope("module", tree, None)
        self.scopes: list[_Scope] = [self.module]  # each after the one around it
        self.functions: list[_Scope] = []
        self.lambdas: dict[int, _Scope] = {}
        # The functions defined in each module or class, by its scope's id.
        self.members: dict[int, list[_Scope]] = {}
        self.calls: list[_CallSite] = []
        self.raises: list[tuple[ast.Raise, _Scope, bool]] = []
        # (attribute assigned to, value, scope)
        self.attribute_writes: list[tuple[ast.Attribute, ast.expr, _Scope]] = []
        # (name assigned to, lambda)
        self.named_lambdas: list[tuple[str, ast.Lambda]] = []
        self.literal_lines: set[int] = set()
        self._module_name = ":" + "".join(f"{p}." for p in _module_parts(rel))
        self._star_prefixes: set[str] = set()
        self._bound: set[str] = set()  # names bound in any scope
        self._holders: dict[tuple[int, str], _Scope | None] = {}
        self._meanings: dict[tuple[int, str], frozenset[str]] = {}
        self._resolving: set[tuple[int, str]] = set()
        self._sensitive: dict[str, bool] = {}
        self._collect(tree)
        self._stars = _fewest(self._star_prefixes)
        for scope in self.scopes:
            self._bound.update(scope.bindings, scope.elsewhere)

    def spans(self) -> list[_Function]:
        """Every function, in the order of ``functions``."""
        found = []
        # Functions read so far, by their first line: their last, and what stands
        # for their lines in the function around them. So each line is read once,
        # however deep it is. No source that parses holds a NUL.
        inner: dict[int, tuple[int, str]] = {}
        for function in reversed(self.functions):  # An inner one comes first.
            text = []
            line = function.start
            while line <= function.end:
                end, shown = inner.get(line) or (line, self.lines[line - 1])
                text.append(shown)
                line = end + 1
            self.spend(1 + len(text) // 8)
            digest = _digest("\n".join(text))
            inner[function.start] = function.end, f"\0{digest.hex()}"
            owner = function.parent.name
            start, end = function.start, function.end
            found.append(_Function(function.name, owner, start, end, digest))
        found.reverse()
        return found

    @functools.cached_property
    def _unquoted(self) -> set[int]:
        """The lines a quote can't show, since they could show a secret or mislead.

        Those with a literal or a comment, either of which can be a secret's
        value, and those with a character that hides text, which the packet would
        escape, so the quote would no longer match.
        """
        return self.literal_lines | {
            number
            for number, line in enumerate(self.lines, 1)
            if "#" in line or any(map(findings.is_hidden_char, _ODD_RE.findall(line)))
        }

    def quote(self, site: _Site) -> str | None:
        """The site's lines, or None when one can't be shown or they're long."""
        if site.end - site.start >= MAX_QUOTE_LINES:
            return None
        if any(line in self._unquoted for line in range(site.start, site.end + 1)):
            return None
        lines = self.lines[site.start - 1 : site.end]
        if sum(map(len, lines)) > MAX_QUOTE_CHARS:
            return None
        text = "\n".join(lines)
        return text if text.strip() else None

    # -- Scopes

    def _enter(self, kind: str, node: ast.AST, parent: _Scope, own: str = "") -> _Scope:
        made = _Scope(kind, node, parent, own)
        self.scopes.append(made)
        return made

    def _collect(self, tree: ast.Module) -> None:
        called: set[int] = set()
        todo: list[_Todo] = [(tree, self.module, _PLAIN)]
        while todo:
            self.spend()
            node, scope, place = todo.pop()
            inner: list[_Todo] = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                inner = self._enter_function(node, scope, place)
            elif isinstance(node, ast.ClassDef):
                made = self._enter("class", node, scope, node.name)
                scope.bind(node.name, made)
                outer = [*node.decorator_list, *node.bases, *node.keywords]
                inner = [(n, scope, place) for n in outer]
                inner += [(n, made, place) for n in (*node.type_params, *node.body)]
            elif isinstance(
                node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
            ):
                made = self._enter("comprehension", node, scope)
                inner = [(n, made, place) for n in ast.iter_child_nodes(node)]
            elif isinstance(node, ast.ExceptHandler):
                if node.name:
                    self._store(scope, node.name)
                if node.type is not None:
                    inner.append((node.type, scope, _CAUGHT))
                inner += [(n, scope, _HANDLER) for n in node.body]
            else:
                skipped = self._record(node, scope, place, called)
                if isinstance(node, (ast.Name, ast.Constant)):
                    continue
                inner = [
                    (n, scope, place)
                    for n in ast.iter_child_nodes(node)
                    if id(n) not in skipped
                ]
            todo.extend(reversed(inner))

    def _enter_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
        scope: _Scope,
        place: int,
    ) -> list[_Todo]:
        args = node.args
        outer: list[ast.AST] = [*args.defaults, *(d for d in args.kw_defaults if d)]
        params = [*args.posonlyargs, *args.args]
        every = [*params, *args.kwonlyargs, *filter(None, (args.vararg, args.kwarg))]
        outer += [a.annotation for a in every if a.annotation is not None]
        if isinstance(node, ast.Lambda):
            made = self._enter("lambda", node, scope, "<lambda>")
            self.lambdas[id(node)] = made
            body: list[ast.AST] = [node.body]
        else:
            made = self._enter("function", node, scope, node.name)
            self.functions.append(made)
            self.members.setdefault(id(scope), []).append(made)
            scope.bind(node.name, made)
            outer += node.decorator_list
            if node.returns is not None:
                outer.append(node.returns)
            body = [*node.type_params, *node.body]
        for arg in every:
            made.params.append(arg.arg)
            made.values.add(arg.arg)
            made.bind(arg.arg, None)
        # A parameter can mean its default, as in ``def go(run=subprocess.run)``.
        pairs = list(zip(reversed(params), reversed(args.defaults), strict=False))
        pairs += [
            (arg, default)
            for arg, default in zip(args.kwonlyargs, args.kw_defaults, strict=True)
            if default is not None
        ]
        for arg, default in pairs:
            made.bind(arg.arg, (default, scope))
        if (
            scope.kind == "class"
            and params
            and not any(_text_of(d) == "staticmethod" for d in _decorators(node))
        ):
            # self, or cls: a name for the class, for its methods' callers.
            made.receiver = params[0].arg
            made.bind(made.receiver, self._dotted(scope))
        return [(n, scope, place) for n in outer] + [(n, made, _PLAIN) for n in body]

    def _dotted(self, scope: _Scope) -> str:
        """An exact name, from the repository's top level: these start with ``:``."""
        if not scope.dotted:
            scope.dotted = self._built(self._module_name + scope.front)
        return scope.dotted

    def _built(self, name: str) -> str:
        """``name``, at a cost that bounds what a file's names can take to hold."""
        self.spend(1 + len(name) // 32)
        return name

    def _store(self, scope: _Scope, name: str, meaning: Any = None) -> None:
        scope.bind(name, meaning)
        if name not in scope.elsewhere:
            scope.values.add(name)

    def _record(
        self, node: ast.AST, scope: _Scope, place: int, called: set[int]
    ) -> set[int]:
        """Record what ``node`` binds, reads or calls; return children to skip."""
        skipped: set[int] = set()
        if isinstance(node, ast.Call):
            self.calls.append(_CallSite(node, scope, place == _HANDLER))
            called.add(id(node.func))
            text = _text_of(node.func)
            if text is not None:
                scope.frame.called.add(text)
        elif isinstance(node, ast.Attribute):
            if (
                isinstance(node.ctx, ast.Load)
                and id(node) not in called
                and place != _CAUGHT
            ):
                scope.frame.attributes.add(node.attr)
        elif isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Load):
                self._store(scope, node.id)
            else:
                (scope.caught if place == _CAUGHT else scope.reads).add(node.id)
        elif isinstance(node, (ast.Constant, ast.JoinedStr, ast.TemplateStr)):
            value = getattr(node, "value", "")
            if not (value is None or value is Ellipsis or isinstance(value, bool)):
                self.spend(node.end_lineno - node.lineno)
                self.literal_lines.update(range(node.lineno, node.end_lineno + 1))
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            self._record_assignment(node, scope, skipped)
        elif isinstance(node, ast.AugAssign):
            if isinstance(node.target, ast.Name):
                scope.reads.add(node.target.id)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    scope.bind(alias.asname, self._imported(alias.name))
                else:
                    top = alias.name.split(".", 1)[0]
                    scope.bind(top, self._imported(top))
        elif isinstance(node, ast.ImportFrom):
            self._record_import_from(node, scope)
        elif isinstance(node, ast.Raise):
            self.raises.append((node, scope, place == _HANDLER))
        elif isinstance(node, ast.Global):
            scope.elsewhere.update(dict.fromkeys(node.names, self.module))
        elif isinstance(node, ast.Nonlocal):
            for name in node.names:
                scope.elsewhere[name] = self._nonlocal(name, scope)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)):
            if node.name:
                self._store(scope, node.name)
        elif isinstance(node, ast.MatchMapping):
            if node.rest:
                self._store(scope, node.rest)
        return skipped

    def _nonlocal(self, name: str, scope: _Scope) -> _Scope:
        """The function around ``scope`` that its nonlocal ``name`` belongs to.

        That's the nearest to bind it. Where none has yet, it's the nearest one,
        which can bind it further down.
        """
        nearest = at = scope.parent.function if scope.parent else None
        while at is not None:
            self.spend()
            if name in at.elsewhere or name in at.bindings:
                return at.elsewhere.get(name, at)
            at = at.parent.function if at.parent else None
        return nearest or self.module

    def _record_assignment(
        self,
        node: ast.Assign | ast.AnnAssign | ast.NamedExpr,
        scope: _Scope,
        skipped: set[int],
    ) -> None:
        if node.value is None:
            return
        # A walrus in a comprehension binds in the scope around it.
        holder = scope.frame if isinstance(node, ast.NamedExpr) else scope
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if isinstance(target, ast.Name):
                if isinstance(node.value, ast.Lambda):
                    self.named_lambdas.append((target.id, node.value))
                aliased = isinstance(
                    node.value, (ast.Name, ast.Attribute, ast.Call, ast.Lambda)
                )
                self._store(holder, target.id, (node.value, scope) if aliased else None)
                skipped.add(id(target))
            elif isinstance(target, ast.Attribute):
                self.attribute_writes.append((target, node.value, scope))

    def _imported(self, name: str) -> str | None:
        """An imported name, or None for one too long to be a real module's."""
        return self._built(name) if len(name) <= _MAX_DOTTED_CHARS else None

    def _record_import_from(self, node: ast.ImportFrom, scope: _Scope) -> None:
        module = node.module or ""
        prefix = f"{module}."
        if node.level:
            # Relative: an exact module, from this file's own folder.
            folder = self.rel.split("/")[:-1]
            up = node.level - 1
            if up > len(folder):
                return
            base = folder[: len(folder) - up]
            prefix = self._built(":" + "".join(f"{part}." for part in base))
            prefix += f"{module}." if module else ""
        for alias in node.names:
            if alias.name != "*":
                long = len(prefix) > _MAX_DOTTED_CHARS
                name = None if long else self._imported(prefix + alias.name)
                scope.bind(alias.asname or alias.name, name)
            elif len(prefix) <= _MAX_DOTTED_CHARS:
                self._star_prefixes.add(prefix)

    # -- What a name can mean

    def meanings(self, expr: ast.expr, scope: _Scope, depth: int = 0) -> frozenset[str]:
        """The dotted names ``expr`` can mean, through this file's own names.

        Every binding of a name in its scope counts, whichever runs, so
        rebinding one can't hide what it also means. A call's result is
        written with ``()``.
        """
        suffix = ""
        for _ in range(_MAX_CHAIN):
            self.spend()
            if isinstance(expr, ast.Name):
                names = self._name_meanings(expr.id, scope, depth)
                room = _MAX_DOTTED_CHARS - len(suffix)
                if not suffix:
                    return names
                return frozenset(
                    self._built(m + suffix) for m in names if len(m) <= room
                )
            if isinstance(expr, ast.Attribute):
                suffix, expr = f".{expr.attr}{suffix}", expr.value
            elif isinstance(expr, ast.Call):
                suffix, expr = f"(){suffix}", expr.func
            else:
                return frozenset()
        return frozenset()

    def _holder(self, name: str, scope: _Scope) -> _Scope | None:
        """The scope ``name`` is read from, by Python's own rules."""
        if name not in self._bound:
            return None
        key = (id(scope), name)
        if key not in self._holders:
            at: _Scope | None = scope
            while at is not None:
                self.spend()
                if at.kind != "class" or at is scope.frame:
                    if name in at.elsewhere:
                        at = at.elsewhere[name]
                        break
                    if name in at.bindings:
                        break
                at = at.parent
            self._holders[key] = at
        return self._holders[key]

    def _name_meanings(self, name: str, scope: _Scope, depth: int) -> frozenset[str]:
        holder = self._holder(name, scope)
        bindings = holder.bindings.get(name) if holder is not None else None
        # One no scope binds means the same throughout the file.
        key = (id(holder) if bindings else 0, name)
        if key in self._meanings:
            return self._meanings[key]
        if key in self._resolving or depth > _MAX_ALIAS_DEPTH:
            return frozenset()
        found: set[str] = set()
        if not bindings:
            found = {self._built(prefix + name) for prefix in self._stars}
            if name in _BUILTINS:
                found.add(f"builtins.{name}")
        self._resolving.add(key)
        for meaning in bindings or ():
            self.spend()
            if isinstance(meaning, str):
                found.add(meaning)
            elif isinstance(meaning, _Scope):
                found.add(self._dotted(meaning))
            elif meaning is not None:
                value, where = meaning
                found |= self.meanings(value, where, depth + 1)
            if len(found) > _MAX_MEANINGS:
                self.spend(len(found))
                found = set(_fewest(found))
        self._resolving.discard(key)
        self._meanings[key] = result = frozenset(_fewest(found))
        return result

    def _is_plumbing(self, expr: ast.expr, scope: _Scope) -> bool:
        return any(
            m.split(".", 1)[0].removesuffix("()") in _PLUMBING_ROOTS
            for m in self.meanings(expr, scope)
        )

    def _is_literal(self, expr: ast.expr) -> bool:
        """Whether ``expr`` is built from literals alone."""
        todo: list[ast.AST] = [expr]
        while todo:
            self.spend()
            node = todo.pop()
            if isinstance(node, ast.Constant):
                continue
            if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
                todo.extend(node.elts)
            elif isinstance(node, ast.JoinedStr):
                todo.extend(node.values)
            elif isinstance(node, ast.BinOp):
                todo.extend((node.left, node.right))
            elif isinstance(node, (ast.FormattedValue, ast.Starred)):
                todo.append(node.value)
            elif isinstance(node, ast.UnaryOp):
                todo.append(node.operand)
            else:
                return False
        return True

    def _names_read(self, exprs: Iterable[ast.expr]) -> Iterator[str]:
        """The names and attributes ``exprs`` read, dotted as written.

        An attribute of something without a name, such as ``rows[0].token``,
        starts with a dot. A called function's own name is left out: its result
        is the value, not it.
        """
        for expr in exprs:
            todo: list[ast.AST] = [expr]
            while todo:
                self.spend()
                node = todo.pop()
                if isinstance(node, (ast.Name, ast.Attribute)):
                    text = _text_of(node)
                    if text is not None:
                        yield text
                        continue
                    yield f".{node.attr}"
                if isinstance(node, ast.Lambda):
                    continue
                children = list(ast.iter_child_nodes(node))
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Attribute):
                        children[0] = node.func.value
                    elif isinstance(node.func, ast.Name):
                        children.pop(0)
                todo.extend(reversed(children))

    # -- The checks

    def sites(self) -> list[_Site]:
        found = [*self._launch_sites(), *self._secret_sites(), *self._departures()]
        if self.is_test:
            found.extend(self._double_sites())
        return sorted(found, key=lambda s: (s.start, s.column, s.end, s.check_id))

    def _site(
        self, check_id: str, node: ast.AST, scope: _Scope, reason: str, *key: str
    ) -> _Site:
        """A site at ``node``, in ``scope`` or the definition of it."""
        return _Site(
            check_id,
            _start_line(node),
            node.end_lineno,
            node.col_offset,
            reason,
            scope.outer,
            (scope.front, *key),
        )

    def _launch_of(self, site: _CallSite) -> str | None:
        """The launch a call makes, by its full name, or None."""
        found = self.meanings(site.node.func, site.scope) & LAUNCHES.keys()
        return min(found) if found else None

    def _launch_sites(self) -> Iterator[_Site]:
        for site in self.calls:
            launch = self._launch_of(site)
            if launch is None:
                continue
            command, shell = _launch_arguments(site.node, LAUNCHES[launch])
            shell_on = isinstance(shell, ast.Constant) and bool(shell.value)
            shell_unknown = shell is not None and not isinstance(shell, ast.Constant)
            loose = [arg for arg in command if not self._is_literal(arg)]
            if not (loose or shell_on or shell_unknown):
                continue
            names = _listed(self._names_read(loose))
            told = f" ({names})" if names else ""
            if shell_on or shell_unknown:
                how = "shell=True" if shell_on else "shell set by an expression"
                what = f"a command that isn't a literal{told}" if loose else ""
                what = what or "a literal command"
                reason = f"{launch} is called with {how} and {what}."
            else:
                reason = (
                    f"{launch} is called with a program or argument that isn't a "
                    f"literal{told}."
                )
            yield self._site(LAUNCH, site.node, site.scope, reason, launch)

    def _is_sensitive(self, name: str) -> bool:
        if name not in self._sensitive:
            self._sensitive[name] = is_sensitive_name(name)
        return self._sensitive[name]

    def _secret_holder(self, name: str, scope: _Scope) -> _Scope | None:
        """The scope a sensitive ``name`` is a function's parameter or local in."""
        holder = self._holder(name, scope) if self._is_sensitive(name) else None
        if (
            holder is not None
            and name in holder.values
            and holder.frame.kind in ("function", "lambda")
        ):
            return holder
        return None

    def _is_secret_attribute(self, name: str) -> bool:
        return self._is_sensitive(name) and not _CLASS_NAME_RE.fullmatch(name)

    def _passed(self, exprs: Iterable[ast.expr], scope: _Scope) -> list[str]:
        """The sensitive names in a function's frame that ``exprs`` read."""
        found = []
        for text in self._names_read(exprs):
            root, *attributes = text.split(".")
            if self._secret_holder(root, scope) is not None or any(
                self._is_secret_attribute(part) for part in attributes
            ):
                found.append(text)
        return found

    def _held(self) -> dict[int, str]:
        """The sensitive names each function's frame holds, by its scope's id.

        A frame that only a comprehension in it reads one in, of its own, holds
        none: the name is gone once the comprehension ends.
        """
        held: dict[int, set[str]] = {}
        for scope in self.scopes:
            frame = scope.frame
            if frame.kind not in ("function", "lambda"):
                continue
            # A nonlocal name is in the frame even where it's only assigned.
            for name in scope.reads | scope.elsewhere.keys():
                holder = self._secret_holder(name, scope)
                if holder is not None:
                    names = held.setdefault(id(frame), set())
                    if holder.kind != "comprehension" or holder.frame is not frame:
                        names.add(name)
            if scope is frame:
                found = {*filter(self._is_sensitive, scope.values)}
                found.update(filter(self._is_secret_attribute, scope.attributes))
                if found:
                    held.setdefault(id(frame), set()).update(found)
        return {frame: _listed(sorted(names)) for frame, names in held.items()}

    def _secret_sites(self) -> Iterator[_Site]:
        held = self._held()

        def site_of(
            node: ast.AST, scope: _Scope, what: str, passed: list[str], key: str
        ) -> _Site:
            where = _shown(scope.frame.name)
            if passed:
                reason = f"{what} is passed {_listed(passed)} in {where}."
            else:
                does = f"{what} is called" if isinstance(node, ast.Call) else what
                told = held[id(scope.frame)]
                reason = (
                    f"{does} inside an except in {where}, whose frame holds {told}."
                )
            return self._site(SECRET, node, scope.frame, reason, key)

        for node, scope, in_except in self.raises:
            if id(scope.frame) not in held:
                continue
            passed = self._passed([node.exc] if node.exc else [], scope)
            if passed or (in_except and held[id(scope.frame)]):
                yield site_of(node, scope, "A raise", passed, "raise")
        for site in self.calls:
            node, scope = site.node, site.scope
            if id(scope.frame) not in held:
                continue
            passed = self._passed(_given(node), scope)
            if not passed and not (site.in_except and held[id(scope.frame)]):
                continue
            launch = self._launch_of(site)
            if launch is not None:
                if passed:
                    yield site_of(node, scope, launch, passed, launch)
            elif self._is_log_or_print(node, scope):
                text = _text_of(node.func) or ""
                yield site_of(node, scope, _shown(text), passed, text)

    def _logger_methods(self, call: ast.Call, scope: _Scope) -> set[str]:
        """The methods ``call`` can be of a logger, or of what a logger's calls return.

        Every meaning is looked at, whichever matches: they come in an order that
        changes from run to run, and the steps taken mustn't.
        """
        found = set()
        for dotted in (*self.meanings(call.func, scope), _text_of(call.func) or ""):
            receiver, _, method = self._built(dotted).lstrip(":").rpartition(".")
            while receiver:
                self.spend()
                receiver, _, name = receiver.rpartition(".")
                if _end_words(name.rstrip("()"))[1] in _LOG_RECEIVERS:
                    found.add(method)
                    break
                # A logger's own calls can return one: log.bind(x=1).error(y).
                if not name.endswith("()"):
                    break
        return found

    def _is_log_or_print(self, call: ast.Call, scope: _Scope) -> bool:
        meanings = self.meanings(call.func, scope)
        if "builtins.print" in meanings or any(
            m.startswith("traceback.print_") for m in meanings
        ):
            return True
        if not _LOG_METHODS.isdisjoint(self._logger_methods(call, scope)):
            return True
        # A bare log(...), or the class's own, unless it's a logarithm.
        text = _text_of(call.func)
        if text is None or any(m.startswith(("math.", "cmath.")) for m in meanings):
            return False
        *receiver, method = text.split(".")
        return method.lstrip("_") == "log" and receiver in ([], ["self"], ["cls"])

    def _double_sites(self) -> Iterator[_Site]:
        # The names read from each scope, by its id, here or in one inside it.
        read: dict[int, set[str]] = {}
        for scope in self.scopes:
            for name in scope.reads | scope.caught:
                holder = self._holder(name, scope)
                if holder is not None:
                    read.setdefault(id(holder), set()).add(name)
                elif name in ("locals", "vars"):
                    read.setdefault(id(scope.frame), set()).add(_EVERY_NAME)
        for double, before, name, after in self._doubles():
            params = _own_params(double)
            used = read.get(id(double), set())
            if not params or _EVERY_NAME in used or not used.isdisjoint(params):
                continue
            subject = "A lambda" if double.kind == "lambda" else _shown(double.name)
            how = before + (_shown(name) if name else "") + after
            yield self._site(
                DOUBLE,
                double.node,
                double,
                f"{subject} {how} and reads none of the arguments it takes "
                f"({_listed(params)}).",
            )

    def _doubles(self) -> Iterator[tuple[_Scope, str, str, str]]:
        """Functions and lambdas that stand in for a real one, each once.

        Each comes with how it does, in three parts; the middle one is a name
        from the code.
        """
        seen: set[int] = set()
        followed: set[tuple[int, str]] = set()
        for value, scope, *how in self._placed():
            for double in self._definitions(value, scope, followed):
                if id(double) not in seen:
                    seen.add(id(double))
                    yield double, *how
        for name, node in self.named_lambdas:
            double = self.lambdas[id(node)]
            if _is_stand_in(name) and id(double) not in seen:
                seen.add(id(double))
                yield double, "is named ", name, ""
        stand_ins = {
            id(scope)
            for scope in self.scopes
            if scope.kind == "class" and _is_stand_in(scope.node.name)
        }
        for function in self.functions:
            if id(function) in seen:
                continue
            owner = function.parent
            if owner is not None and owner.kind == "class":
                if id(owner) in stand_ins and _is_called_method(function):
                    yield function, "is a method of a stand-in class", "", ""
            elif _is_stand_in(function.node.name) and not any(
                (_text_of(d) or "").removesuffix("()").split(".")[-1] == "fixture"
                for d in _decorators(function.node)
            ):
                yield function, "is named as a stand-in", "", ""

    def _placed(self) -> Iterator[tuple[ast.expr, _Scope, str, str, str]]:
        """The values put in place of something, where each is read, and how."""
        for site in self.calls:
            for value, *how in _replacements(site.node):
                yield value, site.scope, *how
        for target, value, scope in self.attribute_writes:
            text = _text_of(target)
            # An object's own attribute isn't another's method.
            if text is not None and text != f"self.{target.attr}":
                yield value, scope, "is assigned to ", text, ""

    def _definitions(
        self, expr: ast.expr, scope: _Scope, followed: set[tuple[int, str]]
    ) -> list[_Scope]:
        """What ``expr`` names in this file: functions, lambdas, a class's methods.

        A name in ``followed`` gives nothing: it was asked for before.
        """
        if isinstance(expr, ast.Lambda):
            return [self.lambdas[id(expr)]]
        holder = self._holder(expr.id, scope) if isinstance(expr, ast.Name) else None
        if holder is None or (id(holder), expr.id) in followed:
            return []
        followed.add((id(holder), expr.id))
        found: list[_Scope] = []
        for meaning in holder.bindings.get(expr.id, ()):
            self.spend()
            if isinstance(meaning, tuple) and isinstance(meaning[0], ast.Lambda):
                found.append(self.lambdas[id(meaning[0])])
            elif isinstance(meaning, _Scope) and meaning.kind == "class":
                methods = self.members.get(id(meaning), ())
                found.extend(filter(_is_called_method, methods))
            elif isinstance(meaning, _Scope):
                found.append(meaning)
        return found

    def _departures(self) -> Iterator[_Site]:
        for scope in self.scopes:
            if scope.kind in ("module", "class"):
                yield from self._departures_among(self.members.get(id(scope), ()))

    def _departures_among(self, group: Sequence[_Scope]) -> Iterator[_Site]:
        registered: dict[str, list[tuple[_Scope, str, list[tuple[str, str]]]]] = {}
        for function in group:
            found = self._registration(function)
            if found is not None:
                key, shown, shared = found
                registered.setdefault(key, []).append((function, shown, shared))
        for members in registered.values():
            holders: dict[tuple[str, str], list[str]] = {}
            for function, _, shared in members:
                for guard in shared:
                    holders.setdefault(guard, []).append(function.node.name)
            patterns = {
                (kind, text): f"the {kind} {_shown(text)} (shared by {_listed(names)})"
                for (kind, text), names in holders.items()
                if len(names) >= 2
            }
            for function, shown, shared in members:
                has = set(shared)
                lacks = (
                    told
                    for (kind, text), told in patterns.items()
                    if (kind, text) not in has
                    and not (kind == _OPENING_CALL and text in function.called)
                )
                # One more than is shown, to say there are more.
                missing = list(itertools.islice(lacks, MAX_NAMES_SHOWN + 1))
                if not missing:
                    continue
                if len(missing) > MAX_NAMES_SHOWN:
                    missing[MAX_NAMES_SHOWN:] = ["others"]
                yield self._site(
                    DEPARTURE,
                    function.node,
                    function,
                    f"{_shown(function.name)} has the same outermost decorator as its "
                    f"siblings, {_shown(shown)}, but lacks {' and '.join(missing)}.",
                )

    def _registration(
        self, function: _Scope
    ) -> tuple[str, str, list[tuple[str, str]]] | None:
        """A function's outermost decorator, and the patterns it follows.

        Siblings are functions with the same outermost decorator: that's what
        registers one, since it gets what the others made of the function. The
        rest, and an opening guard call, are the patterns siblings can share.
        """
        assert function.parent is not None
        decorators: list[tuple[str, str]] = []
        for index, expr in enumerate(_decorators(function.node)):
            text = _text_of(expr)
            plumbing = self._is_plumbing(expr, function.parent)
            if text is None or plumbing:
                if index == 0:
                    return None
                continue
            text = text.removesuffix("()")
            receiver, _, verb = text.rpartition(".")
            same = f"{receiver}.route" if receiver and verb in _ROUTE_VERBS else text
            decorators.append((same, text))
        if not decorators:
            return None
        key, shown = decorators[0]
        shared = [("decorator", t) for k, t in decorators[1:] if k != key]
        guard = self._opening_guard(function)
        if guard is not None:
            shared.append((_OPENING_CALL, guard))
        return key, shown, list(dict.fromkeys(shared))

    def _opening_guard(self, function: _Scope) -> str | None:
        """The guard a function opens with, after its docstring, if any.

        A call on its own, assigned or awaited, or ``if [not] guard(...)`` whose
        body ends in a raise, a return or a call. In a test file, an assigned call
        is nearly always setup, so it isn't one there.
        """
        body = function.node.body
        first = body[0]
        if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
            if len(body) == 1:
                return None
            first = body[1]
        if isinstance(first, (ast.Expr, ast.Assign, ast.AnnAssign)):
            if self.is_test and not isinstance(first, ast.Expr):
                return None
            call = _called(first.value)
        elif isinstance(first, ast.If) and (
            isinstance(last := first.body[-1], (ast.Raise, ast.Return))
            or (isinstance(last, ast.Expr) and _called(last.value) is not None)
        ):
            test = first.test
            negated = isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not)
            call = _called(test.operand if negated else test)
        else:
            return None
        text = _text_of(call.func) if call is not None else None
        if text is None:
            return None
        root, dot, _ = text.partition(".")
        root = root.replace("()", "")
        if (
            # A method of a parameter or a local: it reads the value.
            (dot and root in function.values and root != function.receiver)
            or self._is_plumbing(call.func, function)
            or self._is_log_or_print(call, function)
            or self._logger_methods(call, function)
        ):
            return None
        return text


def _fewest(meanings: set[str]) -> list[str]:
    """At most _MAX_MEANINGS of a name's meanings, those a check matches first."""
    roots = ("asyncio", "builtins", "os", "subprocess")
    ordered = sorted(meanings, key=lambda m: (m.split(".", 1)[0] not in roots, m))
    return ordered[:_MAX_MEANINGS]


def _decorators(node: ast.AST) -> list[ast.expr]:
    return getattr(node, "decorator_list", [])


def _called(expr: ast.expr | None) -> ast.Call | None:
    """The call ``expr`` is, awaited or not."""
    if isinstance(expr, ast.Await):
        expr = expr.value
    return expr if isinstance(expr, ast.Call) else None


def _given(call: ast.Call) -> list[ast.expr]:
    """What a call is given, and what the calls in its receiver are.

    ``log.bind(token=token).info("login")`` prints the token too.
    """
    given: list[ast.expr] = []
    expr: ast.expr = call
    for _ in range(_MAX_CHAIN):
        if isinstance(expr, ast.Call):
            given += [*expr.args, *(keyword.value for keyword in expr.keywords)]
            expr = expr.func
        elif isinstance(expr, ast.Attribute):
            expr = expr.value
        else:
            break
    return given


def _launch_arguments(
    call: ast.Call, launch: _Launch
) -> tuple[list[ast.expr], ast.expr | None]:
    """A launch's program and arguments, and its ``shell`` option if given."""
    args = call.args
    if launch.positions is None:
        command = args[launch.first :]
        if launch.env_last and command:
            command = command[:-1]
    else:
        command = [args[i] for i in launch.positions if i < len(args)]
        # Unpacked positionals can fill any place after them.
        command += [a for a in args if isinstance(a, ast.Starred) and a not in command]
    shell = None
    if launch.shell_position is not None and launch.shell_position < len(args):
        shell = args[launch.shell_position]
    unpacked = None
    for keyword in call.keywords:
        if keyword.arg is None:
            unpacked = keyword.value
        elif keyword.arg in launch.keywords:
            command.append(keyword.value)
        elif keyword.arg == "shell" and launch.shell_position is not None:
            shell = keyword.value
    if not command and unpacked is not None:
        command = [unpacked]
    return command, shell


def _replacements(call: ast.Call) -> Iterator[tuple[ast.expr, str, str, str]]:
    """The values a call puts in place of something, or passes by name.

    Each comes with how, in three parts, as _Reader._doubles gives them.
    """
    text = _text_of(call.func) or ""
    *_, name = parts = text.split(".")
    args = call.args
    patches = name == "patch" or parts[-2:] == ["patch", "object"]
    place = len(args)
    if name == "setattr" and args:
        # setattr(object, name, value), or pytest's setattr("a.name", value).
        dotted = isinstance(args[0], (ast.Constant, ast.JoinedStr))
        place = 1 if dotted or len(args) == 2 else 2
    elif patches or name == "setitem":
        place = 1 if name == "patch" else 2
    if place < len(args):
        yield args[place], "is put in place by ", text, ""
    for keyword in call.keywords:
        if keyword.arg not in (None, *(_PATCH_OPTIONS if patches else _NOT_STAND_INS)):
            yield keyword.value, "is passed as ", keyword.arg, "="


def _is_stand_in(name: str) -> bool:
    first, last = _end_words(name)
    return not _STAND_IN_WORDS.isdisjoint((first, last)) and first != "test"


def _is_called_method(function: _Scope) -> bool:
    """Whether code calls a method by its name, or by calling its class or object."""
    name = function.node.name
    dunder = name.startswith("__") and name.endswith("__")
    return not dunder or name in ("__init__", "__call__")


def _own_params(function: _Scope) -> list[str]:
    """A function's parameters, less the object or class it's called on."""
    params = function.params
    first = params[0] if params else ""
    return (
        params[1:] if first and first in (function.receiver, "self", "cls") else params
    )


# --- What the change touches -------------------------------------------------------


_Ranges = Sequence[tuple[int, int]]


class _Changes:
    """The lines a change touches in one version of a file.

    A range is ``(first, last)``, both included. One with ``last`` just before
    ``first`` is a deletion between those two lines.
    """

    def __init__(self, ranges: _Ranges) -> None:
        # Arrays, since a run keeps these for every changed file.
        self._starts, self._ends, self._cuts = array("q"), array("q"), array("q")
        for first, last in sorted(ranges):
            if last < first:
                self._cuts.append(last)
            elif self._ends and first <= self._ends[-1] + 1:
                self._ends[-1] = max(self._ends[-1], last)
            else:
                self._starts.append(first)
                self._ends.append(last)

    def reach(self, start: int, end: int) -> bool:
        """Whether a range holds any of these lines."""
        index = bisect.bisect_right(self._starts, end)
        return index > 0 and self._ends[index - 1] >= start

    def cut(self, start: int, end: int) -> bool:
        """Whether a deletion comes just after one of these lines."""
        index = bisect.bisect_left(self._cuts, start)
        return index < len(self._cuts) and self._cuts[index] <= end


def _altered(
    functions: Sequence[_Function], changes: _Changes, old: Sequence[_Function] | None
) -> bytes:
    """Which of a file's ``functions`` a change alters: 1 for each it does, or 0.

    One with an added line in it is altered, and so is one whose text isn't what
    the old version has under its name: git's diff alone can't say that, since
    the decorator it shows as added may be the one a function lost. One whose
    name is new to the file, as when its class was renamed, is compared with
    those of its own name that are gone.

    An old function accounts for one new one. So where a file defines a name
    twice, and one loses the lines that told them apart, both are altered.

    Without an old version, a deletion in a function or just after it alters it.
    """
    reached = [changes.reach(f.start, f.end) for f in functions]
    if old is None:
        return bytes(
            hit or changes.cut(f.start, f.end)
            for f, hit in zip(functions, reached, strict=True)
        )
    names = {f.name for f in functions}
    old_names = {f.name for f in old}
    gone = {(_own(f.name), f.digest) for f in old if f.name not in names}
    left = Counter((f.name, f.digest) for f in old)
    left.subtract(
        (f.name, f.digest) for f, hit in zip(functions, reached, strict=True) if not hit
    )
    return bytes(
        hit
        or (
            left[f.name, f.digest] < 0
            if f.name in old_names
            else (_own(f.name), f.digest) not in gone
        )
        for f, hit in zip(functions, reached, strict=True)
    )


@dataclass(frozen=True, slots=True)
class _Changed:
    """A changed file, and what the change did to it."""

    rel: str
    raw: bytes
    changes: _Changes
    altered: bytes  # by function, in the order the reader gives them


@dataclass(frozen=True, slots=True)
class _Module:
    """A changed file's module, and the functions in it that the change alters.

    There can be many, so each costs a digest: that of the name that calls it, as
    _front gives it. The value is what the function's own name adds to that one:
    ``.__init__`` for a class's, or nothing.
    """

    parts: tuple[str, ...]
    functions: dict[bytes, str]


@dataclass
class Listing:
    """What a run lists, in the shape prepare.json's contract gives a candidate."""

    candidates: list[dict[str, Any]]
    # Past the limit: the first MAX_OVER_LIMIT_NAMED, and how many more.
    over_limit: list[dict[str, Any]]
    over_limit_more: int
    found: dict[str, int]  # every candidate, by check
    files_read: int  # changed files, and the files searched for callers
    # Files no candidate could be listed from: a source that doesn't parse, one in
    # an encoding _decode refuses, one over MAX_SOURCE_BYTES, those past
    # MAX_PARSED_BYTES, and those that took MAX_FILE_STEPS or came after the run's
    # MAX_RUN_STEPS.
    not_parsed: list[str]
    refused_encoding: list[str]
    oversized: list[str]
    past_cap: list[str]
    past_work: list[str]
    # Changed files whose old version couldn't be read, so the new one alone says
    # which functions the change alters.
    base_unread: list[str]


class _Found:
    """The first ``keep`` candidates in order, and a count of them all.

    Sites on the changed lines come first, then those elsewhere in a changed
    function, then those in callers; each by file and line.
    Holding no more than it needs bounds what a hostile change can make a run
    hold.
    """

    def __init__(self, keep: int) -> None:
        self._keep = keep
        self._held: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.counts = {check.check_id: 0 for check in CHECKS}

    def add(self, rank: int, digest: str, candidate: dict[str, Any]) -> None:
        self.counts[candidate["checkId"]] += 1
        place = (candidate["file"], candidate["lineStart"], candidate["lineEnd"])
        self._held.append(((rank, *place, digest), candidate))
        if len(self._held) >= 4 * self._keep:
            self.ordered()

    def ordered(self) -> list[tuple[tuple[Any, ...], dict[str, Any]]]:
        self._held.sort(key=lambda entry: entry[0])
        del self._held[self._keep :]
        return self._held


# Where a site is listed from, nearest the change first: (rank, what its reason
# adds). See _Found.
_Why = tuple[int, str]


class Lister:
    """Lists candidates a file at a time.

    Give it every changed file first (:meth:`add_changed`), then each other
    tracked file that :meth:`may_call` a changed function
    (:meth:`add_tracked`), then :meth:`finish`. ``package_dirs`` are the
    folders that hold an ``__init__.py``.
    """

    def __init__(
        self, package_dirs: Iterable[str] = (), *, limit: int = MAX_CANDIDATES
    ) -> None:
        self._package_dirs = frozenset(package_dirs)
        self._limit = limit
        self._found = _Found(limit + MAX_OVER_LIMIT_NAMED)
        self._changed: list[_Changed] = []
        # The modules of the changed functions, by their last part, which an
        # absolute import must give.
        self._modules: dict[str, list[_Module]] = {}
        self._called_names: set[str] = set()
        self._deepest = 0  # parts in the longest changed function's name
        self._unread: dict[str, set[str]] = {
            kind: set()
            for kind in (
                "not_parsed",
                "refused_encoding",
                "oversized",
                "past_cap",
                "past_work",
            )
        }
        self._base_unread: set[str] = set()
        self._parsed: set[str] = set()
        self._read: set[str] = set()
        # New and old versions are counted apart, so old ones can't crowd out
        # the files to list from.
        self._new_bytes = self._old_bytes = 0
        self._steps = self._old_steps = 0

    def _use(
        self, rel: str, raw: bytes, use: Callable[[_Reader], None], *, old: bool = False
    ) -> str:
        """Parse a source and hand it to ``use``; returns why that failed, if so."""
        left = MAX_RUN_STEPS - (self._old_steps if old else self._steps)
        if left <= 0:
            return "past_work"
        work = _Work(min(MAX_FILE_STEPS, left))
        try:
            use(_Reader(rel, raw, work))
        except OutOfWork:
            return "past_work"
        except RefusedEncoding:
            return "refused_encoding"
        except UnreadableSource, RecursionError, MemoryError:
            return "not_parsed"
        finally:
            used = min(work.used, work.limit)
            if old:
                self._old_steps += used
            else:
                self._steps += used
            if used > _LARGE_TREE_STEPS:
                # A tree and its scopes refer to each other. Free a large one
                # before the next is parsed.
                gc.collect()
        return ""

    def takes(self, rel: str, raw: bytes) -> bool:
        """Whether a source is within the limits on size; one that isn't is named.

        One that is counts toward the run's limit from then on. So a caller can
        ask before it works out what the change did to the file.
        """
        if rel in self._parsed:
            return True
        if len(raw) > MAX_SOURCE_BYTES:
            self._unread["oversized"].add(rel)
        elif self._new_bytes + len(raw) > MAX_PARSED_BYTES:
            self._unread["past_cap"].add(rel)
        else:
            self._parsed.add(rel)
            self._new_bytes += len(raw)
            return True
        return False

    def _use_new(self, rel: str, raw: bytes, use: Callable[[_Reader], None]) -> bool:
        if not self.takes(rel, raw):
            return False
        failed = self._use(rel, raw, use)
        if failed:
            self._unread[failed].add(rel)
        return not failed

    def _old_functions(self, rel: str, old: bytes | None) -> list[_Function] | None:
        """The functions in a file's old version, or None if it can't be read."""
        found: list[_Function] = []
        if old == b"":
            return found
        if old is not None and len(old) <= MAX_SOURCE_BYTES:
            self._old_bytes += len(old)
            if self._old_bytes <= MAX_PARSED_BYTES and not self._use(
                rel, old, lambda reader: found.extend(reader.spans()), old=True
            ):
                return found
        self._base_unread.add(rel)
        return None

    def add_changed(
        self, rel: str, raw: bytes, ranges: _Ranges, old: bytes | None = None
    ) -> None:
        """Add a changed file: its source, and the lines the change touches in it.

        ``ranges`` are as :class:`_Changes` takes them. ``old`` is the file's old
        version: empty for a new file, and None for one that can't be read.
        """
        functions: list[_Function] = []
        if not self._use_new(rel, raw, lambda r: functions.extend(r.spans())):
            return
        changes = _Changes(ranges)
        altered = _altered(functions, changes, self._old_functions(rel, old))
        self._changed.append(_Changed(rel, raw, changes, altered))
        module = _Module(_module_parts(rel), {})
        # A class has one name object, so this set hashes a long one only once.
        added: set[str] = set()

        def add(name: str, tail: str) -> None:
            if name and name not in added:
                added.add(name)
                front = _front(name)
                module.functions.setdefault(_digest(front), tail)
                # What a file calls it, and what its own file's meanings do.
                self._called_names.update((_own(name), _own(front)))
                self._deepest = max(self._deepest, name.count(".") + 1)

        for function in itertools.compress(functions, altered):
            add(function.name, "")
            own = _own(function.name)
            if own in ("__init__", "__new__"):
                add(function.owner, f".{own}")  # Calling a class does.
        if module.functions:
            last = module.parts[-1] if module.parts else ""
            self._modules.setdefault(last, []).append(module)

    @property
    def has_targets(self) -> bool:
        """Whether the change touches a function another file can call."""
        return bool(self._called_names)

    def may_call(self, raw: bytes) -> bool:
        """Whether a source names a changed function at all.

        Cheap, so most files needn't be parsed. One that isn't UTF-8, or that
        names an encoding, is always worth parsing.
        """
        if not self._called_names:
            return False
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return True
        if any("coding" in line for line in text.split("\n", 2)[:2]):
            return True
        if not raw.isascii():
            text = unicodedata.normalize("NFKC", text)  # As Python reads names.
        return any(
            m.group() in self._called_names for m in _IDENTIFIER_TOKEN_RE.finditer(text)
        )

    def add_tracked(self, rel: str, raw: bytes) -> None:
        if self._use_new(rel, raw, lambda r: self._keep(r, self._callers(r))):
            self._read.add(rel)

    def _target_of(self, meaning: str, reader: _Reader) -> str | None:
        """The name of the changed function a dotted name means in a file."""
        folder = reader.rel.rpartition("/")[0]
        dotted = meaning.replace("()", "")
        if _own(dotted) not in self._called_names:
            return None
        exact = dotted.startswith(":")
        parts = dotted.lstrip(":").split(".")
        count = len(parts)
        # A file at the repository's top level can be the module "" itself.
        last = -1 if exact else 0
        for cut in range(count - 1, max(last, count - 1 - self._deepest), -1):
            modules = self._modules.get(parts[cut - 1] if cut else "", ())
            reader.spend(1 + len(modules))
            path, name = tuple(parts[:cut]), b""
            for module in modules:
                left = len(module.parts) - cut
                if left < 0 or module.parts[left:] != path or (exact and left):
                    continue
                # The import starts at a folder Python can search: not one
                # inside a package, unless the caller runs from there.
                reader.spend(left // 32)
                root = "/".join(module.parts[:left])
                if root and root != folder and root in self._package_dirs:
                    continue
                if not name:
                    reader.spend(count - cut)
                    name = _digest(_front(_path_name(parts[cut:])))
                if name in module.functions:
                    return ".".join(parts[cut:]) + module.functions[name]
        return None

    def _callers(self, reader: _Reader) -> Callable[[_Site], _Why | None]:
        """Says why a site is in a caller of a changed function, if it is.

        A site counts from the outermost function around a call, or from the
        call's own lines where there is none.
        """
        targets: dict[str, str | None] = {}  # by what a callee can mean
        called: dict[int, str] = {}  # by the outermost function's scope
        lines: dict[int, str] = {}
        for call in reader.calls:
            outer, node = call.scope.outer, call.node
            if id(outer) in called:
                continue
            target = None
            for meaning in sorted(reader.meanings(node.func, call.scope)):
                if meaning not in targets:
                    targets[meaning] = self._target_of(meaning, reader)
                target = target or targets[meaning]
            if target is None:
                continue
            if outer is not None:
                called[id(outer)] = target
                continue
            reader.spend(node.end_lineno - node.lineno)
            for line in range(node.lineno, node.end_lineno + 1):
                lines.setdefault(line, target)

        def why(site: _Site) -> _Why | None:
            if site.outer is not None:
                who, what = site.outer.name, called.get(id(site.outer))
            else:
                reader.spend(site.end - site.start)
                on_it = (lines.get(n) for n in range(site.start, site.end + 1))
                who, what = "this module", next(filter(None, on_it), None)
            if what is None:
                return None
            return 2, f"{_shown(who)} calls {_shown(what)}, which the change touches"

        return why

    def _list_changed(self, changed: _Changed, reader: _Reader) -> None:
        """List a changed file's sites: each one once, by the nearest reason.

        The whole of a changed function counts: a change to one line can alter
        what an unchanged line does, as when a new parameter is in the frame of
        an old ``raise``. Its outermost function changes with it.
        """
        functions = itertools.compress(reader.functions, changed.altered)
        altered = {id(function.outer) for function in functions}
        calls = self.may_call(changed.raw)
        caller = self._callers(reader) if calls else lambda site: None

        def why(site: _Site) -> _Why | None:
            inside = id(site.outer) in altered
            # A deletion beside a function that didn't change isn't in it.
            beside = (inside or site.outer is None) and changed.changes.cut(
                site.start - 1, site.end
            )
            if beside or changed.changes.reach(site.start, site.end):
                return 0, ""
            if inside:
                return 1, f"the change is elsewhere in {_shown(site.outer.name)}"
            return caller(site)

        self._keep(reader, why)

    def _keep(self, reader: _Reader, why: Callable[[_Site], _Why | None]) -> None:
        """Keep the sites ``why`` gives a reason for, which can be empty."""
        # All the work that can run out comes first, so a file gives its whole
        # list or none.
        reasons = [(site, why(site)) for site in reader.sites()]
        ordinals: dict[tuple[str, ...], int] = {}
        for site, listed in reasons:
            # Counted over every site in the file, so an ID doesn't depend on
            # which lines changed.
            anchor = (site.check_id, reader.rel, *site.key)
            ordinal = ordinals[anchor] = ordinals.get(anchor, 0) + 1
            if listed is None:
                continue
            rank, where = listed
            reason = site.reason
            if where:
                reason = f"{reason.removesuffix('.')}; {where}."
            candidate: dict[str, Any] = {
                "candidateId": "",
                "checkId": site.check_id,
                "file": reader.rel,
                "lineStart": site.start,
                "lineEnd": site.end,
                "reason": reason,
            }
            quote = reader.quote(site)
            if quote is not None:
                candidate["quote"] = quote
            # It rests on the enclosing function and what the site is, not on
            # line numbers, so an edit elsewhere in the file leaves it alone.
            digest = _sha256(json.dumps([*anchor, ordinal]))
            self._found.add(rank, digest, candidate)

    def finish(self) -> Listing:
        for changed in self._changed:
            use = functools.partial(self._list_changed, changed)
            if self._use_new(changed.rel, changed.raw, use):
                self._read.add(changed.rel)

        ordered = self._found.ordered()
        taken: set[str] = set()
        for (*_, digest), candidate in ordered:
            # As much of the hash as makes the ID unique.
            for length in (12, 24, len(digest)):
                made = f"{candidate['checkId']}:{digest[:length]}"
                if made not in taken:
                    break
            taken.add(made)
            candidate["candidateId"] = made

        def by_place(candidate: dict[str, Any]) -> tuple[Any, ...]:
            keys = ("file", "lineStart", "lineEnd", "candidateId")
            return tuple(candidate[key] for key in keys)

        every = [candidate for _, candidate in ordered]
        counts = self._found.counts
        return Listing(
            candidates=sorted(every[: self._limit], key=by_place),
            over_limit=sorted(every[self._limit :], key=by_place),
            over_limit_more=sum(counts.values()) - len(every),
            found=dict(counts),
            files_read=len(self._read),
            base_unread=sorted(self._base_unread),
            **{kind: sorted(rels) for kind, rels in self._unread.items()},
        )


def list_candidates(
    sources: Mapping[str, bytes],
    changed: Mapping[str, _Ranges],
    *,
    old: Mapping[str, bytes] | None = None,
    limit: int = MAX_CANDIDATES,
) -> Listing:
    """The candidates in ``sources``, the tracked Python files, by their paths.

    ``changed`` and ``old`` map each changed file to what
    :meth:`Lister.add_changed` takes. One that ``old`` leaves out couldn't be read.
    """
    lister = Lister(
        (rel.rpartition("/")[0] for rel in sources if is_package_file(rel)),
        limit=limit,
    )
    for rel in sorted(changed):
        if rel in sources:
            lister.add_changed(rel, sources[rel], changed[rel], (old or {}).get(rel))
    for rel in sorted(sources):
        if rel not in changed and lister.may_call(sources[rel]):
            lister.add_tracked(rel, sources[rel])
    return lister.finish()
