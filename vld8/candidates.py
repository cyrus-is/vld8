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
so nesting can't exhaust the stack; and a source that can't be parsed is named,
not skipped. No text taken from a literal or a comment is ever put in a
candidate, since either can hold a secret: a reason names only what vld8 saw and
the code's own identifiers, and a quote is left out when its lines hold either.
"""

from __future__ import annotations

import ast
import bisect
import builtins
import codecs
import functools
import hashlib
import io
import itertools
import json
import re
import sys
import tokenize
import unicodedata
import warnings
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
# The attributes and calls followed in one dotted expression, and the longest
# dotted name kept: a path, and names of any real length.
_MAX_CHAIN = 32
_MAX_DOTTED_CHARS = 2048
# The largest source parsed, and the most parsed in a run. Python's own parser
# takes quadratic time over some sources, such as one long f-string, so these
# keep a hostile change to minutes.
MAX_SOURCE_BYTES = 512 * 1024
MAX_PARSED_BYTES = 16 * 1024 * 1024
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
        "process launches with shell=True, or whose program or an argument isn't "
        "a literal",
        "Can input from outside the program reach the command, and if so, is it "
        "checked first?",
        "wrappers in other modules; values built by a caller; a launch reached "
        "through getattr, a dynamic import or a reference passed on, such as "
        "functools.partial; options passed as **kwargs; other launch APIs, such "
        "as os.posix_spawn",
    ),
    Check(
        SECRET,
        "each raise, log or print call inside an except, and each launch passed "
        "the name, in a function whose frame holds a sensitive name",
        "Can the secret reach this output, through the message, a chained "
        "exception, a traceback or the command line?",
        "secrets under ordinary names, including one read by a string key or "
        "from a module-level name; output by a caller; output written another "
        "way, such as sys.stderr.write or a response",
    ),
    Check(
        DOUBLE,
        "fakes, stubs and lambdas in test files that are put in place of a real "
        "callable, take arguments and read none of them",
        "Would the test still pass if the code under test passed the wrong arguments?",
        "doubles built by a library; fixtures in other files; a double that reads "
        "some of its arguments and ignores the rest; one with an ordinary name "
        "that is passed by position",
    ),
    Check(
        DEPARTURE,
        "functions registered like two or more siblings in the same module or "
        "class, without a decorator or an opening guard call those siblings share",
        "Does this function need what its siblings have, or does it depart on purpose?",
        "patterns kept across files; guards applied by a framework; functions "
        "registered by a call, a table or a naming convention, or defined inside "
        "another function",
    ),
)

# What the scope itself can't see, whichever check lists the site.
SCOPE_BLIND_SPOT = (
    "Python candidates are syntactic, and only from regular .py and .pyw files: "
    "sites the changed lines touch, sites elsewhere in the functions those lines "
    "change, and sites in callers of those functions. Callers are matched by name "
    "through each file's imports, so a call through a re-export, an inherited "
    "method, an object passed in or a stored reference isn't followed, nor is a "
    "caller of a function the change removed. A site outside those functions isn't "
    "listed when the change alters only what reaches it, such as a module's "
    "constant or a class's attribute."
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
_PATCH_OPTIONS = frozenset({"spec", "create", "spec_set", "autospec", "new_callable"})

_WORD_BREAK_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_IDENTIFIER_TOKEN_RE = re.compile(r"[^\W\d]\w*")
_NEWLINE_RE = re.compile(r"\r\n|\r|\n")


def _name_words(name: str) -> list[str]:
    """``name``'s words, lower-cased: ``apiKey`` and ``api_key`` are the same."""
    return [w for w in _WORD_BREAK_RE.sub("_", name).lower().split("_") if w]


@functools.lru_cache(maxsize=1)
def _sensitive_name_re() -> re.Pattern[str]:
    """vld8's one list of sensitive names, as a pattern for a Python name.

    The list is the MCP review's, ``sensitive_env_key_patterns``, written for
    environment variables and matched anywhere in one. A Python name matches
    only where a pattern ends with a word of the name, plural or numbered
    included, so ``auth`` and ``token`` don't match ``author`` or
    ``tokenizer``.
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
    return _sensitive_name_re().search(words) is not None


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


def _decode(raw: bytes) -> str:
    """Decode a source as Python would, from its BOM or coding comment.

    An encoding whose ASCII bytes don't read as ASCII, such as UTF-7, is
    refused: it can hide code from every other reader, and some take
    quadratic time.
    """
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    plain = bytes(range(128))
    try:
        reads_ascii = codecs.lookup(encoding).decode(plain)[0] == plain.decode("ascii")
    except Exception:  # noqa: BLE001 - codecs such as rot13 raise their own errors
        reads_ascii = False
    if not reads_ascii:
        raise UnreadableSource("unsupported source encoding")
    return raw.decode(encoding)


def _line_numbers(text: str) -> list[int] | None:
    """Python's line numbers mapped to git's, or None when they're the same.

    Python ends a line at a lone CR too; git, editors and ``vld8 review
    report`` only at LF.
    """
    numbers = [0, 1]
    line, lone = 1, False
    for match in _NEWLINE_RE.finditer(text):
        if match.group() == "\r":
            lone = True
        else:
            line += 1
        numbers.append(line)
    return numbers if lone else None


def _parse(raw: bytes) -> tuple[ast.Module, str]:
    try:
        with warnings.catch_warnings():
            # An invalid escape's warning would print the reviewed code.
            warnings.simplefilter("ignore")
            text = _decode(raw)
            return ast.parse(text), text
    except (SyntaxError, ValueError, LookupError, RecursionError, MemoryError) as exc:
        raise UnreadableSource(type(exc).__name__) from exc


# --- Names and scopes ------------------------------------------------------------


class _Scope:
    """One scope's names. A function's also records what its frame holds."""

    def __init__(
        self, kind: str, node: ast.AST, parent: _Scope | None, path: tuple[str, ...]
    ) -> None:
        self.kind = kind  # module, class, function, lambda or comprehension
        self.node = node
        self.parent = parent
        self.path = path  # the qualified name's parts
        self.name = ".".join(path)
        # The name for a site's ID, hashed once if it's long.
        long = len(self.name) > MAX_QUOTE_CHARS
        self.key = _sha256(self.name) if long else self.name
        self.start = _start_line(node) if path else 1
        # What each name is bound to: a dotted name, an expression it aliases
        # with the scope that reads it, a function's scope, or None for a value
        # vld8 doesn't follow.
        self.bindings: dict[str, list[Any]] = {}
        self.elsewhere: dict[str, _Scope] = {}  # global and nonlocal names
        self.stars: list[str] = []
        self.params: list[str] = []
        self.values: set[str] = set()  # parameters and locals
        self.attributes: set[str] = set()  # attributes read, not called
        self.raises: list[ast.Raise] = []
        self.called: set[str] = set()

    def bind(self, name: str, meaning: Any) -> None:
        scope = self.elsewhere.get(name, self)
        scope.bindings.setdefault(name, []).append(meaning)

    def frame(self) -> _Scope:
        """The scope whose frame runs this code: a comprehension has none."""
        scope = self
        while scope.kind == "comprehension" and scope.parent is not None:
            scope = scope.parent
        return scope

    def function(self) -> _Scope | None:
        """The ``def`` this code is in, if any."""
        scope: _Scope | None = self
        while scope is not None and scope.kind != "function":
            scope = scope.parent
        return scope


@dataclass(frozen=True)
class _CallSite:
    node: ast.Call
    scope: _Scope
    in_except: bool


@dataclass
class _Site:
    """A candidate before its scope is known. ``key`` is what its ID rests on."""

    check_id: str
    start: int
    end: int
    column: int
    reason: str
    key: tuple[str, ...]


@dataclass(frozen=True)
class _CallerCall:
    """A call, by what its callee can mean, and the function that makes it."""

    meanings: frozenset[str]
    start: int
    end: int
    caller: str


@dataclass(frozen=True)
class _Function:
    path: tuple[str, ...]
    start: int
    end: int


@dataclass
class _FileFacts:
    path: str
    lines: list[str]
    literal_lines: set[int]
    sites: list[_Site]
    calls: list[_CallerCall]
    functions: list[_Function]


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


def _module_parts(rel: str) -> tuple[str, ...]:
    """The dotted path of a file's module, from the repository's top level."""
    parts = rel.rsplit(".", 1)[0].split("/")
    if parts[-1] == "__init__":
        parts.pop()
    return tuple(parts)


def _shown(name: str) -> str:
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


def _is_literal(expr: ast.expr) -> bool:
    """Whether ``expr`` is built from literals alone."""
    todo: list[ast.AST] = [expr]
    while todo:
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


def _names_read(exprs: Iterable[ast.expr]) -> Iterator[tuple[str, ast.expr]]:
    """The names and attributes ``exprs`` read, dotted as written, with each node.

    A called function's own name is left out: its result is the value, not it.
    """
    for expr in exprs:
        todo: list[ast.AST] = [expr]
        while todo:
            node = todo.pop()
            if isinstance(node, (ast.Name, ast.Attribute)):
                text = _text_of(node)
                if text is not None:
                    yield text, node
                    continue
            if isinstance(node, ast.Lambda):
                continue
            children = list(ast.iter_child_nodes(node))
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute):
                    children[0] = node.func.value
                elif isinstance(node.func, ast.Name):
                    children.pop(0)
            todo.extend(reversed(children))


class _Reader:
    """Reads one parsed file: its scopes, then the sites each check lists."""

    def __init__(self, rel: str, tree: ast.Module) -> None:
        self.rel = rel
        self.module_parts = _module_parts(rel)
        self.module = _Scope("module", tree, None, ())
        self.functions: list[_Scope] = []
        self.lambdas: dict[int, _Scope] = {}
        self.classes: list[_Scope] = []
        self.calls: list[_CallSite] = []
        # (attribute assigned to, value, scope)
        self.attribute_writes: list[tuple[ast.Attribute, ast.expr, _Scope]] = []
        # (name assigned to, lambda)
        self.named_lambdas: list[tuple[str, ast.Lambda]] = []
        self.literal_lines: set[int] = set()
        self._meanings: dict[tuple[int, str], frozenset[str]] = {}
        self._resolving: set[tuple[int, str]] = set()
        self._collect(tree)

    # -- Scopes

    def _collect(self, tree: ast.Module) -> None:
        called: set[int] = set()
        todo: list[tuple[ast.AST, _Scope, bool]] = [(tree, self.module, False)]
        while todo:
            node, scope, in_except = todo.pop()
            inner: list[tuple[ast.AST, _Scope, bool]] = []
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                inner = self._enter_function(node, scope, in_except)
            elif isinstance(node, ast.ClassDef):
                made = _Scope("class", node, scope, (*scope.path, node.name))
                self.classes.append(made)
                scope.bind(node.name, self._own_name(made.path))
                outer = [*node.decorator_list, *node.bases, *node.keywords]
                inner = [(n, scope, in_except) for n in outer]
                inner += [(n, made, in_except) for n in (*node.type_params, *node.body)]
            elif isinstance(
                node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
            ):
                made = _Scope("comprehension", node, scope, scope.path)
                inner = [(n, made, in_except) for n in ast.iter_child_nodes(node)]
            elif isinstance(node, ast.ExceptHandler):
                if node.name:
                    self._store(scope, node.name)
                if node.type is not None:
                    inner.append((node.type, scope, in_except))
                inner += [(n, scope, True) for n in node.body]
            else:
                skipped = self._record(node, scope, in_except, called)
                inner = [
                    (n, scope, in_except)
                    for n in ast.iter_child_nodes(node)
                    if id(n) not in skipped
                ]
            todo.extend(reversed(inner))

    def _enter_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
        scope: _Scope,
        in_except: bool,
    ) -> list[tuple[ast.AST, _Scope, bool]]:
        args = node.args
        outer: list[ast.AST] = [*args.defaults, *(d for d in args.kw_defaults if d)]
        params = [*args.posonlyargs, *args.args]
        every = [*params, *args.kwonlyargs, *filter(None, (args.vararg, args.kwarg))]
        outer += [a.annotation for a in every if a.annotation is not None]
        if isinstance(node, ast.Lambda):
            made = _Scope("lambda", node, scope, (*scope.path, "<lambda>"))
            self.lambdas[id(node)] = made
            body: list[ast.AST] = [node.body]
        else:
            path = (*scope.path, node.name)
            made = _Scope("function", node, scope, path)
            self.functions.append(made)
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
            made.bind(params[0].arg, self._own_name(scope.path))
        return [(n, scope, in_except) for n in outer] + [(n, made, False) for n in body]

    def _own_name(self, path: tuple[str, ...]) -> str:
        """An exact name, from the repository's top level: these start with ``:``."""
        return ":" + ".".join((*self.module_parts, *path))

    def _store(self, scope: _Scope, name: str, meaning: Any = None) -> None:
        scope.bind(name, meaning)
        if scope.kind != "comprehension" and name not in scope.elsewhere:
            scope.values.add(name)

    def _record(
        self, node: ast.AST, scope: _Scope, in_except: bool, called: set[int]
    ) -> set[int]:
        """Record what ``node`` binds, reads or calls; return children to skip."""
        skipped: set[int] = set()
        if isinstance(node, ast.Call):
            self.calls.append(_CallSite(node, scope, in_except))
            called.add(id(node.func))
            text = _text_of(node.func)
            if text is not None:
                scope.frame().called.add(text)
        elif isinstance(node, ast.Attribute):
            if isinstance(node.ctx, ast.Load) and id(node) not in called:
                scope.frame().attributes.add(node.attr)
        elif isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Load):
                self._store(scope, node.id)
        elif isinstance(node, (ast.Constant, ast.JoinedStr, ast.TemplateStr)):
            value = getattr(node, "value", "")
            if not (value is None or value is Ellipsis or isinstance(value, bool)):
                self.literal_lines.update(range(node.lineno, node.end_lineno + 1))
        elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            self._record_assignment(node, scope, skipped)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    scope.bind(alias.asname, alias.name)
                else:
                    top = alias.name.split(".", 1)[0]
                    scope.bind(top, top)
        elif isinstance(node, ast.ImportFrom):
            self._record_import_from(node, scope)
        elif isinstance(node, ast.Raise):
            if in_except:
                scope.frame().raises.append(node)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            target = self.module
            if isinstance(node, ast.Nonlocal) and scope.parent is not None:
                target = scope.parent.function() or self.module
            for name in node.names:
                scope.elsewhere[name] = target
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)):
            if node.name:
                self._store(scope, node.name)
        elif isinstance(node, ast.MatchMapping):
            if node.rest:
                self._store(scope, node.rest)
        return skipped

    def _record_assignment(
        self,
        node: ast.Assign | ast.AnnAssign | ast.NamedExpr,
        scope: _Scope,
        skipped: set[int],
    ) -> None:
        if node.value is None:
            return
        # A walrus in a comprehension binds in the scope around it.
        holder = scope.frame() if isinstance(node, ast.NamedExpr) else scope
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

    def _record_import_from(self, node: ast.ImportFrom, scope: _Scope) -> None:
        module = node.module or ""
        if node.level:
            # Relative: an exact module, from this file's own folder.
            folder = self.rel.split("/")[:-1]
            up = node.level - 1
            if up > len(folder):
                return
            base = folder[: len(folder) - up] + (module.split(".") if module else [])
            prefix = ":" + "".join(f"{part}." for part in base)
        else:
            prefix = f"{module}."
        for alias in node.names:
            if alias.name == "*":
                scope.stars.append(prefix)
            else:
                scope.bind(alias.asname or alias.name, prefix + alias.name)

    # -- What a name can mean

    def meanings(self, expr: ast.expr, scope: _Scope, depth: int = 0) -> frozenset[str]:
        """The dotted names ``expr`` can mean, through this file's own names.

        Every binding of a name in its scope counts, whichever runs, so
        rebinding one can't hide what it also means. A call's result is
        written with ``()``.
        """
        suffix = ""
        for _ in range(_MAX_CHAIN):
            if isinstance(expr, ast.Name):
                room = _MAX_DOTTED_CHARS - len(suffix)
                names = self._name_meanings(expr.id, scope, depth)
                return frozenset(m + suffix for m in names if len(m) <= room)
            if isinstance(expr, ast.Attribute):
                suffix, expr = f".{expr.attr}{suffix}", expr.value
            elif isinstance(expr, ast.Call):
                suffix, expr = f"(){suffix}", expr.func
            else:
                return frozenset()
        return frozenset()

    def _holder(self, name: str, scope: _Scope) -> _Scope | None:
        """The scope ``name`` is read from, by Python's own rules."""
        at: _Scope | None = scope
        while at is not None:
            if at.kind != "class" or at is scope.frame():
                if name in at.elsewhere:
                    return at.elsewhere[name]
                if name in at.bindings:
                    return at
            at = at.parent
        return None

    def _name_meanings(self, name: str, scope: _Scope, depth: int) -> frozenset[str]:
        holder = self._holder(name, scope)
        if holder is None or name not in holder.bindings:
            at: _Scope | None = scope
            found = {f"builtins.{name}"} if name in _BUILTINS else set()
            while at is not None:
                found.update(prefix + name for prefix in at.stars)
                at = at.parent
            return frozenset(_fewest(found))
        key = (id(holder), name)
        if key in self._meanings:
            return self._meanings[key]
        if key in self._resolving or depth > _MAX_ALIAS_DEPTH:
            return frozenset()
        self._resolving.add(key)
        found = set()
        for meaning in holder.bindings[name]:
            if isinstance(meaning, str):
                found.add(meaning)
            elif isinstance(meaning, _Scope):
                found.add(self._own_name(meaning.path))
            elif meaning is not None:
                value, where = meaning
                found |= self.meanings(value, where, depth + 1)
            if len(found) > _MAX_MEANINGS:
                found = set(_fewest(found))
        self._resolving.discard(key)
        result = frozenset(_fewest(found))
        self._meanings[key] = result
        return result

    def _definitions(self, expr: ast.expr, scope: _Scope) -> list[_Scope]:
        """The functions in this file that ``expr`` names, or the lambda it is."""
        if isinstance(expr, ast.Lambda):
            return [self.lambdas[id(expr)]]
        if not isinstance(expr, ast.Name):
            return []
        holder = self._holder(expr.id, scope)
        found: list[_Scope] = []
        for meaning in holder.bindings.get(expr.id, []) if holder is not None else []:
            if isinstance(meaning, _Scope):
                found.append(meaning)
            elif isinstance(meaning, tuple) and isinstance(meaning[0], ast.Lambda):
                found.append(self.lambdas[id(meaning[0])])
        return found

    def _is_plumbing(self, expr: ast.expr, scope: _Scope) -> bool:
        return any(
            m.split(".", 1)[0].removesuffix("()") in _PLUMBING_ROOTS
            for m in self.meanings(expr, scope)
        )

    # -- The checks

    def sites(self) -> list[_Site]:
        found = [*self._launch_sites(), *self._secret_sites(), *self._departures()]
        if is_test_path(self.rel):
            found.extend(self._double_sites())
        return sorted(found, key=lambda s: (s.start, s.column, s.end, s.check_id))

    def _site(
        self, check_id: str, node: ast.AST, reason: str, *key: str, start: int = 0
    ) -> _Site:
        return _Site(
            check_id,
            start or node.lineno,
            node.end_lineno,
            node.col_offset,
            reason,
            key,
        )

    def _launch_of(self, site: _CallSite) -> str | None:
        """The launch a call makes, by its full name, or None."""
        found = sorted(
            m for m in self.meanings(site.node.func, site.scope) if m in LAUNCHES
        )
        return found[0] if found else None

    def _launch_sites(self) -> Iterator[_Site]:
        for site in self.calls:
            launch = self._launch_of(site)
            if launch is None:
                continue
            command, shell = _launch_arguments(site.node, LAUNCHES[launch])
            shell_on = isinstance(shell, ast.Constant) and bool(shell.value)
            shell_unknown = shell is not None and not isinstance(shell, ast.Constant)
            loose = [arg for arg in command if not _is_literal(arg)]
            if not (loose or shell_on or shell_unknown):
                continue
            names = _listed(text for text, _ in _names_read(loose))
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
            yield self._site(LAUNCH, site.node, reason, site.scope.key, launch)

    def _secret_sites(self) -> Iterator[_Site]:
        held: dict[int, tuple[set[str], set[str], str]] = {}
        for function in self.functions:
            names = {n for n in function.values if is_sensitive_name(n)}
            attributes = {n for n in function.attributes if is_sensitive_name(n)}
            if not names and not attributes:
                continue
            told = _listed(sorted(names | attributes))
            held[id(function)] = (names, attributes, told)
            for node in function.raises:
                yield self._site(
                    SECRET,
                    node,
                    f"A raise inside an except in {_shown(function.name)}, whose "
                    f"frame holds {told}.",
                    function.key,
                    "raise",
                )
        for site in self.calls:
            function = site.scope.frame()
            if id(function) not in held:
                continue
            names, attributes, told = held[id(function)]
            launch = self._launch_of(site)
            if launch is not None:
                args = [*site.node.args, *(kw.value for kw in site.node.keywords)]
                passed = [
                    text
                    for text, node in _names_read(args)
                    if (isinstance(node, ast.Name) and node.id in names)
                    or any(part in attributes for part in text.split(".")[1:])
                    or text.split(".", 1)[0] in names
                ]
                if passed:
                    yield self._site(
                        SECRET,
                        site.node,
                        f"{launch} is passed {_listed(passed)} in "
                        f"{_shown(function.name)}.",
                        function.key,
                        launch,
                    )
            elif site.in_except and self._is_log_or_print(site):
                text = _text_of(site.node.func) or "A log call"
                yield self._site(
                    SECRET,
                    site.node,
                    f"{_shown(text)} is called inside an except in "
                    f"{_shown(function.name)}, whose frame holds {told}.",
                    function.key,
                    text,
                )

    def _is_log_or_print(self, site: _CallSite) -> bool:
        meanings = self.meanings(site.node.func, site.scope)
        for meaning in meanings:
            if meaning == "builtins.print" or meaning.startswith("traceback.print_"):
                return True
        text = _text_of(site.node.func)
        for dotted in (*meanings, *([text] if text else [])):
            *receiver, method = dotted.lstrip(":").split(".")
            if not receiver or method not in _LOG_METHODS:
                continue
            words = _name_words(receiver[-1].replace("()", ""))
            if words and words[-1] in _LOG_RECEIVERS:
                return True
        # A bare log(...), or the class's own, unless it's a logarithm.
        if text is None or any(m.startswith(("math.", "cmath.")) for m in meanings):
            return False
        *receiver, method = text.split(".")
        return method.lstrip("_") == "log" and receiver in ([], ["self"], ["cls"])

    def _double_sites(self) -> Iterator[_Site]:
        seen: set[int] = set()
        for how, double in self._doubles():
            if id(double) in seen:
                continue
            node = double.node
            params = _own_params(double)
            if not params or _reads_any(node, set(params)):
                continue
            seen.add(id(double))
            subject = "A lambda" if double.kind == "lambda" else _shown(double.name)
            yield self._site(
                DOUBLE,
                node,
                f"{subject} {how} and reads none of the arguments it takes "
                f"({_listed(params)}).",
                double.key,
                start=double.start,
            )

    def _doubles(self) -> Iterator[tuple[str, _Scope]]:
        """Functions and lambdas that stand in for a real one, and how so."""
        for site in self.calls:
            for how, value in _replacements(site.node):
                for double in self._definitions(value, site.scope):
                    yield how, double
        for target, value, scope in self.attribute_writes:
            text = _text_of(target)
            if text is None or text == f"self.{target.attr}":
                continue  # An object's own attribute, not another's method.
            for double in self._definitions(value, scope):
                yield f"is assigned to {_shown(text)}", double
        for name, node in self.named_lambdas:
            if _is_stand_in(name):
                yield f"is named {_shown(name)}", self.lambdas[id(node)]
        for function in self.functions:
            name = function.path[-1]
            owner = function.parent
            if owner is not None and owner.kind == "class":
                dunder = name.startswith("__") and name.endswith("__")
                if _is_stand_in(owner.path[-1]) and (
                    not dunder or name in ("__init__", "__call__")
                ):
                    yield "is a method of a stand-in class", function
            elif _is_stand_in(name) and not any(
                (_text_of(d) or "").removesuffix("()").split(".")[-1] == "fixture"
                for d in _decorators(function.node)
            ):
                yield "is named as a stand-in", function

    def _departures(self) -> Iterator[_Site]:
        by_node = {id(function.node): function for function in self.functions}
        for owner in (self.module, *self.classes):
            group = [by_node[id(n)] for n in owner.node.body if id(n) in by_node]
            yield from self._departures_among(group)

    def _departures_among(self, group: list[_Scope]) -> Iterator[_Site]:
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
                    holders.setdefault(guard, []).append(function.path[-1])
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
                    f"{_shown(function.name)} is registered with {_shown(shown)}, "
                    f"as its siblings are, but lacks {' and '.join(missing)}.",
                    function.key,
                    start=function.start,
                )

    def _registration(
        self, function: _Scope
    ) -> tuple[str, str, list[tuple[str, str]]] | None:
        """How a function is registered, and the patterns it follows.

        Its outermost decorator registers it, since that one gets what the
        others made of the function. The rest, and an opening guard call, are
        what it can share with siblings registered the same way.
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

        Either a call whose result is unused, or ``if [not] guard(...)`` that
        ends by raising or returning.
        """
        body = function.node.body
        first = body[0]
        if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
            if len(body) == 1:
                return None
            first = body[1]
        if isinstance(first, ast.Expr):
            expr = first.value
        elif isinstance(first, ast.If) and isinstance(
            first.body[-1], (ast.Raise, ast.Return)
        ):
            expr = first.test
            if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not):
                expr = expr.operand
        else:
            return None
        if isinstance(expr, ast.Await):
            expr = expr.value
        if not isinstance(expr, ast.Call):
            return None
        text = _text_of(expr.func)
        if (
            text is None
            or self._is_plumbing(expr.func, function)
            or self._is_log_or_print(_CallSite(expr, function, False))
        ):
            return None
        return text

    def caller_calls(self) -> Iterator[_CallerCall]:
        for site in self.calls:
            meanings = self.meanings(site.node.func, site.scope)
            caller = site.scope.function()
            if not meanings:
                continue
            node = site.node if caller is None else caller.node
            yield _CallerCall(
                meanings,
                site.node.lineno if caller is None else caller.start,
                node.end_lineno,
                "" if caller is None else caller.name,
            )


def _fewest(meanings: set[str]) -> list[str]:
    """At most _MAX_MEANINGS of a name's meanings, the launch modules' first."""
    roots = ("asyncio", "os", "subprocess")
    ordered = sorted(meanings, key=lambda m: (m.split(".", 1)[0] not in roots, m))
    return ordered[:_MAX_MEANINGS]


def _decorators(node: ast.AST) -> list[ast.expr]:
    return getattr(node, "decorator_list", [])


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


def _replacements(call: ast.Call) -> Iterator[tuple[str, ast.expr]]:
    """The values a call puts in place of something, or passes by name."""
    text = _text_of(call.func) or ""
    parts = text.split(".")
    given: ast.expr | None = None
    if parts[-1] == "setattr" and len(call.args) >= 2:
        given = call.args[-1]
    elif parts[-1] == "patch" and len(call.args) >= 2:
        given = call.args[1]
    elif parts[-2:] == ["patch", "object"] and len(call.args) >= 3:
        given = call.args[2]
    if given is not None:
        yield f"is put in place by {_shown(text)}", given
    for keyword in call.keywords:
        # A sort key isn't a stand-in, nor is an option of patch's own.
        if keyword.arg and keyword.arg != "key" and keyword.arg not in _PATCH_OPTIONS:
            yield f"is passed as {_shown(keyword.arg)}=", keyword.value


def _is_stand_in(name: str) -> bool:
    words = _name_words(name)
    return (
        bool(words)
        and (words[0] in _STAND_IN_WORDS or words[-1] in _STAND_IN_WORDS)
        and words[0] != "test"
    )


def _own_params(function: _Scope) -> list[str]:
    """A function's parameters, less the object or class it's called on."""
    params = list(function.params)
    if params and params[0] in ("self", "cls"):
        params.pop(0)
    return params


def _reads_any(node: ast.AST, names: set[str]) -> bool:
    """Whether a function's body reads any of ``names``."""
    body = node.body
    for part in body if isinstance(body, list) else [body]:
        for item in ast.walk(part):  # A loop, not recursion.
            if isinstance(item, ast.Name):
                if isinstance(item.ctx, ast.Load) and (
                    item.id in names or item.id in ("locals", "vars")
                ):
                    return True
            elif isinstance(item, ast.AugAssign):
                if isinstance(item.target, ast.Name) and item.target.id in names:
                    return True
    return False


def _read_source(rel: str, raw: bytes) -> _FileFacts:
    """Every site and call in one source, whatever the change touches."""
    tree, text = _parse(raw)
    try:
        reader = _Reader(rel, tree)
        sites = reader.sites()
        calls = list(reader.caller_calls())
        functions = [
            _Function(f.path, f.start, f.node.end_lineno) for f in reader.functions
        ]
    except (RecursionError, MemoryError) as exc:
        raise UnreadableSource(type(exc).__name__) from exc
    literal_lines = reader.literal_lines
    numbers = _line_numbers(text)
    if numbers is not None:
        for site in sites:
            site.start, site.end = numbers[site.start], numbers[site.end]
        calls = [
            _CallerCall(c.meanings, numbers[c.start], numbers[c.end], c.caller)
            for c in calls
        ]
        functions = [
            _Function(f.path, numbers[f.start], numbers[f.end]) for f in functions
        ]
        literal_lines = {numbers[n] for n in literal_lines}
    lines = [line.removesuffix("\r") for line in text.split("\n")]
    return _FileFacts(rel, lines, literal_lines, sites, calls, functions)


# --- What the change touches -------------------------------------------------------


class _Changes:
    """The lines a change touches in one file.

    A range is ``(first, last)``, both included. One with ``last`` just before
    ``first`` is a deletion between those two lines.
    """

    def __init__(self, ranges: Iterable[tuple[int, int]]) -> None:
        self._spans: list[list[int]] = []
        cuts: set[int] = set()
        for first, last in sorted(ranges):
            if last < first:
                cuts.add(last)
            elif self._spans and first <= self._spans[-1][1] + 1:
                self._spans[-1][1] = max(self._spans[-1][1], last)
            else:
                self._spans.append([first, last])
        self._starts = [span[0] for span in self._spans]
        self._cuts = sorted(cuts)

    def _spans_reach(self, start: int, end: int) -> bool:
        index = bisect.bisect_right(self._starts, end)
        return index > 0 and self._spans[index - 1][1] >= start

    def _cut_in(self, low: int, high: int) -> bool:
        index = bisect.bisect_left(self._cuts, low)
        return index < len(self._cuts) and self._cuts[index] <= high

    def touch(self, start: int, end: int) -> bool:
        """Whether a change is in these lines, or a deletion is beside them."""
        return self._spans_reach(start, end) or self._cut_in(start - 1, end)

    def alter(self, start: int, end: int) -> bool:
        """Whether a function on these lines changed, or lost a line."""
        return self._spans_reach(start, end) or self._cut_in(start, end)


def _within(spans: Mapping[tuple[int, int], str]) -> Callable[[_Site], str | None]:
    """Says what ``spans`` gives for the outermost one a site is in, if any.

    Each key is ``(start, -end)``, so sorting puts the outermost first.
    """
    # Those inside another are dropped, so both their starts and their ends
    # rise, and a site needs one look.
    outer: list[tuple[int, int, str]] = []
    for (start, minus_end), why in sorted(spans.items()):
        if not outer or -minus_end > outer[-1][1]:
            outer.append((start, -minus_end, why))
    starts = [start for start, _, _ in outer]

    def why_listed(site: _Site) -> str | None:
        index = bisect.bisect_right(starts, site.start) - 1
        return outer[index][2] if index >= 0 and site.end <= outer[index][1] else None

    return why_listed


def _in_changed(facts: _FileFacts, changes: _Changes) -> Callable[[_Site], str | None]:
    """Says which changed function a site is in, for one the change isn't on.

    The whole function counts: a change to one line can alter what an unchanged
    line does, as when a new parameter is in the frame of an old ``raise``.
    """
    spans: dict[tuple[int, int], str] = {}
    for function in facts.functions:
        if changes.alter(function.start, function.end):
            shown = _shown(".".join(function.path))
            spans.setdefault(
                (function.start, -function.end), f"the change is elsewhere in {shown}"
            )
    within = _within(spans)
    return lambda s: None if changes.touch(s.start, s.end) else within(s)


@dataclass(frozen=True)
class _Target:
    """A changed function: its module's path, its own, and the name to show."""

    module: tuple[str, ...]
    own: tuple[str, ...]
    shown: str


@dataclass
class Listing:
    """What a run lists, in the shape prepare.json's contract gives a candidate."""

    candidates: list[dict[str, Any]]
    # Past the limit: the first MAX_OVER_LIMIT_NAMED, and how many more.
    over_limit: list[dict[str, Any]]
    over_limit_more: int
    found: dict[str, int]  # every candidate, by check
    files_read: int  # changed files, and the files searched for callers
    # Files no candidate could be listed from: a source that doesn't parse, one
    # over MAX_SOURCE_BYTES, and those past MAX_PARSED_BYTES.
    not_parsed: list[str]
    oversized: list[str]
    past_cap: list[str]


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
        self._changed: list[tuple[str, bytes, _Changes]] = []
        # Changed functions by their exact dotted names, and by their own path
        # and their module's last name, which an absolute import must give.
        self._exact: dict[str, _Target] = {}
        self._loose: dict[tuple[tuple[str, ...], str], list[_Target]] = {}
        self._called_names: set[str] = set()
        self._resolved: dict[tuple[str, str], _Target | None] = {}
        self._not_parsed: set[str] = set()
        self._oversized: set[str] = set()
        self._past_cap: set[str] = set()
        self._parsed: set[str] = set()
        self._parsed_bytes = 0

    def _read(self, rel: str, raw: bytes) -> _FileFacts | None:
        if len(raw) > MAX_SOURCE_BYTES:
            self._oversized.add(rel)
            return None
        if rel not in self._parsed:
            if self._parsed_bytes + len(raw) > MAX_PARSED_BYTES:
                self._past_cap.add(rel)
                return None
            self._parsed.add(rel)
            self._parsed_bytes += len(raw)
        try:
            return _read_source(rel, raw)
        except UnreadableSource:
            self._not_parsed.add(rel)
            return None

    def add_changed(
        self, rel: str, raw: bytes, ranges: Iterable[tuple[int, int]]
    ) -> None:
        facts = self._read(rel, raw)
        if facts is None:
            return
        changes = _Changes(ranges)
        self._changed.append((rel, raw, changes))
        self._keep(facts, lambda s: "" if changes.touch(s.start, s.end) else None, 0)
        self._keep(facts, _in_changed(facts, changes), 1)
        module = _module_parts(rel)
        for function in facts.functions:
            if changes.alter(function.start, function.end):
                shown = ".".join(function.path)
                self._add_target(_Target(module, function.path, shown))
                if function.path[-1] in ("__init__", "__new__"):
                    # Calling the class calls it.
                    self._add_target(_Target(module, function.path[:-1], shown))

    def _add_target(self, target: _Target) -> None:
        name = ".".join((*target.module, *target.own))
        if not target.own or name in self._exact:
            return
        self._exact[name] = target
        self._called_names.add(target.own[-1])
        if target.module:
            key = (target.own, target.module[-1])
            self._loose.setdefault(key, []).append(target)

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
        facts = self._read(rel, raw)
        if facts is not None:
            self._keep(facts, self._in_caller(facts), 2)

    def _target_of(self, meaning: str, folder: str) -> _Target | None:
        """The changed function a dotted name means in a file in ``folder``."""
        dotted = meaning.replace("()", "")
        if dotted.startswith(":"):
            return self._exact.get(dotted[1:])
        key = (dotted, folder)
        if key not in self._resolved:
            self._resolved[key] = self._find_target(dotted.split("."), folder)
        return self._resolved[key]

    def _find_target(self, parts: list[str], folder: str) -> _Target | None:
        for cut in range(len(parts) - 1, 0, -1):
            module, own = tuple(parts[:cut]), tuple(parts[cut:])
            for target in self._loose.get((own, module[-1]), ()):
                left = len(target.module) - len(module)
                if left < 0 or target.module[left:] != module:
                    continue
                # The import starts at a folder Python can search: not one
                # inside a package, unless the caller runs from there.
                root = "/".join(target.module[:left])
                if not root or root == folder or root not in self._package_dirs:
                    return target
        return None

    def _in_caller(self, facts: _FileFacts) -> Callable[[_Site], str | None]:
        """Says why a site is in a caller of a changed function, if it is."""
        folder = facts.path.rpartition("/")[0]
        module = _module_parts(facts.path)
        spans: dict[tuple[int, int], str] = {}
        for call in facts.calls:
            if (call.start, -call.end) in spans:
                continue
            found = (self._target_of(m, folder) for m in sorted(call.meanings))
            target = next((t for t in found if t is not None), None)
            if target is None or (module, call.caller) == (target.module, target.shown):
                continue  # Not a changed function, or one that calls itself.
            who = _shown(call.caller) if call.caller else "this module"
            spans[(call.start, -call.end)] = (
                f"{who} calls {_shown(target.shown)}, which the change touches"
            )
        return _within(spans)

    def _only_in_caller(
        self, facts: _FileFacts, changes: _Changes
    ) -> Callable[[_Site], str | None]:
        """As :meth:`_in_caller`, in a changed file.

        A site on a changed line or in a changed function was listed when the
        file was added, so it isn't listed again.
        """
        in_changed = _in_changed(facts, changes)
        in_caller = self._in_caller(facts)

        def why_listed(site: _Site) -> str | None:
            if changes.touch(site.start, site.end) or in_changed(site) is not None:
                return None
            return in_caller(site)

        return why_listed

    def _keep(
        self, facts: _FileFacts, scope: Callable[[_Site], str | None], rank: int
    ) -> None:
        """Keep the sites ``scope`` gives a reason for, which can be empty."""
        ordinals: dict[tuple[str, ...], int] = {}
        for site in facts.sites:
            # Counted over every site in the file, so an ID doesn't depend on
            # which lines changed.
            anchor = (site.check_id, facts.path, *site.key)
            ordinal = ordinals[anchor] = ordinals.get(anchor, 0) + 1
            why = scope(site)
            if why is None:
                continue
            reason = f"{site.reason.removesuffix('.')}; {why}." if why else site.reason
            candidate: dict[str, Any] = {
                "candidateId": "",
                "checkId": site.check_id,
                "file": facts.path,
                "lineStart": site.start,
                "lineEnd": site.end,
                "reason": reason,
            }
            quote = _quote(facts, site)
            if quote is not None:
                candidate["quote"] = quote
            # It rests on the enclosing function and what the site is, not on
            # line numbers, so an edit elsewhere in the file leaves it alone.
            digest = _sha256(json.dumps([*anchor, ordinal]))
            self._found.add(rank, digest, candidate)

    def finish(self) -> Listing:
        for rel, raw, changes in self._changed:
            if not self.may_call(raw):
                continue
            facts = self._read(rel, raw)
            if facts is None:
                continue
            self._keep(facts, self._only_in_caller(facts, changes), 2)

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
            files_read=len(self._parsed - self._not_parsed),
            not_parsed=sorted(self._not_parsed),
            oversized=sorted(self._oversized),
            past_cap=sorted(self._past_cap),
        )


def _quote(facts: _FileFacts, site: _Site) -> str | None:
    """The site's lines, or None when they could show a secret or mislead.

    Left out when the lines hold a literal or a comment, either of which can be
    a secret's value; when they hold a character that hides text, which the
    packet would escape, so the quote would no longer match; and when they're
    long.
    """
    if site.end - site.start >= MAX_QUOTE_LINES:
        return None
    if any(line in facts.literal_lines for line in range(site.start, site.end + 1)):
        return None
    lines = facts.lines[site.start - 1 : site.end]
    if sum(map(len, lines)) > MAX_QUOTE_CHARS:
        return None
    text = "\n".join(lines)
    if "#" in text or not text.strip():
        return None
    if any(ch not in "\n\t" and findings.is_hidden_char(ch) for ch in text):
        return None
    return text


def list_candidates(
    sources: Mapping[str, bytes],
    changed: Mapping[str, Sequence[tuple[int, int]]],
    *,
    limit: int = MAX_CANDIDATES,
) -> Listing:
    """The candidates in ``sources``, the tracked Python files, by their paths.

    ``changed`` maps each changed file to the lines the change touches in it,
    each range as :class:`_Changes` takes it.
    """
    lister = Lister(
        (rel.rpartition("/")[0] for rel in sources if is_package_file(rel)),
        limit=limit,
    )
    for rel in sorted(changed):
        if rel in sources:
            lister.add_changed(rel, sources[rel], changed[rel])
    for rel in sorted(sources):
        if rel not in changed and lister.may_call(sources[rel]):
            lister.add_tracked(rel, sources[rel])
    return lister.finish()
