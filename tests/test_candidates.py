#!/usr/bin/env python3
"""Tests for the Python candidate lister (``vld8/candidates.py``, #125).

Dependency-free (no pytest, no network, no sleeps): run from the repo root with

    python tests/test_candidates.py
"""

import json
import os
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from vld8 import candidates, checks, findings, prepare, report, trust  # noqa: E402

LAUNCH = candidates.LAUNCH
SECRET = candidates.SECRET
DOUBLE = candidates.DOUBLE
DEPARTURE = candidates.DEPARTURE

_results: list[tuple[str, bool]] = []


def check(name: str, cond: object, detail: object = "") -> None:
    ok = bool(cond)
    _results.append((name, ok))
    if not ok and detail:
        print(f"DETAIL ({name}): {detail}", file=sys.stderr)


Source = str | bytes
Ranges = dict[str, list[tuple[int, int]]]


def _listing(
    files: dict[str, Source], changed: Ranges | None = None, **kwargs: Any
) -> candidates.Listing:
    sources = {
        rel: text if isinstance(text, bytes) else textwrap.dedent(text).encode()
        for rel, text in files.items()
    }
    if changed is None:
        changed = {rel: [(1, 10**6)] for rel in sources}
    return candidates.list_candidates(sources, changed, **kwargs)


def _marked(
    name: str, check_id: str, source: str, *, rel: str = "app.py"
) -> candidates.Listing:
    """Check that ``check_id`` lists exactly the lines marked ``# LIST``."""
    source = textwrap.dedent(source)
    lines = source.splitlines()
    want = [i for i, line in enumerate(lines, 1) if line.endswith("# LIST")]
    listing = _listing({rel: source})
    got = [c["lineStart"] for c in listing.candidates if c["checkId"] == check_id]
    missed = [lines[i - 1].strip() for i in want if i not in got]
    extra = [lines[i - 1].strip() for i in got if i not in want]
    check(name, want and sorted(got) == want, f"missed {missed}, extra {extra}")
    errors = report.validate_prepare_doc({"candidates": listing.candidates})
    check(f"{name}: valid under the prepare contract", not errors, errors)
    return listing


# --- The checks -----------------------------------------------------------------


def test_launch_lists_and_near_misses() -> None:
    _marked(
        "launch: lists calls with shell=True or a part that isn't a literal",
        LAUNCH,
        """\
        import asyncio, os, subprocess
        subprocess.run(["git", "clone", url])  # LIST
        subprocess.run("ls", shell=True)  # LIST
        subprocess.run("ls", shell=flag)  # LIST
        subprocess.call(cmd)  # LIST
        subprocess.check_call(args=["rm", path])  # LIST
        subprocess.check_output(f"ls {path}", shell=True)  # LIST
        subprocess.Popen(["ls"], executable=binary)  # LIST
        subprocess.Popen(["ls"], -1, binary)  # LIST
        subprocess.Popen("ls", -1, None, None, None, None, None, True, True)  # LIST
        subprocess.run(*parts)  # LIST
        subprocess.run(**options)  # LIST
        subprocess.getoutput("ls " + path)  # LIST
        subprocess.getstatusoutput(cmd)  # LIST
        os.system(f"rm {path}")  # LIST
        os.popen(cmd)  # LIST
        os.execv("/bin/ls", args)  # LIST
        os.execvpe("ls", ["ls", path], env)  # LIST
        os.execlp(program, "ls")  # LIST
        os.spawnl(os.P_WAIT, "/bin/ls", "ls", path)  # LIST
        os.spawnvp(mode, "ls", argv)  # LIST
        async def go():
            await asyncio.create_subprocess_exec("ls", path)  # LIST
            await asyncio.create_subprocess_shell(cmd)  # LIST
        """,
    )
    near_misses = """\
        import asyncio, os, subprocess
        subprocess.run(["ls", "-l"])
        subprocess.run(["ls", "-l"], shell=False, cwd=path, env=env, timeout=limit)
        subprocess.run(["ls"] + ["-l"], **options)
        subprocess.run(("ls", "-" "l", f"-a", *["-h"]))
        subprocess.Popen(args=b"ls", stdout=log)
        os.system("clear")
        os.popen("date", mode)
        os.execve("/bin/ls", ["ls"], env)
        os.execle("/bin/ls", "ls", env)
        os.spawnle(mode, "/bin/ls", "ls", env)
        asyncio.create_subprocess_exec("ls", "-l", stdout=pipe)
        subprocess.list2cmdline(parts)
        subprocess.CompletedProcess(args, code)
        raise subprocess.CalledProcessError(code, cmd)
        runner.run(cmd)
        os.path.join(base, name)
        def shadowed(subprocess):
            subprocess.run(cmd)
        """
    got = _listing({"app.py": near_misses}).candidates
    check("launch: near misses aren't listed", not got, got)


def test_launch_names_resolve_through_the_file() -> None:
    _marked(
        "launch: resolves imports and aliases",
        LAUNCH,
        """\
        import os as system_os
        import subprocess as sp
        import asyncio.subprocess
        from os import *
        from subprocess import Popen as Start, run
        start = sp.Popen
        shell = start
        sp.run(cmd)  # LIST
        Start(cmd)  # LIST
        run(cmd)  # LIST
        shell(cmd)  # LIST
        system(cmd)  # LIST
        system_os.execvp(name, args)  # LIST
        asyncio.subprocess.create_subprocess_exec(name)  # LIST
        def injected(run=sp.run):
            run(cmd)  # LIST
        def rebound():
            global late
            import subprocess as late
        def uses():
            late.run(cmd)  # LIST
        def closes_over():
            inner = None
            def bind():
                nonlocal inner
                inner = sp.run
            inner(cmd)  # LIST
        class Runner:
            import subprocess
            def go(self):
                subprocess.run(cmd)
        [0 for run in ()] + [run(cmd)]  # LIST
        try:
            from subprocess import call
        except ImportError:
            call = None
        call(cmd)  # LIST
        """,
    )


def test_secret_lists_and_near_misses() -> None:
    _marked(
        "secret: lists raises, logs, prints and launches in a frame with a secret",
        SECRET,
        """\
        import logging, subprocess, traceback
        log = logging.getLogger(__name__)
        audit = logging.getLogger("audit")
        def by_parameter(user, password):
            try:
                connect(user)
            except ValueError:
                raise  # LIST
            except OSError as exc:
                log.error(exc)  # LIST
                audit.warning(exc)  # LIST
                logging.getLogger().info(exc)  # LIST
                print(exc)  # LIST
                traceback.print_exc()  # LIST
                if user:
                    raise RuntimeError(user) from exc  # LIST
        def by_local():
            api_key = load()
            try:
                connect()
            except* OSError:
                print("failed")  # LIST
        def by_pattern(event):
            match event:
                case {"kind": 1, "value": token}:
                    try:
                        connect(event)
                    except OSError:
                        raise  # LIST
        def by_annotation(event) -> None:
            cookie: str
            try:
                connect(event)
            except OSError:
                raise  # LIST
        class Client:
            async def by_attribute(self):
                try:
                    connect(self.token)
                except OSError:
                    self.logger.exception("failed")  # LIST
                    self.log("failed")  # LIST
                    raise  # LIST
        def launched(dbPassword):
            subprocess.run(["login", dbPassword])  # LIST
            subprocess.run(["login"], env={"X": dbPassword})  # LIST
            subprocess.run(["login", f"-p{dbPassword}"])  # LIST
        """,
    )
    near_misses = """\
        import logging, math, subprocess
        password = load()
        def ordinary(user):
            try:
                connect(user)
            except OSError:
                print(user)
                raise
        def not_in_except(password):
            print(password)
            if not password:
                raise ValueError("empty")
            subprocess.run(["ls", path])
            try:
                connect(password)
            except OSError:
                cleanup(password)
                math.log(2)
                def later():
                    raise ValueError
            else:
                raise ValueError
            finally:
                logging.info("done")
        def similar(author, tokenizer, secretary):
            try:
                pass
            except OSError:
                raise
        def called_only(client):
            try:
                client.get_token()
            except OSError:
                raise
        try:
            connect(password)
        except OSError:
            raise
        """
    got = [
        c
        for c in _listing({"app.py": near_misses}).candidates
        if c["checkId"] == SECRET
    ]
    check("secret: near misses aren't listed", not got, got)


def test_sensitive_names_reuse_the_mcp_list() -> None:
    guidance = checks._load_guidance(candidates.paths.MCP_GUIDANCE)
    check(
        "secret: the names are the MCP review's list",
        {"token", "secret", "cookie"} <= set(guidance["sensitive_env_key_patterns"]),
    )
    yes = (
        "password passwd pwd token tokens api_key apikey apiKey APIKey API_KEY "
        "access_key private_key client_secret credential credentials auth oauth "
        "session cookie bearer dbpassword password2 _token user_auth_header "
        "access_token_value"
    ).split()
    no = (
        "author authored authenticate tokenizer tokenize secretary sessionmaker "
        "key name path passing compass monkey keyboard"
    ).split()
    wrong = [n for n in yes if not candidates.is_sensitive_name(n)]
    wrong += [n for n in no if candidates.is_sensitive_name(n)]
    check("secret: names match by whole words", not wrong, wrong)

    candidates._sensitive_name_re.cache_clear()
    for bad in ({}, {"sensitive_env_key_patterns": []}):
        with mock.patch.object(checks, "_load_guidance", return_value=bad):
            try:
                candidates.is_sensitive_name("x")
                check("secret: a missing list is an error", False)
            except checks.ChecksError:
                check("secret: a missing list is an error", True)


def test_double_lists_and_near_misses() -> None:
    source = """\
        from unittest import mock
        def test_replaced(monkeypatch):
            monkeypatch.setattr(mailer, "send", lambda *args, **kwargs: None)  # LIST
            monkeypatch.setattr("app.mailer.send", lambda message: True)  # LIST
            setattr(mailer, "send", lambda message: True)  # LIST
            mailer.send = lambda message: True  # LIST
            self.client.send = lambda message: True  # LIST
            mock.patch("app.send", new=lambda message: True)  # LIST
            mock.patch("app.send", lambda message: True)  # LIST
            mock.patch.object(mailer, "send", lambda message: True)  # LIST
            mock.patch("app.send", side_effect=lambda message: True)  # LIST
            Service(send=lambda message: True)  # LIST
            def reply(*args, **kwargs):  # LIST
                return 200
            monkeypatch.setattr(mailer, "send", reply)
            answer = lambda message: True  # LIST
            mailer.answer = answer
        def fake_send(message, *, retries=3):  # LIST
            return True
        async def _stub_send(message):  # LIST
            raise TimeoutError
        send_stub = lambda message: True  # LIST
        class FakeMailer:
            def __init__(self, host):  # LIST
                self.sent = []
            def send(self, message):  # LIST
                return True
            @staticmethod  # LIST
            def check(message):
                return True
        """
    _marked(
        "double: lists stand-ins that read nothing", DOUBLE, source, rel="test_a.py"
    )
    for rel in ("tests/helpers.py", "pkg/test/x.py", "conftest.py", "a_test.py"):
        check(f"double: {rel} is a test file", _listing({rel: source}).candidates)
    for rel in ("app.py", "contest.py", "testing_tools.py", "latest/x.py"):
        found = _listing({rel: source}).found[DOUBLE]
        check(f"double: {rel} isn't a test file", found == 0, found)
    near_misses = """\
        import pytest
        def test_replaced(monkeypatch):
            monkeypatch.setattr(mailer, "send", lambda message: sent.append(message))
            monkeypatch.setattr(mailer, "now", lambda: 5)
            monkeypatch.setattr(Mailer, "now", lambda self: 5)
            mailer.send = lambda *args, **kwargs: sent.append((args, kwargs))
            mailer.timeout = 5
            sorted(rows, key=lambda row: 0)
            sorted(rows, key=rank)
            self.callback = lambda event: None
            unused = lambda message: True
        def fake_send(message):
            return [message for _ in range(2)]
        def fake_reader(message):
            def inner():
                return message
            return inner
        def fake_all(message):
            return locals()
        def fake_counter(total):
            total += 1
        def fake_clock():
            return 5
        @pytest.fixture
        def fake_client(tmp_path):
            return 5
        def helper(message):
            return True
        def test_fake(tmp_path):
            pass
        class FakeMailer:
            def __exit__(self, *exc):
                return False
            def close(self):
                return None
        class TestMock:
            def setup(self, method):
                pass
        """
    got = _listing({"test_a.py": near_misses}).candidates
    check("double: near misses aren't listed", not got, got)


def test_departure_lists_and_near_misses() -> None:
    _marked(
        "departure: lists a sibling without the shared decorator or opening call",
        DEPARTURE,
        """\
        from web import app, login_required, api, tool
        @app.route("/users")
        @login_required
        def users():
            pass
        @app.route("/user")
        @login_required
        def user():
            pass
        @app.route("/delete")  # LIST
        def delete_user():
            pass
        @tool
        def read(path):
            '''Read a file.'''
            require_inside(path)
        @tool
        def write(path):
            if not require_inside(path):
                raise ValueError
        @tool  # LIST
        def remove(path):
            unlink(path)
        class Views:
            @api.get("/a")
            async def a(self):
                await self.authorize()
            @api.post("/b")
            async def b(self):
                await self.authorize()
            @api.delete("/c")  # LIST
            async def c(self):
                '''Delete it.'''
        """,
    )
    near_misses = """\
        import functools, logging, pytest
        from web import app, auth, login_required
        log = logging.getLogger()
        @app.route("/a")
        @login_required
        def only_one():
            pass
        @app.route("/b")
        def without():
            pass
        @app.errorhandler(404)
        def registered_another_way():
            pass
        def not_registered():
            pass
        class Alone:
            @app.get("/c")
            def other_class(self):
                pass
        @auth.task
        def logs_a():
            log.info("a")
        @auth.task
        def logs_b():
            log.info("b")
        @auth.task
        def logs_nothing():
            pass
        @app.command("a")
        def late_a(x):
            guard(x)
        @app.command("b")
        def late_b(x):
            guard(x)
        @app.command("c")
        def late_c(x):
            y = x.strip()
            guard(y)
        @pytest.mark.slow
        @login_required
        def marked_a(): pass
        @pytest.mark.slow
        @login_required
        def marked_b(): pass
        @pytest.mark.slow
        def marked_c(): pass
        class Props:
            @property
            def a(self):
                self._load()
            @property
            def b(self):
                self._load()
            @property
            def c(self):
                return 1
            @functools.cache
            def d(self): pass
        """
    got = _listing({"app.py": near_misses}).candidates
    check("departure: near misses aren't listed", not got, got)
    many = "".join(f"@g{i}\n" for i in range(5))
    source = f"@r\n{many}def a(): pass\n@r\n{many}def b(): pass\n@r\ndef c(): pass\n"
    (only,) = _listing({"app.py": source}).candidates
    check(
        "departure: a reason names three missing patterns and says there are more",
        only["reason"].endswith("(shared by a, b) and others.")
        and only["reason"].count("decorator") == 3,
        only["reason"],
    )


# --- Scope ------------------------------------------------------------------------


def test_scope_is_what_the_change_touches() -> None:
    source = """\
        import subprocess
        subprocess.run(a)
        x = 1

        subprocess.run(
            b,
        )
        x = 2
        subprocess.run(c)
        """

    def lines(*ranges: tuple[int, int]) -> list[int]:
        got = _listing({"app.py": source}, {"app.py": list(ranges)}).candidates
        return [c["lineStart"] for c in got]

    check("scope: a changed line lists its site", lines((2, 2)) == [2])
    check("scope: any line of a site lists it", lines((6, 6)) == [5])
    check("scope: an unchanged site isn't listed", lines((3, 4), (8, 8)) == [])
    check("scope: a deletion just above lists a site", lines((2, 1)) == [2])
    check("scope: a deletion just below lists a site", lines((3, 2)) == [2])
    check("scope: a deletion elsewhere doesn't", lines((4, 3)) == [])
    check("scope: overlapping ranges merge", lines((5, 9), (1, 6)) == [2, 5, 9])
    check("scope: no change lists nothing", lines() == [])


def test_scope_is_the_whole_changed_function() -> None:
    source = """\
        import subprocess
        def connect(host, api_token=None):
            try:
                return open(host)
            except OSError as exc:
                raise RuntimeError(locals()) from exc
        def launch(name):
            command = "ls " + name
            return subprocess.run(command, shell=True)
        class Job:
            def run(self, x):
                def inner(y):
                    return y
                subprocess.run(inner(x))
            def stop(self, x):
                subprocess.run(x)
        subprocess.run(command)
        """

    def listed(*ranges: tuple[int, int]) -> list[tuple[str, int, str]]:
        got = _listing({"app.py": source}, {"app.py": list(ranges)}).candidates
        return [(c["checkId"], c["lineStart"], c["reason"]) for c in got]

    def one(line: int, check_id: str, site: int, name: str) -> bool:
        got = listed((line, line))
        why = f"; the change is elsewhere in {name}."
        return [g[:2] for g in got] == [(check_id, site)] and got[0][2].endswith(why)

    check(
        "scope: a new parameter lists an unchanged raise below it",
        one(2, SECRET, 6, "connect"),
        listed((2, 2)),
    )
    check(
        "scope: a changed line lists the unchanged launch it feeds",
        one(8, LAUNCH, 9, "launch"),
        listed((8, 8)),
    )
    check(
        "scope: a change in an inner function lists the outer one's sites, and no "
        "other method's",
        one(13, LAUNCH, 14, "Job.run"),
        listed((13, 13)),
    )
    check(
        "scope: a line deleted inside a function lists its sites",
        [g[1] for g in listed((9, 8))] == [9] and [g[1] for g in listed((4, 3))] == [6],
    )
    check(
        "scope: a site on a changed line says nothing about elsewhere",
        ["elsewhere" in g[2] for g in listed((8, 9))] == [False],
        listed((8, 9)),
    )
    check(
        "scope: a change outside any function lists no function's", not listed((1, 1))
    )


CALLEE = """\
    def build(name):
        return ["ls", name]

    def other(name):
        return name

    class Maker:
        def __init__(self, name):
            self.name = name

        def make(self):
            return self.name
    """


def _callers(files: dict[str, Source], changed: Ranges) -> list[tuple[str, int]]:
    listing = _listing(files, changed)
    return [(c["file"], c["lineStart"]) for c in listing.candidates]


def test_scope_includes_callers() -> None:
    callers = {
        "pkg/__init__.py": "",
        "pkg/make.py": CALLEE,
        "src/app/__init__.py": CALLEE,
        "src/app/core.py": CALLEE,
    }
    forms = {
        "from pkg.make import build": "build(x)",
        "from pkg.make import build as b": "b(x)",
        "import pkg.make": "pkg.make.build(x)",
        "import pkg.make as m": "m.build(x)",
        "from pkg import make": "make.build(x)",
        "from pkg.make import *": "build(x)",
        "from pkg import make\n    build = make.build": "build(x)",
    }
    for statement, call in forms.items():
        user = f"""\
    import subprocess
    {statement}
    def launch(x):
        command = {call}
        subprocess.run(command)
    def unrelated(x):
        subprocess.run(x)
    """
        got = _listing({**callers, "main.py": user}, {"pkg/make.py": [(2, 2)]})
        want = f"launch calls {'build'}, which the change touches."
        reasons = [c["reason"] for c in got.candidates]
        check(
            f"callers: found through {statement.split(chr(10))[0]!r}",
            len(reasons) == 1 and reasons[0].endswith(want),
            reasons,
        )

    def one(statement: str, call: str, changed: Ranges, rel: str = "main.py") -> int:
        body = f"import subprocess\n{statement}\ndef go(x):\n    {call}\n"
        body += "    subprocess.run(x)\n"
        return len(_callers({**callers, rel: body}, changed))

    line2: Ranges = {"pkg/make.py": [(2, 2)]}
    core2: Ranges = {"src/app/core.py": [(2, 2)]}
    package: Ranges = {"src/app/__init__.py": [(2, 2)]}
    init: Ranges = {"pkg/make.py": [(9, 9)]}
    method: Ranges = {"pkg/make.py": [(12, 12)]}
    build = "from pkg.make import build"
    maker = "from pkg.make import Maker"
    near = [
        ("a relative import", "from .make import build", "build(x)", line2, "pkg/a.py"),
        ("a relative module", "from . import make", "make.build(x)", line2, "pkg/a.py"),
        ("a parent's", "from ..make import build", "build(x)", line2, "pkg/s/a.py"),
        ("a source root", "from app.core import build", "build(x)", core2, "m.py"),
        ("a package's own", "from app import build", "build(x)", package, "m.py"),
        ("its own folder", "import core", "core.build(x)", core2, "src/app/b.py"),
        ("a constructor", maker, "Maker(x)", init, "m.py"),
        ("a class's method", maker, "Maker.make(x)", method, "m.py"),
        ("an instance's method", maker, "Maker(x).make()", method, "m.py"),
    ]
    far = [
        ("inside a package", "import core", "core.build(x)", core2, "m.py"),
        ("another function", "from pkg.make import other", "other(x)", line2, "m.py"),
        ("another module", "from pkg.made import build", "build(x)", line2, "m.py"),
        ("another package", "from lib.make import build", "build(x)", line2, "m.py"),
        ("too many dots", "from ...make import build", "build(x)", line2, "pkg/a.py"),
        ("a mention", build, "print(build)", line2, "m.py"),
        ("an object passed in", "", "x.build()", line2, "m.py"),
        ("a shadowed name", build, "build = 1; build()", line2, "m.py"),
    ]
    for want, cases in ((1, near), (0, far)):
        for name, statement, call, changed, rel in cases:
            got = one(statement, call, changed, rel)
            check(f"callers: {name} gives {want}", got == want, got)

    same_file = """\
        import subprocess
        def build(x):
            return x
        def launch(x):
            subprocess.run(build(x))
        def unrelated(x):
            subprocess.run(x)
        class Job:
            def command(self):
                return 1
            def run(self, x):
                subprocess.run(self.command(), x)
        subprocess.run(build(1))
        def again(x):
            subprocess.run(x)
            return again(x)
        """
    own: dict[str, tuple[int, list[int]]] = {
        "a function's callers in its own file": (3, [5, 13]),
        "a method's callers through self": (10, [12]),
    }
    for name, (line, want) in own.items():
        got = _callers({"a.py": same_file}, {"a.py": [(line, line)]})
        check(f"callers: {name}", got == [("a.py", n) for n in want], got)
    itself = _listing({"a.py": same_file}, {"a.py": [(16, 16)]}).candidates
    check(
        "callers: a function that calls itself is listed as changed, not as a caller",
        [(c["lineStart"], "elsewhere in again" in c["reason"]) for c in itself]
        == [(15, True)]
        and "calls" not in itself[0]["reason"],
        itself,
    )


def test_function_changes_from_deletions() -> None:
    files = {
        "lib.py": "def f(x):\n    a()\n    b()\n\n\ndef g(x):\n    c()\n",
        "main.py": "import subprocess, lib\ndef go(x):\n    lib.f(x)\n"
        "    subprocess.run(x)\ndef went(x):\n    lib.g(x)\n    subprocess.run(x)\n",
    }

    def called(cut: int) -> list[int]:
        """The sites listed when a deletion sits just after line ``cut``."""
        return [n for _, n in _callers(files, {"lib.py": [(cut + 1, cut)]})]

    check("callers: a line deleted inside a function changes it", called(2) == [4])
    check("callers: a function's last line deleted changes it", called(3) == [4])
    check("callers: a deletion between functions changes neither", called(5) == [])


def test_callers_share_one_listing_with_the_change() -> None:
    files = {
        "a.py": "import subprocess\nimport b\ndef f(x):\n    subprocess.run(x)\n"
        "    subprocess.run(b.g(x))\ndef h(x):\n    subprocess.run(b.g(x))\n",
        "b.py": "import a\ndef g(x):\n    return a.f(x)\n",
    }
    changed = {"a.py": [(4, 4)], "b.py": [(3, 3)]}
    got = _listing(files, changed).candidates
    reasons = [
        next((word for word in ("elsewhere", "calls") if word in c["reason"]), "")
        for c in got
    ]
    check(
        "callers: a site is listed once: on a changed line, then in a changed "
        "function, then in a caller",
        [c["lineStart"] for c in got] == [4, 5, 7]
        and reasons == ["", "elsewhere", "calls"],
        got,
    )
    for limit, want in ((1, [4]), (2, [4, 5])):
        kept = _listing(files, changed, limit=limit).candidates
        check(
            f"limit: {limit} keeps the sites nearest the change",
            [c["lineStart"] for c in kept] == want,
            kept,
        )


# --- Output rules -----------------------------------------------------------------


def test_ids_are_stable_and_unique() -> None:
    source = """\
        import subprocess
        def f(x):
            subprocess.run(x)
            subprocess.run(x)
        def g(x):
            subprocess.run(x)
        """
    first = _listing({"a.py": source}).candidates
    ids = [c["candidateId"] for c in first]
    check("ids: unique", len(set(ids)) == 3, ids)
    moved = "# a new line\n" + textwrap.dedent(source)
    check(
        "ids: an edit elsewhere in the file keeps them",
        [c["candidateId"] for c in _listing({"a.py": moved}).candidates] == ids,
    )
    only_g = _listing({"a.py": source}, {"a.py": [(6, 6)]}).candidates
    check(
        "ids: they don't depend on which lines changed",
        [c["candidateId"] for c in only_g] == ids[2:],
    )
    with mock.patch.object(candidates, "_sha256", side_effect=lambda text: "a" * 64):
        check(
            "ids: a shared hash prefix is extended",
            len({c["candidateId"] for c in _listing({"a.py": source}).candidates}) == 3,
        )


def test_limit_keeps_the_changes_own_sites_first() -> None:
    calls = "".join("    subprocess.run(x)\n" for _ in range(130))
    files = {
        "a.py": f"import subprocess, z\ndef go(x):\n    z.f(x)\n{calls}",
        "z.py": f"import subprocess\ndef f(x):\n{calls}",
    }
    changed = {"z.py": [(1, 200)]}
    whole = _listing(files, changed, limit=400)
    check("limit: everything fits under it", len(whole.candidates) == 260)
    got = _listing(files, changed, limit=140)
    by_file = [c["file"] for c in got.candidates]
    check(
        "limit: the change's own sites come before callers'",
        (by_file.count("z.py"), by_file.count("a.py")) == (130, 10),
    )
    check(
        "limit: the rest are named, then counted",
        (len(got.over_limit), got.over_limit_more) == (100, 20)
        and got.found[LAUNCH] == 260,
        (len(got.over_limit), got.over_limit_more, got.found),
    )
    check(
        "limit: the default is what one finding can name",
        candidates.MAX_CANDIDATES == findings.MAX_CANDIDATE_IDS,
    )


SECRET_VALUE = "hunter2-do-not-print"


def test_no_literal_or_comment_is_printed() -> None:
    value = SECRET_VALUE
    source = f'''\
        import subprocess
        # {value}
        def login(password="{value}", x="{value}"):
            try:
                subprocess.run(["login", "{value}", x])
                subprocess.run(x)  # {value}
                subprocess.run({{"{value}": x}}["{value}"])
                f"""{value}
                {{subprocess.run(x)}} {value}
                """
            except OSError:
                raise ValueError("{value}")
                raise
                print(1234567)
        def fake_login(user): return "{value}"
        '''
    listing = _listing({"tests/a.py": source})
    text = json.dumps(listing.candidates)
    check("secrets: every kind of site is there", len(listing.candidates) == 8)
    check("secrets: no literal or comment is printed", value not in text, text)
    check("secrets: nor is a number", "1234567" not in text)
    quotes = {c["lineStart"]: c.get("quote") for c in listing.candidates}
    check("quotes: a line without either is quoted", quotes[13] == " " * 8 + "raise")
    long = "subprocess.run(\n" + "    x,\n" * 12 + ")\n"
    wide = f"subprocess.run({'x' * 1100})\n"
    hidden = "subprocess.run(x,\u3164)\n"
    for name, body in (("long", long), ("wide", wide), ("hidden text", hidden)):
        (only,) = _listing({"a.py": "import subprocess\n" + body}).candidates
        check(f"quotes: a {name} site isn't quoted", "quote" not in only, only)


def test_output_is_identical_over_two_runs() -> None:
    files = {
        "a.py": "import subprocess, b\ndef f(x, token):\n    subprocess.run(b.g(x))\n",
        "b.py": "import subprocess\ndef g(x):\n    subprocess.run(x)\n",
        "tests/t.py": "m.a = lambda x, y: 0\n",
    }
    script = (
        "import json, sys; sys.path.insert(0, sys.argv[1]);"
        "from vld8 import candidates as c;"
        "s = {k: v.encode() for k, v in json.loads(sys.argv[2]).items()};"
        "print(c.list_candidates(s, {k: [(1, 9)] for k in s}))"
    )
    runs = [
        subprocess.run(
            [sys.executable, "-c", script, str(ROOT), json.dumps(files)],
            env={**os.environ, "PYTHONHASHSEED": seed},
            capture_output=True,
            check=True,
        ).stdout
        for seed in ("1", "2")
    ]
    check("output: the same bytes whatever the hash seed", runs[0] == runs[1] != b"")


# --- Hostile input ----------------------------------------------------------------


def test_hostile_sources_are_named() -> None:
    bad: dict[str, bytes] = {
        "nul.py": b"x = 1\0\n",
        "syntax.py": b"def f(:\n",
        "deep_attributes.py": b"x = a" + b".b" * 200_000,
        "deep_unary.py": b"x = " + b"-" * 400_000 + b"1",
        "deep_binary.py": b"x = 1" + b"+1" * 200_000,
        "deep_brackets.py": b"[" * 5_000,
        "digits.py": b"x = " + b"9" * 200_000,
        "utf7.py": b"# coding: utf-7\nx = 1\n",
        "rot13.py": b"# coding: rot13\nk = 1\n",
        "punycode.py": b"# coding: punycode\nx = 1\n",
        "unknown.py": b"# coding: no-such-codec\nx = 1\n",
        "latin1.py": b"x = '\xe9'\n",
        "utf16.py": "x = 1\n".encode("utf-16"),
    }
    good = {"good.py": b"import os\nos.system(x)\n"}
    listing = _listing({**bad, **good})
    check(
        "hostile: each unparsable source is named",
        listing.not_parsed == sorted(bad),
        set(bad) ^ set(listing.not_parsed),
    )
    check(
        "hostile: the rest are still read",
        (listing.files_read, len(listing.candidates)) == (1, 1),
    )
    reader = mock.patch.object(candidates, "_Reader", side_effect=RecursionError)
    with reader:
        got = _listing(good).not_parsed
    check("hostile: one too deep to walk is named", got == ["good.py"], got)


def test_odd_encodings_are_read() -> None:
    body = "import os\nos.system(é)\n"
    for name, raw in {
        "a BOM": b"\xef\xbb\xbf" + body.encode(),
        "a coding comment": b"# coding: latin-1\n" + body.encode("latin-1"),
        "CRLF": body.replace("\n", "\r\n").encode(),
        "a form feed": b"\x0c" + body.encode(),
    }.items():
        (only,) = _listing({"a.py": raw}).candidates
        want = 3 if name == "a coding comment" else 2
        check(f"encodings: {name}", only["lineStart"] == want, only)
        check(f"encodings: {name} quotes the line", only["quote"] == "os.system(é)")
    # Python ends a line at a lone CR; git and the report don't.
    raw = b"import os # a\ros.system(x)\n\nos.system(y)\n"
    got = _listing({"a.py": raw}).candidates
    check(
        "encodings: lines are numbered as git numbers them past a lone CR",
        [(c["lineStart"], "quote" in c) for c in got] == [(1, False), (3, True)],
        got,
    )
    named = "import os\ndef ｆｎ(x):\n    os.system(x)\n".encode()
    caller = "import os, a\ndef go(x):\n    a.ｆｎ(x)\n    os.system(x)\n".encode()
    got = _listing({"a.py": named, "b.py": caller}, {"a.py": [(2, 2)]}).candidates
    check(
        "encodings: a name in another form is the name Python reads",
        [(c["file"], "fn" in c["reason"]) for c in got]
        == [("a.py", True), ("b.py", True)],
        got,
    )
    lister = candidates.Lister()
    lister.add_changed("a.py", b"def f():\n    pass\n", [(1, 2)])
    for raw, want in (
        (b"f()", True),
        (b"g()", False),
        (b"\xff", True),
        (b"# coding: utf-7\n", True),
    ):
        check(f"may_call: {raw!r} is {want}", lister.may_call(raw) is want)


def test_size_limits_are_named() -> None:
    launch = b"import os\nos.system(x)\n"
    big = launch + b"#" * candidates.MAX_SOURCE_BYTES
    got = _listing({"big.py": big, "ok.py": launch})
    check(
        "limits: a source over the size limit is named",
        (got.oversized, got.files_read) == (["big.py"], 1),
    )
    with mock.patch.object(candidates, "MAX_PARSED_BYTES", 2 * len(launch)):
        got = _listing({name: launch for name in ("a.py", "b.py", "c.py")})
    check(
        "limits: sources past the run's cap are named",
        (got.past_cap, got.files_read) == (["c.py"], 2),
        got,
    )


def test_hostile_sources_finish() -> None:
    """Shapes whose meanings or nesting multiply; followed in full, some never end."""
    n = 4_000
    sources = {
        "aliases that double": "import os\na0 = os\n"
        + "".join(f"a{i + 1} = a{i}.p\na{i + 1} = a{i}.q\n" for i in range(n))
        + f"a{n}()\n",
        "aliases in a cycle": "".join(f"a{i} = a{(i * 7 + 1) % n}\n" for i in range(n))
        + "a5.system(x)\n",
        "many callers": "".join(f"def f{i}(a): f{i + 1}(a)\n" for i in range(n)),
        "many guards": "".join(
            "@r\n" + "".join(f"@g{i}\n" for i in range(n)) + f"def {name}(): 0\n"
            for name in "ab"
        )
        + "".join(f"@r\ndef c{i}(): 0\n" for i in range(n)),
        "one long name": f"def {'f' * 100_000}(token):\n try: 0\n except E:\n"
        + "  raise\n" * n,
        "nested lambdas": "x = " + "f(k=lambda a: " * 150 + "1" + ")" * 150,
    }
    for name, source in sources.items():
        listing = _listing({"test_a.py": source.encode()})
        check(f"hostile: {name} finish", listing.files_read == 1, listing.not_parsed)
    names = [f"n{i}" for i in range(40)]
    found = {f"a.{name}" for name in names} | {"subprocess.run"}
    check(
        "hostile: a name's many meanings keep its launch",
        "subprocess.run" in candidates._fewest(found)
        and len(candidates._fewest(found)) == candidates._MAX_MEANINGS,
    )


def test_hidden_characters_are_escaped() -> None:
    # A Hangul filler is a letter to Python and renders as nothing.
    source = "import os\nos.system(x\u1160y)\n"
    (only,) = _listing({"a.py": source.encode()}).candidates
    check("hidden: a name's hidden character is escaped", "x\\u1160y" in only["reason"])
    check("hidden: and its line isn't quoted", "quote" not in only)
    name = "a" * 500
    (only,) = _listing({"a.py": f"import os\nos.system({name})\n"}).candidates
    check("names: a long one is cut", len(only["reason"]) < 200, only["reason"])


# --- prepare and report -------------------------------------------------------------


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "commit.gpgsign=false", *args],
        cwd=cwd,
        env=trust._scrubbed_git_env(),
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def _commit(repo: Path, files: dict[str, Source | None]) -> str:
    for rel, content in files.items():
        dest = repo / rel
        if content is None:
            dest.unlink()
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(content if isinstance(content, bytes) else content.encode())
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "commit")
    return _git(repo, "rev-parse", "HEAD")


def _new_repo(root: Path) -> Path:
    repo = root / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test User")
    return repo


BASE_FILES: dict[str, Source | None] = {
    "app/__init__.py": "",
    "app/build.py": "def command(name):\n    return ['ls', name]\n",
    "app/main.py": "import subprocess\nfrom app.build import command\n\n\n"
    "def launch(name):\n    subprocess.run(command(name))\n\n\n"
    "def unrelated(name):\n    subprocess.run(name)\n",
    "README.md": "# App\n",
}
HEAD_FILES: dict[str, Source | None] = {
    "app/build.py": "def command(name):\n    return ['ls', '-l', name]\n",
    "app/login.py": "def login(user, password):\n    try:\n        connect(user)\n"
    "    except OSError:\n        raise\n",
}


def _prepare(
    repo: Path, root: Path, run_id: str, **kwargs: Any
) -> prepare.PrepareResult:
    kwargs.setdefault("diff_range", "HEAD~1..HEAD")
    kwargs.setdefault("list_candidates", True)
    return prepare.prepare_review(
        repo=repo, state_dir=root / "state", run_id=run_id, **kwargs
    )


def _report(
    repo: Path, root: Path, prepared: prepare.PrepareResult, **doc: Any
) -> dict[str, Any]:
    path = root / "findings.json"
    model = {
        "schemaVersion": "1.0",
        "lens": "code",
        "treeId": prepared.tree_id,
        "findings": [],
        "dismissals": [],
        **doc,
    }
    path.write_text(json.dumps(model), encoding="utf-8")
    return report.build_report(
        findings_path=path, prepare_path=prepared.prepare_path, repo_path=repo
    )


def test_prepare_then_report() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-cand-") as tmp:
        root = Path(tmp).resolve()
        repo = _new_repo(root)
        _commit(repo, BASE_FILES)
        _commit(repo, HEAD_FILES)
        got = _prepare(repo, root, "one")
        doc = got.prepare_doc
        listed = doc["candidates"]
        places = [(c["checkId"], c["file"], c["lineStart"]) for c in listed]
        check(
            "prepare: lists the change's sites and its callers'",
            places == [(SECRET, "app/login.py", 5), (LAUNCH, "app/main.py", 6)],
            places,
        )
        cov = doc["coverage"]
        check(
            "prepare: coverage counts what was found and read",
            cov["candidates"]["listed"] == 2
            and cov["candidates"]["filesRead"] == 3
            and cov["candidates"]["callersSearched"] is True
            and got.summary["candidates"] == 2
            and doc["partial"] is False,
            cov["candidates"],
        )
        spots = "\n".join(cov["blindSpots"])
        check(
            "prepare: each check's blind spots are in the coverage",
            all(f"{c.check_id} can't see: {c.cannot_see}" in spots
                for c in candidates.CHECKS)
            and "Callers are matched by name" in spots,
            spots,
        )  # fmt: skip
        prompt = got.prompt_markdown or ""
        check(
            "prompt: lists each candidate and says it needs a ruling",
            all(f"| `{c['candidateId']}` |" in prompt for c in listed)
            and "Each one needs a ruling" in prompt
            and "`candidateIds`" in prompt
            and "No candidate sites" not in prompt,
        )
        again = _prepare(repo, root, "two")
        check(
            "prepare: two runs write the same bytes",
            got.prepare_path.read_bytes() == again.prepare_path.read_bytes()
            and got.prompt_path.read_bytes() == again.prompt_path.read_bytes(),
        )
        check(
            "prepare: the file on disk loads under report's contract",
            report.load_prepare_file(got.prepare_path)["candidates"] == listed,
        )

        secret, launch = (c["candidateId"] for c in listed)
        quote = "    subprocess.run(command(name))"
        finding = {
            "file": "app/main.py",
            "lineStart": 6,
            "lineEnd": 6,
            "quote": quote,
            "lens": "code",
            "checkId": LAUNCH,
            "claim": "The name reaches the command unchecked.",
            "evidence": "launch() passes it on.",
            "severity": "CONCERN",
            "blocking": False,
            "source": "model",
            "fingerprint": findings.compute_fingerprint(LAUNCH, quote),
            "candidateIds": [launch],
        }
        dismissal = {"candidateId": secret, "reason": "The message has no password."}
        out = _report(repo, root, got, findings=[finding])
        check(
            "report: refuses output that leaves a candidate unruled",
            out["exitCode"] == 2
            and out["verdict"] == "INCOMPLETE"
            and out["errors"]["unaccountedCandidates"] == [secret],
            out["errors"],
        )
        out = _report(repo, root, got, findings=[finding], dismissals=[dismissal])
        check(
            "report: accepts output that rules on every one",
            out["exitCode"] == 0 and not any(out["errors"].values()),
            out["errors"],
        )
        both = {**dismissal, "candidateId": launch}
        out = _report(repo, root, got, findings=[finding], dismissals=[dismissal, both])
        check(
            "report: refuses a candidate ruled on both ways",
            out["exitCode"] == 2 and out["errors"]["conflictingCandidates"] == [launch],
        )


def test_prepare_lists_nothing_by_default() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-cand-off-") as tmp:
        root = Path(tmp).resolve()
        repo = _new_repo(root)
        _commit(repo, BASE_FILES)
        _commit(repo, HEAD_FILES)
        with mock.patch.object(prepare, "_list_candidates") as lister:
            got = _prepare(repo, root, "off", list_candidates=False)
        cov = got.prepare_doc["coverage"]
        check(
            "default: no candidates, no coverage for them, and the same text",
            not lister.called
            and got.prepare_doc["candidates"] == []
            and "candidates" not in cov
            and "candidates" not in got.summary
            and cov["blindSpots"]
            == [
                "Syntax/fact-store extraction and orchestrated tool execution are "
                "not included in prepare v0; rely on code rules and open-ended "
                "judgment."
            ]
            and "No candidate sites in `prepare` v0; focus judgment on the change, "
            "rules, and open-ended risks below.\n"
            in (got.prompt_markdown or ""),
        )
        got = _prepare(repo, root, "deep", diff_range=None, deep=True)
        cov = got.prepare_doc["coverage"]
        check(
            "deep: none are listed, and the coverage and prompt say so",
            got.prepare_doc["candidates"] == []
            and "only for a diff or a pull request" in cov["candidates"]["note"]
            and any("only for a diff" in spot for spot in cov["blindSpots"])
            and "Candidates are listed only for a diff" in (got.prompt_markdown or ""),
        )
        _commit(repo, {"README.md": "# The app\n"})
        got = _prepare(repo, root, "none")
        check(
            "prompt: says when a diff has none",
            got.prepare_doc["candidates"] == []
            and "vld8 listed no candidate sites." in (got.prompt_markdown or ""),
        )
        try:
            _prepare(repo, root, "bad", list_candidates="yes")
            check("prepare: list_candidates must be a boolean", False)
        except prepare.PrepareError:
            check("prepare: list_candidates must be a boolean", True)


def test_prepare_names_what_it_could_not_read() -> None:
    launch = "import os\nos.system(x)\n"
    with tempfile.TemporaryDirectory(prefix="vld8-cand-read-") as tmp:
        root = Path(tmp).resolve()
        repo = _new_repo(root)
        body = "def moved(x):\n    a = x\n    b = a\n    c = b\n    return c\n"
        _commit(
            repo,
            {
                "old.py": body,
                "mode.py": launch,
                "vendor/v.py": "import marked\nmarked.f(x)\n",
                "huge_caller.py": "# f\n" * 300_000,
                "other_a.py": "a = 1\n",
                "other_b.py": "b = 1\n",
            },
        )
        os.symlink("marked.py", repo / "link.py")
        os.chmod(repo / "mode.py", 0o755)
        _commit(
            repo,
            {
                ".gitattributes": "*.py binary -diff\n",
                "marked.py": f"{launch}def f(x):\n    return x\n",
                "broken.py": "def f(:\n",
                "big.py": launch + "#" * candidates.MAX_SOURCE_BYTES,
                "huge.py": "x = 1\n" * 300_000,
                "old.py": None,
                "new.py": body + launch,
                "Odd name.PY": launch,
            },
        )
        got = _prepare(repo, root, "read")
        places = [(c["file"], c["lineStart"]) for c in got.prepare_doc["candidates"]]
        check(
            "prepare: a binary attribute hides no changed line; a rename, a mode "
            "change and a link list only what changed",
            places == [("Odd name.PY", 2), ("marked.py", 2), ("new.py", 7)],
            places,
        )
        cov = got.prepare_doc["coverage"]["candidates"]
        check(
            "prepare: names each file it couldn't list from",
            cov["notParsed"]["paths"] == ["broken.py"]
            and cov["oversized"]["paths"] == ["big.py", "huge.py", "huge_caller.py"]
            and cov["oversized"]["count"] == 3
            and cov["pastReadCap"]["count"] == 0
            and cov["vendoredFilesNotSearched"] == 1,
            cov,
        )
        warned = "\n".join(got.summary["warnings"])
        check(
            "prepare: and warns of them",
            "1 Python file(s) that don't parse" in warned
            and "3 Python file(s) over 512 KiB" in warned
            and "that don't parse" in (got.prompt_markdown or ""),
            warned,
        )
        small = prepare._ReadCap(files=3)
        with mock.patch.object(prepare, "_ReadCap", return_value=small):
            cov = _prepare(repo, root, "cap").prepare_doc["coverage"]["candidates"]
        check(
            "prepare: changed files past the read cap are named",
            cov["pastReadCap"]["paths"] == ["marked.py", "new.py"],
            cov["pastReadCap"],
        )
        with mock.patch.object(checks, "MAX_CONTENT_READ_FILES", 1):
            cov = _prepare(repo, root, "keep").prepare_doc["coverage"]["candidates"]
        check(
            "prepare: other files past the cap on those listed are counted",
            cov["pastReadCap"] == {"count": 2, "paths": [], "truncated": False},
            cov["pastReadCap"],
        )
        with mock.patch.object(checks, "is_partial_clone", return_value=True):
            got = _prepare(repo, root, "partial", tier="fast")
        check(
            "prepare: a partial clone's callers aren't fetched, and it says so",
            got.prepare_doc["coverage"]["candidates"]["callersSearched"] is False
            and any("partial clone" in w for w in got.summary["warnings"]),
        )
        with mock.patch.object(
            candidates, "_sensitive_name_re", side_effect=checks.ChecksError("no list")
        ):
            _commit(repo, {"s.py": "def f(x):\n    return x\n"})
            try:
                _prepare(repo, root, "error")
                check("prepare: a failure is a PrepareError", False)
            except prepare.PrepareError as exc:
                check("prepare: a failure is a PrepareError", "no list" in str(exc))


def test_prepare_reads_the_saved_working_tree() -> None:
    with tempfile.TemporaryDirectory(prefix="vld8-cand-tree-") as tmp:
        root = Path(tmp).resolve()
        repo = _new_repo(root)
        _commit(repo, BASE_FILES)
        text = str(BASE_FILES["app/main.py"])
        (repo / "app/main.py").write_text(text + "    subprocess.run(name)\n")
        with mock.patch.dict(os.environ, {"GIT_DIFF_OPTS": "--unified=9"}):
            got = _prepare(repo, root, "tree", diff_range="HEAD")
        places = [(c["file"], c["lineStart"]) for c in got.prepare_doc["candidates"]]
        check(
            "prepare: a single ref lists the uncommitted change's sites",
            places == [("app/main.py", 10), ("app/main.py", 11)],
            places,
        )


def test_prepare_past_the_limit_is_partial() -> None:
    count = candidates.MAX_CANDIDATES + candidates.MAX_OVER_LIMIT_NAMED + 5
    with tempfile.TemporaryDirectory(prefix="vld8-cand-limit-") as tmp:
        root = Path(tmp).resolve()
        repo = _new_repo(root)
        _commit(repo, {"README.md": "x\n"})
        _commit(repo, {"many.py": "import os\n" + "os.system(x)\n" * count})
        got = _prepare(repo, root, "limit")
        doc = got.prepare_doc
        unruled = [u for u in doc["unruled"] if u["kind"] == "packet-candidate"]
        check(
            "limit: the rest are unruled, and the run is partial",
            len(doc["candidates"]) == candidates.MAX_CANDIDATES
            and len(unruled) == candidates.MAX_OVER_LIMIT_NAMED + 1
            and unruled[0]["path"] == "many.py"
            and f"{LAUNCH} at lines 258-258" in unruled[0]["reason"]
            and unruled[-1]["omittedCount"] == 5
            and doc["partial"] is True,
            (len(doc["candidates"]), unruled[:1], unruled[-1:]),
        )
        ids = [c["candidateId"] for c in doc["candidates"]]
        ruled = [{"candidateId": i, "reason": "x is a constant."} for i in ids]
        out = _report(repo, root, got, dismissals=ruled)
        check(
            "limit: report says the run is partial, and why",
            out["partial"] is True
            and any("packet-candidate" in w for w in out["warnings"])
            and out["exitCode"] == 0,
            out["warnings"],
        )


def main() -> int:
    os.environ.pop("GIT_DIR", None)
    test_launch_lists_and_near_misses()
    test_launch_names_resolve_through_the_file()
    test_secret_lists_and_near_misses()
    test_sensitive_names_reuse_the_mcp_list()
    test_double_lists_and_near_misses()
    test_departure_lists_and_near_misses()
    test_scope_is_what_the_change_touches()
    test_scope_is_the_whole_changed_function()
    test_scope_includes_callers()
    test_function_changes_from_deletions()
    test_callers_share_one_listing_with_the_change()
    test_ids_are_stable_and_unique()
    test_limit_keeps_the_changes_own_sites_first()
    test_no_literal_or_comment_is_printed()
    test_output_is_identical_over_two_runs()
    test_hostile_sources_are_named()
    test_odd_encodings_are_read()
    test_size_limits_are_named()
    test_hostile_sources_finish()
    test_hidden_characters_are_escaped()
    test_prepare_then_report()
    test_prepare_lists_nothing_by_default()
    test_prepare_names_what_it_could_not_read()
    test_prepare_reads_the_saved_working_tree()
    test_prepare_past_the_limit_is_partial()

    passed = sum(1 for _, ok in _results if ok)
    for name, ok in _results:
        print(("PASS " if ok else "FAIL ") + name)
    print(f"\ntest_candidates: {passed}/{len(_results)} passed")
    return 0 if passed == len(_results) else 1


if __name__ == "__main__":
    sys.exit(main())
