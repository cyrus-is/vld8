#!/usr/bin/env python3
"""Tests for the Python candidate lister (``vld8/candidates.py``, #125).

Dependency-free (no pytest, no network, no sleeps): run from the repo root with

    python tests/test_candidates.py
"""

import codecs
import functools
import gc
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import tracemalloc
from collections.abc import Callable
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
                logging.log(10, exc)  # LIST
                log.opt(depth=1).bind(user=user).error(exc)  # LIST
                [print(part) for part in exc.args]  # LIST
                {log.info(part) for part in exc.args}  # LIST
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
            @classmethod
            def by_class(cls, token, /):
                try:
                    connect(token)
                except OSError:
                    cls.log("failed")  # LIST
                    log("failed")  # LIST
            def launched(self, rows):
                subprocess.run(["login", self.token])  # LIST
                subprocess.run(["login", rows[0].token])  # LIST
        def by_kind(*tokens, secret=None, **credentials):
            try:
                connect()
            except OSError:
                raise  # LIST
        def by_keyword(*, api_key):
            try:
                connect()
            except OSError:
                raise  # LIST
        def launched(dbPassword):
            subprocess.run(["login", dbPassword])  # LIST
            subprocess.run(["login"], env={"X": dbPassword})  # LIST
            subprocess.run(["login", f"-p{dbPassword}"])  # LIST
        def outside_an_except(token, settings):
            if not valid(token):
                raise ValueError(f"bad token {token}")  # LIST
            log.warning("rejected %s", token)  # LIST
            print(settings.API_KEY)  # LIST
            log.bind(token=token).info("login")  # LIST
            log.bind(token).opt(depth=1).info("login")  # LIST
            logging.getLogger(settings.api_key).info("login")  # LIST
            [print(cookie) for cookie in jar]  # LIST
        """,
    )
    _marked(
        "secret: a name read from an enclosing function is in the frame",
        SECRET,
        """\
        import subprocess
        def outer(token, rows):
            def inner():
                try:
                    connect(token)
                except OSError:
                    raise  # LIST
            def launched():
                subprocess.run(["login", token])  # LIST
                return [subprocess.run([token, row]) for row in rows]  # LIST
            def deeper():
                def deepest():
                    print(token)  # LIST
                return deepest
            return lambda: subprocess.run(["login", token])  # LIST
        def refreshed(token):
            def only_assigns():
                nonlocal token
                token = fetch()
                try:
                    connect()
                except OSError:
                    raise  # LIST
            def two_deep():
                def assigns():
                    nonlocal token
                    token = fetch()
                    try:
                        connect()
                    except OSError:
                        raise  # LIST
                return assigns
            return only_assigns, two_deep
        def bound_further_down():
            def assigns():
                nonlocal token
                token = fetch()
                try:
                    connect()
                except OSError:
                    raise  # LIST
            token = ""
            return assigns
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
            print("checking")
            bound = log.bind(password=password)
            bound.info("login")
            if not password:
                raise ValueError("empty")
            subprocess.run(["ls", path])
            try:
                connect(password)
            except OSError:
                cleanup(password)
                math.log(2)
                log.records.error(password)
                log.bind(x=1).records.error(password)
                store.put(password).save()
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
        def launches_without_it(password):
            try:
                connect(password)
            except OSError:
                subprocess.run(["ls", path])
        def holds_it_later(user):
            try:
                connect(user)
            except OSError:
                def later(token):
                    raise ValueError
        def names_a_class(jwt, user):
            try:
                connect(user)
            except jwt.InvalidToken:
                raise
            except (jwt.InvalidTokenError, jwt.bad_token):
                raise
            return jwt.TokenStore
        def encloses(user):
            bad_token = ValueError
            def inner():
                try:
                    connect(user)
                except bad_token:
                    raise
            def get_token():
                return 1
            def calls():
                try:
                    get_token()
                except OSError:
                    raise
        def counts(max_tokens, session):
            try:
                session.commit()
            except OSError:
                print(max_tokens)
                raise
        def ends_with_the_comprehension(rows):
            found = [len(token) for token in rows]
            try:
                connect(found)
            except OSError:
                raise
        def assigns_a_global(user):
            global password
            password = user
            try:
                connect(user)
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
        "cookie bearer dbpassword password2 _token user_auth_header "
        "access_token_value session_id session_key sessionToken session_cookie "
        "session_secret user_session_id max_tokens_secret input_password"
    ).split()
    no = (
        "author authored authenticate tokenizer tokenize secretary sessionmaker "
        "key name path passing compass monkey keyboard "
        "max_tokens maxTokens min_token num_tokens input_tokens output_tokens "
        "total_tokens token_count token_type auth_error token_limit password_len "
        "session sessions db_session dbsession session_factory start_new_session"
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
            Service(create=lambda message: True)  # LIST
            Service(send=lambda message, /: True)  # LIST
            Service(send=lambda *, message: True)  # LIST
            monkeypatch.setattr("app.send", lambda message: True, False)  # LIST
            monkeypatch.setattr(mailer, "send", lambda message: True, False)  # LIST
            monkeypatch.setitem(TABLE, "send", lambda message: True)  # LIST
            monkeypatch.setattr(mailer, "Client", Recorder)
            def reply(*args, **kwargs):  # LIST
                return 200
            monkeypatch.setattr(mailer, "send", reply)
            answer = lambda message: True  # LIST
            mailer.answer = answer
        def fake_send(message, *, retries=3):  # LIST
            return True
        async def _stub_send(message):  # LIST
            raise TimeoutError
        def sendFake(message):  # LIST
            return True
        send_stub = lambda message: True  # LIST
        class FakeMailer:
            def __init__(self, host):  # LIST
                self.sent = []
            def send(self, message):  # LIST
                return True
            def __call__(self, message):  # LIST
                return True
            @staticmethod  # LIST
            def check(message):
                return True
        class Recorder:
            def __init__(this, host):  # LIST
                pass
            def close(this):
                pass
            def send(self, message):
                self.sent = message
            def stop(self, message):  # LIST
                return True
            def __exit__(self, *exc):
                return False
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
            monkeypatch.setattr(mailer, "send", real, unused)
            mock.patch("app.send", new_callable=lambda message: True)
            mock.patch.object(app, "send", create=lambda message: True)
            mock.Mock(spec=lambda message: True)
            mock.Mock(spec_set=lambda message: True)
            mock.patch("app.send", autospec=lambda message: True)
            mock.patch("app.send", spec_set=lambda message: True)
            dispatch.object(app, "send", lambda message: True)
            monkeypatch.setattr(mailer, "error", fake_errors)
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
        def fake_errors(kind):
            try:
                pass
            except kind:
                pass
        def fake_clock():
            return 5
        @pytest.fixture
        def fake_client(tmp_path):
            return 5
        def helper(message):
            return True
        def mockup(message):
            return True
        def unfake(message):
            return True
        def _(message):
            return True
        def test_fake(tmp_path):
            pass
        class FakeMailer:
            def __exit__(self, *exc):
                return False
            def close(self):
                return None
        class Mailer:
            def send(self, message):
                return True
        class FakeInherits(Mailer):
            pass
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
            @api.put("/d")  # LIST
            async def d(self): pass
            @api.patch("/e")  # LIST
            async def e(self): pass
            @api.head("/f")  # LIST
            async def f(self): pass
            @api.options("/g")  # LIST
            async def g(self): pass
            @api.route("/h")  # LIST
            async def h(self): pass
        if api:
            @web.command
            @login_required
            def one(): pass
        else:
            @web.command
            @login_required
            def two(): pass
        try:
            @web.command  # LIST
            def three(): pass
        except OSError:
            pass
        """,
    )
    guards = {
        "called alone": "require_user(request)",
        "assigned": "user = require_user(request)",
        "assigned with a type": "user: User = require_user(request)",
        "awaited and assigned": "user = await require_user(request)",
        "an if that ends in a call": "if not require_user(request): abort(403)",
        "an if that ends in a return": "if require_user(request): return None",
    }
    for name, guard in guards.items():
        source = "".join(
            f"@app.route\nasync def {f}(request):\n    {line}\n"
            for f, line in (("a", guard), ("b", guard), ("c", "pass"))
        )
        found = [c["lineStart"] for c in _listing({"app.py": source}).candidates]
        check(f"departure: a guard {name} counts", found == [7], found)
        in_test = _listing({"tests/test_app.py": source}).candidates
        want = [] if "assigned" in name else [7]
        check(
            f"departure: a guard {name}, in a test file",
            [c["lineStart"] for c in in_test] == want,
            in_test,
        )
    near_misses = """\
        import functools, logging, pytest
        from web import app, auth, logger, login_required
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
        @auth.job
        def binds_a():
            lg = logger.bind(x=1)
        @auth.job
        def binds_b():
            lg = logger.bind(x=1)
        @auth.job
        def binds_nothing():
            pass
        @auth.run
        def compares_a(r):
            if require(r) is None: raise ValueError
        @auth.run
        def compares_b(r):
            if require(r) is None: raise ValueError
        @auth.run
        def compares_nothing(r):
            pass
        @auth.step
        def joins_a(r):
            if not require(r) and r: raise ValueError
        @auth.step
        def joins_b(r):
            if not require(r) and r: raise ValueError
        @auth.step
        def joins_nothing(r):
            pass
        @auth.turn
        def names_a(r):
            if not (user := require(r)): raise ValueError
        @auth.turn
        def names_b(r):
            if not (user := require(r)): raise ValueError
        @auth.turn
        def names_nothing(r):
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
        @app.rule
        def starts_a(h, kind):
            if h.startswith(kind): return 1
        @app.rule
        def starts_b(h, kind):
            if h.startswith(kind): return 2
        @app.rule
        def starts_c(h, kind):
            return 3
        @app.step
        def sets_a():
            if ready(): x = 1
        @app.step
        def sets_b():
            if ready(): x = 1
        @app.step
        def sets_c():
            pass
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
        and only["reason"].count("the decorator g") == 3
        and "has the same outermost decorator as its siblings, r, but"
        in only["reason"],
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

        def __new__(cls, name):
            return object.__new__(cls)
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
    new: Ranges = {"pkg/make.py": [(15, 15)]}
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
        ("a class's __new__", maker, "Maker(x)", new, "m.py"),
        ("a class's method", maker, "Maker.make(x)", method, "m.py"),
        ("an instance's method", maker, "Maker(x).make()", method, "m.py"),
        ("a local instance's", maker, "m = Maker(x); m.make()", method, "m.py"),
    ]
    far = [
        ("inside a package", "import core", "core.build(x)", core2, "m.py"),
        ("another function", "from pkg.make import other", "other(x)", line2, "m.py"),
        ("another module", "from pkg.made import build", "build(x)", line2, "m.py"),
        ("another package", "from lib.make import build", "build(x)", line2, "m.py"),
        ("too many dots", "from ...make import build", "build(x)", line2, "pkg/a.py"),
        ("a mention", build, "print(build)", line2, "m.py"),
        ("an object passed in", "", "x.build()", line2, "m.py"),
        ("one on an attribute", maker, "x.m = Maker(x); x.m.make()", method, "m.py"),
        ("one in a list", maker, "m = [Maker(x)]; m[0].make()", method, "m.py"),
        ("one in a dict", maker, "m = {1: Maker(x)}; m[1].make()", method, "m.py"),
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
        def part(x):
            return x
        def whole(x):
            def inner():
                return part(x)
            subprocess.run(inner())
        """
    own: dict[str, tuple[int, list[int]]] = {
        "a function's callers in its own file": (3, [5, 13]),
        "a method's callers through self": (10, [12]),
        "a caller, from the outermost function around the call": (18, [22]),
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


def test_callers_of_long_names() -> None:
    long = "f" * 600
    lib = f"def {long}(x):\n    return x\nclass {long.upper()}:\n"
    lib += "    def __init__(self, x):\n        self.x = x\n"
    lib += "    def method(self):\n        return self.x\n"
    lib += "    def user(self):\n        os.system(self.method())\n"
    lib += f"def near(x):\n    os.system({long}(x))\n"
    user = f"import os, lib\ndef far(x):\n    os.system(lib.{long}(x))\n"
    user += f"def made(x):\n    os.system(lib.{long.upper()}(x))\n"
    user += f"def called(x):\n    os.system(lib.{long.upper()}.method(x))\n"
    files = {"lib.py": f"import os\n{lib}", "user.py": user}
    for name, line, want in (
        ("function", 3, [("lib.py", 12), ("user.py", 3)]),
        ("class", 6, [("user.py", 5)]),
        ("class's method", 8, [("lib.py", 10), ("user.py", 7)]),
    ):
        got = _callers(files, {"lib.py": [(line, line)]})
        check(f"callers: those of a long-named {name} are found", got == want, got)


def test_deletions_without_an_old_version() -> None:
    files = {
        "lib.py": "def f(x):\n    a()\n    b()\n\n\ndef g(x):\n    c()\n",
        "main.py": "import subprocess, lib\ndef go(x):\n    lib.f(x)\n"
        "    subprocess.run(x)\ndef went(x):\n    lib.g(x)\n    subprocess.run(x)\n",
    }
    sources = {rel: text.encode() for rel, text in files.items()}

    def called(cut: int, old: bytes | None) -> tuple[list[int], list[str]]:
        """The sites listed when a deletion sits just after line ``cut``."""
        listing = candidates.list_candidates(
            sources,
            {"lib.py": [(cut + 1, cut)]},
            old={} if old is None else {"lib.py": old},
        )
        return [c["lineStart"] for c in listing.candidates], listing.base_unread

    big = b"#" * (candidates.MAX_SOURCE_BYTES + 1)
    for name, old in (("gone", None), ("unparsable", b"def f(:\n"), ("big", big)):
        got = [called(cut, old) for cut in (2, 3, 5)]
        check(
            f"old version: one that's {name} is named, and the new one's lines decide",
            got == [([4], ["lib.py"]), ([4], ["lib.py"]), ([], ["lib.py"])],
            got,
        )
    got = called(2, b"# only a comment went\n" + sources["lib.py"])
    check("old version: one with the same functions says none changed", got == ([], []))
    with mock.patch.object(candidates, "MAX_PARSED_BYTES", 250):
        got = called(2, b"#" * 251)
    check("old version: one past the parse cap is named", got == ([4], ["lib.py"]), got)
    # Old versions that take every step a run may.
    heavy = b"f();" * 2_000 + b"\n"
    launch = b"import os\nos.system(x)\n"
    with mock.patch.object(candidates, "MAX_RUN_STEPS", 5_000):
        listing = candidates.list_candidates(
            {name: launch for name in ("a.py", "b.py", "c.py", "new.py")},
            {name: [(2, 2)] for name in ("a.py", "b.py", "c.py", "new.py")},
            old={"a.py": heavy, "b.py": heavy, "c.py": launch, "new.py": b""},
        )
    check(
        "old version: those past the work limit are named, and take none of the "
        "steps of the files to list from",
        (len(listing.candidates), listing.past_work, listing.base_unread)
        == (4, [], ["a.py", "b.py", "c.py"]),
        listing,
    )


DELETIONS_BASE = """\
import subprocess
from web import app, login_required


@login_required
def admin(cmd):
    x = 1
    subprocess.run(cmd)


def other(cmd):
    subprocess.run(cmd)


def caller(cmd):
    admin(cmd)
    subprocess.run(cmd)


def last(cmd):
    other(cmd)
    subprocess.run(cmd)
"""
# Two definitions of one name, which one line tells apart, and a method.
TWICE = """\
import subprocess, sys
if sys.platform == "win32":
    def start(cmd):
        check(cmd)
        subprocess.run(cmd)
else:
    def start(cmd):
        subprocess.run(cmd)
class Job:
    @login_required
    def method(self, cmd):
        subprocess.run(cmd)
    def plain(self, cmd):
        subprocess.run(cmd)
"""


def test_deletions_in_a_real_diff() -> None:
    """Each case's sites are named by the function they're in."""
    base = DELETIONS_BASE
    guard = "@login_required\n"
    above = base.replace(guard, guard + "@app.route\n")
    below = base.replace(guard, "@app.route\n" + guard)
    last = base[base.index("\n\ndef last") :]
    other = base[base.index("def other") : base.index("def caller")]
    moved = base.replace(other, "") + "\n\n" + other.rstrip("\n") + "\n"
    both = ["admin", "caller"]
    shorter = base.replace("    x = 1\n", "")
    added = f"{guard}def audit(x):\n    return x\n\n\n"
    topped = "".join(f"# {i}\n" for i in range(12)) + base
    split = base.replace("\n\n\ndef caller", "\n    check(cmd)\n\n\ndef caller")
    into = "\n\n\ndef inserted(cmd):\n    check(cmd)\n"
    close = f"{guard}def first(cmd):\n    subprocess.run(cmd)\n"
    close = f"import subprocess\n{close}{close.replace('first', 'second')}"
    inner = "    def inner():\n        y = 1\n        return 2\n"
    nested = base.replace("\n\n\ndef other", f"\n{inner}\n\ndef other")
    gone = f"{guard}def first(cmd):\n    subprocess.run(cmd)\n"
    renamed = TWICE.replace("class Job", "class Task")
    unguarded = renamed.replace(f"    {guard}", "")
    unchecked = TWICE.replace("        check(cmd)\n", "")
    cases = [
        ("the only decorator", "a.py", base, base.replace(guard, ""), both),
        ("the outer decorator", "a.py", above, above.replace(guard, ""), both),
        ("the inner decorator", "a.py", below, below.replace(guard, ""), both),
        ("the last function", "a.py", base, base.replace(last, ""), []),
        ("a function between two", "a.py", base, base.replace(other, ""), []),
        ("a line, in a renamed file", "b.py", base, shorter, both),
        ("nothing, moving a function", "a.py", base, moved, ["last", "other"]),
        (
            "a decorator that a new function takes",
            "a.py",
            base,
            base.replace(guard, added + guard).replace(
                f"{guard}def admin", "def admin"
            ),
            both,
        ),
        (
            "the only decorator, with lines added above",
            "a.py",
            base,
            topped.replace(guard, ""),
            both,
        ),
        (
            "nothing, putting a new function inside one",
            "a.py",
            split,
            split.replace("\n    check(cmd)\n", into),
            ["last", "other"],
        ),
        ("a function right above one", "a.py", close, close.replace(gone, ""), []),
        (
            "a line of a function inside one",
            "a.py",
            nested,
            nested.replace("        y = 1\n", ""),
            both,
        ),
        ("nothing, renaming a class", "a.py", TWICE, renamed, []),
        (
            "a method's decorator, its class renamed",
            "a.py",
            TWICE,
            unguarded,
            ["method"],
        ),
        ("what told two of a name apart", "a.py", TWICE, unchecked, ["start", "start"]),
    ]
    with tempfile.TemporaryDirectory(prefix="vld8-cand-cut-") as tmp:
        root = Path(tmp).resolve()
        repo = _new_repo(root)
        for number, (name, rel, before, after, want) in enumerate(cases):
            _commit(repo, {"a.py": before, "turn": str(number)})
            _commit(repo, {**({"a.py": None} if rel != "a.py" else {}), rel: after})
            doc = _prepare(repo, root, f"cut{number}").prepare_doc
            lines = after.splitlines()
            got = [
                next(
                    line.split()[1].split("(")[0]
                    for line in reversed(lines[: c["lineStart"]])
                    if line.lstrip().startswith("def ")
                )
                for c in doc["candidates"]
            ]
            check(f"deleting {name} changes {want}", sorted(got) == want, got)
            unread = doc["coverage"]["candidates"]["oldVersionNotRead"]["count"]
            check(f"deleting {name}: the old version is read", unread == 0, unread)
            _commit(repo, {rel: None, "gone": str(number)})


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
        "escapes.py": b"# coding: unicode_escape\nx = 1\n",
        "raw_escapes.py": b"# coding: raw-unicode-escape\nx = 1\n",
        "utf16.py": "x = 1\n".encode("utf-16"),
    }
    refused = {"utf7.py", "escapes.py", "raw_escapes.py"}
    good = {"good.py": b"import os\nos.system(x)\n"}
    listing = _listing({**bad, **good})
    check(
        "hostile: each unparsable source is named, and each refused for its encoding",
        listing.refused_encoding == sorted(refused)
        and listing.not_parsed == sorted(bad.keys() - refused),
        (listing.not_parsed, listing.refused_encoding),
    )
    check(
        "hostile: the rest are still read",
        (listing.files_read, len(listing.candidates)) == (1, 1),
    )
    # One that reads another byte as a line feed: git would number its lines
    # another way.
    extra = codecs.CodecInfo(
        codecs.latin_1_encode,
        lambda raw, errors="strict": (
            bytes(raw).decode("latin-1").replace("\x85", "\n"),
            len(raw),
        ),
        name="extra-lines",
    )

    def find(name: str) -> codecs.CodecInfo | None:
        return extra if name.replace("-", "_") == "extra_lines" else None

    codecs.register(find)
    try:
        head = b"# coding: extra-lines\nimport os\n"
        got = _listing({"a.py": head + b"#\x85\n", "b.py": head + b"os.system(x)\n"})
    finally:
        codecs.unregister(find)
    check(
        "hostile: a source that decodes to more lines than git sees is named",
        (got.refused_encoding, got.files_read) == (["a.py"], 1),
        got,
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
    raw = b"import os # a\rx = 1\ndef f(t):\n  t()\n  os.system(t)\ndef g(t):\n  f(t)\n"
    raw += b"  os.system(t)\n"
    got = _listing({"a.py": raw}, {"a.py": [(3, 3)]}).candidates
    check(
        "encodings: so are functions and calls",
        [(c["lineStart"], "calls f" in c["reason"]) for c in got]
        == [(4, False), (7, True)],
        got,
    )
    raw = b"import os, a # a\r\r\nos.system(\na.f(x))\n\n\nos.system(x)\n"
    lib = b"def f(t):\n  return t\n"
    got = _listing({"b.py": raw, "a.py": lib}, {"a.py": [(2, 2)]}).candidates
    check(
        "encodings: and calls outside a function",
        [(c["lineStart"], c["lineEnd"]) for c in got] == [(2, 3)],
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
    # A combining vowel sign, a virama and a middle dot, which \\w leaves out.
    for name in (
        "\u0915\u092e\u093e\u0902\u0921",
        "\u0ba8\u0ba9\u0bcd",
        "a\xb7b",
        "\xe9t\xe9",
    ):
        named = f"def {name}(x):\n    return x\n".encode()
        caller = f"import os, a\ndef go(x):\n    os.system(a.{name}(x))\n".encode()
        got = _listing({"a.py": named, "b.py": caller}, {"a.py": [(2, 2)]})
        check(f"may_call: a caller of {ascii(name)} is found", len(got.candidates) == 1)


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


def _work(
    source: str, callee: str = "", *, rel: str = "tests/test_a.py"
) -> tuple[int, int, int, int]:
    """What listing ``source`` takes: its steps, its work, and its memory.

    In order: the Python steps, which are lines run and jumps taken; the
    characters of the strings that calls were given first, or were methods of,
    which is what one C call can scan; the most memory held; and the steps the
    lister counted. None but the memory depends on the machine.
    """
    raw = source.encode()

    def run() -> int:
        lister = candidates.Lister()
        if callee:
            lister.add_changed("lib.py", callee.encode(), [(1, 10**6)], b"")
            lister.add_tracked(rel, raw)
        else:
            lister.add_changed(rel, raw, [(1, 10**6)], raw + b"\n")
        lister.finish()
        return lister._steps + lister._old_steps

    steps = scanned = 0

    def step(*_: Any) -> None:
        nonlocal steps
        steps += 1

    def call(_code: Any, _offset: int, _callee: Any, first: Any) -> None:
        nonlocal scanned
        if isinstance(first, str):
            scanned += len(first)

    watch, tool = sys.monitoring, 4
    events = {watch.events.LINE: step, watch.events.JUMP: step, watch.events.CALL: call}
    watch.use_tool_id(tool, "test_candidates")
    try:
        for event, callback in events.items():
            watch.register_callback(tool, event, callback)
        watch.set_events(tool, functools.reduce(int.__or__, events))
        counted = run()
    finally:
        watch.set_events(tool, 0)
        watch.free_tool_id(tool)
    gc.collect()
    tracemalloc.start()
    run()
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return steps, scanned, peak, counted


def test_work_grows_with_the_source() -> None:
    """Work and memory grow about as the source does, not with its square."""

    def long_name(head: str, unit: str) -> Callable[[int], str]:
        return lambda n: head.replace("NAME", "A" * (100 * n)) + unit * n

    def repeat(unit: str, n: int) -> str:
        return "".join(unit.format(i) for i in range(n))

    shapes: dict[str, Callable[[int], str]] = {
        "a long class name and its methods": long_name(
            "class NAME:\n", " def a(s): s.b()\n"
        ),
        "a long function name and its lambdas": long_name(
            "def NAME():\n 0\n", " lambda: 0\n"
        ),
        "star imports and calls": lambda n: (
            repeat("from a{} import *\n", n) + repeat("f{}()\n", n)
        ),
        "one double put in place many times": lambda n: (
            "def f(a):\n x = [" + "0," * n + "]\n a\n" + "g(k=f)\n" * n
        ),
        "a name bound many times": lambda n: "x = lambda: 0\n" * n + "g(k=x)\n" * n,
        "calls in nested lambdas": lambda n: (
            "x = " + "lambda: " * n + "[" + "f()," * n + "]\n"
        ),
        "calls of a bound name in nested lambdas": lambda n: (
            "f = 0\nx = " + "lambda: " * n + "[" + "f()," * n + "]\n"
        ),
        "calls of many names in nested lambdas": lambda n: (
            "x = " + "lambda: " * n + "[" + repeat("f{}(),", n) + "]\n"
        ),
        "nested lambdas": lambda n: "x = " + "lambda: " * n + "0\n",
        "nested doubles around a body": lambda n: (
            "".join(" " * i + "def fake(a):\n" for i in range(n // 10))
            + f"{' ' * (n // 10)}x = [{'0,' * n}]\n"
        ),
    }
    _work("def fake(token): 0\n")  # Loads what a first run loads.
    for name, make in shapes.items():
        small, large = make(200), make(400)
        size = len(large) / len(small)
        pairs = zip(_work(small), _work(large), strict=True)
        growth = [round(b / a / size, 2) for a, b in pairs]
        check(f"growth: {name}", max(growth) < 1.4, growth)
    # Many callees, each with a long dotted name that ends like a changed function.
    calls = [
        _work(
            f"import {'m.' * n}m as c\n" + repeat("c.b{}.zz()\n", n), "def zz(): 0\n"
        )[0]
        for n in (100, 200)
    ]
    check("growth: long dotted names and calls", calls[1] / calls[0] < 2.8, calls)
    # One name with many meanings, each long, looked at in every call of it; and
    # imports that each start from the file's folder.
    names = [f"{chr(98 + i)}{'aA' * 499}" for i in range(16)]
    calls = "".join(f"import {name} as q\nx = q.error\n" for name in names)
    calls += "def f(token):\n try: 0\n except E:\n" + "  x()\n" * 200
    for name, rel, source in (
        ("a long name", "a.py", calls),
        ("a long path", "d/" * 2_000 + "a.py", "from . import a\n" * 200),
    ):
        _, scanned, _, counted = _work(source, rel=rel)
        check(
            f"growth: a scan of {name} costs steps by its length",
            scanned / counted < 500,
            (scanned, counted),
        )
    taken = []
    for folder in ("d", "d/" * 999 + "d"):
        lister = candidates.Lister([folder])
        lister.add_changed(f"{folder}/util.py", b"def f(): 0\n", [(1, 1)], b"")
        before = lister._steps
        lister.add_tracked("main.py", b"import util\nutil.f()\n")
        taken.append(lister._steps - before)
    check("growth: so does matching a long path", taken[1] > taken[0] + 25, taken)


def test_changed_functions_take_little_memory() -> None:
    """Neither a file's path nor the names around a function are kept for each."""

    def held(path: str, name: str) -> int:
        methods = "".join(f" def a{i:04}(s): 0\n" for i in range(2_000))
        raw = f"class {name}:\n{methods}".encode()
        lister = candidates.Lister()
        tracemalloc.start()
        lister.add_changed(path, raw, [(1, 10**6)], b"")
        gc.collect()
        size = tracemalloc.get_traced_memory()[0]
        tracemalloc.stop()
        check("memory: every function is kept", len(lister._called_names) == 2_000)
        return size - len(raw)

    short, long = held("a.py", "A"), held("d/" * 500 + "a.py", "A" * 400)
    check(
        "memory: long names around functions add little",
        long < 1.1 * short,
        (short, long),
    )


_SEEDED = """\
import sys
sys.path.insert(0, sys.argv[1])
from vld8 import candidates
lister = candidates.Lister()
lister.add_changed("a.py", sys.stdin.buffer.read(), [(1, 999)], b"")
print(lister.finish(), lister._steps)
"""


def test_output_is_the_same_under_any_hash_seed() -> None:
    """Python orders a set of strings another way in each process."""
    chain = ".error()" * 14
    source = "import log\nx = log.error\n"
    for i in range(15):
        source += f"import q{i}\nx = q{i}{chain}.error\n"
    source += "def f(token):\n  try: 0\n  except E:\n" + "    x()\n" * 9
    got = {
        subprocess.run(
            [sys.executable, "-c", _SEEDED, str(ROOT)],
            input=source.encode(),
            env={**os.environ, "PYTHONHASHSEED": seed},
            check=True,
            capture_output=True,
        ).stdout
        for seed in ("0", "1", "2", "3")
    }
    check("seeds: four give the same output and steps", len(got) == 1, got)
    check("seeds: and it lists the calls", b"x is called inside an except" in min(got))


def test_work_limits() -> None:
    check(
        "names: two long ones that start alike stay different",
        len({candidates._front("a" * 999 + end) for end in "bc"}) == 2,
    )
    launch = "import os\nos.system(x)\n"
    heavy = launch + "f();" * 2_000 + "\n"
    files = {"a.py": heavy, "b.py": launch, "c.py": launch}
    with mock.patch.object(candidates, "MAX_FILE_STEPS", 5_000):
        got = _listing(files)
    check(
        "limits: a file past its work limit is named, and lists nothing",
        (got.past_work, [c["file"] for c in got.candidates], got.files_read)
        == (["a.py"], ["b.py", "c.py"], 2),
        got,
    )
    # Enough for the first look at each file, then for listing one.
    lister = candidates.Lister()
    for rel in sorted(files):
        lister.add_changed(rel, files[rel].encode(), [(1, 9)])
    parse = mock.patch.object(candidates, "_parse", wraps=candidates._parse)
    with (
        mock.patch.object(candidates, "MAX_RUN_STEPS", lister._steps + 10),
        parse as parsed,
    ):
        got = _listing(files)
    check(
        "limits: a run past its work limit names each file it couldn't list",
        (got.past_work, got.candidates, got.files_read)
        == (["a.py", "b.py", "c.py"], [], 0),
        got,
    )
    check("limits: and parses no more of them", parsed.call_count == 4)
    again = [_listing(files), _listing(files)]
    check("limits: and the same input takes the same steps", again[0] == again[1])
    largest = max(Path(os.__file__).parent.glob("*.py"), key=lambda p: p.stat().st_size)
    lister = candidates.Lister()
    lister.add_changed("a.py", largest.read_bytes(), [(1, 10**6)])
    lister.finish()
    check(
        "limits: a large real module takes a small share of a file's work",
        0 < lister._steps < candidates.MAX_FILE_STEPS / 10,
        (largest.name, lister._steps),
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
            and "matched through its file's imports" in spots,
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
                "written_in_escapes.py": f"# coding: unicode_escape\n{launch}",
                "big.py": launch + "#" * candidates.MAX_SOURCE_BYTES,
                "huge.py": "x = 1\n" * 300_000,
                "old.py": None,
                "new.py": body + launch,
                "Odd name.PY": launch,
                "window.pyw": launch + "\n",
            },
        )
        got = _prepare(repo, root, "read")
        places = [(c["file"], c["lineStart"]) for c in got.prepare_doc["candidates"]]
        check(
            "prepare: a binary attribute hides no changed line; a rename, a mode "
            "change and a link list only what changed",
            places
            == [("Odd name.PY", 2), ("marked.py", 2), ("new.py", 7), ("window.pyw", 2)],
            places,
        )
        cov = got.prepare_doc["coverage"]["candidates"]
        check(
            "prepare: names each file it couldn't list from",
            cov["notParsed"]["paths"] == ["broken.py"]
            and cov["encodingRefused"]["paths"] == ["written_in_escapes.py"]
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
        kind = "packet-candidate-file"
        unruled = [u for u in got.prepare_doc["unruled"] if u["kind"] == kind]
        why = "no candidates were listed from a changed file"
        check(
            "prepare: a changed file over the size limit, or in a refused encoding, is "
            "unruled and the run is partial; one that doesn't parse, or a caller, is "
            "only named",
            [(u["path"], u["reason"]) for u in unruled]
            == [
                (
                    "written_in_escapes.py",
                    f"{why} in an encoding that can hide code from a reader",
                ),
                ("big.py", f"{why} over 512 KiB"),
                ("huge.py", f"{why} over 512 KiB"),
            ]
            and got.prepare_doc["partial"] is True,
            unruled,
        )
        small = prepare._ReadCap(files=3)
        with (
            mock.patch.object(prepare, "_ReadCap", return_value=small),
            mock.patch.object(prepare, "MAX_CANDIDATE_FILES_NAMED", 1),
        ):
            doc = _prepare(repo, root, "cap").prepare_doc
        cov = doc["coverage"]["candidates"]
        check(
            "prepare: changed files past the read cap are named, then counted",
            cov["pastReadCap"]
            == {"count": 4, "paths": ["marked.py"], "truncated": True},
            cov["pastReadCap"],
        )
        reason = f"{why} past the run's read cap"
        unruled = [u for u in doc["unruled"] if reason in u["reason"]]
        check(
            "prepare: and they're unruled",
            unruled
            == [
                {"kind": kind, "reason": reason, "path": "marked.py"},
                {
                    "kind": kind,
                    "reason": f"{reason}: 3 more, not named here",
                    "omittedCount": 3,
                },
            ],
            unruled,
        )
        with mock.patch.object(checks, "MAX_CONTENT_READ_FILES", 1):
            cov = _prepare(repo, root, "keep").prepare_doc["coverage"]["candidates"]
        check(
            "prepare: other files past the cap on those listed are counted",
            cov["pastReadCap"] == {"count": 2, "paths": [], "truncated": True},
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


def test_prepare_finds_the_changed_lines() -> None:
    launch = "import os\nos.system(x)\n"
    with tempfile.TemporaryDirectory(prefix="vld8-cand-lines-") as tmp:
        root = Path(tmp).resolve()
        repo = _new_repo(root)
        long = launch + "x = 1\n"
        grown = launch + "#" * candidates.MAX_SOURCE_BYTES
        first = _commit(
            repo,
            {
                "was_broken.py": "def f(:\ndef g(x):\n    y = x\n    os.system(x)\n",
                "was_big.py": grown,
                "now_big.py": long,
                "one.py": long,
                "two.py": long,
            },
        )
        os.symlink("one.py", repo / "was_link.py")
        os.symlink("import os; os.system(x)", repo / "same_blob.py")
        _git(repo, "add", "-A")
        _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{first},sub.py")
        _git(repo, "commit", "-qm", "links")
        _git(repo, "rm", "-q", "--cached", "sub.py")
        (repo / "was_link.py").unlink()
        (repo / "same_blob.py").unlink()
        _commit(
            repo,
            {
                "was_broken.py": "import os\ndef g(x):\n    os.system(x)\n",
                "was_big.py": launch,
                "now_big.py": grown,
                "one.py": long + "os.system(y)\n",
                "two.py": long.replace("(x)", "(z)"),
                "was_link.py": launch,
                "same_blob.py": "import os; os.system(x)",
                "sub.py": launch,
            },
        )
        run = checks._run_command
        diffed: list[str] = []

        def watch(argv: list[str], **kwargs: Any) -> bytes:
            if "--unified=0" in argv:
                diffed.extend(argv[argv.index("--") + 1 :])
            return run(argv, **kwargs)

        with mock.patch.object(checks, "_run_command", side_effect=watch):
            got = _prepare(repo, root, "lines")
        doc = got.prepare_doc
        places = [(c["file"], c["lineStart"]) for c in doc["candidates"]]
        want = [
            ("one.py", 4),
            ("same_blob.py", 1),
            ("sub.py", 2),
            ("two.py", 2),
            ("was_big.py", 2),
            ("was_broken.py", 3),
            ("was_link.py", 2),
        ]
        check(
            "lines: a file that was a link, a submodule or too large is wholly new",
            places == want,
            places,
        )
        cov = doc["coverage"]["candidates"]
        check(
            "lines: an old version that can't be read is named, and warned of",
            cov["oldVersionNotRead"]["paths"] == ["was_big.py", "was_broken.py"]
            and any("old version of 2" in w for w in got.summary["warnings"]),
            cov["oldVersionNotRead"],
        )
        check(
            "lines: git compares no file over the size limit",
            sorted(diffed)
            == [f":(literal){rel}.py" for rel in ("one", "two", "was_broken")],
            diffed,
        )
        # Room for one.py and the three new files after it, whichever fit.
        diffed.clear()
        with (
            mock.patch.object(checks, "_run_command", side_effect=watch),
            mock.patch.object(candidates, "MAX_PARSED_BYTES", 127),
        ):
            capped = _prepare(repo, root, "capped").prepare_doc["coverage"]
        check(
            "lines: nor one past what the lister parses, which is named",
            diffed == [":(literal)one.py"]
            and capped["candidates"]["pastReadCap"]["paths"]
            == ["two.py", "was_broken.py", "was_link.py"],
            (diffed, capped["candidates"]["pastReadCap"]),
        )
        with mock.patch.object(checks, "MAX_PATHSPEC_CHARS", 20):
            again = _prepare(repo, root, "groups").prepare_doc
        check(
            "lines: the same whatever the number of commands",
            again["candidates"] == doc["candidates"],
        )
        with mock.patch.object(prepare, "_changed_lines", return_value={}):
            doc = _prepare(repo, root, "none").prepare_doc
        named = ["one.py", "two.py", "was_broken.py"]
        check(
            "lines: a changed file git gives no lines for is named and unruled",
            doc["coverage"]["candidates"]["noChangedLines"]["paths"] == named
            and [u["path"] for u in doc["unruled"] if "git's diff" in u["reason"]]
            == named
            and doc["partial"] is True,
            doc["unruled"],
        )
        with mock.patch.object(candidates, "MAX_FILE_STEPS", 5):
            got = _prepare(repo, root, "work")
        doc = got.prepare_doc
        work = doc["coverage"]["candidates"]["pastWorkLimit"]
        check(
            "lines: a changed file past the work limit is named and unruled",
            work["count"] == 7
            and not doc["candidates"]
            and sum("past the work" in u["reason"] for u in doc["unruled"]) == 7
            and any(
                "7 Python file(s) past the work" in w for w in got.summary["warnings"]
            ),
            work,
        )


def test_prepare_keeps_the_pairs_git_gives() -> None:
    """Among fewer files, git can pair renamed ones another way."""

    def names(tag: str, count: int) -> str:
        return "".join(f"{tag}_{i} = {i}\n" for i in range(count))

    first = names("common", 80) + names("first", 20)
    second = names("common", 80) + names("second", 20)
    launch = "import os\ndef go(x):\n    os.system(x)\n"
    with tempfile.TemporaryDirectory(prefix="vld8-cand-pairs-") as tmp:
        root = Path(tmp).resolve()
        repo = _new_repo(root)
        _commit(
            repo,
            {
                "a/util.py": first,
                "y/thing.py": second,
                "z/util.py": names("other", 50),
            },
        )
        _commit(
            repo,
            {
                "a/util.py": None,
                "y/thing.py": None,
                "z/util.py": None,
                "c/other.py": first + launch,
                "d/util.py": second + launch,
            },
        )
        doc = _prepare(repo, root, "pairs").prepare_doc
        places = [(c["file"], c["lineStart"]) for c in doc["candidates"]]
        check(
            "pairs: each renamed file lists the lines its own change added",
            places == [("c/other.py", 103), ("d/util.py", 103)]
            and doc["coverage"]["candidates"]["noChangedLines"]["count"] == 0,
            (places, doc["coverage"]["candidates"]["noChangedLines"]),
        )


def test_prepare_bounds_one_files_hunks() -> None:
    old = "import os\n" + "a = 1\nos.system(x)\n" * 4
    new = old.replace("a = 1", "b = 2", 3)
    with tempfile.TemporaryDirectory(prefix="vld8-cand-hunks-") as tmp:
        root = Path(tmp).resolve()
        repo = _new_repo(root)
        # Both files change the same blob to the same one.
        _commit(repo, dict.fromkeys(("a.py", "b.py"), old))
        _commit(repo, dict.fromkeys(("a.py", "b.py"), new))
        for limit, want in ((3, 0), (2, 8)):
            with mock.patch.object(prepare, "MAX_HUNKS", limit):
                doc = _prepare(repo, root, f"hunks{limit}").prepare_doc
            check(
                f"hunks: three a file, with a limit of {limit}, list {want} sites",
                len(doc["candidates"]) == want,
                doc["candidates"],
            )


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
        check(
            "limit: and prepare warns of them",
            any(
                "105 candidate(s) are past the 256" in w
                for w in got.summary["warnings"]
            ),
            got.summary["warnings"],
        )
        ids = [c["candidateId"] for c in doc["candidates"]]
        ruled = [{"candidateId": i, "reason": "x is a constant."} for i in ids]
        out = _report(repo, root, got, dismissals=ruled)
        check(
            "limit: report says the run is partial, and why",
            out["partial"] is True
            and any(
                "cut 105 item(s)" in w and "packet-candidate" in w
                for w in out["warnings"]
            )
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
    test_callers_of_long_names()
    test_deletions_without_an_old_version()
    test_deletions_in_a_real_diff()
    test_callers_share_one_listing_with_the_change()
    test_ids_are_stable_and_unique()
    test_limit_keeps_the_changes_own_sites_first()
    test_no_literal_or_comment_is_printed()
    test_output_is_identical_over_two_runs()
    test_hostile_sources_are_named()
    test_odd_encodings_are_read()
    test_size_limits_are_named()
    test_work_grows_with_the_source()
    test_changed_functions_take_little_memory()
    test_output_is_the_same_under_any_hash_seed()
    test_work_limits()
    test_hostile_sources_finish()
    test_hidden_characters_are_escaped()
    test_prepare_then_report()
    test_prepare_lists_nothing_by_default()
    test_prepare_names_what_it_could_not_read()
    test_prepare_finds_the_changed_lines()
    test_prepare_keeps_the_pairs_git_gives()
    test_prepare_bounds_one_files_hunks()
    test_prepare_reads_the_saved_working_tree()
    test_prepare_past_the_limit_is_partial()

    passed = sum(1 for _, ok in _results if ok)
    for name, ok in _results:
        print(("PASS " if ok else "FAIL ") + name)
    print(f"\ntest_candidates: {passed}/{len(_results)} passed")
    return 0 if passed == len(_results) else 1


if __name__ == "__main__":
    sys.exit(main())
