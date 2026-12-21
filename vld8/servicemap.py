"""Obtain a ``servicemap.json`` for a target repo.

The service map is the one input the deterministic installer cannot produce on
its own: building it is an agentic crawl that only Claude can run. This module
resolves a map by the best method available to the caller:

* ``reuse``    — an existing ``servicemap.json`` at the target root is used as-is.
* ``crawl``    — run the crawl headlessly with ``claude -p``, handing it the
                 text of vld8's own servicemap skill rather than a slash
                 command, in Claude Code's --restricted mode: no settings
                 file is loaded, the target's or the user's, no skill or
                 command can be invoked, and only vld8's own rules and
                 managed settings allow a tool. The repo's build tools
                 don't run unless --run-build-tools is passed, which allows
                 exactly :data:`RUN_BUILD_TOOL_RULES`. Requires the
                 ``claude`` CLI on PATH, :data:`CLAUDE_MIN_VERSION` or
                 later.
* ``disabled`` — ``--no-service-map`` was passed; ignore any existing map and
                 run the generators with ``--no-service-map``.
* ``skip``     — no map found and crawl not requested; generators run with
                 ``--no-service-map``.

The ``/vld8-setup`` skill never calls ``crawl`` here — Claude is already
running, so it does the crawl itself and then hands the resulting path to the
installer via ``service_map=``.
"""

import contextlib
import errno
import heapq
import json
import os
import re
import shlex
import shutil
import signal
import site
import stat
import subprocess
import sys
import sysconfig
import threading
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import NamedTuple

from . import checks, findings, paths
from .checks import _search_path
from .paths import SERVICEMAP_FILE


@dataclass
class ServiceMapResult:
    path: Path | None  # resolved servicemap.json, or None if there is no map
    method: str  # "reuse" | "crawl" | "disabled" | "skip"
    note: str  # human-readable explanation for the install summary
    # True for the target's own servicemap.json, found or crawled: the
    # generators find it themselves, under the rule _existing_map applies.
    discovered: bool = False


def _crawl_search_path(target: Path | None = None) -> str:
    """Where the crawl looks for ``claude`` and the tools it runs.

    PATH as :func:`checks.find_program` searches it for a program run in
    ``target``: without the entries in the checkout that holds it (see
    :func:`checks.program_search_path`). With no ``target``, PATH's absolute
    entries.
    """
    return _search_path() if target is None else checks.program_search_path(target)


def _claude_path(target: Path | None = None) -> str | None:
    """The ``claude`` CLI's absolute path, from :func:`_crawl_search_path`."""
    return shutil.which("claude", path=_crawl_search_path(target))


def claude_available(target: Path | None = None) -> bool:
    """True if the ``claude`` CLI is on PATH (needed for a headless crawl).

    With ``target``, a ``claude`` inside it doesn't count.
    """
    return _claude_path(target) is not None


def _existing_map(target: Path, *, crawled: bool = False) -> Path | None:
    """The map at the target root, resolved, or None when there is none.

    The map comes with a repo that may not be trusted, and no vld8 command
    reads a service map through a symlink there (see check_map_path, `review
    size` and `review prepare`), so one is refused with ValueError, wherever
    it leads, even when it names nothing: a crawl would write through it. A
    map the user names with ``--service-map`` is the user's choice and isn't
    held to this. ``crawled`` leaves out of the ValueError the ways to go on,
    which suit a map the repo ships, not one a crawl left.
    """
    candidate = target / SERVICEMAP_FILE
    if not os.path.lexists(candidate):
        return None
    root = target.resolve()
    label = f"{SERVICEMAP_FILE} in {checks.safe_error_text(str(root))}"

    def refused(problem: str, advice: str) -> ValueError:
        return ValueError(f"{label} {problem}" + ("" if crawled else f"; {advice}"))

    # The link's target comes from the repo, so it isn't printed.
    if os.path.islink(candidate):
        raise refused(
            "is a symlink, and vld8 reads no service map through one",
            "replace the link with the map itself, pass --service-map with the "
            "map's path to use it, or pass --no-service-map to go without a map",
        )
    if not candidate.is_file():
        raise refused(
            "is not a regular file", "pass --no-service-map to go without a map"
        )
    return root / SERVICEMAP_FILE


def acquire(
    target: Path,
    *,
    crawl: bool,
    service_map: Path | None = None,
    no_service_map: bool = False,
    run_build_tools: bool = False,
    before_crawl=None,
    log=print,
) -> ServiceMapResult:
    """Resolve a service map for ``target``.

    ``service_map`` — an explicit path overrides discovery (used by the skill,
    which crawls first and passes the result straight through).
    ``no_service_map`` — ignore any existing map and generate map-less skills.
    ``crawl`` — when True and no map exists, run the headless ``claude -p`` crawl.
    ``run_build_tools`` — let that crawl run the repo's build tools (see
    :data:`RUN_BUILD_TOOL_RULES`); only with ``crawl``.
    ``before_crawl`` — called with no arguments once the crawl is to run, just
    before it starts, and never when it doesn't; what it raises stops the
    crawl. A ``claude`` older than :data:`CLAUDE_MIN_VERSION` stops it first
    (see :func:`_check_claude_version`).
    """
    if no_service_map and (service_map is not None or crawl):
        raise ValueError(
            "--no-service-map cannot be combined with --service-map or --crawl"
        )
    if run_build_tools and not crawl:
        raise ValueError(f"{RUN_BUILD_TOOLS_ARG} only applies with --crawl")
    if no_service_map:
        return ServiceMapResult(
            None,
            "disabled",
            "service map disabled (--no-service-map) — generating map-less skills",
        )

    # Caller supplied a map explicitly (e.g. the /vld8-setup skill).
    if service_map is not None:
        resolved = service_map if service_map.is_absolute() else (target / service_map)
        shown = checks.safe_error_text(str(resolved))
        if not resolved.is_file():
            raise FileNotFoundError(f"--service-map points at a missing file: {shown}")
        return ServiceMapResult(
            resolved, "reuse", f"using supplied service map ({shown})"
        )

    # An existing map at the repo root is reused before considering a crawl.
    existing = _existing_map(target)
    if existing is not None:
        return ServiceMapResult(
            existing, "reuse", f"reusing existing {SERVICEMAP_FILE}", discovered=True
        )

    if not crawl:
        return ServiceMapResult(
            None,
            "skip",
            "no service map — generating map-less skills "
            "(run /vld8-map then re-run to add cross-service awareness)",
        )

    # --crawl was requested but there is no map: run the headless crawl. The
    # crawl writes servicemap.json; _existing_map has refused a symlink there,
    # which would send the map wherever it points.
    if not claude_available(target):
        raise RuntimeError(
            "--crawl needs the `claude` CLI on PATH, which was not found. "
            "Install Claude Code, omit --crawl to skip the map, or pass --service-map."
        )
    _check_claude_version(target)

    if before_crawl is not None:
        before_crawl()
    produced = _crawl(target, run_build_tools=run_build_tools, log=log)
    # Its path is escaped, whatever it holds.
    return ServiceMapResult(
        produced,
        "crawl",
        "crawled service map via `claude -p` -> "
        f"{checks.safe_error_text(str(produced))}",
        discovered=True,
    )


# How the crawl runs claude. A slash command would run whatever the target
# repo holds under that name, as a command or as a project skill, which takes
# precedence; and settings can add hooks and grant tool permissions. So the
# skill's text goes in on stdin, and claude runs in its --restricted mode,
# which loads no settings file: neither the target's project and local
# settings nor the user's own, so the user's allow rules, hooks, plugins and
# memory don't apply to a crawl of a repo that may be someone else's. Only
# managed settings and the --settings :func:`_crawl_argv` passes apply.
# --restricted also confines the file tools to the working directory and the
# --add-dir ones, and leaves out the tools that run code unless --tools names
# them: --tools names the six the skill uses, as one value, since from 2.1.333
# on several values stop the launch. No skill or command can be invoked, and
# only MCP servers named on the command line (none) start. The permission mode
# is dontAsk: a tool use that no rule allows is denied, never let through,
# since nobody is there to ask. So the control is --restricted, with vld8's
# own allow rules under dontAsk. It goes in as the option, never as
# CLAUDE_CODE_RESTRICTED, which a claude without the mode would ignore; one
# without the option refuses it and doesn't start.
CRAWL_OPTIONS = (
    "-p",
    "--restricted",
    "--tools",
    "Bash,Read,Edit,Write,Glob,Grep",
    "--permission-mode",
    "dontAsk",
    "--disable-slash-commands",
    "--strict-mcp-config",
)
# The oldest Claude Code the crawl runs on. --restricted came in 2.1.248, and
# fixes to it came through 2.1.316, among them one for tools that register
# after launch; 2.1.340 is the oldest the crawl's command line has been run
# on. vld8 asks the crawl's claude its version before the crawl (see
# _check_claude_version).
CLAUDE_MIN_VERSION = (2, 1, 340)
# How long `claude --version` has to answer.
CLAUDE_VERSION_TIMEOUT_SECONDS = 60

# The commands the map skill's Phase 1a names as running the repository's
# code, and other names for them. The crawl runs with them denied, so the
# skill's rule doesn't rest on the model alone. It is a backstop for the
# commands the skill names, not a sandbox: the skill's rule covers every build
# tool. `go list` stays allowed: the skill runs it in a form that runs none of
# the repository's code.
#
# Each listed tool is denied by the names and aliases its packages are known
# to install: the bins its npm package's `bin` map names, the scripts its
# Python package installs, its documented aliases, the names distributions
# give it with a version or a suffix, and, written `<tool>-*`, the programs it
# runs for its subcommands, as git runs `git-*` (see GIT_RULES). A rule for a
# program also matches a path that ends in it, so `gradlew` covers a wrapper
# in a subdirectory, such as `android/gradlew`, and `next` covers
# `node_modules/.bin/next`.
#
# A name the lists don't hold still gets through: a name in another letter
# case on a case-insensitive filesystem (on macOS's default APFS, `MAKE`
# finds make and no rule matches it; that holds for every rule, git's
# included), a binary renamed or copied under another name, a distribution's
# name the lists missed, or a tool no list names. So the lists aren't the
# control: --restricted, with vld8's own allow rules under dontAsk, is (see
# CRAWL_OPTIONS), and none of those rules allows a listed command, except
# with --run-build-tools: then RUN_BUILD_TOOL_RULES allows five commands of
# BUILD_TOOL_COMMANDS' tools, whose denies the flag lifts. The lists
# are a second layer, kept as they are: they narrow what anything else that
# still reaches the crawl would let through, such as an allow rule in managed
# settings, or a vld8 rule that one day allows too much.
#
# The table's tools, whose commands --run-build-tools lets the crawl run (see
# RUN_BUILD_TOOL_RULES):
# `swift package dump-package` builds and runs Package.swift, `xcodebuild
# -list` resolves a project's Swift packages by running their manifests, and
# npm, pnpm and cargo read configuration in the repository that can name
# programs to run. Other names for them: `swift-*` are the programs swift
# runs for its subcommands (`swift-build` for `swift build`), and `swiftc` is
# swift's driver by another name; `xcrun` reaches swift and xcodebuild; `npx`,
# Fedora's versioned `npm-*` and `npx-*` (`npm-22`), pnpm's `pnpx`, `pn` and
# `pnx`, `yarn` and `yarnpkg`, and `corepack` reach the npm ecosystem, and yarn
# runs a repository's `yarnPath`; `turbo`, `nx` (with its `nx-cloud`), `lerna`,
# `npm-run-all` and `npm-run-all2` (with their `run-s` and `run-p`), Rush's
# `rush`, `rushx` and `rush-pnpm`, and moon's `moon` and `moonx` run a
# repository's package scripts or tasks, as `npm run` does; `cargo-*` are
# cargo's subcommands as programs, such as `cargo-clippy`, which builds; and
# rustup installs the rest as proxies: `rustc`, `rustdoc` and `clippy-driver`,
# which run a crate's procedural macros, `rust-*` (such as `rust-analyzer`,
# which runs build scripts), `rustfmt` and `rls`, and `rustup run` reaches any
# of them.
BUILD_TOOL_COMMANDS = (
    "swift",
    "swift-*",
    "swiftc",
    "xcodebuild",
    "xcrun",
    "npm",
    "npm-*",
    "npx",
    "npx-*",
    "pnpm",
    "pnpx",
    "pn",
    "pnx",
    "yarn",
    "yarnpkg",
    "corepack",
    "turbo",
    "nx",
    "nx-cloud",
    "lerna",
    "npm-run-all",
    "npm-run-all2",
    "run-s",
    "run-p",
    "rush",
    "rushx",
    "rush-pnpm",
    "moon",
    "moonx",
    "cargo",
    "cargo-*",
    "rustup",
    "rustc",
    "rustdoc",
    "clippy-driver",
    "rust-*",
    "rustfmt",
    "rls",
)
# What --run-build-tools allows the crawl, which allows no build tool without
# it: each command in the map skill's "With --run-build-tools" column, exactly
# as it is written there. No other build command runs, flag or not. Each of
# these runs the repository's code.
RUN_BUILD_TOOL_RULES = (
    "swift package dump-package",
    "xcodebuild -list -json",
    "npm query .workspace",
    "pnpm -r list --json",
    "cargo metadata --format-version 1",
)
# What the skill never runs, flag or not:
# - the go subcommands that run the repository's code, and `go -C` in each
#   spelling go takes, which reaches them from another directory; golang.org/
#   dl's `go1.N.M` and `gotip`, other gos, are denied whole;
# - the other build tools it names, with the wrappers a repository ships, and
#   their other names: `gmake`, macOS's `gnumake`, `bmake`, `bsdmake` and
#   `pmake` are make, and Debian's `make-first-existing-target` runs it;
#   `mvnd`, `mvnDebug`, `mvnyjp` and `mvnsh` run Maven;
#   `bazelisk`, `bazel-*` (`bazel-real` and a version's `bazel-<version>`) and
#   `ibazel` run bazel; `xbuild` is Mono's MSBuild, `dotnet` runs MSBuild, and
#   `dotnet-*` are its tools as programs;
# - the JavaScript runtimes `bun`, `bunx` and `deno`, which run a repository's
#   scripts as npm does;
# - Python's test and task runners, installers and build frontends, which run a
#   repository's code (`conftest.py`, `noxfile.py`, `setup.py`, a build
#   backend's hooks) or its project's scripts. Each is denied whole: each has
#   more commands that build the project than a rule could name one by one, and
#   pdm runs a project's scripts as commands of its own. They are pytest and
#   py.test (with Debian's `pytest-3` and Fedora's `pytest-3.14`), tox, nox
#   (and its `tox-to-nox`), pip by each version's name (`pip3.13`, and Fedora's
#   `pip-3`), uv, poetry, pipenv (and its `pipenv-resolver`), hatch and its
#   backend's `hatchling`, pdm, pipx, and build's `pyproject-build`;
# - and the infrastructure and hosting CLIs, whose commands run the
#   repository's code: those its service-signal scan names (`cdk synth`,
#   `pulumi preview`, `sst dev`, `firebase deploy`, `netlify build`, `vercel
#   build`), Terraform and OpenTofu (`plan` runs a configuration's external
#   programs), CDK for Terraform (`cdktf synth` runs the app), Terragrunt
#   (`run_cmd`), AWS SAM (`sam build`), the Serverless Framework, AWS Amplify
#   (its hooks, and a Gen 2 backend's code), Cloudflare's `wrangler` (a build
#   command) and Next.js, whose `build`, `dev`, `start`, `info` and `typegen`
#   load the repository's `next.config.*`: `next` alone runs `next dev`, so
#   `next` is denied whole, not only `next build`. Their other names: `tofu`
#   is OpenTofu, `pulumi-*` are Pulumi's plugins, among them the language
#   hosts that run a program, `samdev` is a development build's `sam`, `sls`
#   is serverless, as is its fork `osls`, `ntl` is netlify, `vc` is vercel,
#   `ampx` is Amplify Gen 2's CLI, and `wrangler2` and `cf-wrangler` are
#   wrangler.
#
# A rule matches a command by its first words, so a program that runs another
# hides it: `npx cdk synth`, `pnpm exec next build`, `turbo run build` and
# `cross-env CI=1 next build` match no rule here. So the runners are denied
# whole. Those that run a command handed to them (COMMAND_RUNNERS), and bun,
# bunx and deno, are denied either way. The npm ecosystem's package managers
# and script runners (BUILD_TOOL_COMMANDS) are denied without
# --run-build-tools. With it, the crawl allows them only as
# RUN_BUILD_TOOL_RULES, and the repository's code those run can reach any of
# these. A runner no list names reaches them too, but only where an allow rule
# lets it run, and vld8's rules allow none (see CRAWL_OPTIONS).
NEVER_RUN_COMMANDS = (
    "go run",
    "go test",
    "go generate",
    "go tool",
    "go -C",
    "go --C",
    "go -C=",
    "go --C=",
    "go1*",
    "gotip",
    "make",
    "gmake",
    "gnumake",
    "bmake",
    "bsdmake",
    "pmake",
    "make-first-existing-target",
    "gradle",
    "gradlew",
    "./gradlew",
    "mvn",
    "mvnw",
    "./mvnw",
    "mvnd",
    "mvnDebug",
    "mvnyjp",
    "mvnsh",
    "bazel",
    "bazel-*",
    "bazelisk",
    "ibazel",
    "msbuild",
    "xbuild",
    "dotnet",
    "dotnet-*",
    "bun",
    "bunx",
    "deno",
    "pytest",
    "py.test",
    "pytest-3*",
    "py.test-3*",
    "tox",
    "nox",
    "tox-to-nox",
    "pip",
    "pip3",
    "pip3.*",
    "pip-3*",
    "uv",
    "uvx",
    "poetry",
    "pipenv",
    "pipenv-resolver",
    "hatch",
    "hatchling",
    "pdm",
    "pipx",
    "pyproject-build",
    "cdk",
    "pulumi",
    "pulumi-*",
    "sst",
    "firebase",
    "netlify",
    "ntl",
    "vercel",
    "vc",
    "terraform",
    "tofu",
    "cdktf",
    "terragrunt",
    "sam",
    "samdev",
    "serverless",
    "sls",
    "osls",
    "amplify",
    "ampx",
    "wrangler",
    "wrangler2",
    "cf-wrangler",
    "next",
)
# The go flags that name a program for go to run, which the repository can
# ship: `-toolexec` (on build, `list -export`, vet, fix and the rest),
# `-vettool`, `-fixtool`, and the linker's `-extld`, `-extldflags` and
# `-extar`, which go in `-ldflags`. Each is denied anywhere in a command, so
# with one dash or two, joined with `=` or not, in GOFLAGS, and after `env`.
NEVER_RUN_FLAGS = ("-toolexec", "-vettool", "-fixtool", "-extld", "-extar")
# Programs that run a command or code handed to them, as text or as their own
# arguments, or a file's text as commands, which would carry any command above
# past its rule, so each is denied whole, by the names its packages are known
# to install (see the note above BUILD_TOOL_COMMANDS on what that leaves out):
# - `env` (and GNU's `genv`), and the wrappers that set variables for the
#   command after them: `cross-env` and its `cross-env-shell`, dotenv-cli's
#   `dotenv` and `dotenv-cli`, `dotenvx` and its `dx` (also the name deno
#   gives `deno x`), and `env-cmd`;
# - the shells, by the names their packages install (Debian's `bash-static`,
#   `lksh`, `rlksh`, `rmksh`, `mksh-static` and `bsd-csh`, and the
#   restricted and versioned `rbash`, `rzsh`, `rksh`, `zsh5` and `rksh93`,
#   among them), and `eval`, `exec`, `source` and `.`, with `builtin`, which
#   runs any of those; and busybox and toybox, which hold a shell and more;
# - the programs that run the command they are given: macOS's `caffeinate`,
#   `arch`, `sandbox-exec` and `taskpolicy`; util-linux's `script`,
#   `scriptlive`, `setsid`, `setpgid`, `setpriv`, `setarch` (also as
#   `linux32`, `linux64`, `uname26`, `i386` and `x86_64`), `unshare`,
#   `nsenter`, `runuser`, `su`, `ionice`, `taskset`, `chrt`, `choom`,
#   `prlimit`, `uclampset`, `coresched`, `enosys`, `flock` and `pipesz`;
#   coreutils' `stdbuf`, `chroot` and `runcon`, with GNU's `gstdbuf` and
#   `gchroot`, and its names for the ones Claude Code looks past (below),
#   `gnice`, `gnohup`, `gtimeout`, `gtime` and `gxargs`; `sudo` and
#   `sudoedit`; expect's `unbuffer`, `expect`, `autoexpect`, `timed-run` and
#   `dislocate`, with `expect` by any name that starts so, for Debian's
#   `expect_<name>` copies of its scripts, such as `expect_unbuffer`; and
#   moreutils' `chronic`, `ifne`, `lckdo`, `mispipe`, `pee` and `zrun`;
# - the version managers and environment loaders, whose `exec`, `x`, `run` or
#   `-c` runs a command with their tools or environment: `mise`, `asdf`,
#   `volta`, `direnv`, `fnm`, `nodenv`, `pyenv` and `rbenv` (with their
#   commands as programs, `nodenv-*`, `pyenv-*` and `rbenv-*`), `pkgx`,
#   `pixi` (and the `pixi-*` it runs as its commands), `rye`, and `nix` with
#   its older `nix-*` commands, which also evaluate the repository's nix
#   files; and the secret loaders 1Password's `op` and `doppler`, whose `run`
#   starts a command;
# - `find`'s `-exec`, `-execdir`, `-ok` and `-okdir`, also as GNU's `gfind`;
#   `watch`, `parallel` (with its `sem` and `niceload`), `concurrently` (with
#   its `conc`), and `nodemon`, whose `--exec` runs any command;
# - and the interpreters: awk, whose programs can run commands, in each
#   implementation and by gawk's versioned name; node (`nodejs` on Debian,
#   and Fedora's versioned `node-*`, such as `node-22`), with the TypeScript
#   runners `tsx` (and the alias package `esno`), `ts-node` (with its
#   `ts-node-*` and `ts-script`), ts-node-dev's `tsnd` and `vite-node`; and
#   perl and ruby, with perl's `cpan`, `prove` and `xsubpp`, and ruby's `irb`,
#   `erb`, `rake`, `gem`, `bundle` (and `bundler`), `rdbg` and `rbs`, each by
#   any name that starts so, such as macOS's `perl5.34`, `cpan5.34` and
#   `xsubpp5.34` or Debian's `ruby3.3`, `gem3.3` and `rbs3.3`; and the other
#   Pythons, `pypy*` and `graalpy*`, which vld8 doesn't run on.
# git is denied whole: see GIT_RULES. Python itself stays allowed, since the
# skill's vld8 commands run on it (see DENIED_PATTERNS). Claude Code already
# looks past `env`, `command`, `nice`, `nohup`, `timeout`, `time` and `xargs`
# to the command they run; `env` is denied too, in case a version doesn't. The
# skill runs none of these.
COMMAND_RUNNERS = (
    "env",
    "genv",
    "cross-env",
    "cross-env-shell",
    "dotenv",
    "dotenv-cli",
    "dotenvx",
    "dx",
    "env-cmd",
    "sh",
    "bash",
    "bash-static",
    "rbash",
    "zsh",
    "zsh-*",
    "zsh5",
    "rzsh",
    "dash",
    "ash",
    "ksh",
    "rksh",
    "lksh",
    "rlksh",
    "ksh93",
    "rksh93",
    "mksh",
    "rmksh",
    "mksh-*",
    "oksh",
    "loksh",
    "pdksh",
    "yash",
    "posh",
    "csh",
    "bsd-csh",
    "tcsh",
    "fish",
    "rc",
    "es",
    "pwsh",
    "nu",
    "elvish",
    "xonsh",
    "osh",
    "ysh",
    "oils-for-unix",
    "eval",
    "exec",
    "source",
    ".",
    "builtin",
    "busybox",
    "toybox",
    "caffeinate",
    "arch",
    "sandbox-exec",
    "taskpolicy",
    "script",
    "scriptlive",
    "setsid",
    "setpgid",
    "setpriv",
    "setarch",
    "linux32",
    "linux64",
    "uname26",
    "i386",
    "x86_64",
    "unshare",
    "nsenter",
    "runuser",
    "su",
    "ionice",
    "taskset",
    "chrt",
    "choom",
    "prlimit",
    "uclampset",
    "coresched",
    "enosys",
    "flock",
    "pipesz",
    "stdbuf",
    "gstdbuf",
    "chroot",
    "gchroot",
    "runcon",
    "gnice",
    "gnohup",
    "gtimeout",
    "gtime",
    "gxargs",
    "sudo",
    "sudoedit",
    "unbuffer",
    "expect*",
    "autoexpect",
    "timed-run",
    "dislocate",
    "chronic",
    "ifne",
    "lckdo",
    "mispipe",
    "pee",
    "zrun",
    "mise",
    "asdf",
    "volta",
    "direnv",
    "fnm",
    "nodenv",
    "nodenv-*",
    "pyenv",
    "pyenv-*",
    "rbenv",
    "rbenv-*",
    "pkgx",
    "pixi",
    "pixi-*",
    "rye",
    "nix",
    "nix-*",
    "op",
    "doppler",
    "find *-exec",
    "find *-ok",
    "gfind *-exec",
    "gfind *-ok",
    "watch",
    "parallel",
    "sem",
    "niceload",
    "concurrently",
    "conc",
    "nodemon",
    "awk",
    "gawk",
    "gawk-*",
    "mawk",
    "nawk",
    "original-awk",
    "goawk",
    "node",
    "node-*",
    "nodejs",
    "tsx",
    "esno",
    "ts-node",
    "ts-node-*",
    "ts-script",
    "tsnd",
    "vite-node",
    "perl*",
    "cpan*",
    "prove*",
    "xsubpp*",
    "ruby*",
    "irb*",
    "erb*",
    "rake*",
    "gem*",
    "bundle*",
    "rdbg*",
    "rbs*",
    "pypy*",
    "graalpy*",
)
# The modules DENIED_PATTERNS denies python running, after `-m` or joined to
# it: the module of each tool above that ships as a Python package and runs
# as that tool with `python -m`. They are the test and task runners and
# installers, `py.test` (the legacy py package's, which runs pytest), the
# build frontend `build`, AWS SAM's `samcli`, python-dotenv's `dotenv`, and
# the shell `xonsh`; and the PyPI packages of tools written in other
# languages, whose module runs the tool: Deno's own `deno`, the Vercel SDK's
# `vercel`, which runs `npx vercel`, and nodejs-bin's `nodejs`, which runs
# node. Each rule matches any module whose name starts with one of these, so
# `pip` also covers pipx and pipenv, `hatch` hatchling, `dotenv` dotenv-cli's
# `dotenv_cli`, and `nodejs` nodejs-wheel's `nodejs_wheel`.
DENIED_PYTHON_MODULES = (
    "pytest",
    "py.test",
    "pip",
    "tox",
    "nox",
    "uv",
    "build",
    "poetry",
    "hatch",
    "pdm",
    "samcli",
    "dotenv",
    "xonsh",
    "deno",
    "vercel",
    "nodejs",
)
# Rules a prefix can't write, as Claude Code matches them: `*` matches any
# text, spaces included, or none, and nothing else is special; a rule that
# starts with a program's name also matches it run by its path, any variables
# set before a command are looked past, and a command is matched both as
# written and with its quotes removed. These catch the skill's other
# never-runs spelled with options first or joined: `go env -w` and `-u`
# (which change the user's Go settings, so the change outlasts the crawl)
# after `-json`; and python, named with any version, running code from `-c`
# (also in a cluster with a quote after it, `-Ec '…'`) or one of
# DENIED_PYTHON_MODULES as a module, after `-m` or joined to it (`-mpytest`).
# A python script isn't denied: a rule naming `.py` would also deny the
# skill's own commands for a repository whose path or name ends in `.py`,
# such as `discord.py`, since the path in them is matched without its quotes.
# Nor is python's code given through a pipe, or joined to an option cluster
# with no space, as in `-Ic"…"`, nor a module after an option cluster, as in
# `-Im pytest`: a rule with a wildcard before the `m` would also deny the
# skill's commands, which start `python -P -m vld8`, for a repository whose
# path holds text such as `m pip`. No python command runs that no rule allows
# (see CRAWL_OPTIONS), and vld8's rules allow only the skill's vld8 commands.
DENIED_PATTERNS = (
    "go env *-w*",
    "go env *-u*",
    "python* -c*",
    "python* -*c '*",
    'python* -*c "*',
    *(f"python* -m {module}*" for module in DENIED_PYTHON_MODULES),
    *(f"python* -m{module}*" for module in DENIED_PYTHON_MODULES),
)
# git, denied whole, so a crawl runs none by these names, whatever an allow
# rule that reaches the crawl, such as one in managed settings, allows: a deny
# rule beats an allow rule, and vld8's rules allow no git. Like any rule, these
# miss a spelling they don't hold (see the note above BUILD_TOOL_COMMANDS),
# which only a broad allow rule lets through. git has too many ways to run a
# program, or to read or write outside the repository, for rules to deny them
# one by one: options and settings that name a program, long options taken by
# any prefix that names only one, `-C`, `--work-tree`, `--no-index` and the
# user's aliases. The skill needs none: the crawl names the repository for it
# (see _crawl_repo_name). `git-*` covers git's commands run as programs of
# their own, such as `git-upload-pack`, and `scalar` and `gitk` are git's own
# programs by other names: scalar takes `-C` and `-c` as git does, its
# commands run git, and `scalar register` schedules background maintenance
# that outlasts the crawl; gitk runs git. The git that claude runs itself,
# which no rule covers, runs with CRAWL_GIT_CONFIG.
GIT_RULES = ("git:*", "git-*", "scalar:*", "gitk:*")
# The skill's Go command, exactly as it runs it from each directory that holds
# a go.mod. The crawl allows it when it lets go run: no other rule of vld8's
# allows go (see CRAWL_OPTIONS), and the crawl's environment sets the same
# variables, for a go run some other way (see _crawl_env).
GO_LIST_COMMAND = (
    "GOTOOLCHAIN=local GOPROXY=off GONOPROXY=none go list -buildvcs=false -e "
    "-f '{{.ImportPath}}: {{join .Imports \" \"}}' ./..."
)
GO_ENV = {"GOTOOLCHAIN": "local", "GOPROXY": "off", "GONOPROXY": "none"}
# Flags for a go run some other way, put after the user's GOFLAGS, where the
# last wins: go stamps no version-control information, which would run git.
GO_FLAGS = "-buildvcs=false"
RUN_BUILD_TOOLS_ARG = "--run-build-tools"

# A deep crawl of a large repo can take an hour or more. One still running
# after this long has stalled, and is stopped.
CRAWL_TIMEOUT_HOURS = 2


def _deny_rule(cmd: str) -> str:
    """The rule that denies the crawl ``cmd``, with or without arguments.

    ``:*`` matches whole words, so ``go -C:*`` misses ``go -C=dir``: a
    command ending in ``=``, or holding a ``*`` already, takes a plain
    wildcard at its end instead, unless it ends in one (``ts-node-*``). A
    flag, starting with ``-``, is denied wherever it appears in a command.
    """
    if cmd.startswith("-"):
        return f"Bash(*{cmd}*)"
    if cmd.endswith("=") or "*" in cmd:
        return f"Bash({cmd.removesuffix('*')}*)"
    return f"Bash({cmd}:*)"


def _glob_escaped(path: str) -> str:
    """``path`` for a permission rule's path pattern, so the rule covers it.

    Claude Code takes ``\\*``, ``\\[`` and ``\\]`` as those characters, so
    they are escaped, but a rule holding ``\\?`` or ``\\\\`` covers nothing,
    and the other characters glob patterns use match as they are. So ``?`` is
    left as it is, and a backslash, which can't be written, becomes ``?``,
    which matches it, or any one character: the rule may also cover a path
    that differs only there.
    """
    return re.sub(r"([*\[\]])", r"\\\1", path.replace("\\", "?"))


def _claude_write_denies(target: Path) -> list[str]:
    """Rules that deny the crawl's file tools any write under ``.claude``.

    The crawl writes only the map, and anything it wrote under ``.claude``
    would land where a ``.claude`` or ``.claude/commands`` link leads, such as
    the user's dotfiles. A rule on the ``.claude`` path doesn't cover a write
    to the path such a link leads to, so each destination gets a rule of its
    own. One that can't be resolved is left out: the install has refused it.
    """
    rules = ["Edit(./.claude/**)"]
    spots = [target / ".claude"]
    for path in (target / ".claude", target / ".claude" / "commands"):
        try:
            spots.append(checks.resolve_links(path))
        except OSError:
            continue
    for spot in dict.fromkeys(spots):
        rules.append(f"Edit(/{_glob_escaped(str(spot))}/**)")
    return rules


def _crawl_argv(
    claude: str,
    run_build_tools: bool,
    *,
    deny_go: bool = False,
    target: Path | None = None,
) -> list[str]:
    """The command line for a crawl, with ``claude`` the CLI's path.

    In the --restricted and dontAsk modes (see :data:`CRAWL_OPTIONS`), only
    these rules and managed settings allow anything, so the crawl allows what
    the skill needs to run or write, and no more: its ``vld8 map`` commands;
    its ``go list`` command (:data:`GO_LIST_COMMAND`), unless ``deny_go``;
    with ``run_build_tools``, :data:`RUN_BUILD_TOOL_RULES`; and writing the
    map, the ``target``'s ``servicemap.json`` and no other file. The rules go
    in as JSON settings: on the command line, ``--allowedTools`` ends a rule
    at its first ``)``, which a path can hold. So do the rules that deny
    writes under the ``target``'s ``.claude`` (see
    :func:`_claude_write_denies`). vld8's schema is read through ``--add-dir``
    on its directory, as it resolves and as ``vld8 map schema`` prints it,
    since --restricted keeps the file tools in those and the working
    directory, whatever a rule allows; in a clone and in the wheel, that
    directory holds only the schema. ``deny_go`` denies ``go`` itself, for a
    ``go`` on PATH that can't be trusted (see :func:`_crawl_go`). The deny
    lists are a second layer (see the note above :data:`BUILD_TOOL_COMMANDS`).
    """
    denied = NEVER_RUN_COMMANDS + NEVER_RUN_FLAGS + COMMAND_RUNNERS
    if not run_build_tools:
        denied = BUILD_TOOL_COMMANDS + denied
    rules = [_deny_rule(cmd) for cmd in denied]
    rules += [f"Bash({pattern})" for pattern in DENIED_PATTERNS]
    rules += [f"Bash({rule})" for rule in GIT_RULES]
    allow = [f"Bash({_vld8_command()} map:*)"]
    if deny_go:
        rules.append(_deny_rule("go"))
    else:
        allow.append(f"Bash({GO_LIST_COMMAND})")
    if run_build_tools:
        allow += [f"Bash({rule})" for rule in RUN_BUILD_TOOL_RULES]
    settings: dict = {"permissions": {"allow": allow}}
    if target is not None:
        # Where `vld8 map check-path` puts it, which the skill writes to.
        out = _glob_escaped(str(target.resolve() / SERVICEMAP_FILE))
        settings["permissions"]["allow"].append(f"Edit(/{out})")
        settings["permissions"]["deny"] = _claude_write_denies(target)
    schema_dirs = dict.fromkeys(
        (paths.SERVICEMAP_SCHEMA.resolve().parent, paths.SERVICEMAP_SCHEMA.parent)
    )
    return [
        claude,
        *CRAWL_OPTIONS,
        *(arg for directory in schema_dirs for arg in ("--add-dir", str(directory))),
        "--settings",
        json.dumps(settings),
        "--disallowedTools",
        *rules,
    ]


# A shell word: unquoted characters, escaped ones, and quoted strings, joined.
_SHELL_WORD = re.compile(r"""(?:[^\s'"\\]|\\.|'[^']*'|"(?:[^"\\]|\\.)*")+""", re.S)
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")


def _unquoted(word: str) -> str:
    """The shell word ``word`` with its quotes removed, as the shell reads it.

    A word :data:`_SHELL_WORD` finds closes every quote it opens and ends in
    no lone backslash, so shlex reads it whole.
    """
    return "".join(shlex.split(word))


def _command_forms(command: str) -> set[str]:
    """The forms of ``command`` Claude Code matches a Bash rule against.

    The command as written and with its quotes removed; each also with the
    variables set before it left off, and with its program named by the last
    part of its path, the path taken with its quotes removed.
    """
    words = _SHELL_WORD.findall(command)
    start = 0
    while start < len(words) and _ASSIGNMENT.match(words[start]):
        start += 1
    forms = {command}
    for shown in (words, [_unquoted(word) for word in words]):
        forms.add(" ".join(shown))
        rest = shown[start:]
        forms.add(" ".join(rest))
        if rest:
            program = _unquoted(words[start]).rsplit("/", 1)[-1]
            forms.add(" ".join([program, *rest[1:]]))
    return forms


def _bash_rule_matches(rule: str, command: str) -> bool:
    """Whether the Bash rule ``Bash(rule)`` matches ``command``, as Claude Code
    matches one (see :data:`DENIED_PATTERNS`).

    A rule ending ``:*`` matches the words it names, alone or followed by
    others; any other rule matches the whole command, ``*`` standing for any
    text. Each is tried on every form of the command a rule matches (see
    :func:`_command_forms`).
    """
    forms = _command_forms(command)
    if rule.endswith(":*"):
        prefix = rule[:-2]
        return any(f == prefix or f.startswith(prefix + " ") for f in forms)
    pattern = re.compile(".*".join(re.escape(part) for part in rule.split("*")), re.S)
    return any(pattern.fullmatch(f) for f in forms)


def _skill_commands(target: Path, go: bool, repo_name: str | None = None) -> list[str]:
    """The commands the skill runs as written, for ``target``.

    Its ``vld8 map`` commands, with the paths quoted as the skill quotes them,
    also with ``--repo-name`` when the crawl names the repository
    ``repo_name``, and its ``go list`` command when ``go`` runs.
    """
    vld8 = _vld8_command()

    def quoted(path: Path) -> str:
        # As the skill quotes a path: in single quotes, a `'` written `'\''`.
        return "'" + str(path).replace("'", "'\\''") + "'"

    repo = quoted(target)
    location = quoted(target / SERVICEMAP_FILE)
    hash_map = f"{vld8} map hash --repo {repo} --map {location}"
    validate = f"{vld8} map validate {location} --check-evidence --repo {repo}"
    commands = [
        f"{vld8} map schema",
        f"{vld8} map links --repo {repo}",
        f"{vld8} map check-path --repo {repo} -- '{SERVICEMAP_FILE}'",
        hash_map,
        validate,
    ]
    if repo_name is not None:
        commands += [f"{c} --repo-name '{repo_name}'" for c in (hash_map, validate)]
    return [*commands, GO_LIST_COMMAND] if go else commands


def _denied_skill_command(
    argv: list[str], target: Path, go: bool, repo_name: str | None = None
) -> str | None:
    """What makes one of ``argv``'s deny rules deny a command the skill runs.

    Said as what brings it about, vld8's command or the repository's path,
    and the rule; None when no rule denies one. With ``repo_name``, the name
    the crawl gives the repository (see :func:`_crawl_repo_name`), the
    commands that pass it as ``--repo-name`` count too, and a rule can match
    one for the name alone, though it is then said to be the path's doing:
    :func:`_crawl` asks with no name for that.
    """
    start = argv.index("--disallowedTools") + 1
    rules = [arg[len("Bash(") : -1] for arg in argv[start:]]
    commands = _skill_commands(target, go, repo_name)
    for rule in rules:
        if not any(_bash_rule_matches(rule, c) for c in commands):
            continue
        if any(_bash_rule_matches(rule, c) for c in _skill_commands(Path("/r"), go)):
            what, text = "vld8's command", _vld8_command()
        else:
            what, text = "the repository's path", str(target)
        return (
            f"{what}, {checks.safe_error_text(text)}, makes the rule "
            f"`Bash({checks.safe_error_text(rule)})` deny"
        )
    return None


def _crawl_args(
    run_build_tools: bool, target: Path | None = None, repo_name: str | None = None
) -> str:
    """The arguments the crawl hands vld8's map skill.

    ``target`` goes in as ``--repo``: the root the skill keeps its reads, and
    the map, inside, so it never takes one from git. ``repo_name`` goes in as
    ``--repo-name``, the repository's name, which the skill would otherwise
    take from git (see :func:`_crawl_repo_name`).
    """
    args = f"--path {SERVICEMAP_FILE}"
    if target is not None:
        args += f" --repo {shlex.quote(str(target))}"
    if repo_name is not None:
        args += f" --repo-name {shlex.quote(repo_name)}"
    return f"{args} {RUN_BUILD_TOOLS_ARG}" if run_build_tools else args


# A name the crawl gives the skill as `--repo-name`: one the skill may pass to
# `vld8 map hash --repo-name`, as it says, that starts with a letter or digit,
# so it can't read as an option.
REPO_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def _crawl_repo_name(target: Path) -> str | None:
    """The name the crawl gives the repository at ``target``, or None.

    The crawl runs no git (see :data:`GIT_RULES`), so vld8 names the
    repository for the skill, as `vld8 map hash` would: by the repository its
    origin remote names, with git run as vld8 runs it in a repository it
    doesn't trust, in the crawl's environment (see :func:`_crawl_env`). Only
    a name :data:`REPO_NAME` matches is given; with none, the skill takes the
    directory's.
    """
    # evidence imports this module, so it is imported here.
    from . import evidence

    root = target.resolve()
    # git_command finds git with checks.find_program in the environment it is
    # given, here the crawl's, and asks that git its version, so no git the
    # repository ships runs, and safe.bareRepository holds. Its config scan
    # has checks' own timeout, not this lookup's 5 seconds.
    try:
        origin = evidence._origin_repo_name(
            evidence._map_validator(), root, env=_crawl_env(root)
        )
    except ValueError:
        origin = None
    for name in (origin, root.name):
        if name and REPO_NAME.fullmatch(name):
            return name
    return None


# `vld8 map links` output beyond this many characters wouldn't all reach the
# crawl: Claude Code shows about 30,000 characters of a command's output and
# previews the rest.
MAX_LISTED_CHARS = 20_000
# How many paths `vld8 map links` gathers before it gives up and says the list
# is incomplete, which bounds its memory on a tree full of links.
MAX_GATHERED_LINKS = 100_000
# How many directories it walks before it gives up the same way, which bounds
# its time and memory on a tree with very many directories and few links.
MAX_WALKED_DIRECTORIES = 500_000
# Directories listed whole and not walked: a package manager fills them with
# links (pnpm spreads them over thousands of directories, a few in each), and a
# map of the repository needs nothing beneath them.
COLLAPSED_DIRECTORIES = frozenset({"node_modules"})
# What `vld8 map links` starts each path's line with. Its other lines don't
# start so, and no path can change how its own line starts, so however a name
# reads, it can't pass for one of them.
LINKS_PATH_PREFIX = "path: "


class Links(NamedTuple):
    """What :func:`list_links` found.

    ``lines`` are the paths to print, ``complete`` whether they are all of
    them. ``collapsed`` counts the directories listed whole so the lines fit,
    and ``unlisted`` the printed ones that couldn't be read. ``reason`` says
    why a list isn't complete: "budget", "limit" or "directories".
    """

    lines: list[str]
    complete: bool
    collapsed: int = 0
    unlisted: int = 0
    reason: str = ""


# Characters that aren't hidden but can pass for others: Unicode's space
# separators other than U+0020, such as U+00A0 and U+3000, and the Braille
# blank U+2800, which show as a space, and the private-use ranges, which a font
# draws as it likes, often as nothing. checks.is_hidden_char leaves them out,
# and the paths `vld8 map links` prints keep them as they are, since real
# names hold them; an error escapes them (see _shown_name). The generators
# escape the same ranges, as their _LOOKALIKE_RANGES.
LOOKALIKE_RANGES = (
    (0x00A0, 0x00A0),
    (0x1680, 0x1680),
    (0x2000, 0x200A),
    (0x202F, 0x202F),
    (0x205F, 0x205F),
    (0x2800, 0x2800),
    (0x3000, 0x3000),
    (0xE000, 0xF8FF),
    (0xF0000, 0xFFFFD),
    (0x100000, 0x10FFFD),
)


def _shown_name(text: str) -> str:
    """``text`` for an error message, with every hidden character escaped.

    So is every lookalike (see :data:`LOOKALIKE_RANGES`), and a backslash
    followed by ``x``, ``u`` or ``U``, so each of those sequences in the
    result is an escape, never the name's own text.
    """
    out = []
    for i, ch in enumerate(text):
        code = ord(ch)
        if not (
            checks.is_hidden_char(ch)
            or any(lo <= code <= hi for lo, hi in LOOKALIKE_RANGES)
            or (ch == "\\" and text[i + 1 : i + 2] in ("x", "u", "U"))
        ):
            out.append(ch)
        elif code <= 0xFF:
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return checks.safe_error_text("".join(out), escape_backslash=False)


def has_unprintable_path_char(text: str) -> bool:
    """True if ``text`` holds a character a path printed exactly may not hold.

    The rule repo-relative paths are held to (see
    :data:`findings.PATH_REFUSED_RANGES`): no control, line or paragraph
    separator, surrogate (bytes that aren't text), bidi control or tag
    character. Joiners, variation selectors, soft hyphens, zero-width spaces
    and byte-order marks are allowed, since real names use them, such as a
    Persian ZWNJ or an emoji's VS16; error text escapes them.
    """
    return (
        findings._has_control_char(text)
        or findings._has_surrogate(text)
        or any(findings.is_refused_path_char(ch) for ch in text)
    )


def _collapse(found: dict[tuple[str, ...], bool], budget: int) -> tuple[set, bool]:
    """Directories to list whole so the lines fit in ``budget``; whether they do.

    ``found`` maps each path to whether it is a directory, listed whole. Only
    a directory every line beneath which is a direct child can be collapsed,
    so a directory goes before any that holds it. Of those, the one that saves
    the most characters goes first, until one alone would cover what is left
    over: then the one that saves least while still covering it goes last, so
    no more is hidden than the budget needs. The root is never collapsed.
    """

    def width(parts, is_dir) -> int:
        line = len(LINKS_PATH_PREFIX) + len("/".join(parts))
        return line + (2 if is_dir else 1)

    total = sum(width(parts, is_dir) for parts, is_dir in found.items())
    # A directory's direct lines' width, and its subdirectories not collapsed.
    direct: defaultdict[tuple[str, ...], int] = defaultdict(int)
    waiting: defaultdict[tuple[str, ...], int] = defaultdict(int)
    for parts, is_dir in found.items():
        direct[parts[:-1]] += width(parts, is_dir)
        for depth in range(1, len(parts) - 1):
            direct[parts[:depth]] += 0
    for d in list(direct):
        if d:
            waiting[d[:-1]] += 1
    heap = [
        (-(direct[d] - width(d, True)), d) for d in direct if d and not waiting.get(d)
    ]
    heapq.heapify(heap)
    collapsed: set[tuple[str, ...]] = set()
    # Every collapse saves at least a character: a line's last name is longer
    # than the "/" that replaces it.
    while total > budget and heap:
        over = total - budget
        if -heap[0][0] >= over:
            saving, d = min((-neg, d) for neg, d in heap if -neg >= over)
            collapsed.add(d)
            total -= saving
            break
        negative_saving, d = heapq.heappop(heap)
        collapsed.add(d)
        total += negative_saving
        parent = d[:-1]
        direct[parent] += width(d, True)
        waiting[parent] -= 1
        if parent and not waiting[parent]:
            heapq.heappush(heap, (-(direct[parent] - width(parent, True)), parent))
    return collapsed, total <= budget


def _check_printable(line: str, shown_repo: str, plain: set[str]) -> None:
    """ValueError if ``line``, a path to print, can't be printed as it is.

    One of its names may hold a character no printed path may (see
    :func:`has_unprintable_path_char`). ``plain`` holds the names already
    checked. A hidden character a name may hold is printed as it is, as
    ``vld8 map check-path`` prints one: the crawl compares the lines with the
    paths its tools print, which hold it as it is.
    """
    for name in line.rstrip("/").split("/"):
        if name in plain:
            continue
        if has_unprintable_path_char(name):
            raise ValueError(
                f"{_shown_name(line)} in {shown_repo} has a name with a control, "
                "bidi or tag character, or bytes that aren't text, so it can't be "
                f"listed as plain text; rename it, or {INSTALL_WITHOUT_MAP}"
            )
        plain.add(name)


# What `vld8 map links`' errors suggest when the crawl can't go on.
INSTALL_WITHOUT_MAP = "install without a map (`vld8 install` without --crawl)"


def list_links(
    repo: Path,
    *,
    budget: int = MAX_LISTED_CHARS,
    limit: int = MAX_GATHERED_LINKS,
    max_dirs: int = MAX_WALKED_DIRECTORIES,
) -> Links:
    """The symlinks under ``repo``, as lines that fit in ``budget``.

    The tree is walked in sorted order, so the result doesn't depend on the
    file system's. Each line is a path relative to ``repo``: a symlink, which
    isn't followed, or a directory ending in ``/``, which stands for everything
    beneath it. Such a directory is one named in :data:`COLLAPSED_DIRECTORIES`,
    one below the root that can't be listed, or one listed whole so the lines,
    each printed after :data:`LINKS_PATH_PREFIX` and with its newline, fit in
    ``budget`` characters (see :func:`_collapse`).
    Nothing else is skipped but ``repo``'s own ``.git``. When the lines can't
    be made to fit, more than ``limit`` paths are gathered, or more than
    ``max_dirs`` directories walked, the result holds no lines and isn't
    complete.

    ValueError when ``repo`` isn't a directory or can't be listed, or a line
    to print can't be printed as it is (see :func:`_check_printable`): the
    lines are printed as they are, and such a name could pass for another
    path or hide text from the reader. Only the lines printed are checked.
    """
    shown = checks.safe_error_text(str(repo))
    try:
        root = checks.resolve_links(Path(repo))
    except OSError as exc:
        raise ValueError(
            f"cannot resolve the repository {shown}: "
            f"{checks.safe_error_text(exc.strerror or exc)}; {INSTALL_WITHOUT_MAP}"
        ) from None
    if not root.is_dir():
        raise ValueError(
            f"the repository {shown} is not a directory; {INSTALL_WITHOUT_MAP}"
        )
    found: dict[tuple[str, ...], bool] = {}  # path -> a directory listed whole
    unreadable: set[tuple[str, ...]] = set()
    walked = 0
    pending = [root]
    while pending:
        here = pending.pop()
        walked += 1
        if walked > max_dirs:
            return Links([], False, reason="directories")
        try:
            with os.scandir(here) as scan:
                entries = sorted(scan, key=lambda entry: entry.name)
            kinds = [
                (entry, entry.is_symlink(), entry.is_dir(follow_symlinks=False))
                for entry in entries
                if not (here == root and entry.name == ".git")
            ]
        except OSError as exc:
            if here == root:
                raise ValueError(
                    f"cannot list the repository {shown}: "
                    f"{checks.safe_error_text(exc.strerror or exc)}; "
                    f"{INSTALL_WITHOUT_MAP}"
                ) from None
            parts = here.relative_to(root).parts
            found[parts] = True
            unreadable.add(parts)
            if len(found) > limit:
                return Links([], False, reason="limit")
            continue
        subdirs = []
        for entry, is_link, is_dir in kinds:
            if is_link:
                found[Path(entry.path).relative_to(root).parts] = False
            elif is_dir and entry.name in COLLAPSED_DIRECTORIES:
                found[Path(entry.path).relative_to(root).parts] = True
            elif is_dir:
                subdirs.append(Path(entry.path))
            if len(found) > limit:
                return Links([], False, reason="limit")
        pending.extend(reversed(subdirs))
    collapsed, fits = _collapse(found, budget)
    if not fits:
        return Links([], False, reason="budget")
    lines = set()
    unlisted = 0
    for parts, is_dir in found.items():
        top = next(
            (
                parts[:depth]
                for depth in range(1, len(parts))
                if parts[:depth] in collapsed
            ),
            None,
        )
        if top is not None:
            lines.add("/".join(top) + "/")
        else:
            lines.add("/".join(parts) + ("/" if is_dir else ""))
            unlisted += parts in unreadable
    plain: set[str] = set()
    for line in sorted(lines):
        _check_printable(line, shown, plain)
    shown_collapsed = sum(
        1
        for d in collapsed
        if not any(d[:depth] in collapsed for depth in range(1, len(d)))
    )
    return Links(sorted(lines), True, shown_collapsed, unlisted)


def unprintable_path(text: str, encoding: str) -> str | None:
    """``text``, escaped for an error, when it can't be printed as a path; else None.

    A path printed for a reader to use is printed exactly, so one is refused
    when it holds a character no printed path may (see
    :func:`has_unprintable_path_char`), or when ``encoding`` can't carry it.
    """
    try:
        text.encode(encoding)
    except UnicodeEncodeError:
        return _shown_name(text)
    if has_unprintable_path_char(text):
        return _shown_name(text)
    return None


def _names_root(typed: Path, root: Path) -> bool:
    """True if ``typed``, or a directory above it as typed, is the directory ``root``.

    Compared by file identity, so any spelling of the root counts: one through
    a symlinked parent directory, or in another case.
    """
    for candidate in (typed, *typed.parents):
        try:
            if os.path.samefile(candidate, root):
                return True
        except OSError:
            continue
    return False


def resolve_repo(repo: str | Path) -> Path:
    """``repo`` with its symlinks resolved; ValueError unless it is a directory.

    An empty or blank name is refused rather than taken as the current
    directory, as ``Path("")`` would be.
    """
    if isinstance(repo, str) and not repo.strip():
        raise ValueError("the repository path is empty")
    try:
        root = checks.resolve_links(Path(repo))
    except OSError as exc:
        raise ValueError(
            f"cannot resolve the repository {checks.safe_error_text(str(repo))}: "
            f"{checks.safe_error_text(exc.strerror or exc)}"
        ) from None
    if not root.is_dir():
        raise ValueError(
            f"the repository {checks.safe_error_text(str(repo))} is not a directory"
        )
    return root


# The most symlinks outside the repository that a walk to a map's location
# follows. checks.resolve_links, which is os.path.realpath, refuses a loop of
# links but sets no limit on how many it follows, so the walk caps them
# itself: past this many it stops, and check-path refuses the path.
MAX_FOLLOWED_LINKS = 40


def _repo_link_on_way(path: Path, root: Path) -> tuple[Path | None, Path]:
    """The first symlink in ``root`` on the way to ``path``, and where the way ends.

    The way is walked one part at a time as checks.resolve_links walks it,
    which is how os.path.realpath does: from the current directory for a
    relative path; each ``..`` from the directory reached so far; a part
    that isn't there taken as a plain name, so a later ``..`` takes it off
    again; and a symlink outside ``root`` followed through each part of what
    it names, since the root itself may be reached through one, as on macOS,
    where /tmp is a link. A symlink in ``root`` or below it on the way is
    returned wherever it leads, and so is ``path``'s last part when it is a
    symlink anywhere: as typed, a leading part of ``path``, or where it is
    when a link outside ``root`` names it. With none, the second value is
    where the way ends, which is where resolve_links resolves ``path``.
    OSError when a part can't be looked up or followed, or, as
    resolve_links, when a part before the last is neither a directory nor a
    link.
    """
    absolute = path.is_absolute()
    here = Path("/") if absolute else checks.resolve_links(Path.cwd())
    # The parts still to walk, the next one last, each with its name as
    # typed, or None for a part a link names.
    pending: list[tuple[str, Path | None]] = [
        (path.parts[i], Path(*path.parts[: i + 1]))
        for i in reversed(range(1 if absolute else 0, len(path.parts)))
    ]
    followed = 0
    while pending:
        name, typed = pending.pop()
        if name == "..":
            here = here.parent
            continue
        step = here / name
        try:
            mode = os.lstat(step).st_mode
        except FileNotFoundError:
            here = step  # A later ".." takes it off again, as for realpath.
            continue
        if not stat.S_ISLNK(mode):
            if pending and not stat.S_ISDIR(mode):
                raise NotADirectoryError(
                    errno.ENOTDIR, os.strerror(errno.ENOTDIR), str(step)
                )
            here = step
            continue
        if not pending or checks.repo_relative(here, root) is not None:
            return (step if typed is None else typed), step
        followed += 1
        if followed > MAX_FOLLOWED_LINKS:
            raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), str(step))
        target = Path(os.readlink(step))
        if target.is_absolute():
            here = Path("/")
            target = target.relative_to(target.anchor)
        pending.extend((part, None) for part in reversed(target.parts))
    return None, here


def check_map_path(raw: str, repo: str | Path) -> tuple[Path, bool]:
    """Where a map at ``raw`` would be read and written; ValueError to refuse it.

    The rule every vld8 command holds the repo's own servicemap.json to
    (_existing_map, `review size`, `review prepare`), for a path /vld8-map is
    about to use. ``raw`` may not be a symlink, dangling or not, nor anything
    but a regular file, and may not resolve to anything else, as
    ``missing/..`` resolves to a directory. No path, relative or absolute,
    may pass through a symlinked directory in ``repo`` on the way, wherever
    the link leads (see :func:`_repo_link_on_way`): the location printed
    would then hold names the link supplies. A relative path, and an
    absolute one inside ``repo``, must resolve inside ``repo``. One that
    resolves inside it, however it is spelled, must resolve outside its
    .git/. The repo's own map is at its root, so no directory is on its way.
    Any other absolute path, outside ``repo`` and through no link in it, is
    the user's choice.

    Returns the resolved location, and whether it is an outside path that a
    symlink sends somewhere other than what was typed, which the skill then
    confirms with the user.
    """
    shown = checks.safe_error_text(raw)
    root = resolve_repo(repo)
    path = Path(raw)
    is_link = (
        f"{shown} is a symlink, and vld8 does not read or write through one; "
        "replace it with a regular file or pass another path"
    )
    try:
        mode = os.lstat(path).st_mode
    except FileNotFoundError, NotADirectoryError:
        mode = None
    except OSError as exc:
        raise ValueError(
            f"cannot check {shown}: {checks.safe_error_text(exc.strerror or exc)}"
        ) from None
    if mode is not None and stat.S_ISLNK(mode):
        raise ValueError(is_link)
    if mode is not None and not stat.S_ISREG(mode):
        raise ValueError(f"{shown} is not a regular file")
    try:
        resolved = checks.resolve_links(path)
    except OSError as exc:
        raise ValueError(
            f"{shown} can't be resolved: {checks.safe_error_text(exc.strerror or exc)}"
        ) from None
    # Past a part that isn't there, a ".." resolves where the system can't
    # look, so what is there is checked where the path resolves too.
    if os.path.exists(resolved) and not os.path.isfile(resolved):
        raise ValueError(f"{shown} is not a regular file")
    typed = Path(os.path.abspath(path))
    # abspath takes a ".." off as text, so a path it puts outside the repo can
    # resolve inside, through a link before the ".." or one outside the repo:
    # a path that resolves there is held to the rule too.
    inside = (
        not path.is_absolute()
        or _names_root(typed, root)
        or checks.repo_relative(resolved, root) is not None
    )
    if inside and not checks.in_repo_tree(resolved, root):
        where = (
            "into .git/"
            if checks.repo_relative(resolved, root) is not None
            else "outside the repository"
        )
        raise ValueError(
            f"{shown} leads {where}, to {checks.safe_error_text(str(resolved))}"
        )
    # Every path is walked, outside ones too: one typed through the repo, past
    # a link in it and then "..", resolves outside it in a directory the link
    # chose.
    try:
        link, end = _repo_link_on_way(path, root)
    except OSError as exc:
        raise ValueError(
            f"cannot check {shown}: {checks.safe_error_text(exc.strerror or exc)}"
        ) from None
    if link == path:
        # Its last part, reached past a part that isn't there and a "..",
        # where the lstat above can't look.
        raise ValueError(is_link)
    if link is not None:
        # Where the link leads comes from the repo, so it isn't printed.
        raise ValueError(
            f"{shown} passes through {checks.safe_error_text(str(link))}, a "
            "symlinked directory in the repository, and vld8 does not read or "
            "write through one; name the directory it leads to instead, or "
            "pass another path"
        )
    if end != resolved:
        # The location printed is the one the walk checked, or none.
        raise ValueError(f"cannot check {shown}: it changed while it was checked")
    return resolved, not inside and resolved != typed


def _same_file(a: str | Path, b: str | Path) -> bool:
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _site_dirs() -> list[str]:
    """The directories this Python installs packages into."""
    dirs = [sysconfig.get_path("purelib"), sysconfig.get_path("platlib")]
    dirs += site.getsitepackages()
    dirs.append(site.getusersitepackages())
    return [d for d in dirs if d]


def _vld8_command() -> str:
    """This vld8, as a command a crawl can run.

    It names this Python by its path, never a bare ``vld8``: the crawl's shell
    looks a bare name up on its own PATH, in the target's directory, where it
    can find another installation or a file the repo ships. From a clone, the
    clone goes on PYTHONPATH, since nothing else puts it on the path, and in
    place of any the user has. An installed vld8 is already on its Python's
    path; ``-E`` keeps the user's PYTHONPATH, whose empty or relative entry
    would lead into the target, from coming first. ``-I`` would also drop the
    user site, where vld8 may be installed.
    """
    root = Path(__file__).resolve().parent.parent
    python = shlex.quote(sys.executable)
    if any(_same_file(root, d) for d in _site_dirs()):
        return f"{python} -E -P -m vld8"
    return f"PYTHONPATH={shlex.quote(str(root))} {python} -P -m vld8"


# The skill's steps for a run started directly, outside a crawl: its PATH
# check, how to find a vld8 and a Python to run it with, and how to find a
# `go` outside the repository. The crawl does each itself (see
# _crawl_search_path, _vld8_command and _crawl_go), so it replaces the block,
# and the crawl isn't offered a `python3`, `vld8` or `go` to look up; it says
# instead how vld8 runs, and that the crawl runs no git (see GIT_RULES).
RUN_VLD8_START = "<!-- vld8-command: start -->\n"
RUN_VLD8_END = "<!-- vld8-command: end -->\n"
NO_GIT_NOTE = (
    "**No git.** This crawl denies every git command, so expect one to be denied, "
    "and go on: it is no reason to stop. You need none: the repository's name is "
    "the `--repo-name` argument, or, with none, the repository root's directory "
    "name."
)


def _crawl_prompt(
    run_build_tools: bool = False,
    target: Path | None = None,
    repo_name: str | None = None,
) -> str:
    """vld8's own ``/vld8-map`` skill as one prompt, with the crawl's arguments.

    The frontmatter goes, and the arguments are filled in as Claude Code fills
    them for a skill: in place of ``$ARGUMENTS``, or after the text when it has
    no such placeholder. Each `vld8 map …` command names the vld8 running the
    crawl (see :func:`_vld8_command`). The skill's steps for a direct run
    (:data:`RUN_VLD8_START`: its PATH check, how to run vld8 and a vetted
    ``go``), which the crawl does itself, give way to a line saying how vld8
    runs, and :data:`NO_GIT_NOTE`. RuntimeError if the markers are lost.
    """
    text = paths.SERVICEMAP_SKILL.read_text(encoding="utf-8")
    if text.startswith("---\n"):
        frontmatter_end = text.find("\n---\n", 4)
        if frontmatter_end != -1:
            text = text[frontmatter_end + len("\n---\n") :]
    command = _vld8_command()
    before, start, rest = text.partition(RUN_VLD8_START)
    _block, close, after = rest.partition(RUN_VLD8_END)
    if not (start and close):
        raise RuntimeError(
            f"vld8's map skill {paths.SERVICEMAP_SKILL} has lost its "
            f"{RUN_VLD8_START.strip()} and {RUN_VLD8_END.strip()} markers"
        )
    text = (
        f"{before}**Running vld8.** This crawl's vld8 commands are written as "
        f"`{command} …`, which names the vld8 running it. Run each exactly as "
        "written, never a `vld8` or `python3` found on PATH in its place.\n\n"
        f"{NO_GIT_NOTE}\n"
        f"{after}"
    )
    text = text.replace("`vld8 map ", f"`{command} map ")
    args = _crawl_args(run_build_tools, target, repo_name)
    if "$ARGUMENTS" in text:
        return text.replace("$ARGUMENTS", args)
    return f"{text.rstrip()}\n\nARGUMENTS: {args}\n"


# How long a stopped crawl has to end the tool shells it started before it is
# killed. Claude Code puts each in its own process group, so they outlive a
# kill, and nothing outside it can reach them.
CRAWL_STOP_GRACE_SECONDS = 30
# What a crawl's error adds when claude exits 1, as it does when it isn't
# logged in: the crawl loads no user settings (see CRAWL_OPTIONS), so a key
# that only they supply doesn't reach it. Over SSH on macOS, a Claude Code
# login kept in a locked login keychain fails the same way.
CRAWL_AUTH_HINT = (
    "If claude said it isn't logged in: the crawl doesn't load your user "
    "settings, so an apiKeyHelper or env block there doesn't apply; auth comes "
    "from a Claude Code login or the shell's environment, such as "
    "ANTHROPIC_API_KEY. Over SSH on macOS, the login keychain, where Claude "
    "Code keeps its login, can be locked: in the shell, set "
    "CLAUDE_CODE_OAUTH_TOKEN to a token from `claude setup-token`, or set "
    "ANTHROPIC_API_KEY; or use a local login session."
)


# Git config for the git claude runs itself, which no rule covers, and any
# other git run in the crawl, whose own commands run none (see GIT_RULES):
# git opens no bare repository it finds by itself, only one named with
# --git-dir, --bare or GIT_DIR. A repository can hold a bare one as
# ordinary tracked files, and git run inside it would read that one's config,
# which can name programs for git to run. A git older than 2.38 ignores it
# (see _check_crawl_git).
CRAWL_GIT_CONFIG = (("safe.bareRepository", "explicit"),)
_GIT_CONFIG_ENTRY = re.compile(r"GIT_CONFIG_(?:KEY|VALUE)_[0-9]+")


def _add_git_config(env: dict) -> None:
    """Add :data:`CRAWL_GIT_CONFIG` to ``env``, after anything that could undo it.

    Git reads the system and global files first, so GIT_CONFIG_SYSTEM and
    GIT_CONFIG_GLOBAL can't undo these. Then it reads the GIT_CONFIG_COUNT
    entries, in order, then GIT_CONFIG_PARAMETERS, which ``git -c`` hands on,
    and the last value read wins. So these go after the entries ``env``
    carries, and GIT_CONFIG_PARAMETERS is dropped. When the count isn't plain
    digits, or names an entry ``env`` lacks, which fails every git command,
    the entries ``env`` carries are dropped instead. Git also takes a count
    with a sign or leading blanks, such as ``+1``: those are dropped too.
    """
    env.pop("GIT_CONFIG_PARAMETERS", None)
    raw = env.get("GIT_CONFIG_COUNT", "")
    count = int(raw) if re.fullmatch(r"[0-9]{1,9}", raw) else -1
    # A count past env's size names an entry env lacks.
    if count < 0 or not all(
        f"GIT_CONFIG_KEY_{n}" in env and f"GIT_CONFIG_VALUE_{n}" in env
        for n in range(min(count, len(env) + 1))
    ):
        for name in [k for k in env if _GIT_CONFIG_ENTRY.fullmatch(k)]:
            del env[name]
        count = 0
    for key, value in CRAWL_GIT_CONFIG:
        env[f"GIT_CONFIG_KEY_{count}"] = key
        env[f"GIT_CONFIG_VALUE_{count}"] = value
        count += 1
    env["GIT_CONFIG_COUNT"] = str(count)


def _crawl_env(target: Path | None = None, go_dir: str | None = None) -> dict:
    """The crawl's environment: :func:`_crawl_search_path`, and no PYTHONPATH.

    ``go_dir``, the real ``go``'s directory (see :func:`_crawl_go`), goes
    first in PATH, ahead of any version manager's shim, :data:`GO_ENV` is
    set, and :data:`GO_FLAGS` goes after any GOFLAGS, so a ``go`` run without
    the skill's settings still runs that Go, no toolchain a ``go.mod`` names,
    downloads nothing, and runs no git to stamp a build. Git runs with
    :data:`CRAWL_GIT_CONFIG` (see :func:`_add_git_config`). A shell profile
    can add PYTHONPATH back, so the vld8 commands don't rest on this: an
    installed vld8 runs with ``-E``, and a clone sets its own.
    """
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    search = _crawl_search_path(target)
    env["PATH"] = os.pathsep.join(filter(None, (go_dir, search)))
    if go_dir is not None:
        env.update(GO_ENV)
        user_flags = env.get("GOFLAGS", "").strip()
        env["GOFLAGS"] = f"{user_flags} {GO_FLAGS}" if user_flags else GO_FLAGS
    _add_git_config(env)
    return env


# The version `claude --version` starts with, as in `2.1.353 (Claude Code)`.
_CLAUDE_VERSION = re.compile(r"\s*([0-9]+)\.([0-9]+)\.([0-9]+)")


def _check_claude_version(target: Path) -> None:
    """Refuse a crawl whose ``claude`` is older than :data:`CLAUDE_MIN_VERSION`.

    The ``claude`` the crawl runs (see :func:`_claude_path`) is asked
    ``claude --version`` from ``/``, outside ``target``, in the crawl's
    environment (see :func:`_crawl_env`), less the Go directory the crawl
    puts first in PATH, which isn't looked up yet and holds only Go's own
    programs. RuntimeError when the answer starts with an older version or
    with none, or ``claude`` exits non-zero, can't be run, or doesn't answer
    within :data:`CLAUDE_VERSION_TIMEOUT_SECONDS`. The crawl keeps
    --restricted on its command line all the same (see
    :data:`CRAWL_OPTIONS`), so a ``claude`` that misreports its version and
    lacks the mode still doesn't start.
    """
    claude = _claude_path(target)
    if claude is None:
        raise RuntimeError(
            "--crawl needs the `claude` CLI on PATH, which was not found."
        )
    asked = f"`{checks.safe_error_text(claude)} --version`"
    try:
        proc = subprocess.run(
            [claude, "--version"],
            cwd="/",
            env=_crawl_env(target),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=CLAUDE_VERSION_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        problem = (
            f"{asked} didn't answer within {CLAUDE_VERSION_TIMEOUT_SECONDS} seconds"
        )
    except OSError as exc:
        problem = (
            f"{asked} couldn't run ({checks.safe_error_text(exc.strerror or exc)})"
        )
    else:
        found = _CLAUDE_VERSION.match(proc.stdout)
        said = proc.stdout.strip().partition("\n")[0]
        if proc.returncode != 0:
            problem = f"{asked} failed (exit {proc.returncode})"
        elif found is None:
            problem = (
                f"{asked} says {checks.safe_error_text(said, max_len=80)}, which "
                "starts with no version"
                if said
                else f"{asked} printed no version"
            )
        elif tuple(int(part) for part in found.groups()) < CLAUDE_MIN_VERSION:
            problem = f"{asked} says {found.group().strip()}"
        else:
            return
    floor = ".".join(map(str, CLAUDE_MIN_VERSION))
    raise RuntimeError(
        "the headless crawl runs Claude Code in --restricted mode and needs "
        f"version {floor} or later, but {problem}. Run `claude update`, or "
        "install without --crawl and run /vld8-setup in Claude Code."
    )


# The first git that reads safe.bareRepository (see CRAWL_GIT_CONFIG). An
# older one ignores it, and opens a bare repository it finds by itself.
SAFE_BARE_REPOSITORY_GIT = (2, 38, 0)


def _crawl_git(env: dict) -> tuple[str | None, tuple[int, int, int] | None]:
    """The ``git`` on ``env``'s PATH, which the crawl runs, and its version.

    The version is asked from ``/``, outside any repository; None when there
    is no such git, or it doesn't say.
    """
    git = shutil.which("git", path=env.get("PATH", ""))
    if git is None:
        return None, None
    try:
        proc = subprocess.run(
            [git, "version"],
            cwd="/",
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=checks.MAX_COMMAND_TIMEOUT_S,
        )
    except OSError, subprocess.TimeoutExpired:
        return git, None
    if proc.returncode != 0:
        return git, None
    return git, checks._parse_git_version(proc.stdout)


class _UnfinishedScan(Exception):
    """Why :func:`_repository_layouts` couldn't look at every directory."""


def _opens_as_repository(names: set[str], env: dict) -> bool:
    """Whether git could take a directory whose entries are ``names`` for a repository.

    As git's is_git_directory does: one with a ``HEAD``, and ``objects`` and
    ``refs``, or a ``commondir`` naming where those are, or with fewer when
    ``env`` names where they are. It errs toward yes: ``names`` are
    casefolded, as a case-insensitive filesystem matches them, and an entry of
    any type or content counts, a link included, as git follows links.
    """
    if "head" not in names:
        return False
    if env.get("GIT_COMMON_DIR") or "commondir" in names:
        return True
    return "refs" in names and (
        "objects" in names or bool(env.get("GIT_OBJECT_DIRECTORY"))
    )


# The entries is_git_directory looks for, as git names them.
REPOSITORY_ENTRIES = ("HEAD", "commondir", "objects", "refs")


def _repository_layouts(target: Path, env: dict, max_dirs: int) -> list[str]:
    """The directories in ``target`` that a git could open as a bare repository.

    Each is one :func:`_opens_as_repository` takes, given as its path from
    ``target`` ("." for ``target`` itself), by the names its listing holds,
    casefolded, or by those of :data:`REPOSITORY_ENTRIES` the filesystem
    finds when asked for them, as git asks: a filesystem can find an entry by
    a name its listing doesn't hold, as HFS+ ignores some invisible
    characters. Every directory is looked at but one named ``.git``, in any
    case, and what it holds: git checks out no path with such a part, so any
    in ``target`` was made there, and a git that reads safe.bareRepository
    opens one too. No link is followed: the directories a link inside
    ``target`` leads to are looked at where they are. :class:`_UnfinishedScan`
    when a directory can't be listed, or ``target`` holds more than
    ``max_dirs``, counted as they are found, so no more are kept.
    """
    root = str(target.resolve())
    wanted = {name.casefold() for name in REPOSITORY_ENTRIES}
    found = []
    pending = [root]
    seen = 1
    while pending:
        here = pending.pop()
        place = "." if here == root else here[len(root) + 1 :].replace(os.sep, "/")
        listed = set()
        try:
            with os.scandir(here) as scan:
                for entry in scan:
                    folded = entry.name.casefold()
                    if folded in wanted:
                        listed.add(folded)
                    if folded != ".git" and entry.is_dir(follow_symlinks=False):
                        seen += 1
                        if seen > max_dirs:
                            raise _UnfinishedScan(
                                f"it holds more than {max_dirs} directories"
                            )
                        pending.append(entry.path)
        except OSError as exc:
            raise _UnfinishedScan(
                f"{_shown_name(place)} can't be listed: "
                f"{checks.safe_error_text(exc.strerror or exc)}"
            ) from None
        asked = set()
        if os.path.lexists(os.path.join(here, "HEAD")):
            asked = {
                name.casefold()
                for name in REPOSITORY_ENTRIES
                if os.path.lexists(os.path.join(here, name))
            }
        if _opens_as_repository(listed, env) or _opens_as_repository(asked, env):
            found.append(place)
    return sorted(found)


def _check_crawl_git(target: Path, env: dict) -> None:
    """Refuse a crawl whose git could open a bare repository ``target`` holds.

    git 2.38 and later read :data:`CRAWL_GIT_CONFIG`, which keeps them out of
    one. With an older git, one that doesn't say its version, or none on
    ``env``'s PATH, the crawl doesn't start when ``target`` holds a directory
    such a git could open (see :func:`_repository_layouts`), or when not
    every directory could be looked at.
    """
    git, version = _crawl_git(env)
    if version is not None and version >= SAFE_BARE_REPOSITORY_GIT:
        return
    if git is None:
        which = (
            "no git was found on the crawl's PATH, so a git its commands find "
            "may be older than 2.38"
        )
    elif version is None:
        which = (
            f"the crawl's git, {checks.safe_error_text(git)}, didn't say its "
            "version, so it may be older than 2.38"
        )
    else:
        which = (
            f"the crawl's git, {checks.safe_error_text(git)}, is version "
            f"{'.'.join(map(str, version))}, older than 2.38"
        )
    upgrade = "upgrade git to 2.38 or later to crawl this target"
    try:
        layouts = _repository_layouts(target, env, MAX_WALKED_DIRECTORIES)
    except _UnfinishedScan as exc:
        raise RuntimeError(
            f"{which}, which opens a bare repository it finds by itself, and vld8 "
            f"couldn't check the target for one, since {exc}; {upgrade}"
        ) from None
    if layouts:
        shown = ", ".join(_shown_name(place) for place in layouts[:5])
        more = f" and {len(layouts) - 5} more" if len(layouts) > 5 else ""
        raise RuntimeError(
            f"{which}, which would treat these directories in the target as "
            "repositories, whose config can name programs for git to run: "
            f"{shown}{more}; {upgrade}"
        )


# How long vld8 waits for `go env GOROOT` before it treats go as untrusted.
GO_LOOKUP_TIMEOUT_SECONDS = 60


def _crawl_go(target: Path) -> tuple[str | None, bool]:
    """The directory of the ``go`` the crawl runs, and whether to deny ``go``.

    The ``go`` on the crawl's PATH may be a version manager's shim, which
    picks its Go from files in the current directory, the target. So it is
    asked from ``/`` where its Go lives, and that Go's ``bin`` directory goes
    first in the crawl's PATH. A ``go`` that won't say, or names one that
    isn't there or that the crawl's PATH would leave out, as it's inside the
    checkout that holds the target, is denied, and the skill reads the Go
    modules as text. No ``go`` at all needs neither.
    """
    search = _crawl_search_path(target)
    go = shutil.which("go", path=search)
    if go is None:
        return None, False
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env.update(PATH=search, GOTOOLCHAIN="local")
    try:
        proc = subprocess.run(
            [go, "env", "GOROOT"],
            cwd="/",
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=GO_LOOKUP_TIMEOUT_SECONDS,
        )
    except OSError, subprocess.TimeoutExpired:
        return None, True
    goroot = proc.stdout.strip()
    if proc.returncode != 0 or not os.path.isabs(goroot):
        return None, True
    real = Path(goroot) / "bin" / "go"
    if (
        not real.is_file()
        or not os.access(real, os.X_OK)
        or not checks.program_search_path(target, env={"PATH": str(real.parent)})
    ):
        return None, True
    return str(real.parent), False


class CrawlTerminated(BaseException):
    """vld8 got SIGTERM during a crawl, which was stopped.

    Like KeyboardInterrupt, it isn't an Exception, so a handler for those
    doesn't swallow it.
    """


class _CrawlStop:
    """What SIGTERM to vld8 does while a crawl runs (see :func:`_sigterm_raises`).

    The first raises :class:`CrawlTerminated`, which ends the wait for
    ``claude``, so the crawl is stopped (see :func:`_stop_claude`). Once the
    stop has begun, whatever began it, a SIGTERM raises nothing, so none can
    cut the stop short and leave ``claude`` running or unwaited for: it kills
    ``proc`` at once, once the stop knows it. ``terminated`` records that one
    came.
    """

    def __init__(self) -> None:
        self.proc = None
        self.stopping = False
        self.terminated = False

    def handle(self, _signum, _frame) -> None:
        self.terminated = True
        if self.stopping:
            if self.proc is not None:
                self.proc.kill()
            return
        self.stopping = True
        raise CrawlTerminated


@contextlib.contextmanager
def _sigterm_raises():
    """While active, SIGTERM is handled as :class:`_CrawlStop` says.

    Yields the :class:`_CrawlStop`. Python's default handling of SIGTERM ends
    vld8 at once, which would leave ``claude`` running with no time limit.
    Python takes signals only in the main thread, so elsewhere this changes
    nothing, and nor does it when SIGTERM is ignored.
    """
    stop = _CrawlStop()
    # An ignored SIGTERM, inherited from whatever started vld8, stays
    # ignored, as Python leaves an ignored SIGINT.
    if (
        threading.current_thread() is not threading.main_thread()
        or signal.getsignal(signal.SIGTERM) is signal.SIG_IGN
    ):
        yield stop
        return
    previous = signal.signal(signal.SIGTERM, stop.handle)
    try:
        yield stop
    finally:
        # None: a handler set outside Python, which can't be put back.
        signal.signal(signal.SIGTERM, signal.SIG_DFL if previous is None else previous)


def _stop_claude(proc, stop: _CrawlStop) -> None:
    """Stop the crawl's ``claude`` and wait for it to exit.

    It gets SIGTERM, so it ends the tool shells it started, and a kill after
    :data:`CRAWL_STOP_GRACE_SECONDS`, or at once on another interrupt or
    SIGTERM (see :class:`_CrawlStop`).
    """
    # Known before the stop begins, so a SIGTERM after that can kill it.
    stop.proc = proc
    stop.stopping = True
    proc.terminate()
    try:
        proc.wait(timeout=CRAWL_STOP_GRACE_SECONDS)
    except subprocess.TimeoutExpired, KeyboardInterrupt:
        proc.kill()
        proc.wait()


def _run_crawl(argv: list[str], *, input: bytes, cwd: str, env, timeout) -> int:
    """Run the crawl's ``claude`` and return its exit status.

    When it runs past ``timeout``, or the user interrupts, or vld8 gets
    SIGTERM, it is stopped (see :func:`_stop_claude`), and the exception is
    raised again once it has exited: :class:`CrawlTerminated` if vld8 got
    SIGTERM at any point.
    """
    stops = (subprocess.TimeoutExpired, KeyboardInterrupt, CrawlTerminated)
    with (
        _sigterm_raises() as stop,
        subprocess.Popen(argv, stdin=subprocess.PIPE, cwd=cwd, env=env) as proc,
    ):
        try:
            proc.communicate(input, timeout=timeout)
        except stops:
            try:
                _stop_claude(proc, stop)
            except CrawlTerminated:
                # SIGTERM came as the stop began, before it took SIGTERM over.
                # It has now, so this time it runs to the end.
                _stop_claude(proc, stop)
            if stop.terminated:
                raise CrawlTerminated from None
            raise
        return proc.returncode


def drop_left_map(out: Path) -> str:
    """Remove what a stopped, failed or refused crawl left at ``out``; say so.

    Nothing was there before the crawl, so whatever is there now is the
    crawl's. Unlinking removes a symlink itself, never the file it names. The
    text returned goes after a clause, starting with "; ", or is empty.
    """
    if not os.path.lexists(out):
        return ""
    try:
        os.unlink(out)
    except OSError as exc:
        # vld8 install refuses a directory there, but would reuse a file.
        why = "" if os.path.isdir(out) else ", since vld8 install would reuse it"
        return (
            f"; it left {checks.safe_error_text(str(out))}, which couldn't be "
            f"removed ({checks.safe_error_text(exc.strerror or exc)}): delete it "
            f"before you re-run{why}"
        )
    return f"; the {SERVICEMAP_FILE} it left was removed"


def _crawl(target: Path, *, run_build_tools: bool = False, log=print) -> Path:
    """Run vld8's servicemap skill headlessly with ``claude -p`` in ``target``.

    No slash command is used, and no settings file is loaded, the target's or
    the user's, so only vld8's own rules and managed settings allow a tool (see
    :data:`CRAWL_OPTIONS` and :func:`_crawl_argv`): with ``run_build_tools``,
    :data:`RUN_BUILD_TOOL_RULES` too. As a second layer,
    :data:`NEVER_RUN_COMMANDS`, :data:`NEVER_RUN_FLAGS`,
    :data:`COMMAND_RUNNERS` and git (see :data:`GIT_RULES`) are denied, and so
    are :data:`BUILD_TOOL_COMMANDS` unless ``run_build_tools`` is set, and
    writes under ``.claude`` (see :func:`_claude_write_denies`). A ``claude``
    that exits 1 may not be logged in, and the error says where auth comes
    from (see :data:`CRAWL_AUTH_HINT`). The skill is given the repository's name
    (see :func:`_crawl_repo_name`), which it would otherwise take from git. ``claude``
    and the tools the crawl runs are looked up in :func:`_crawl_search_path`, with
    the real ``go`` first (see :func:`_crawl_go`), and PYTHONPATH is dropped.
    With a git older than 2.38, the crawl doesn't start in a target that holds
    a bare repository (see :func:`_check_crawl_git`). A crawl still running
    after :data:`CRAWL_TIMEOUT_HOURS`, one the user interrupts, one whose vld8
    gets SIGTERM, or one that exits non-zero, is stopped (see
    :func:`_run_crawl`) or failed, and any map it left is removed, not used;
    SIGTERM raises :class:`CrawlTerminated`. The map a finished crawl leaves
    is held to :func:`_existing_map`'s rule.
    """
    out = target / SERVICEMAP_FILE
    claude = _claude_path(target)
    if claude is None:
        raise RuntimeError(
            "--crawl needs the `claude` CLI on PATH, which was not found."
        )
    go_dir, deny_go = _crawl_go(target)
    env = _crawl_env(target, go_dir)
    # Before any git runs in the target, vld8's own included.
    _check_crawl_git(target, env)
    argv = _crawl_argv(claude, run_build_tools, deny_go=deny_go, target=target)
    # Some deny rules match text anywhere in a command, and each of the
    # skill's vld8 commands names vld8 and the target, so a path holding such
    # text would have them denied.
    denied = _denied_skill_command(argv, target, not deny_go)
    if denied is not None:
        raise RuntimeError(
            f"{denied} a command the map skill runs, so the headless crawl couldn't "
            "run it; map the repo with /vld8-setup in Claude Code instead"
        )
    repo_name = _crawl_repo_name(target)
    if repo_name is not None and _denied_skill_command(
        argv, target, not deny_go, repo_name
    ):
        # A rule would deny a command for the name alone, such as one holding
        # `-vettool`: the skill goes without it, and takes the directory's.
        repo_name = None
    if go_dir is not None:
        go_note = f", and its go as {shlex.quote(os.path.join(go_dir, 'go'))}"
    elif deny_go:
        go_note = (
            ", with go denied, since the go on PATH didn't say where its Go is "
            "from outside the repo"
        )
    else:
        go_note = ""
    log(
        checks.safe_error_text(
            f"  running headless crawl: {shlex.join(argv)} with vld8's map skill "
            f"({_crawl_args(run_build_tools, target, repo_name)}), whose vld8 "
            "commands run as "
            f"{_vld8_command()}{go_note} (this can take a while, and stops after "
            f"{CRAWL_TIMEOUT_HOURS} hours)…",
            max_len=1 << 16,
            escape_backslash=False,
        )
    )
    try:
        status = _run_crawl(
            argv,
            input=_crawl_prompt(run_build_tools, target, repo_name).encode("utf-8"),
            cwd=str(target),
            env=env,
            timeout=CRAWL_TIMEOUT_HOURS * 3600,
        )
    except KeyboardInterrupt:
        # The interrupt goes on, but what happened to the map is said first.
        print(
            "`claude -p` crawl was interrupted, and no map was used"
            f"{drop_left_map(out)}.",
            file=sys.stderr,
            flush=True,
        )
        raise
    except CrawlTerminated:
        raise CrawlTerminated(
            "`claude -p` crawl was stopped because vld8 got SIGTERM, and no map "
            f"was used{drop_left_map(out)}."
        ) from None
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"`claude -p` crawl was stopped after {CRAWL_TIMEOUT_HOURS} hours "
            f"without finishing, and no map was used{drop_left_map(out)}."
        ) from None
    if status != 0:
        # A crawl that failed, or that something else ended, may have left a
        # map it never finished.
        hint = f" {CRAWL_AUTH_HINT}" if status == 1 else ""
        raise RuntimeError(
            f"`claude -p` crawl failed (exit {status}), and no map was used"
            f"{drop_left_map(out)}.{hint}"
        )

    # What the crawl left is held to the rule a map the repo ships is; one
    # refused is the crawl's own choice, so it is removed, not offered for use.
    try:
        produced = _existing_map(target, crawled=True)
    except ValueError as exc:
        raise RuntimeError(
            f"crawl finished, but {exc}, so no map was used{drop_left_map(out)}."
        ) from None
    if produced is None:
        # Nothing there: _existing_map has refused any link.
        raise RuntimeError(
            f"crawl finished but {checks.safe_error_text(str(out))} was not "
            "produced. Run `vld8 install` without --crawl to install /vld8-map, run "
            "/vld8-map in Claude Code, then re-run with --service-map "
            "servicemap.json --force."
        )
    return produced
