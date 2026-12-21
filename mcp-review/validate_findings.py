#!/usr/bin/env python3
"""Agentic finding validator — late-stage false-positive sweep for /vld8-mcp.

analyze_mcp.py emits CANDIDATE signals. Phases of regex/zoning/confidence work cut
most noise deterministically, but a semantic long tail survives — e.g. a capability
that matched a token whose surrounding meaning contradicts it ("token limit" is not
a credential), or a tag-shaped string that isn't really an instruction. This is the
reflexion pass that catches that residue: it re-examines each candidate against its
OWN evidence (matched token, zone, confidence, snippet) and the tool's semantics,
and marks the ones that don't hold up.

Design (matches the toolkit's split of deterministic Python vs. agentic skill):
  * The JUDGMENT is agentic — an LLM, invoked here via `claude -p`, or run as the
    SKILL's Pass 4 in an interactive session.
  * This module is the deterministic SCAFFOLDING: it extracts claims, builds the
    validation prompt, and applies a triage result back onto the analysis. Those
    three functions are pure and unit-tested.
  * It is a SEPARATE entrypoint — analyze_mcp.py never imports or calls it, so the
    analyzer's offline/static guarantee is untouched.

Policy (enforced in apply_triage): the validator may only SUPPRESS or DOWNGRADE a
candidate. It can never escalate a finding or invent a new one — escalation requires
source evidence, which is the skill's job, not a noise sweep's. Suppressions are
auditable: each is recorded with a reason and surfaced under `validation`, never
silently dropped.

Usage:
  # 1. emit the prompt for your own agent / piping
  python validate_findings.py --analysis analysis.json --emit-prompt

  # 2. run the agentic sweep directly. Needs a `claude` CLI on PATH that has
  #    --tools, --restricted, --permission-mode dontAsk,
  #    --disable-slash-commands and --strict-mcp-config: the model runs with
  #    no tools and no MCP servers, because the prompt carries the reviewed
  #    server's text, and with no settings file loaded, so none of the current
  #    repository's project settings, hooks, CLAUDE.md or commands apply, nor
  #    the user's own hooks, plugins or memory.
  python validate_findings.py --analysis analysis.json --run --model haiku --out validated.json

  # 3. apply a triage produced elsewhere
  python validate_findings.py --analysis analysis.json --triage triage.json --out validated.json
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import NoReturn

sys.path.insert(0, str(Path(__file__).resolve().parent))

from analyze_mcp import (  # noqa: E402
    MAX_JSON_BYTES,
    InputError,
    load_json_file,
    parse_json,
    terminal_safe,
    write_atomic,
)

# A triage reply is one short JSON line per claim. 4 MiB is far past any real
# reply and keeps a runaway one out of memory.
MAX_MODEL_OUTPUT_BYTES = 4 * 1024 * 1024
MODEL_TIMEOUT_SECONDS = 300
# Model names and aliases: haiku, claude-haiku-4-5, opus[1m], Bedrock and
# Vertex IDs. The first character can't be "-", so it is never read as a flag.
MODEL_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@\[\]-]*\Z")


class ModelError(RuntimeError):
    """``claude -p`` could not be run, or its reply holds no usable triage."""


# ---------------------------------------------------------------------------
# Claim extraction — the inferred signals worth validating. Config findings
# (shell_wrapper, unpinned_source, creds_in_url ...) are deterministic facts,
# not heuristic inferences, so they are NOT submitted for FP review.
# ---------------------------------------------------------------------------


def _objects(value: object) -> list[dict]:
    """The object entries of a JSON array; anything that isn't an array has none."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, dict)]


def _text(value: object, limit: int) -> str:
    return value[:limit] if isinstance(value, str) else ""


def extract_claims(analysis: dict) -> list[dict]:
    """The claims to triage. Entries of the wrong type, and entries without the
    key their claim ID is built from, are skipped, as apply_triage skips them."""
    claims = []
    for t in _objects(analysis.get("tools")):
        tname = t.get("name", "")
        ctx = {
            "tool": tname,
            "description": _text(t.get("description"), 300),
            "params": t.get("param_names", []),
        }
        for c in _objects(t.get("candidate_capabilities")):
            if "capability" not in c:
                continue
            claims.append(
                {
                    "id": f"cap::{tname}::{c['capability']}",
                    "kind": "capability",
                    "subject": c["capability"],
                    "severity": c.get("severity"),
                    "confidence": c.get("confidence"),
                    "evidence": c.get("evidence", {}),
                    "context": ctx,
                }
            )
        for d in _objects(t.get("data_categories")):
            if "category" not in d:
                continue
            claims.append(
                {
                    "id": f"data::{tname}::{d['category']}",
                    "kind": "data_category",
                    "subject": d["category"],
                    "tier": d.get("tier"),
                    "confidence": d.get("confidence"),
                    "evidence": d.get("evidence", {}),
                    "context": ctx,
                }
            )
    for x in _objects(analysis.get("injection_findings")):
        claims.append(
            {
                "id": f"injection::{x.get('tool')}",
                "kind": "injection",
                "subject": x.get("tool"),
                "severity": x.get("severity"),
                "evidence": {"signals": x.get("signals", [])},
                "context": {"tool": x.get("tool")},
            }
        )
    for c in _objects(analysis.get("toxic_combinations")):
        if "id" not in c:
            continue
        claims.append(
            {
                "id": f"combo::{c['id']}",
                "kind": "toxic_combination",
                "subject": c["id"],
                "severity": c.get("severity"),
                "confidence": c.get("confidence"),
                "evidence": {"contributing": c.get("contributing", [])},
                "context": {"detail": _text(c.get("detail"), 200)},
            }
        )
    return claims


# ---------------------------------------------------------------------------
# Prompt assembly
# ---------------------------------------------------------------------------

_RUBRIC = """\
You are the false-positive sweep for an MCP security auditor. The deterministic \
analyzer flags CANDIDATE signals by pattern-matching tool metadata; some are \
spurious because the matched token means something different in context.

For EACH claim below, decide:
  - "false_positive": the matched token does not actually indicate this \
capability/category/risk in this tool's context (e.g. 'token' in "token limit"; \
'query' as a web-search param, not a database; a <tag> that is formatting, not an \
instruction).
  - "confirmed": the signal genuinely holds.
  - "needs_source": plausible but undecidable from metadata alone; keep it, flag \
for source review.

Rules:
  - Judge ONLY from the evidence and context given. Do NOT escalate, add new \
findings, or change severities — only classify.
  - Prefer "confirmed"/"needs_source" when uncertain. Suppress only clear false \
matches; the cost of hiding a real risk is higher than keeping a little noise.
  - High-confidence (name/param-zone) matches are rarely false positives.

Return ONLY a JSON object, no prose:
{"triage": [{"id": "<claim id>", "judgment": "confirmed|false_positive|needs_source", "rationale": "<one sentence>"}]}
"""


def build_prompt(claims: list[dict]) -> str:
    return _RUBRIC + "\n\nCLAIMS:\n" + json.dumps(claims, indent=1)


# ---------------------------------------------------------------------------
# Agentic invocation (optional; the only non-deterministic part)
# ---------------------------------------------------------------------------


def _read_capped(stream, limit: int, sink: list[bytes]) -> None:
    """Keep the first ``limit`` + 1 bytes of ``stream`` and discard the rest.

    Draining to the end keeps the child from blocking on a full pipe.
    """
    sink.append(stream.read(limit + 1))
    while stream.read(65536):
        pass


# Copies of vld8/checks.py's _inside, _search_path, checkout_root,
# _as_written, _dot_git_holder and _is_dot_git, since this script runs on its
# own; a test holds them equal.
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


def _checkout_root(path: Path) -> Path | None:
    """The nearest of ``path`` and its parents that holds a ``.git``, or None.

    A path inside a ``.git`` directory is in the checkout that holds the
    first ``.git`` on it, counted from the filesystem root, on ``path`` as
    written first and then with its links resolved.
    """
    try:
        start = Path(os.path.realpath(path, strict=os.path.ALLOW_MISSING))
        holder = _dot_git_holder(_as_written(path)) or _dot_git_holder(start)
        if holder is not None:
            return Path(os.path.realpath(holder, strict=os.path.ALLOW_MISSING))
    except OSError:
        return None
    for candidate in (start, *start.parents):
        if os.path.lexists(candidate / ".git"):
            return candidate
    return None


def _as_written(path: Path) -> Path:
    """``path`` made absolute, with its links resolved only up to its last ``..``."""
    absolute = path.absolute()
    parts = absolute.parts
    if ".." not in parts:
        return absolute
    last = len(parts) - parts[::-1].index("..")
    prefix = Path(os.path.realpath(Path(*parts[:last]), strict=os.path.ALLOW_MISSING))
    return prefix.joinpath(*parts[last:])


def _dot_git_holder(path: Path) -> Path | None:
    """The directory that holds the first ``.git`` on ``path``, or None."""
    parts = path.parts
    for i in range(1, len(parts)):
        holder = Path(*parts[:i])
        if _is_dot_git(holder, parts[i]):
            return holder
    return None


def _is_dot_git(holder: Path, name: str) -> bool:
    """Whether ``name`` in ``holder`` is its ``.git``, in any case it folds."""
    if name == ".git":
        return True
    if name.casefold() != ".git":
        return False
    try:
        named, dot_git = os.lstat(holder / name), os.lstat(holder / ".git")
    except OSError:
        return False
    return (named.st_dev, named.st_ino) == (dot_git.st_dev, dot_git.st_ino)


def _excluded_root(here: Path | None) -> Path | None:
    """The directory whose PATH entries the sweep's claude can't come from.

    The checkout that holds ``here``, as vld8 finds programs, even when that
    checkout is the home directory or holds it. When no checkout holds
    ``here``: None when ``here`` is the home directory or holds it, since
    otherwise every tool installed under the home directory, claude's own
    installer's included, would be left out; ``here`` itself otherwise. Empty
    and relative entries, and ``here`` itself, are always left out (see
    :func:`run_claude`).
    """
    if here is None:
        return None
    root = _checkout_root(here)
    if root is not None:
        return root
    try:
        home = Path(os.path.realpath(Path.home(), strict=os.path.ALLOW_MISSING))
        at_home = os.path.samefile(home, here)
    except OSError, RuntimeError:
        return here
    if at_home or home.is_relative_to(here):
        return None
    return here


def _names_dir(entry: str, directory: Path) -> bool:
    """Whether the PATH entry ``entry`` is ``directory`` itself."""
    try:
        return os.path.samefile(entry, directory)
    except OSError:
        return False


def _without_dir(search: str, here: Path | None) -> str:
    """``search`` without its empty entries, nor any that name ``here``."""
    if here is None:
        return search
    return os.pathsep.join(
        d for d in search.split(os.pathsep) if d and not _names_dir(d, here)
    )


def _claude_missing(here: Path | None, excluded: Path | None) -> str:
    """Why no claude was found, naming the checkout when it is the reason."""
    if excluded is None:
        where = " other than the current directory" if here is not None else ""
        return "cannot run claude: not found in PATH's absolute directories" + where
    shown = terminal_safe(str(excluded), 300)
    if here is not None and excluded == _checkout_root(here):
        if shutil.which("claude", path=_without_dir(_search_path(), here)):
            return (
                f"cannot run claude: found only inside {shown}, the checkout that"
                " holds the current directory; install claude outside it, or"
                " link it from a PATH directory outside it"
            )
    return (
        f"cannot run claude: not found in PATH's absolute directories outside {shown}"
    )


# How the sweep runs claude, as vld8's map crawl does (vld8/servicemap.py):
# --restricted loads no settings file, the project's, the local one or the
# user's, so neither the repository nor the user's own settings add hooks,
# permissions, plugins or memory, nor CLAUDE.md; a tool use no rule allows is
# denied; no skill or slash command can be invoked; and only MCP servers named
# on the command line (none) start. The sweep doesn't share the crawl's check
# of claude's version, since these scripts run standalone and import no vld8:
# a claude without --restricted refuses the option, and the sweep fails.
CLAUDE_OPTIONS = (
    "-p",
    "--restricted",
    "--permission-mode",
    "dontAsk",
    "--disable-slash-commands",
    "--strict-mcp-config",
)
# What a failed sweep's error adds when claude exits 1, as it does when it
# isn't logged in: the sweep loads no user settings (see CLAUDE_OPTIONS), so a
# key that only they supply doesn't reach it. vld8's crawl says the same.
CLAUDE_AUTH_HINT = (
    "If claude said it isn't logged in: the sweep doesn't load your user "
    "settings, so an apiKeyHelper or env block there doesn't apply; auth comes "
    "from a Claude Code login or the shell's environment, such as "
    "ANTHROPIC_API_KEY. Over SSH on macOS, the login keychain, where Claude "
    "Code keeps its login, can be locked: in the shell, set "
    "CLAUDE_CODE_OAUTH_TOKEN to a token from `claude setup-token`, or set "
    "ANTHROPIC_API_KEY; or use a local login session."
)


def run_claude(prompt: str, model: str = "haiku") -> dict:
    """Run ``claude -p`` on ``prompt`` and parse the JSON object in its reply.

    The prompt carries tool descriptions written by the server under review, a
    prompt-injection vector, so the model runs with no tools and no MCP servers:
    the sweep only reads the prompt and answers. The current directory is the
    repository whose MCP config is under review, so ``claude`` is found in
    PATH's absolute entries outside the checkout that holds it, even when that
    checkout is the home directory, and never in the current directory itself
    (see :func:`_excluded_root`). It runs from a new, empty directory, with
    that PATH and no PYTHONPATH, under :data:`CLAUDE_OPTIONS`. The prompt goes
    in on stdin, because Linux caps a single argument at 128 KiB, and
    ``--model=`` keeps the model name from being read as a flag. Errors never
    print raw model output: a failed exit shows claude's stderr, or when that
    is empty the start of its stdout, escaped either way, and an exit 1 adds
    :data:`CLAUDE_AUTH_HINT`.
    """
    if not MODEL_NAME_RE.match(model):
        raise ModelError("invalid model name")
    try:
        here: Path | None = Path.cwd()
    except OSError:
        here = None
    excluded = _excluded_root(here)
    search = _without_dir(_search_path(excluded), here)
    claude = shutil.which("claude", path=search)
    if claude is None:
        raise ModelError(_claude_missing(here, excluded))
    cmd = [claude, *CLAUDE_OPTIONS, "--tools", "", f"--model={model}"]
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PATH"] = search
    limit = MAX_MODEL_OUTPUT_BYTES
    out: list[bytes] = []
    err: list[bytes] = []
    with (
        tempfile.TemporaryDirectory(
            prefix="vld8-validate-", ignore_cleanup_errors=True
        ) as cwd,
        tempfile.TemporaryFile() as stdin,
    ):
        stdin.write(prompt.encode("utf-8"))
        stdin.seek(0)
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=cwd,
                env=env,
            )
        except OSError as exc:
            raise ModelError(f"cannot run claude: {exc.strerror or exc}") from exc
        readers = [
            threading.Thread(target=_read_capped, args=(pipe, limit, sink))
            for pipe, sink in ((proc.stdout, out), (proc.stderr, err))
        ]
        for reader in readers:
            reader.start()
        try:
            proc.wait(timeout=MODEL_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise ModelError(
                f"claude -p timed out after {MODEL_TIMEOUT_SECONDS} seconds"
            ) from None
        finally:
            for reader in readers:
                reader.join()
            proc.stdout.close()
            proc.stderr.close()

    if proc.returncode != 0:
        detail = terminal_safe(err[0].decode("utf-8", "replace").strip(), 300)
        if not detail:
            # claude reports some failures on stdout alone, "Not logged in"
            # among them. Stdout can hold model output, which can quote the
            # server under review, so it is escaped and cut short, as below.
            detail = terminal_safe(out[0].decode("utf-8", "replace").strip(), 200)
        message = f"claude -p failed (exit {proc.returncode}): {detail}"
        if proc.returncode == 1:
            message = f"{message.rstrip()} ({CLAUDE_AUTH_HINT})"
        raise ModelError(message)
    if len(out[0]) > limit:
        raise ModelError(f"model output is over the {limit}-byte limit")
    text = out[0].decode("utf-8", "replace")
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        preview = terminal_safe(text.strip(), 200)
        raise ModelError(f"no JSON object in model output: {preview}")
    return parse_json(text[start : end + 1], "model output")


# ---------------------------------------------------------------------------
# Apply a triage back onto the analysis (suppress/downgrade only)
# ---------------------------------------------------------------------------


def apply_triage(analysis: dict, triage: dict) -> dict:
    """Mark false-positive claims validated_out (with reason) and attach a
    `validation` summary. Suppress-only: never escalates."""
    entries = [
        d for d in _objects(triage.get("triage")) if isinstance(d.get("id"), str)
    ]
    decisions = {d["id"]: d for d in entries}
    counts = {"confirmed": 0, "false_positive": 0, "needs_source": 0, "unreviewed": 0}

    def mark(item, claim_id):
        d = decisions.get(claim_id)
        j = d.get("judgment", "confirmed") if d else None
        # A missing decision, or a judgment outside the rubric, leaves the
        # claim as it was.
        if j not in ("confirmed", "false_positive", "needs_source"):
            counts["unreviewed"] += 1
            return
        counts[j] += 1
        if j == "false_positive":
            item["validated_out"] = True
            item["validation_reason"] = d.get("rationale", "")
        elif j == "needs_source":
            item["needs_source"] = True

    for t in _objects(analysis.get("tools")):
        tname = t.get("name", "")
        for c in _objects(t.get("candidate_capabilities")):
            if "capability" in c:
                mark(c, f"cap::{tname}::{c['capability']}")
        for dc in _objects(t.get("data_categories")):
            if "category" in dc:
                mark(dc, f"data::{tname}::{dc['category']}")
    for x in _objects(analysis.get("injection_findings")):
        mark(x, f"injection::{x.get('tool')}")
    for c in _objects(analysis.get("toxic_combinations")):
        if "id" in c:
            mark(c, f"combo::{c['id']}")

    analysis["validation"] = {
        "method": triage.get("method", "agentic"),
        "counts": counts,
        "validated_out": [
            {"id": d["id"], "reason": d.get("rationale", "")}
            for d in entries
            if d.get("judgment") == "false_positive"
        ],
    }
    return analysis


def _fail(message: object) -> NoReturn:
    print(f"Error: {message}", file=sys.stderr)
    sys.exit(1)


def _model_arg(value: str) -> str:
    if not MODEL_NAME_RE.match(value):
        raise argparse.ArgumentTypeError("expected a model name or alias, e.g. haiku")
    return value


def main(argv: list[str] | None = None):
    limit_mib = MAX_JSON_BYTES // (1024 * 1024)
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--analysis",
        required=True,
        help=f"analyze_mcp.py output JSON (at most {limit_mib} MiB)",
    )
    ap.add_argument(
        "--emit-prompt",
        action="store_true",
        help="print the validation prompt and exit",
    )
    ap.add_argument(
        "--triage",
        help=f"apply a triage JSON produced elsewhere (at most {limit_mib} MiB)",
    )
    ap.add_argument(
        "--run", action="store_true", help="run the agentic sweep via `claude -p`"
    )
    ap.add_argument(
        "--model",
        type=_model_arg,
        default="haiku",
        help="model for --run (default: haiku)",
    )
    ap.add_argument("--out", help="write the validated analysis here (default: stdout)")
    args = ap.parse_args(argv)

    try:
        analysis = load_json_file(args.analysis, "--analysis")
        claims = extract_claims(analysis)
        if args.emit_prompt:
            print(build_prompt(claims))
            return
        if args.triage:
            triage = load_json_file(args.triage, "--triage")
        elif args.run:
            triage = run_claude(build_prompt(claims), args.model)
            triage["method"] = f"agentic:{args.model}"
        else:
            ap.error("provide one of --emit-prompt, --run, or --triage")
    except (InputError, ModelError) as exc:
        _fail(exc)

    result = apply_triage(analysis, triage)
    text = json.dumps(result, indent=2)
    if args.out:
        try:
            write_atomic(args.out, text + "\n")
        except (OSError, ValueError) as exc:
            _fail(f"cannot write --out file: {getattr(exc, 'strerror', None) or exc}")
        v = result["validation"]["counts"]
        print(f"validated: {v}", file=sys.stderr)
    else:
        print(text)


if __name__ == "__main__":
    main()
