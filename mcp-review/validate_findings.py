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
  #    --tools and --strict-mcp-config: the model runs with no tools and no
  #    MCP servers, because the prompt carries the reviewed server's text.
  python validate_findings.py --analysis analysis.json --run --model haiku --out validated.json

  # 3. apply a triage produced elsewhere
  python validate_findings.py --analysis analysis.json --triage triage.json --out validated.json
"""

import argparse
import errno
import json
import os
import re
import stat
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
)

# A triage reply is one short JSON line per claim. 4 MiB is far past any real
# reply and keeps a runaway one out of memory.
MAX_MODEL_OUTPUT_BYTES = 4 * 1024 * 1024
MODEL_TIMEOUT_SECONDS = 300
# Model names and aliases: haiku, claude-haiku-4-5, opus[1m], Bedrock and
# Vertex IDs. The first character can't be "-", so it is never read as a flag.
MODEL_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@\[\]-]*\Z")
# Paths that name an already-open descriptor, matched on the absolute path.
_FD_ALIAS_RE = re.compile(
    r"/dev/(?:std(?:in|out|err)|fd/\d+)|/proc/(?:self|thread-self|\d+)/fd/\d+"
)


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


def _terminal_safe(text: str, limit: int) -> str:
    """At most ``limit`` characters of untrusted text, as one inert line.

    Backslashes and every non-printable character (controls, bidi and other
    format characters, line separators, surrogates) are escaped, so the text
    can't move the cursor, reorder the line or pass for an escape it isn't.
    """
    out = []
    for ch in text[:limit]:
        if ch == "\\":
            out.append("\\\\")
        elif ch.isprintable():
            out.append(ch)
        else:
            out.append(ascii(ch)[1:-1])
    return "".join(out) + ("..." if len(text) > limit else "")


def _read_capped(stream, limit: int, sink: list[bytes]) -> None:
    """Keep the first ``limit`` + 1 bytes of ``stream`` and discard the rest.

    Draining to the end keeps the child from blocking on a full pipe.
    """
    sink.append(stream.read(limit + 1))
    while stream.read(65536):
        pass


def run_claude(prompt: str, model: str = "haiku") -> dict:
    """Run ``claude -p`` on ``prompt`` and parse the JSON object in its reply.

    The prompt carries tool descriptions written by the server under review, a
    prompt-injection vector, so the model runs with no tools and no MCP servers:
    the sweep only reads the prompt and answers. The prompt goes in on stdin,
    because Linux caps a single argument at 128 KiB, and ``--model=`` keeps the
    model name from being read as a flag. Errors never print raw model output.
    """
    if not MODEL_NAME_RE.match(model):
        raise ModelError("invalid model name")
    cmd = ["claude", "-p", "--strict-mcp-config", "--tools", "", f"--model={model}"]
    limit = MAX_MODEL_OUTPUT_BYTES
    out: list[bytes] = []
    err: list[bytes] = []
    with tempfile.TemporaryFile() as stdin:
        stdin.write(prompt.encode("utf-8"))
        stdin.seek(0)
        try:
            proc = subprocess.Popen(
                cmd, stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE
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
        detail = _terminal_safe(err[0].decode("utf-8", "replace").strip(), 300)
        raise ModelError(f"claude -p failed (exit {proc.returncode}): {detail}")
    if len(out[0]) > limit:
        raise ModelError(f"model output is over the {limit}-byte limit")
    text = out[0].decode("utf-8", "replace")
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        preview = _terminal_safe(text.strip(), 200)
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


def is_fd_alias(path: str) -> bool:
    """True if ``path`` names an open descriptor, such as /dev/stdout,
    /dev/fd/1 or /proc/self/fd/1. ``//dev/stdout`` counts too."""
    normal = "/" + os.path.abspath(path).lstrip("/")
    return _FD_ALIAS_RE.fullmatch(normal) is not None


def write_atomic(path: str, text: str) -> None:
    """Write ``text`` to ``path`` as UTF-8. Raises OSError or ValueError.

    A regular file, or a new one, is written to a temp file beside it and
    renamed into place, so a reader never sees a half-written file. A symlink
    is followed to the file it names, and an existing file keeps its mode.
    A descriptor alias (/dev/stdout and the like), and anything else that
    exists but isn't a regular file, such as a FIFO, is written to directly.
    A path that names a directory, or a new file whose directory is missing,
    is refused, as open() would refuse it.
    """
    if os.path.basename(path) in ("", ".", ".."):
        raise IsADirectoryError(errno.EISDIR, "path names a directory")
    try:
        st = os.stat(path)
    except FileNotFoundError:
        st = None
    # /dev/stdout redirected to a file stats as that regular file, but renaming
    # over it would detach the redirect, so a descriptor alias is written to.
    if is_fd_alias(path) or (st is not None and not stat.S_ISREG(st.st_mode)):
        # Append rather than truncate: on Linux, /dev/stdout reopens the file
        # a `>>` redirect points at. For a device or FIFO it's the same write.
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text)
        return
    # open() would fail for gone/../x.json; realpath() would not.
    if st is None and not os.path.isdir(os.path.dirname(path) or "."):
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT))
    target = Path(os.path.realpath(path))
    # A short temp name, so a long target name can't push it past NAME_MAX.
    tmp = target.with_name(f".vld8-{os.urandom(8).hex()}.tmp")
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
            write_atomic(args.out, text)
        except (OSError, ValueError) as exc:
            _fail(f"cannot write --out file: {getattr(exc, 'strerror', None) or exc}")
        v = result["validation"]["counts"]
        print(f"validated: {v}", file=sys.stderr)
    else:
        print(text)


if __name__ == "__main__":
    main()
