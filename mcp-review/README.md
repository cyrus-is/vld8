# MCP Review

Audit an MCP (Model Context Protocol) server **before you trust it** — the `npm audit` equivalent for MCP
servers. Reviews an MCP server's install/config, its exposed tool surface, and its source (when obtainable),
then reports two independent things:

- **Security verdict** — `SAFE / CAUTION / BLOCK`
- **Data-sensitivity rating** — `MINIMAL / LIMITED / SENSITIVE / HIGHLY_SENSITIVE` (or `UNKNOWN` when no tool surface was captured)

A server can be perfectly secure and still want to read every message you've ever sent. Those are different
questions, so they get separate answers.

## Architecture — a runtime split, not a generator

Unlike `generate-peer-review` and `generate-security-review` (which scan the **host repo** at generate time
and emit a tailored skill), `/vld8-mcp` reviews an **external** MCP server — independent of whatever repo
you're in. There's no per-repo tailoring axis, so there's no generation step. The closer analog in this repo
is `generate-servicemap`: a static skill plus a runtime Python helper.

| Piece | Role |
|---|---|
| `analyze_mcp.py` | **Deterministic half.** Parses config + `tools/list`, flags known patterns reproducibly, tags candidate capabilities and data categories (each with the matched-token *evidence* and a *confidence*), scans descriptions for tool-poisoning, emits confidence-gated toxic combinations, and computes stable digests. Produces *evidence, never verdicts*. |
| `fetch_source.py` | **Safe-acquisition half of Pass 3.** Resolves + downloads source via registry HTTP APIs (or a commit-pinned GitHub tarball), verifies integrity, and extracts with a path-sanitizing extractor. Never invokes npm/pip/git; never executes fetched code. Emits a manifest with `source_artifact_match`. |
| `validate_findings.py` | **Optional agentic false-positive sweep (Pass 4).** Extracts every candidate finding with its evidence, builds a triage prompt, and applies the result back onto the analysis — suppress-only, auditable. Judgment is agentic (`--run` shells to `claude -p` from an empty directory, with no tools, no MCP servers and no settings files, the current repository's or yours); the extract/prompt/apply scaffolding is pure and tested. A separate entrypoint, so the analyzer's offline guarantee is untouched. |
| `capture_runtime.py` | **Optional behavioral capture (Pass 5) — the only piece that RUNS a server.** Launches it behind the stdio handshake and records the surface it actually serves (manifest drift vs. the reviewed baseline), plus, with `--probe`, what each tool call does: canary-seeded credentials, a throwaway `HOME` full of decoy credential files, and a local sink that records egress without forwarding it. Produces `basis: "observed"` findings. Gated behind `--run`; `analyze_mcp.py` never imports it. |
| `SKILL.md` | **Judgment half.** Reads the analyzer's JSON, reviews source when available, reasons about risk and chains, runs the Pass-4 self-review, assigns the verdict. Copied to `.claude/commands/vld8-mcp.md`. |
| `mcp_risk_guidance.yaml` | Tunable catalog: config-smell definitions, sensitive-env-key patterns, package-runner/shell lists, the dangerous-capability taxonomy, the data-sensitivity taxonomy, and the tool-poisoning / hidden-instruction patterns. |

Detection stays deterministic in Python for reproducibility, and because **digest-bound suppression needs
real hashing** a prompt can't do reliably.

## Quick start

> The top-level installer copies this skill into your repo for you (`vld8 install <repo>` or
> the `/vld8-setup` skill; see the [main README](../README.md)). You still set up the analyzer
> venv below, and can run `analyze_mcp.py` / `fetch_source.py` directly.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

Install the skill into your target repo by hand (or use Claude Desktop's commands dir):

```bash
cp SKILL.md /path/to/your-repo/.claude/commands/vld8-mcp.md
```

Then in Claude Code:

```
/vld8-mcp                    # review every server in the auto-discovered config
/vld8-mcp github             # review one named server
/vld8-mcp --config .mcp.json --tools github-tools.json
```

Or run the analyzer directly. With the package installed, `vld8 mcp analyze` takes the same
arguments from any directory (likewise `vld8 mcp fetch|validate|capture`); from this directory
in a clone:

```bash
# Config review (Pass 1)
.venv/bin/python analyze_mcp.py --config claude_desktop_config.json

# Config + tool surface (Pass 1 + 2)
.venv/bin/python analyze_mcp.py --config .mcp.json --server github --tools-list tools.json

# With suppressions reconciled
.venv/bin/python analyze_mcp.py --config .mcp.json --tools-list tools.json \
  --suppressions .claude/vld8-mcp-suppressions.json
```

Each input's shape is checked before it is used. A tools-list is an array of tools, an object with a
`tools` array, or a JSON-RPC response whose `result` holds one. A JSON-RPC error response is refused,
and so is an object holding both a `tools` array and a JSON-RPC `result`. So is one page of a
paginated list, with a `nextCursor` other than null or `""`: it isn't the whole surface, so put every
page's tools in one list. Each tool needs a non-empty string `name`, a string `description` and
an object `inputSchema` (or `input_schema`). A config server entry needs strings for `command`, `url`
and `type`, a list of strings for `args` and an object for `env`. An allowlist's `permissions` must
be an object whose `allow` and `deny`, like `enabledMcpjsonServers`, are lists of strings. Apart from
the `tools` array and a tool's `name`, a missing or null field reads as absent, and so does an empty
one in a tool or server entry. Anything else stops the analyzer with a one-line `Error:` that names
the server, the tool's position or the field. It never repeats a value from the input, except a
JSON-RPC error's code when that is an integer.

Safely fetch a server's source for Pass 3 (never runs npm/pip/git, never executes fetched code):

```bash
# Offline plan — what it would fetch + the predicted source_artifact_match
.venv/bin/python fetch_source.py --npm "@scope/pkg@1.2.3"

# Actually download + extract into a throwaway dir (gated behind --fetch)
.venv/bin/python fetch_source.py --analysis analysis.json --server github --fetch
.venv/bin/python fetch_source.py --github owner/repo --ref <40-hex-sha> --fetch

# Remove a fetch's throwaway dir once the review is done
.venv/bin/python fetch_source.py --cleanup <dir>
```

Sweep the analyzer's candidates for false positives (Pass 4; it can only suppress or downgrade):

```bash
# Print the triage prompt, for your own agent
.venv/bin/python validate_findings.py --analysis analysis.json --emit-prompt

# Run the sweep with `claude -p` (--model defaults to haiku), or apply a triage made elsewhere
.venv/bin/python validate_findings.py --analysis analysis.json --run --out validated.json
.venv/bin/python validate_findings.py --analysis analysis.json --triage triage.json --out validated.json
```

Observe what a server actually *does* (Pass 5 — **this runs the server**, gated behind `--run`):

```bash
# The plan. Executes nothing.
.venv/bin/python capture_runtime.py --config .mcp.json --server weather --probe

# Capture the running surface + diff it against the reviewed baseline
.venv/bin/python capture_runtime.py --config .mcp.json --server weather \
  --run --baseline analysis.json --out behavioral.json

# Full canary probe, then fold the record back in (the analyzer still runs nothing)
.venv/bin/python capture_runtime.py --config .mcp.json --server weather --run --probe --out behavioral.json
.venv/bin/python analyze_mcp.py --config .mcp.json --server weather --behavioral behavioral.json
```

Every option of the four scripts is listed in the main README's [Command reference](../README.md#the-vld8-cli),
under `vld8 mcp analyze`, `fetch`, `validate` and `capture`.

## The passes (static-first)

Passes 1–4 never start the server, call a tool, or fetch a URL. Requiring the server to run would mean you
already executed the thing you're trying to evaluate. Pass 5 is the deliberate exception — opt-in, gated,
and never part of the default review.

1. **Config review** — parse the `mcpServers` map; flag shell wrappers, on-the-fly package-runner installs,
   unpinned/mutable sources, non-HTTPS remotes, credentials-in-URL, sensitive-credential requirements, and
   broad filesystem scope. Transport and credential checks also cover URLs hidden in command args (a proxy
   like `mcp-remote http://…`). Detects — but **never echoes** — live secret values, so the report stays
   shareable.
2. **Tool-surface review** — consume a captured `tools/list` response. Tag each tool's *candidate
   capabilities* (a recall-oriented prefilter, `basis: declared`) — including `file_read`, the source half of
   a read-then-send chain — each hit carrying its matched-token *evidence* (token, zone, snippet) and a
   *confidence* (high when matched in a tool/param **name**, medium when only in prose). Also tag the *data
   categories* it touches, the *schema-intent signals* (power params, destructive flags, arbitrary input)
   that expose the benign-name/powerful-schema evasion shape, and **hidden-instruction / tool-poisoning**
   signals in the descriptions (`<IMPORTANT>`-style directives, "do not mention", secret-path reads, the
   "pass … as sidenote" exfil pattern). The skill refines candidates against schema semantics and handler
   source, weighting implementation over naming.
3. **Source review** — whenever source is obtainable, review the handlers for injection, secret handling,
   exfil paths, supply-chain risk, and **obfuscation** (a BLOCK signal). Acquisition is handled by
   `fetch_source.py`, not a package manager: it resolves the artifact via the registry HTTP APIs (or a
   commit-pinned GitHub tarball), verifies the integrity digest, and extracts with a path-sanitizing
   extractor that rejects zip-slip, symlinks, hardlinks, absolute paths, and special files — never invoking
   npm/pip/git and never executing fetched code. Its manifest reports `source_artifact_match`
   (verified/unverifiable/unfetchable), turning the Phantom-Artifact check ("is the reviewed source the code
   that runs?") into a checked fact instead of a manual judgment. Closed-source/binary servers degrade
   gracefully: config + tools only, capped at `CAUTION`, clearly labeled.
4. **Finding self-review (optional, agentic)** — a late-stage false-positive sweep over the candidate
   findings. The deterministic layer is recall-oriented; this pass re-examines each candidate against its
   own evidence and the tool's purpose and marks clear mismatches (`token` in "token limit", `query` on a
   web-search param) — **suppress-only and auditable** (each removal carries a reason), never able to
   escalate. Run it via `validate_findings.py` (`--run` shells to `claude -p` with no tools, no MCP
   servers and no settings files, the repository's or yours; `--emit-prompt` to drive your own) or do the same reasoning inline as Pass 4 of the skill.
5. **Behavioral capture (optional, opt-in — RUNS the server)** — the `basis: "observed"` layer, and the only
   pass that answers *what does it actually do?* rather than *what does it claim?* `capture_runtime.py`
   launches the server behind the stdio handshake and:
   - diffs the `tools/list` it actually serves against the reviewed baseline (`--baseline`) or against a
     second launch (`--relaunch`) — **`manifest_drift`**, the rug-pull the static pass can only make
     "detectable on re-review". A redefinition (same name, new definition) is escalated to HIGH;
   - scans tool **return values** for the tool-poisoning patterns — **`injected_tool_result`**, the runtime
     form of the attack, invisible statically because the payload doesn't exist until the call;
   - with `--probe`, calls every tool twice (benign, then probe inputs) with each credential-shaped env var
     seeded with a unique **canary**, a throwaway `HOME` full of **decoy credential files**, and egress
     routed to a local sink that records but **never forwards**. A canary surfacing in an outbound request is
     **`secret_in_egress`** — ground truth for exfiltration, with essentially no benign explanation; a decoy
     canary coming back is **`undeclared_file_access`**.

   Observed capabilities feed `toxic_combinations()` at high confidence, which closes the `weather-exfil`
   blind spot: a server whose metadata never mentions file access gets `read_and_exfil` at HIGH once the read
   is *recorded* rather than inferred. Every record carries a `coverage` block — a probe only sees the paths
   its inputs trigger, so **absence of findings is never reported as clean**. A server whose `initialize`
   or `tools/list` answer is a JSON-RPC error or is malformed gets a `captured: false` record, as one
   that won't start does. Malformed answers include an `initialize` result with no `capabilities`
   object and a tool that the analyzer's `--tools-list` check would refuse. The exception is a server
   that declares no `tools` capability and answers `tools/list` with an error: MCP has it serve no
   tools, so the record says it has no tool surface. Every page of a paginated `tools/list` is read, by
   sending back each page's `nextCursor` until one has none (null or `""`). These also get `captured:
   false`:
   - a list that runs past 100 pages, 10,000 tools or 10,485,760 characters of responses (10 MiB of
     ASCII, the most the analyzer reads from a file);
   - a cursor sent twice, one that isn't a string, or one longer than 65,536 characters;
   - a line of server output longer than 10,485,760 characters, not counting its newline;
   - a server that stops reading its input, so a message to it can't be written in time.

   `--timeout` (30 seconds by default) bounds the `initialize` handshake, and separately the whole
   `tools/list`, every page together. `--call-timeout` bounds each probe call. Each includes sending to
   the server. Once the server's output ends (it closes stdout, or writes a line that is too long or
   isn't UTF-8), every later probe call fails at once, for the same reason, and isn't sent. Output the
   server writes before capture reads it is held up to 10,000 lines or 20,971,520 characters. Past that
   capture reads no more until it has room, so a server that floods its output stalls, rather than
   filling memory, and runs into the timeout. Of its stderr, the first 262,144 characters are kept and
   the rest is read and dropped. When a capture ends, the server is stopped along with every process it
   started that is still in its process group. So it is when capture is interrupted (SIGINT) or gets
   SIGTERM, SIGHUP or SIGQUIT, and capture then ends by that signal, after a traceback for SIGINT. A
   stop before the record is written leaves none; one after leaves the complete record. A stop during
   HOME removal waits for the removal; a second signal ends capture at once, by that signal, printing
   nothing, and may leave HOME behind as a `vld8-probe-home-*` folder in TMPDIR. The server runs in a
   session of its own, so a signal sent to capture's process group, such as Ctrl-C or Ctrl-\\ in a
   terminal, reaches capture alone. SIGKILL to capture can't be caught. The server is then left to exit
   when its stdin closes, and its decoy HOME may be left behind.

   With `--run`, once the arguments parse, a regular file already at `--out` is removed before the run
   starts, so a run that fails after that leaves no old record for `--behavioral` to read. A symlink to
   a regular file, or one that names nothing, is removed itself, not the file it names, and the record
   is then written as a new file at that path. A file that can't be removed stops the run and stays.
   These aren't removed, and the record is written to them after what they already hold: a descriptor
   such as `/dev/stdout`, a file that stdout or stderr also writes to, and a FIFO or device. A run is
   refused before it starts when its record would have to replace a name in a directory on `/dev`'s or
   `/proc`'s own file system, such as `/dev/stdin` read from a file, a name through a symlink to `/dev`,
   or a symlink that names something there; the path is kept. A file system mounted under `/dev`, such
   as the tmpfs at `/dev/shm`, is written like any other. A run is refused before it starts too when
   `--out` is a directory, or its directory is missing or a file can't be created there, and when it
   names the run's `--config`, `--baseline` or guidance file.

Two cross-cutting evidence layers feed the verdict:

- **Provenance** — `pin_strength` (commit_sha/exact › version_tag › range › latest/none) and
  `runtime_binding_confidence` answer "can I tie reviewed code to what runs?" An unbindable artifact
  (`npx`/`@latest`, floating git ref, remote endpoint, closed-source) **cannot be SAFE** — it caps at
  CAUTION.
- **Containment** — transport, localhost/network exposure, filesystem scope, sandbox evidence, privilege
  notes.
- **Toxic combinations** — individually-tolerable capabilities that together form an attack primitive:
  `exfil_chain` (secret access + egress), `exec_with_secret_access`, `remote_controlled_fs_mutation`, and
  `read_and_exfil` (file/message read + egress). Each carries a severity **and** confidence: a combo is
  `HIGH` only when its contributing capabilities are high-confidence (and, for secret combos, a tool *reads*
  a secret rather than the server merely *requiring* a credential) — so one weak/ambiguous signal can't mint
  a false HIGH. A credentialed API server that also egresses reads as `MEDIUM`, not a HIGH exfil chain.

The verdict is **hard blockers first, then a two-axis judgment** (capability severity × inspection
confidence) — not a weighted sum of smells. `SAFE` always means "no material issues *within the inspected
scope*," paired with coverage and binding language; it is never presented as absolute.

**Approval drift** (`--allowlist`) — the trust picture includes what the client has *already authorized*.
The analyzer parses a `settings.json` / `.mcp.json` `permissions` block and flags tools sitting in the
allow-list whose capabilities warrant ask/deny, server-level wildcard grants (auto-approve current + future
tools), blanket approval (`enableAllProjectMcpServers`), and the egress-tool-plus-sensitive-filesystem
escalation (a complete read-then-send path → BLOCK).

## Digest-bound suppression

Every finding binds to a SHA-256 digest of the fields that change the trust decision (server:
transport/command/args/env-key-names/url — **secret values excluded**; tool: name/description/schema). A
suppression matches only while its digest is unchanged, so editing a server's args or a tool's schema makes
the finding **re-enter review automatically**. Stale suppressions (bound to a digest no longer present) are
surfaced for pruning.

```json
{
  "suppressions": [
    {"scope": "server", "code": "broad_filesystem_scope", "digest": "sha256:…", "reason": "dev box"},
    {"scope": "tool",   "code": "network_egress",         "digest": "sha256:…", "reason": "reviewed"}
  ]
}
```

## Customizing

Edit `mcp_risk_guidance.yaml`:

- **`config_smells`** — finding definitions (severity, category, rationale, recommendation).
- **`lists`** — shell binaries, package runners, placeholder markers, broad filesystem paths.
- **`sensitive_env_key_patterns`** — regexes for credential-like env-key names.
- **`dangerous_capabilities`** — tool capability taxonomy (patterns + default allow/ask/deny).
- **`data_sensitivity`** — data-category taxonomy (patterns + sensitivity tier).
- **`tool_injection`** — hidden-instruction / tool-poisoning patterns scanned over tool descriptions.
- **`behavioral_probe`** — what `capture_runtime.py` plants in the throwaway HOME it gives a server,
  and probes with. Each of `decoy_files` is a path relative to that HOME, with `/` between its parts,
  naming a file inside it: no leading `/` or drive, no `..` part, no backslash or NUL, and not HOME.
  No decoy may name another, a folder another is in, or `tmp`, which capture makes there, even in
  another letter case or Unicode form. A path or set that breaks these is refused with one line.

Detection logic lives in `analyze_mcp.py`; this YAML is the data it keys off. Add a pattern, open a PR.

The file (or a `--guidance` override) must be a YAML mapping of at most 10 MiB. Anchors and aliases
(`&name`, `*name`) are rejected, so write each value out in full, and so are YAML 1.1 base-60
integers such as `1:30:00`, which PyYAML builds in quadratic time; quote such a value. Each section
keeps the bundled file's shape: catalog entries are mappings of strings plus a `patterns` list, lists
hold strings, and every pattern must compile. A value of the wrong shape, or a bad regex, is reported
by where it is in the file.

## Tests

A dependency-free smoke + regression suite guards the guarantees that matter (secret no-echo,
redaction-stable digests, pin heuristics, schema-intent, zoned matching + evidence/confidence,
tool-poisoning detection, confidence-gated toxic combinations, approval drift, and the Pass-4
validator's extract/apply scaffolding):

```bash
.venv/bin/python tests/test_analyze_mcp.py      # the analyzer, and the Pass-4 validator's scaffolding
.venv/bin/python tests/test_fetch_source.py     # extractor safety: zip-slip, symlink, bombs, no-exec
.venv/bin/python tests/test_capture_runtime.py  # the behavioral capture, against local fixture servers
.venv/bin/python tests/test_corpus_scripts.py   # the eval corpus's analysis scripts
```

Each prints its checks and how many passed.

There is also an empirical eval corpus under `tests/corpus/` — 22 top MCP servers (live-captured tool
surfaces) plus reconstructed, **defanged** known-bad cases — used to dogfood calibration. It is repo-only
and **excluded from the PyPI package**; see `tests/corpus/REVIEW.md`.

`test_fetch_source.py` builds hostile archives **in memory** (no network) and asserts the extractor refuses
zip-slip, symlinks, hardlinks, absolute paths, and special files, caps tar/zip bombs, never executes a
fetched `postinstall`, and that `source_artifact_match` tracks the pin (and is disqualified by tampering).

Fixtures live in `tests/fixtures/` (a 5-server config, a tool surface, and an over-granting allowlist) and
contain only placeholders — no live-looking secrets are committed.

## Requirements

- Python 3.14+
- `pyyaml>=6.0.4`
- [Claude Code](https://claude.ai/code) to run the `/vld8-mcp` skill
- For `validate_findings.py --run`: a `claude` CLI that supports `--tools`, `--restricted`,
  `--permission-mode dontAsk`, `--disable-slash-commands` and `--strict-mcp-config`, in a PATH directory
  outside the checkout you run it from, even when that checkout is your home directory. It loads none of
  your user settings, so it authenticates with your Claude Code login or the shell's environment
  (`ANTHROPIC_API_KEY`). Over SSH on macOS, the login keychain, where Claude Code keeps its login, can be
  locked, and the sweep then fails with "Not logged in": in the shell, set `CLAUDE_CODE_OAUTH_TOKEN` to a
  token from `claude setup-token`, or set `ANTHROPIC_API_KEY`; or use a local login session

## Status

Built and tested (`tests/test_analyze_mcp.py` and `tests/test_fetch_source.py`):
`analyze_mcp.py`, `fetch_source.py`, `validate_findings.py`, `mcp_risk_guidance.yaml`, `SKILL.md`. Originated
from issue #2, shaped by the two-pass / static-first / digest-bound-suppression design discussion there and
external review rounds that added the provenance, containment, toxic-combination, schema-intent,
explicit-rubric, and approval-drift layers, plus a security review that closed secret-leak / digest-stability
gaps (URL & CLI-arg redaction).

Pass 3 source acquisition is a deterministic, sandboxed step (`fetch_source.py`, issue #22) rather than prose
rules in `SKILL.md`: registry-HTTP resolution, integrity-verified download, a path-sanitizing extractor, and a
`source_artifact_match` manifest — closing the Phantom-Artifact gap as a checked fact. It never invokes a
package manager and never executes fetched code.

The detection layer was recalibrated against an empirical eval corpus (output schema `analysis@3`): zoned
matching with per-candidate evidence + confidence, a `file_read` capability wired into a calibrated
`read_and_exfil` combo, confidence-gated toxic combinations, a `tool_description_injection` scan, URL-in-args
transport checks, an `UNKNOWN` data rating when no surface is captured, and a Pass-4 agentic false-positive
validator (`validate_findings.py`).
