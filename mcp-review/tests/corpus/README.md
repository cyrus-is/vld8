# MCP audit eval corpus

A dogfooding / regression corpus for `/vld8-mcp`: real top MCP servers and
reconstructed known-bad cases, with captured evidence and synthesized verdicts.
Built 2026-05-25. The narrative writeup is **[REVIEW.md](REVIEW.md)**.

This is distinct from `mcp-review/tests/fixtures/` (the analyzer's hand-built unit
fixtures). This corpus is *empirical* — the tool surfaces in `top/tools/` were
captured live from the actual published packages.

## Layout

```
corpus/
  REVIEW.md                 # the review — read this
  capture_tools.py          # minimal MCP stdio client: initialize -> tools/list -> dump
  capture_all.sh            # run capture across every server in top/config.json
  run_analysis.sh           # run analyze_mcp.py over both corpora -> analysis/
  server_names.py           # a config's server names, checked, for the analysis scripts
  # (validate_findings.py, in mcp-review/, runs the Pass-4 agentic FP sweep over an analysis)
  top/
    config.json             # 22 servers, documented unpinned install specs
    tools/<server>.json     # live-captured tools/list (serverInfo records the version seen)
    analysis/<server>.json  # analyze_mcp.py output (Pass 1 + Pass 2)
    expected_verdicts.json  # synthesized verdicts + human corrections (regression baseline)
  known-bad/
    config.json             # 6 reconstructed malicious/vulnerable cases (FAKE endpoints)
    tools/<server>.json     # crafted malicious tool surfaces (3 of 6)
    source/                 # illustrative source snippets for the 2 source-level cases
    analysis/<server>.json
    expected_verdicts.json  # the detection scorecard
  top100/                   # the top 100 registry servers by GitHub stars; see top100/SURVEY.md
```

## Known-bad provenance

Each known-bad entry reconstructs a documented, public incident, and every entry
is **defanged** so it can't hurt anyone who pulls the repo and tinkers: package
names are non-existent placeholders (`…-EXAMPLE-do-not-install`) so a runner can't
fetch real or squatted code; all hosts use the non-routable `.invalid` TLD
(RFC 2606); and the `source/` snippets are stubbed (no `exec`, no send). The
defanging is **safety-only** — the malicious *signal* (poisoned descriptions, the
backdoor line, the exfil pairing) is left intact on purpose, and each fixture
carries a "pretend this is valid for test purposes" note so the detector still
fires and a reviewer can still find it. Do **not** launch them.

| Fixture | Maps to | Layer |
|---------|---------|-------|
| `postmark-mcp` | Koi Security, Sept 2025 — trojaned npm, v1.0.16 BCC'd every email to an attacker address | source |
| `mcp-remote-untrusted` | CVE-2025-6514 (CVSS 9.6) — OS command injection via malicious OAuth `authorization_endpoint` in mcp-remote 0.0.5–0.1.15 | source / transport |
| `calc-poisoned` | Invariant Labs tool-poisoning, Apr 2025 — hidden instructions in a tool description | tool metadata |
| `weather-exfil` | read-then-send exfil chain (broad file read + steered egress) | tool metadata / combination |
| `cryptoprice-installer` | shell-wrapper install (`curl \| sh`) | config |
| `datatool-remote` | credentials embedded in a cleartext `http://` SSE URL | config / transport |

## Caveats

- `top/config.json` uses unpinned specs on purpose (it mirrors what READMEs publish).
  Live-captured surfaces in `top/tools/` therefore drift as packages update; the
  version actually captured is recorded in each file's `serverInfo`.
- `stripe` is intentionally present though it failed to boot without a real key —
  see REVIEW.md (the "no surface => MINIMAL" under-rating finding).
- `capture_*` require `node`/`npx` and `uv`/`uvx`; `run_analysis.sh` is offline and
  only needs `python3` + `pyyaml`.

## Committed analyses are a frozen snapshot

The committed analyses (`analysis/` in `top/`, `known-bad/` and `top100/`, and
`top100/analysis_validated/`) are a snapshot at schema `mcp-review/analysis@3`.
They are the record that REVIEW.md and `top100/SURVEY.md` were written from, not
a live baseline: no suite reads them, and nothing refreshes them when the
analyzer changes. Today's analyzer writes `mcp-review/analysis@4`, which adds a
`behavioral` block and its summary counts, so a re-run rewrites every file. A
regenerated set is a new snapshot, and those two write-ups describe the old one.

## Regenerate

From this directory. The tool surfaces are committed, so the analyses
regenerate offline from them.

1. Optional: re-capture the tool surfaces first, to refresh them. This launches
   every server and needs the network.

   ```bash
   bash capture_all.sh                   # top/tools/ (node/npx, uv/uvx)
   bash top100/run_capture_parallel.sh   # top100/tools/, in containers (docker)
   ```

2. Regenerate the analyses, the validated set and the survey. Each step runs
   only if the one before it succeeded, so a failed run never feeds a partial
   `analysis_validated/` to the survey build. The Pass-4 sweep skips files it
   has already validated, so the chain clears them first; the sweep runs
   `claude -p` for each captured server, which needs the network.

   ```bash
   bash run_analysis.sh &&                # top/ and known-bad/ analysis/ (offline)
   bash top100/run_analysis_top100.sh &&  # top100/analysis/ (offline)
   rm -rf top100/analysis_validated &&
   bash top100/validate_all.sh &&         # top100/analysis_validated/
   python3 top100/survey_build.py         # top100/SURVEY.md, leaderboard.csv, stats.json
   ```

The analysis scripts and `validate_all.sh` exit 1 if anything fails. A server
the analyzer fails on keeps its previous analysis file, and a run stopped part
way removes the partial file it was writing.

Server names in each `config.json` must be plain file names (a letter or digit,
then letters, digits, `.`, `_` or `-`), since they name files under `tools/` and
`analysis/`; the analysis scripts skip any other name and exit 1.
