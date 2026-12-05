# Design: a code-first review engine

**Status:** v2 (2026-11-24), approved by Cyrus when #122 merged on 2026-11-25. Approving it was the design review, per `ENGINEERING.md`. Its §17 recommendations still need decisions and records (#174).
- v1 went through an independent design review, with the verdict "adopt with changes". This version takes those changes and Cyrus's answers to the review's questions.
- It builds on the restructure plan (`docs/plans/2026-11-23-restructure.md`) and replaces the shape of roadmap releases 2.1–2.4. §15 has the new order.
- **Revised 2026-12-04:** Cyrus approved a `listener` fact kind (§6) and candidate listeners in the crawl (§7, §15). After a design review he chose its model: a fact observes only the source text of its arguments, every literal is a derived reading labelled by its source, local servers are listeners too, and the crawl rules on what binds. The map field that records them, `listeners[]` (§7), is recommended as D17 (§17).

**What this supersedes in the restructure plan:**
- `vld8 context` (plan §4, §7) becomes part of `vld8 review prepare`.
- Rendering the report from JSON lands with 2.1's flag, not the 2.2 flag (plan §9).
- `.vld8/findings.json` in the worktree (plan §4) moves to the state directory (§6).
- The weekly release cadence (plan §7) follows the roadmap's release train.
- The stage table (plan §4) becomes the three verbs (§1, §9).

**Priority (Cyrus, 2026-11-24):** this conversion is the main line of work. The goal is an engine that is built, tested, validated and resilient. A fast mode that reaches quality sooner should speed up the autonomous build loops that use vld8.

## 1. In one page

**vld8 finds the issues, with code and a model together.** Today a model builds the service map, a model reads it, and every review step is prose in a 60 KB generated prompt. In this design:
- **vld8's code** handles everything with one right answer:
  - checking out the change and sizing it;
  - choosing the checks that apply;
  - extracting facts and comparing them before and after the change;
  - finding issues that code can prove;
  - listing the candidate sites a model must judge;
  - checking the model's output and rendering the report.
- **vld8's prompt** handles judgment: ruling on every candidate, the open-ended pass, intent, absence, severity by need, naming classes and choosing where to fix them. Any model can run it, Claude Code or another agent, but the instructions, checks and rubric are always vld8's.
- **vld8's code merges both sets of findings.** Every finding is labelled with its source (code, model or both), and every citation is checked against the code.

**Three verbs:**

```
vld8 review prepare  ──▶  vld8's lens prompt, run by any model  ──▶  vld8 review report
(code: checkout, size,     (judgment: rule on every candidate,        (code: merge, check accounting
 route, facts, diff,        open-ended pass, classes, fixes)           and citations, rubric form,
 code findings,                                                         verdict, classes, recurrence,
 candidates, packet)                                                    render, exit code)
```

**A fast tier** runs `prepare` alone: code findings only, in seconds, with no model. It's for a loop to run after a build and before its gate or model review, or for a pre-commit hook.

## 2. Problem

**A model at both ends.**
- The map is crawled by a model and read as prose.
- Every review step is prose, including the ones with one right answer.
- A review takes minutes even for questions code could settle in seconds.
- Nothing runs without a model.

**Reviews stop early, and a clean review says nothing.** Evidence from a private build loop that runs review and fix cycles unattended:
- Across its parseable history, 38 of 82 reviews that asked for fixes reported exactly one blocking finding, and re-reviews averaged 1.67. The 42 reviews still on disk show the same share: 12 of 28.
- Narrow fixes caused 16 of the 25 findings that came back after a fix.
- One change spent six reviews on one defect class. A sensitive-data class reached test-failure output through five different routes, and each route was found by a new kind of test injection, not by searching more sites.
- No review said what it had checked. vld8's own pre-flight table says "Do not list passing checks."

**Generic fast checks barely speed loops up; better first reviews and repo rules do.** Two more private loops were measured, both building Swift apps:

| | Loop A (1 month) | Loop B (5 weeks) |
|---|---|---|
| Findings that need judgment | 77% of 443 P1/P2s | about 89% of 2,283 |
| Rounds a code-only tier could have removed | 16 of 179, about 7% of fix time | 1 of 329, about 1.5% of item wall time |
| Where the time goes | fix cycles (median 39 min) and builders' gate, test and simulator time (about half their span) | fix cycles plus a CI re-run after each push (median 61 min) |
| Recurrence | mostly judgment classes; fixes often caused the next round's findings | 323 of the 365 findings that were still open or came from the previous fix needed judgment |

- **Both loops built their real fast tier in the slow lane.**
  - Loop A has about 170 rules in 31 source-text test files, on a hand-written lexer. One was bypassed by a type alias.
  - Loop B has about 138 census, pin and wiring test files inside an 8-minute test stage. Three P1 census failures surfaced only when someone ran the full suite.
- **So the fast tier's value is running a repo's own rules in seconds before review** (§8.1), plus a short list of checks every loop rebuilt (§8.2). Speed comes mostly from fewer rounds: better first reviews (G2) and reviewing the fix's delta (§11).
- CI re-running trees that already passed costs more than any of this. That's each loop's own fix, not vld8's.

**The map can't hold some systems' most important edges.**
- A crawl of a private repo produced 80 valid edges. 24 of its 26 `infrastructure` edges were really process or IPC edges.
- Security observations landed in free-text notes.
- Staleness and `manual_override` handling are prose instructions that no code enforces.

**The phases are fixed.**
- Phase 0 always runs the toolchain itself, even when a two-hour gate has already run.
- There's no re-review input.
- A repo can't add its own pass without forking the generator.
- Only Claude Code can run the reviews.

## 3. Goals

| # | Goal | Measured by |
|---|---|---|
| G1 | **Every step with one right answer runs as code**; the model does judgment only | #118's inventory: every step labelled, every code step tested |
| G2 | **Accounting, not a claim of exhaustiveness.** Code lists candidates and every one gets a ruling; the open-ended pass stays; the report names what each candidate list can't see | The replay (§15 Phase 0); then sites found per class against ground truth, and class recurrence in a loop |
| G3 | **A fast tier that runs the repo's own rules and vld8's code findings in seconds, before review,** with no model | Rule failures caught before review and CI rather than in the full suite; wall time on the largest consumer repo. The main speed lever for loops is fewer rounds (G2, §11), not this tier |
| G4 | **The map is a database you can check against the code.** Every edge carries evidence; drift is computed | Edge recall against a labelled set; drift found when cited code changes |
| G5 | **Flexible phases without a fork.** Outside evidence, prior findings, a consumer's own runner and extra passes | A loop runs it with its own gate result and runner, plus one added pass |
| G6 | **Everything machine-readable, and every report says what was checked** | Findings JSON validates; the coverage table lists every applicable check and candidate list |
| G7 | **Resilient:** deterministic code stages, graceful degradation, and safety on untrusted PRs | §12's failure tests pass |
| G8 | **The plan's commitments hold:** evidence rubric, suppress-only validator, storage split, preview flags, held-out gates | No regression on each milestone's eval |

**Non-goals:**
- **Rebuilding CodeQL's per-language data flow.** vld8 reads SARIF from tools that do it, and its own facts stay syntactic.
- A fix stage.
- Replacing linters. vld8 runs them, or reads their results.
- A custom query language.

## 4. Prior art

- **CodeQL**:
  - *How it works:* extracts each program into a database, queries it with QL, and keeps framework knowledge in libraries.
  - *Taken:* extract once and query many times; provenance on every fact; framework knowledge kept as data.
  - *Not taken:* its semantic model. As GitHub's terms read, analyzing private code needs a paid licence; SARIF ingestion covers repos that already run it.
  - *What it leaves to vld8:* CodeQL sees inside one program. The system level (one service's call landing on another's route, a shared datastore, a launch as another user) is the service map's job. The map is CodeQL's database one level up.
- **A code-only engine** (an outside design):
  - *Taken:*
    - routing by the map;
    - two tiers;
    - the cache key `(file hash, rule version, map slice hash)`;
    - rules that declare where they apply;
    - diff-aware reporting;
    - deterministic ordering;
    - suppressions that need a reason;
    - **acting as an orchestrator** that runs existing analyzers with vld8's rule selection and reads their SARIF, instead of rewriting single-file pattern checks;
    - **import and caller facts.**
  - *Not taken:* code-only judgment.
- **The MCP reviewer, in this repo, is the working precedent:** code emits candidates with evidence, a model judges them, and code applies a suppress-only result (`mcp-review/validate_findings.py`).

## 5. What code finds, and what the model finds

| Source | Examples | Reported as |
|---|---|---|
| **Code findings** (exact proofs) | **Known-bad dependencies** (OSV against lockfiles). **Results of linters and SARIF tools,** run with the base ref's config (§10). **Rule-pack violations** (§8.1): the repo wrote the rule, so a match is the finding (`basis: "written rule"`) | Findings, `source: code` |
| **Candidates** (code can say where, not whether it's wrong) | **Departure from a followed pattern:** two or more sites follow a pattern and a new one doesn't, such as every route carrying auth middleware except the new one. Health checks and login routes depart on purpose, so the model judges. **The change's effect on the system,** from comparing facts before and after: a route added with no auth, a new process launch, a sensitive value read in a test role, an edge the map doesn't have, a new listener or one whose bind scope widens. Plus: a launch whose argv may carry outside input (`shell=True` needs user input in the command to be a finding); a `raise` inside an `except` whose frame holds a sensitive name; a test double that may ignore its arguments; every path to a sink, so the guards can be compared | A list the model must rule on, item by item |
| **Model findings** (judgment) | absence, intent, severity by need, a guard that can't fail, a class's rule and fix site, the open-ended pass over the change's risk list | Findings, `source: model` |

**How the two sets merge in `report`:**
- A finding reached by both halves is labelled `source: both`, which is strong evidence.
- The model can dispute a code finding only with a stated reason, and the dispute stays visible.
- Code checks every model citation (that the file, line and quoted text exist) and rejects one that doesn't.
- Code checks the rubric's form: an ISSUE with no `basis` (one of the six the findings contract defines) is downgraded to a CONCERN.
- **Accounting:** every candidate must come back as part of a finding or dismissed with a reason. Output that leaves a candidate unaccounted is rejected, and the run says so. That turns "rule on every candidate" from a request into a check.
- **Candidate scope and cap, by mode:**
  - Modes 1 and 2 (a diff): candidates in the changed hunks plus the callers of changed symbols.
  - Modes 3 and 4 (a component, the whole repo): there's no base to diff against, so each check gets a cap, ranked by risk.
  - In every mode, candidates beyond the packet's budget are listed as unruled in the coverage table, and the run is marked partial. They're never silently dropped.

**Code groups candidates as a proposal.** Clustering by check and by shared sink or fix site is a suggestion the model may merge or split. One defect class can reach output through several routes, and many unrelated launches can share a sink.

**The open-ended pass stays,** with no candidates. A check proves only its exact pattern, never the whole class (`generate.py`'s rule), and the reviewer still hunts for siblings. The coverage table names each candidate list and what it can't see. Each gate also requires that findings with no check behind them don't drop.

## 6. Facts

**They're a private cache, not a second map.**
- **Where:** `<git-common-dir>/vld8/facts.db` (SQLite), so state never lands in the worktree, and worktrees of one repo share it. A `--state-dir` flag overrides the location.
- **Every run output lives there too:** `prepare.json`, `prompt.md` and the findings JSON go under `<git-common-dir>/vld8/runs/<tree id>/<run id>/`. This supersedes plan §4's `.vld8/findings.json` in the worktree. `triage.json`, which holds a person's decisions, stays checked in.
- **Concurrency:** parallel runs from several worktrees share the cache. SQLite runs in WAL mode with a busy timeout, each run writes in its own transaction, and runs never share an output directory.
- **What it holds:** only `source: code` rows, rebuildable from the code. Human and model content stays in `servicemap.json`.
- **Columns are split by kind.** *Observed* columns (file, line, the call, its arguments as source text) are certain. *Derived* columns are labelled with their method and confidence, never 1.0 by default: sensitivity from a name, `public`, `auth_mechanism`, whether a double `ignores_args`, the file's role. A literal in the code is observed as text; that it is the value in effect at runtime is a derived reading, since config, the environment or a later write can replace it. Listener facts define the reading sources (below); other kinds adopt the same sources when their extractors are built.
- **Component is not a fact.** It's an interpretation, so it lives in the map, and facts don't carry it.
- **Fact keys:** `(extractor id, file path, a normalized anchor such as the enclosing symbol plus a kind-specific signature)`. The file hash goes in the cache key, not the identity, so an unrelated edit in a file doesn't make every fact in it new.

**Fact kinds, first set:**

| Kind | Observed | Derived |
|---|---|---|
| `endpoint` | method, path, handler symbol | auth mechanism, public |
| `call_out` | client call (including a raw socket connect or dial, and a connect call whose callee serves both network and local families), target expression | resolved target, channel |
| `db_access` | driver call, DSN source expression | mode, store |
| `spawn` | call, argv expression, literal program if any | program, as_user, via (sudo, launchd, shell) |
| `ipc` | connection calls whose callee is local only (a unix-domain socket, named pipe or XPC API), stdio, signal sends and handlers | channel (`unix_socket`, `pipe`, `xpc`, `stdio`, `signal`), channel role |
| `listener` | the call that opens a listening endpoint (a TCP or UDP socket, an HTTP or gRPC server, a unix-domain socket, a named pipe or an XPC listener), and the source text of its address, port, socket-family and socket-type arguments | protocol (`tcp`, `udp`, `http`, `grpc`, `unix_socket`, `fifo`, `named_pipe`, `xpc`, `unknown`); readings of the address, port and family, each a literal with its source (`literal`, `embedded`, `linked`, `default`); bind scope as written (`loopback`, `all`, `specific`, `local`, `unknown`) |
| `env_read` | name | sensitivity |
| `import` / `call` | module, symbol, call site | callers of a changed export |
| `test_double` | double construction, assertions on it | ignores_args |
| `tool_result` | tool, rule, status, scope, **tree id** | — |

**Listeners:**
- **A `listener` fact records what the code says, never what runs.** The address a socket binds at runtime can depend on config, the environment, a command line, another write to the same variable, or a server started some other way (`flask run` skips `app.run`). Syntax can't settle that, so no column claims it. The crawl rules on it (§7).
- **One fact per call that opens a listening endpoint,** network or local. A call that binds, listens or accepts on a named endpoint is a `listener`; `ipc` keeps the connecting side, stdio and signals. The anchor is the call that carries the address or name, such as `net.Listen("tcp", addr)` or `sock.bind((host, port))`. When no call carries it, because it's set through a struct or config field or left to a framework's default, the anchor is the call that starts serving, or for a local server the call that creates it. A later listen, serve or start call folds into the fact when code can link the two.
- **Observed: the call, and its address, port, socket-family and socket-type arguments as source text,** whether that's `"127.0.0.1:8080"`, `os.getenv("HOST", "127.0.0.1")`, `cfg.addr` or `AF_UNIX`.
- **Derived: readings.** A reading is a literal host, port, endpoint name or socket family that code found for the listener, labelled by where it sits. A named constant the model lists (`AF_UNIX`, `INADDR_ANY`) counts as a literal:
  - `literal`: the part of the argument that supplies the value is only literals, as in `"127.0.0.1:8080"`, or the host in `sock.bind(("0.0.0.0", port))`;
  - `embedded`: a literal in a fallback or choice form inside the argument, such as an environment default (`os.getenv("HOST", "127.0.0.1")`), an `or`, `||` or `??` operand, a conditional's branches, or a property beside a spread (`{host: "127.0.0.1", ...opts}`);
  - `linked`: a literal outside the argument, in an assignment or a struct or settings field that syntax links to it;
  - `default`: a framework model's default, when the code sets no value.
- **Code records every reading and doesn't choose between them.** A variable assigned in two branches gives two `linked` readings. Code doesn't work out which write reaches the call, or whether a decoder or a settings loader replaces a field.
- **Models name what code reads, and anything else gets a safe default.** A framework or language model lists the calls that open a listener, the argument shapes that isolate one value (a separate argument, a tuple element, a property of an object literal with no spread), and the forms whose literals are readings. In any other shape, the whole argument supplies the value. A literal in any other position gives no reading: `"HOST"` in `os.getenv("HOST", "127.0.0.1")` is a name, not an address. A call no model lists isn't a fact; §7 reports it as a blind spot. Each model has fixture tests (§13).
- **Bind scope as written** comes from the readings. Each literal host reads `loopback`, `all` or `specific`, and the fact takes the widest (`all`, then `specific`, then `loopback`), or `unknown` when no reading is a host. A listener whose protocol is local (`unix_socket`, `fifo` or `xpc`) reads `local`. A Windows named pipe (`named_pipe`) reads `unknown`, since it can accept remote clients. Every other protocol, `unknown` included, is a network protocol. Scope is about the interfaces the code names, not whether a deployment publishes the port.
- **Protocol** comes from the callee where the model fixes it (an HTTP server, `NSXPCListener`), otherwise from the family readings, which combine the family and the socket type (`"tcp"`, `"unix"`, `AF_UNIX` with `SOCK_DGRAM`). It's `unknown` when there's no family reading or the readings conflict, as in `net.Listen(network, addr)`, `AF_UNIX if x else AF_INET`, or a socket a service manager hands over. The fact is a `listener` either way.
- **A reading's method is its source.** Each source has one fixed confidence, below 1, and no rule adjusts it case by case. A bind scope carries the confidence of the reading it comes from, and a protocol or a `local` scope that rests on a family reading carries that reading's; a protocol the callee fixes is read from the call itself, so it counts as a `literal` reading and carries that confidence. When readings from different sources give the same widest scope, it carries the highest of their confidences. `unknown` carries none.
- **Keys leave out the argument text and the readings,** so a rebinding from `127.0.0.1` to `0.0.0.0` reads as one altered listener, not as one removed and one added. A listener is altered when its argument text, protocol or readings differ.
- **#131 drafts the exact rules** for anchors, linking, keys and before-and-after pairing. They're settled when the extractors are built.

**Comparing the facts before and after a change** (base against head) gives the change's risk list: what it adds, removes or alters in each kind. It feeds both the code findings and the model's open-ended pass.

**Some facts need more than syntax.** In one consumer, a launch's argv is built by one function and spawned by its callers, so no syntactic query yields `program` or `as_user`. Such a site is a candidate and an interpretation question, never a confident fact.

## 7. The service map

`servicemap.json` stays complete and readable on its own: on GitHub, across repos, and for stacks with no extractor.

**Schema 1.2 (additive; old maps keep validating):**
- **New edge types:**
  - `process`: program, as_user, via, environment (inherited or built from nothing), and the data passed in argv or stdin;
  - `ipc`: channel (unix_socket, stdio, pipe, signal) and how the channel authenticates;
  - `file`: a shared control file or directory used as a channel.
- **Network calls made through a CLI** (`gh`, `git`, `docker`) are `http` edges with a `via` field.
- **Container mounts** are recorded on `process` edges, or on infrastructure edges.
- **Capability grants** (sudoers rules, tool allow-lists, command allow-lists) are terrain: authorization recorded as business rules (2.4), not edges.
- **Every edge and component can carry `evidence[]`:** each entry is a repo, a file, a line range and a content hash of those lines.
  - `vld8 map validate --check-evidence` recomputes the hashes.
  - Before calling a citation drift, it looks for the hashed lines elsewhere in the file. If they moved, it reports them as moved rather than drifted.
  - Citations in other repos of a multi-repo map are reported as unverifiable here.
  - A crawl of a private repo already cited file and line for 31 of 80 edges, and every citation resolved.
- **Findings never go in the map.** The crawl skill writes observations to the findings JSON, and `vld8 map validate` warns when notes look like findings.

**2.4's map schema revision (additive)** gives `service` and `app` components `listeners[]` (D17), and adds `xpc` to the `ipc` edge's `channel` values, which the map validator checks. Today the only port field is `container.exposed_ports`, read from a Dockerfile. Each `listeners[]` entry is the crawl's ruling on one listener, and it shows what each value rests on:
- `protocol` (required): the most specific known, from §6's list (`tcp`, `udp`, `http`, `grpc`, `unix_socket`, `fifo`, `named_pipe`, `xpc` or `unknown`). `unix_socket`, `fifo` and `xpc` are local; every other value is a network protocol;
- `bind_scope` (required): `loopback`, `all`, `specific`, `local` or `unknown`. When the repo's evidence supports more than one, such as a loopback fallback in code and `0.0.0.0` in a compose file, it's the widest, and `evidence[]` cites both. It rests on `address`: the scope is what `address` reads, or `local` for a local protocol, or `unknown` when `address` has no value;
- `address` (required for every protocol that isn't local, `unknown` included) and `port` (optional), each an object. `address` holds the value that sets `bind_scope`, the widest when values disagree, so the scope rests on that value's source and text:
  - `value` (optional): the host or interface address (`0.0.0.0`), or the port number. A local server's address is its socket path, pipe name or service name;
  - `source` (required): what the value rests on. `literal`, `embedded` and `linked` mean what they mean on a fact's readings (§6). `default` is a framework's or tool's documented default when nothing in the repo sets the value, such as gunicorn with no `--bind`, which covers a framework model's default. `config` is a config or deployment file, an environment setting or a command line in the repo. `unknown` is the default for anything that fits none of these: a value that rests on none of them is kept, with its `expr`, and `value` is left out when there is none;
  - `expr` (optional): the source text the value was read from: the call's argument text for `literal` and `embedded`, the linked assignment or field (`Addr: "0.0.0.0:8080"`, `HOST = os.getenv("HOST", "0.0.0.0")`) plus the call's argument text when there is one for `linked`, the config line for `config`, and the command or call that relies on it for `default`. It's required for every source except `literal` and `unknown`, so the map reads alone: `127.0.0.1` beside `os.getenv("HOST", "127.0.0.1")`, or `0.0.0.0` beside `${HOST:-0.0.0.0}`, isn't a fixed address;
  - When values disagree, `port` comes from the same source as `address` if it has one, otherwise from the highest-confidence source. When two sources give the same value, the field carries the higher-confidence source;
- `confidence` (required), as on endpoints and connections: the crawl's confidence in the entry, by its scoring guide. `source` says what each value rests on, so the number doesn't have to;
- `evidence[]` (required): where the listener was found, whether code, config or a process file;
- `tls` (optional): when known.

**Using facts in the crawl (2.4):** code hands the crawl two candidate lists. The crawl must account for each candidate (record it, or say why not), and can add edges, components and listeners code can't see.
- **Candidate edges,** from §6's `call_out`, `db_access`, `spawn` and `ipc` facts.
- **Candidate listeners,** from `listener` facts. Each candidate carries the call, its argument text, its readings, its protocol and its bind scope as written (§6). A metrics port, a debug server, a helper daemon's socket or a worker that serves a port is a trust boundary the map should show, even when nothing declares it.

**How code builds the listener list:**
- **When:** after the crawl's Phase 1, including 1a and 1b, against the components that crawl found in the repo it's crawling. The checked-in map may be missing (on a first crawl) or stale. The crawl hands its Phase 1 list to a `vld8 map` command, which 2.4 names. The command first extracts facts for every file in the tree, since the cache may hold only changed files.
- **Owners:** code proposes owners for each listener when it can. It looks first at the components, of any type, that most closely hold the listener's file by path, and proposes each `service` or `app` among them. If none is one, it proposes each `service` or `app` whose code reaches the anchor call through §6's `import` and `call` facts. A listener with several owners is a candidate for each one's `listeners[]`.
- **A listener with no proposed owner is still a candidate.** One outside every component is a candidate component, since nothing in the map runs it. One inside a library has its owner unknown, such as a server a framework registers.
- **The owner is a proposal,** like code's grouping in §5. A directory isn't a process boundary, so the crawl may record a listener as its own component, such as a second binary under its owner's `cmd/debug/`, and say why.
- **Listeners in test, fixture, example or vendored files** are grouped as proposed dismissals, which the crawl confirms in one ruling or breaks up. Until the file's role (§6) lands in 2.5, code goes by path patterns.
- **Recorded** means code can check it: a `listeners[]` entry whose `evidence[]` covers the anchor call, on an existing or new `service` or `app` component. A listener with several owners is recorded on each, or dismissed for each with a reason.
- **#141 drafts the exact rules:** the path match and its ties, the caller walk, the path patterns, and owners for grouped listeners. They're settled when 2.4 is built.

**What the listener list can't see.** The crawl reports these with its candidate lists (#141 settles where):
- anything that runs without a bind, listen or serve call: queue workers (Celery, Sidekiq, RQ), scheduled jobs (crontabs, systemd timers), serverless and convention-defined functions (Next.js `app/api/`, Vercel, Netlify, Firebase), and infrastructure defined in code (CDK, Pulumi, SST);
- servers whose bind isn't in the repo's code: an app server started from a command line or config (gunicorn, uvicorn, puma, `next start`, a Dockerfile `CMD`, a compose `command:`), a framework that starts its own server (Spring Boot's `server.port`), or a listener inside a dependency;
- listen or serve calls no framework or language model lists, since models cover Tier 1 only (§16);
- process-manager files (`Procfile`s, systemd units, launchd plists, supervisord programs) and Apple extension points;
- files in a language with no extractor (§12).

These are the crawl's to find from text, and #209 adds most of that to the map skill. A listener inside a dependency, or a port a framework reads from its config, stays off code's list until a framework model covers it.

## 8. Checks

The guidance YAML gains these fields, each added when a check's query lands, not all up front:

| Field | Meaning |
|---|---|
| `kind` | `code`: matches are findings. `hybrid`: matches are candidates. `model`: judgment over the packet |
| `applies_to` | languages, frameworks, roles, component tags |
| `tier` | `fast` (code only) or `deep` |
| `query` | tree-sitter query, stdlib `ast` visitor, SQL over facts, or the name of a linter or Semgrep rule run through orchestration |
| `judge` | for `hybrid` and `model`: the question the model answers |
| `proof` | how a finding is shown real: a test, a probe, a query, a canary |
| `blind_spots` | what the candidate list can't see; printed in the coverage table |

**Corrections from the review:**
- `shell=True` is `hybrid`, not `code`: the finding needs user input in the command, and ruff S602 already owns the bare pattern.
- **Secrets in failure output is `hybrid` with a proof.** Candidates are what syntax can list: functions whose frame holds a sensitive name, each `raise` inside an `except`, and launches passed such values. The proof is a canary probe that runs the failing paths and searches the output, reusing the approach of `mcp-review/capture_runtime.py`. Syntax can't see every route, so the probe is what closes the class.
- **A class is closed when its proof passes,** not when its query stops matching. A hybrid check's candidates remain after a correct fix.

**Check Performance becomes data.** The router knows which checks applied, and each records whether it ran, its candidates, its rulings, its findings and its false positives. The report lists every applicable check and candidate list, including those with nothing found, plus their blind spots.

### 8.1 Repo rule packs

**A repo's written rules, run as code in seconds.** Today they live in slow test suites built on hand-written lexers (§2). They're declarative rules in the guidance schema, loaded only from the trusted base (§10). Their findings cite the rule, with `basis: "written rule"`: the repo wrote it down. First rule shapes:
- **Call boundaries:** only these functions or modules may call X ("only the repository layer opens database transactions").
- **Placement:** a literal or symbol appears only in file F; code matching P stays inside `#if DEBUG` or a named guard.
- **Banned API, required helper:** "use `canonicalPath()` for path checks, never string comparison"; "never read the wall clock in domain code; take a `Clock`".
- **Census and pins match their sources:** each needle a census or text-pin test names exists in the file it claims to pin, and matches whole identifiers, not a longer one.
- **References resolve:** docs, ledgers and comments that cite a test, decision, path or symbol point at something that exists.
- **Vendored data matches its pins:** a vendored schema's limits and versions match the code's constants.

Rules resolve names through the fact store, so a type alias or re-export can't hide a call (the bypass in §2). Rules the engine can't express stay in the repo's tests.

### 8.2 Checks every loop rebuilt

Three private loops each wrote their own version of these, so they're vld8's first generic fast-tier checks. They ship as a rule pack a repo enables, so a match is a code finding with `basis: "written rule"`. In a repo that hasn't enabled a check, its matches are candidates instead:
- **A private-denylist leak check.** It matches a diff, and optionally text recovered from committed images, against a denylist kept outside the repo, and reports counts and locations, never the matched text.
- **Pinned third-party Actions and other dependencies.**
- **Diff hygiene:** loop artifacts, compiled files, home-directory paths and unfilled placeholders committed by accident.
- **Discarded errors:** `try?` on a load or a store, `_ = try`, an ignored return code in a script.
- **Sleeps and the wall clock used to synchronise tests.** Timing flakes were 8 of 14 CI failures in one loop.
- **Vacuous assertion shapes:** a non-empty check as the only assertion, an exact count on a substring query.
- **Orchestrated linters for scripts and workflows** (shellcheck, actionlint or zizmor, ruff), with vld8's rule selection.

## 9. The verbs and contracts

**`vld8 review prepare`** (code):
- **Modes:** `--diff <range>`, `--pr <n>`, `--component <name>`, `--deep`. Modes 3 and 4 survive.
- **What it does:**
  - fetching the PR head and its base branch and reading them as git objects, with no checkout (#166), fork and bot detection, and diff sizing and partitioning;
  - routing and check selection (#61);
  - rules files and intent sources;
  - extracting facts and comparing them before and after;
  - running linters and analyzers with the base ref's config, or reading their results from `--evidence`. On a fork's or a bot's PR, only `--evidence` results are read;
  - code findings, candidates, and the context packet with a size budget.
- **Output** (in the run directory, §6): `prepare.json`, holding the code findings, candidates, risk list, packet and coverage, plus `prompt.md`, the lens prompt with only the applicable checks.
- **Tiers:** `--tier fast` stops after code findings and exits with a status. `--tier deep`, the default, also writes the prompt.

**The lens prompt** (model). It must rule on every candidate, review the code findings, and run the open-ended pass. Its output is findings JSON. In Claude Code, `/vld8-review` and `/vld8-security` run `prepare`, do this step in the session, then run `report`. A loop runs the step with its own runner.
- **Runner neutrality is about wording too.** One consumer's reviews on another model were refused when probes were written in attack language. The security lens's prompt uses plain test wording for probes and findings, and it never prints a secret value.

**`vld8 review report`** (code):
- checks the accounting, the citations and the rubric form, and merges the code and model findings;
- groups classes, using code's proposal as revised by the model;
- applies `--prior` (§11);
- sets the verdict from ISSUEs only;
- renders md, json and SARIF, and exits with a status: 0 for clean, 1 for blocking findings, 2 for incomplete or invalid output. When both apply, 2 wins, and the report still lists every code finding.
- A loop formats its own lines from the JSON. vld8 doesn't hard-code one consumer's protocol.

**Two contracts:** `prepare.json` and findings JSON (#58, extended):
- a `class` with its rule, `sites[]`, `fixSite` and "closes N of N";
- `source`;
- `proof`;
- `blocking`;
- `disposition` (for prior findings);
- fingerprints per site and per class.

**Extra passes:** a consumer command that reads `prepare.json` and appends findings JSON before `report`. A repo-specific test review, for example, is a check pack plus, at most, one such command.

## 10. Outside evidence and trust

- **`--evidence <file>`** reads results the repo already has: a gate verdict, linter output, SARIF. Each must carry a tree id equal to the reviewed tree, or it earns no Phase 0 exclusions.
- **Config, check packs, queries and extra commands come only from the trusted base ref or from outside the repo,** never from the tree under review. A PR from a fork can't choose what vld8 runs. This extends the rule #108 added to the review skills: vld8 runs nothing from a fork's or a bot's PR without the user's go-ahead.
- **That includes tool config.** Linter and analyzer configs can be code, or can fetch remote files (`eslint.config.js`, mypy plugins, SwiftLint's `parent_config`), so orchestrated tools run with the base ref's config. On a fork's or a bot's PR they don't run at all, and only `--evidence` results are read.
- **Config format:** TOML, read with the standard library's `tomllib`, which the 3.14 floor (D15) makes available.

## 11. Re-review

`vld8 review report --prior <findings.json>`, after `prepare` on the fix's delta:
1. **Code re-runs every prior finding's proof.** A class is closed when its proof passes.
2. **Recurrence is computed:** a new finding whose class fingerprint matches a prior one is `recurring`.
3. **Fix growth is a signal, not a finding.** The report shows the change in size and the new facts of the class's kinds. A fix that adds a choke-point helper is often correct, so the model judges.
4. **The model** rules on each prior finding (closed, partly closed, or a valid dispute), then reviews the delta.

## 12. Resilience

| Failure | Behaviour |
|---|---|
| No grammar or extractor for a language | Files listed as unmodelled in the coverage table; the review continues |
| The model's output is incomplete or invalid | `report` exits 2 and names the unaccounted candidates and bad citations; the code findings are still reported |
| The model stage fails or times out | `prepare.json` stands alone; the fast-tier result is still valid |
| The fact cache is corrupt or from an old extractor version | Rebuilt, keyed by extractor version |
| Evidence doesn't match the reviewed tree | Ignored for exclusions, and the report says so |
| A PR from a fork or a bot | Its tree's config and commands are never run; analysis is read-only |
| A large repo | Incremental extraction; the fast tier reads changed files only |
| No network | Everything except OSV lookups and PR checkout works offline |

**Every code stage is deterministic:** the same tree, config and versions give byte-identical output. Snapshot tests enforce it.

## 13. Testing and validation

- **Extractors:** fixture repos per framework model, with expected facts.
- **`prepare` and `report`:** snapshot tests (#84), plus tests that `report` rejects an unaccounted candidate, a missing citation, and an ISSUE with no basis.
- **The fast tier:** precision per check on a corpus, and wall time on the largest consumer repo.
- **The deep tier:** the held-out gates (plan §6).
- **G2:** the replay, then sites per class and class recurrence in consumer loops.
- **Edges:** recall against a labelled set, starting with a private crawl whose edges were checked by hand.
- **Listeners:** recall of undeclared listeners against a labelled set, once 2.4's listener list exists.

## 14. What stays with the model

- Intent and business rules (confirmed by a person in 2.4).
- Severity by need.
- Absence.
- Naming a class and choosing its fix site.
- Edges code can't resolve, and components code can't see (§7's blind spots).
- Rulings on candidates, including departures from a followed pattern and the change's effects on the system.
- The open-ended pass.
- Validation.

## 15. Roadmap

Releases ship behind preview flags, and today's generated skills stay the default until each gate passes.

**Phase 0: decide and prove.**
1. This design and its decision records, approved.
2. **Map schema 1.2** (§7) and the rule that findings never go in the map. It needs no fact store; ships as 2.0.2.
3. **The replay,** on consumer loops' recorded history (kept private):
   - **Freeze the tools first.** The candidate lister and its check spec are written and frozen before the test changes are chosen. No change cited in §2's evidence, nor any change that shaped a check in this design, is eligible: a set that informed a fix is no longer held out.
   - **Ground truth:** in three eligible changes, every site a later review flagged that already existed in the tree the first review saw. It's labelled before any arm runs.
   - **Arms:** the old prompt; today's thorough prompt; that prompt plus vld8's code findings and candidates. Two reps each.
   - **Built for it:** minimal `prepare` and `report` (with accounting), plus one stdlib `ast` candidate lister.
   - **Outcomes, fixed beforehand.** Spread is the difference between reps.
     - **Win:** the third arm finds at least 80% of ground-truth sites, beats the second by more than the spread, and loses nothing the second found. Build Phase 2's hybrid checks.
     - **Partial:** the third arm beats the second by more than the spread, but misses 80% or loses a site the second found. Build hybrid checks only for the check classes that won. Keep the open-ended pass prominent, and re-test on fresh changes after the next improvement.
     - **Tie:** keep code for #118's deterministic steps and the exact-proof code findings, and drop hybrid candidate lists from Phase 2.
     - **Loss:** the third arm trails the second by more than the spread. Candidates distract, so none go into prompts. Keep exact-proof code findings, and find out why before trying again.

**Phase 1: the verbs (2.1).**
- The eval set and held-out harness (#83, #57).
- Findings contract v1 with classes and sources (#58).
- `report`: accounting, citations, rubric form, verdict (#51), lens table (#55), renderers, exit codes.
- `prepare`: checkout, sizing, routing (#61), rules files (#52), intent sources (#56), modes 1–4.
- Trust and state (§10, §6).
- `--evidence`, and `--prior` with dispositions.
- The skills switch behind `--preview 2.1`, with snapshot tests (#84).
- The rubric (#50) and the nondeterminism check (#54) in the lens prompt; calibration (#82).
- **Gate:** the held-out test against 2.0.0.

**Phase 2: code analysis and the fast tier (2.2).**
- The fact cache.
- Extractors for the consumer languages first: Swift through tree-sitter (two of the three measured loops are Swift apps), Python through stdlib `ast`, then TypeScript.
- The fast tier's first contents: repo rule packs (§8.1) and the checks every loop rebuilt (§8.2).
- Imports and callers; the callers check (#53).
- Comparing facts before and after a change.
- Code findings (followed-pattern departures, effects on the system, OSV).
- Orchestrating existing analyzers through SARIF.
- `--tier fast`.
- Hybrid checks the replay justified, each with a proof.
- **Gate:** no regression on the 2.1 eval, plus fast-tier precision and wall time.

**Phase 3: validation and re-review (2.3).**
- The validator over the findings JSON.
- Proof hooks (probes, tests, canaries).
- Re-review (§11).
- **Gate:** a paired run on fresh seeds.

**Phase 4: terrain (2.4).**
- The crawl accounts for code's candidate edges and candidate listeners (§7).
- 2.4's map schema revision: `listeners[]` on `service` and `app` components (D17), and `xpc` as an `ipc` edge channel.
- Business rules and `vld8 map rules`, including capability grants.
- The terrain slice in the packet.

**After:**
- coverage per Tier 1 platform (extractors, framework models, checks);
- the test lens;
- runner adapters;
- `vld8 cvm` (#119).

## 16. Risks

| Risk | Mitigation |
|---|---|
| G2 doesn't hold | The replay decides before the fact store is built |
| Overselling the fast tier | Two measured loops show generic code checks save 1.5–7% of loop time. The design claims rule packs and early failures, not cycle savings, and measures that |
| False completeness | Accounting; blind spots in the coverage table; the open-ended pass; the gate on findings with no check behind them |
| Running a fork's config | §10: trusted base or outside the repo only |
| State in the worktree breaking a loop | §6: the git common dir |
| Maintaining framework models | Tier 1 only; fixture tests; unmodelled files reported |
| The tree-sitter dependency | An extra until proven; tree-sitter 0.27.0 publishes cp314 and cp315 wheels, and the Swift and TypeScript grammars ship abi3 wheels (checked 2026-11-24). Under the one-week bar (D16), tree-sitter 0.27.0 is eligible from 2026-11-30, and PyYAML 6.0.4 (the first release with cp315 wheels) from 2026-11-27; Python needs only stdlib `ast` |
| Original-system bias, repeated with one new consumer | Evaluate on several consumers and on the portfolio's other shapes |
| Rewrite risk | Phases behind flags; the generated skills remain the default until each gate passes |

## 17. Decisions

| # | Decision | Status |
|---|---|---|
| — | The conversion is the main line; the fast tier is wanted | **Decided** (Cyrus, 2026-11-24) |
| D9 | Facts: a private SQLite cache in the git common dir; the map holds edges, with evidence | Recommended; assumed |
| D10 | Code checks: stdlib `ast` for Python, tree-sitter as an extra for other languages, orchestrated analyzers via SARIF; Semgrep optional | Recommended; assumed |
| D11 | Config only from the trusted base ref or outside the repo | Recommended; assumed |
| D12 | `servicemap.json` stays complete and readable on its own | Recommended; assumed |
| D13 | A test lens on the shared engine, after 2.3 | Recommended |
| D14 | Model stages: vld8's prompt run by any runner; vld8 renders JSON plus an exit code, and the consumer formats its own protocol | Recommended |
| D15 | **Python floor: 3.14** (released 2025-10-07). CI tests 3.14 and 3.15 (released 2026-10-09, the newest stable). Config can be TOML through `tomllib`.<br>**Rule (Cyrus, 2026-11-24):** "We should never be partial to old tech for the sake of continuity. We can always adopt newer tech provided it meets our supply chain requirements." Any release over a week old is acceptable.<br>**Dependencies:** PyYAML and tree-sitter publish wheels for both versions, and the grammars ship abi3 wheels.<br>**CI:** the required checks change with this, which is Cyrus's setting | **Decided** |
| D16 | **Dependency policy.** Adopt a newer dependency or runtime whenever it meets the supply-chain bar: at least a week old; pinned with hashes in the constraints file; published with provenance (Trusted Publishing or attestations) where the ecosystem supports it; actively maintained; licence-compatible; covered by Dependabot. tree-sitter and its grammars are checked against this bar before they move from an extra into the default install | Recommended |
| D17 | **Listeners in the map:** `listeners[]` on `service` and `app` components, in 2.4's map schema revision (§7), so a listener's address, port and bind scope are in the map, each with what it rests on. The alternative records a listener only as an `evidence[]` entry on its component: code can still check the crawl's accounting, but the address, port and bind scope stay out of the map | Recommended; assumed |
| D1 | (existing) One engine, two lenses | Decided 2026-11-25 (#90), with this design's approval: this is that engine |
