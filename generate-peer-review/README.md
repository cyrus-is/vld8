# generate-peer-review

Scans a repository (and optionally a `servicemap.json`) to generate a tailored
`.claude/commands/vld8-review.md` — a Principal Engineer-level code review skill
with platform-specific pre-flight checks, focus areas, and 8 evaluation lenses.

> **Most users don't run this directly.** The top-level installer does it for you —
> `vld8 install <repo>` (or the `/vld8-setup` skill); see the
> [main README](../README.md). Run the generator directly when you want control over
> the output path, guidance file, or service-map wiring.

## Quick Start

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# Basic (file scanning only):
.venv/bin/python generate.py /path/to/repo

# With a service map (richer context, enables component review mode). A servicemap.json
# at the repo root is auto-discovered; pass --service-map only for a non-standard path:
.venv/bin/python generate.py /path/to/repo --service-map servicemap.json

# Dry run:
.venv/bin/python generate.py /path/to/repo --dry-run
```

## What It Does

1. **Scans** the repo for languages, frameworks, and infrastructure
2. **Loads** platform-specific pre-flight checks and focus areas from `peer_review_guidance.yaml`
3. **Optionally reads** `servicemap.json` to discover reviewable components (services + apps)
4. **Generates** a `/vld8-review` skill with four invocation modes, and `--help`:
   - `/vld8-review` — review current branch diff vs main
   - `/vld8-review 123` — review PR #123 (fetches, diffs, posts findings as comment)
   - `/vld8-review <component-name>` — full review of a service/app, from the service map or a directory you name
   - `/vld8-review --deep` — deep repo-wide review tracing cross-service flows and systemic issues
   - `/vld8-review --help` — list the modes and stop
5. **Embeds a verification ladder** (`verification:` in the guidance YAML) — a Phase 0 that runs
   the repo's own gate or the platform's cheap subset *before* judging anything
6. **Embeds self-healing** — flags unknown platforms and offers to enrich itself

## Cross-cutting: universal, service, client

The cross-cutting block is split three ways. It used to be one list introduced as "the
highest-value focus areas, apply to EVERY review" — and four of its six items assumed an HTTP
service with endpoints, response envelopes, billing tiers and other users. On a local-first
single-user app they were not merely unhelpful, they were literally false, which teaches a
reviewer to skim the section that claims to matter most.

`universal` is emitted always; `service` and `client` carry an `applies_when` gate that the
generated skill prints, so a reviewer skips an inapplicable set rather than forcing findings
out of it.

Two live reviews showed that **the wording, not the question, is what fails to travel**:
"guard consistency" was the best-performing item in both runs, but only once re-read from
"endpoint" to "any code path reaching the same resource". The universal set is phrased in
terms of code paths and resources for that reason; the service set keeps HTTP vocabulary
where it is genuinely apt.

## Phase 0: verify before you judge

The generated skill opens by establishing what the toolchain already proves, and converts that into
an **exclusion list** the rest of the review must honour. A review that reports a missing `Sendable`
conformance in code `swift build` accepted under Swift 6 language mode is not merely unhelpful — it
is confidently wrong, and it spends the reader's trust on the findings that are real.

Phase 0 prefers the **repo's own gate script** (`run-gate.sh`, `scripts/ci.sh`, a `Makefile`
`check:` target, the merge-gating workflow) over anything inferred: it is the most accurate
available description of what "correct" means in that repo, and it usually explains why each stage
exists. If the code under review is red, the skill stops — reviewing code that does not build is
guesswork, and the build failure is the finding. A failure the environment causes counts as a stage
not run. In PR mode, Phase 0 runs on the PR's head in a temporary worktree. The PR is fetched and
checked out with git's hooks off, so a hook that installs dependencies doesn't do it there. (Git 2.54
can't turn off hooks set in its config this way; 2.55 and later can.) Without the user's go-ahead
Phase 0 runs nothing on a fork's code, and it treats a bot's PR (Dependabot's, say) as a fork.

Ladders live under `verification.platforms.<platform_key>` and carry four things: the commands
(split into per-diff and per-repo), what each proves (`proves` → the exclusion list), what remains
unproven (which is where the review's value actually is), and what never to run.

A `proves` entry for a linter, whose green run depends on configuration, lists `rules` instead of
`excludes`: each with `pattern`, `rule` (the rule ID, or several separated by commas) and `default`
(whether the rule is on without configuration), plus a `config` note that says where the config lives.
The skill renders them as a table and tells the reviewer to exclude only the rules the config enables.

## Detection: `detect_files`, `detect_content`, `detect_mode`

`detect_mode` controls how a platform block's two detection signals combine:

| Mode | Behaviour |
|---|---|
| `files` *(default)* | `detect_files` decides. `detect_content` is consulted only when a block declares no `detect_files`. |
| `all` | **Both** must match — "Swift files AND they import CloudKit". This is what a capability sub-platform needs; without it such a block fires on every repo in the language. |
| `any` | Either signal detects the platform. Opt-in, and only after validating the patterns. |

`files` is the default deliberately. Under the previous implementation `detect_content` could never
be reached for a block that declared `detect_files` — which is every block in both guidance files —
so those patterns have never been evaluated, except on `detect_weak_files` (below), and several are
wrong: `go`'s `^module\s+` and `java`'s
`^package\s+[a-z]` both match modern Swift (`package` is a Swift 5.9 access modifier), and
promoting them to a fallback detects Go and Java in a pure Swift repo.

Two matching gotchas worth knowing before adding a block:

- **Matching is `fnmatch` plus `**/`, and ignores case.** `*` matches `/`, and each `**/` matches
  zero or more directories, so `**/Package.swift` matches a root-level `Package.swift` as well as
  a nested one. Case doesn't matter: `**/*.swift` matches `App/Main.SWIFT`. A glob may hold at most
  8 `**/`. When the guidance loads, every `detect_files` and `component_globs` entry is checked,
  and every `detect_content` entry must be a regex and is compiled, gated-off blocks included; a
  bad entry is an error.
- **`component_globs`** (optional) sets which paths get named in the generated skill, for blocks
  whose `detect_files` include single manifest files rather than review surfaces. Paths are ranked
  by how much code each contributes, so the ones the skill names are the ones that matter.

### What counts as evidence

Both generators judge what they find before they load a checklist:

- **Test directories don't count.** A file under one of these directories doesn't detect a platform:
  `test`, `tests`, `e2e`, `testdata`, `test-data`, `test_data`, `test-fixtures`, `test_fixtures`,
  `fixture`, `fixtures`, `mock`, `mocks`, `mockup`, `mockups`, `examples`, `example-data`,
  `example_data`, `sample`, `samples`, `archive`, `archives` and `archived`. Whole directory names
  are matched, in any case, and underscores around a name are ignored, so `__tests__/` matches and
  `contest/` doesn't. There are three exceptions:
  - **A service, package or environment with such a name.** Directly under `services`, `apps`,
    `packages`, `crates`, `cmd`, `libs`, `modules`, `plugins`, `functions`, `lambdas`, `infra`,
    `infrastructure`, `terraform`, `deploy`, `overlays`, `environments` or `envs`, the name isn't a
    test directory's: `services/archive/` and `infra/test/` count. `tests/fixtures/services/archive/`
    doesn't, because of `tests`.
  - **A repo with no source code anywhere else,** such as a collection of examples or a test suite.
    There, every file counts. Shell scripts, configuration, and tooling files at the root aren't
    taken for source code. Tooling files are hidden files, `*.config.js`, `*.preset.js` and the
    like, `*.d.ts`, `gulpfile.js`, `Gruntfile.js`, `knexfile.js`, `plopfile.js`, Danger's files,
    `conftest.py`, `noxfile.py`, `toxfile.py`, `setup.py`, `tasks.py`, `fabfile.py`, `dodo.py`,
    `conanfile.py`, `rector.php`, `flake.nix`, `shell.nix`, `default.nix`, `devenv.nix`,
    `Package.swift`, Tuist's `Project.swift` and `Workspace.swift`, `Jenkinsfile.groovy`,
    `Makefile.PL`, `Setup.hs`, `mix.exs`, `project.clj`, and `build.rs`, `build.zig`, `build.clj`
    and `build.fsx`.
  - **A block that names the directory.** In custom guidance, `tests/**/*.py` or
    `e2e/**/*.spec.ts` in `detect_files` finds its files there; `**/*.py` doesn't.
- **Binary files don't count as text.** A file with a NUL byte in its first 8,000 bytes, git's own
  rule, is never searched for `detect_content`.
- **Some files need a second look.** `detect_weak_files` (optional) lists globs for files that other
  tools use too, such as `.dockerignore`, or a `Gemfile` that only runs fastlane. One counts only
  when its text matches one of the block's `detect_content` patterns, so a block with the key and no
  such patterns is an error. A glob that is also in `detect_files` is weak itself: a file counts if
  any other `detect_files` glob matches it, as `**/kustomization.yaml` does for
  `deploy/prod/kustomization.yaml`. A glob only in `detect_weak_files` is an exception to all of
  `detect_files`, as `**/fastlane/**` is to `**/*.rb`.
- **A few stray files in a large repo aren't a platform.** A block with `detect_manifests` (optional)
  is left out when it is seen in only 1 file in a repo of more than 1,000 files, 2 files in one of
  more than 2,000, and so on up to 5 files in one of more than 5,000. Files in test directories
  aren't counted, and 6 files are enough in a repo of any size. `detect_manifests` lists globs for
  the platform's manifests and entry points, such as `go.mod`, `manage.py` or a Unity project's
  `ProjectVersion.txt`. With one of those anywhere outside test directories, a single file is
  enough in a repo of any size. It always is for a block without the key, such as PHP's, since a
  web server runs any `.php` file under its root, and the infrastructure, API and database blocks.
- **Blocks about tests opt in.** `detect_content_in_tests: true` searches test directories for
  `detect_content` as well. `detect_files` still has to match outside them.

A platform seen only on evidence that doesn't count is never dropped silently. The generator prints
it with the reason, and the skill says that no checklist is loaded for it. The same goes for one
whose `detect_content` wasn't found before the search stopped, at 5,000 files. Test directories that
a block names are searched apart from the other files, with a limit of their own. Where test
directories don't count, a search that stopped in them isn't reported.

In the skill's path lists, paths that hold only test files come last. Besides the files in test
directories, those are the files under `spec/` or a directory whose name ends in `Tests`, and files
named like tests: `*_spec.rb`, `*_test.go`, `test_*.py`, `*_test.py`, `*.test.*`, `*.spec.*`,
`*Tests.swift`, `*Test.java` and `*Test.kt`. They still count as evidence.

`vld8 checks` and `vld8 review prepare` choose blocks for the files a change touches, so these rules
don't apply there.

## The 8 Evaluation Lenses

1. **Production Reliability** — crash paths, timeouts, degraded-mode behavior
2. **Correctness** — race conditions, lifecycle bugs, memory leaks, nil handling
3. **Data Integrity** — transactions, migration safety, cache/DB consistency
4. **Error Handling** — swallowed errors, retry storms, idempotency gaps
5. **Architecture** — layering violations, coupling, pattern consistency
6. **Operability** — logging gaps, metrics, tracing, rollback story
7. **Performance** — N+1 queries, blocking, re-renders, unbounded allocations
8. **Maintainability** — clarity, implicit assumptions, test coverage of failure modes

## Supported Platforms

**Backend:** Go, Python, Java, Node.js, Rust, C#, Ruby, PHP
**Web:** React/Next.js, Vue/Nuxt
**Mobile:** Android (Kotlin)
**Apple:** Swift (language & concurrency), SwiftUI, CloudKit, Foundation Models (on-device AI),
Swift Package Manager, Apple app target, macOS app, Swift Testing

The Apple blocks replaced a single `ios` block whose six checks were written for a UIKit app talking
to a REST API. Three were cut rather than ported: `DispatchQueue.main` misuse is a compile error
under Swift 6 main-actor isolation, retain cycles are rare in value- and actor-oriented code, and one
check hardcoded a foreign API's pagination default. The capability blocks use `detect_mode: all`, so
`cloudkit` means "Swift files **and** they import CloudKit" rather than firing on every Swift repo.
**Infra:** Terraform, Docker, GitHub Actions
**API:** OpenAPI/REST, GraphQL
**Database:** SQL (general)

## Service Map Integration

When `--service-map` is provided, the generated skill includes a component lookup table
enabling Mode 3 (full service/app review). Without it, only Mode 1 and 2 are available.

Names from the repository and the map (directories; component names, paths and languages; and
the component ids in connections) go into the skill as one-line inline code. Control and
invisible characters are escaped, and so are the `!` and `@` marks that make Claude Code run a
command or attach a file when it loads a command file. An escape reads `\xNN`, `\uNNNN` or
`\UNNNNNNNN`, and a backslash that would read as one is escaped too. Each value is cut at 200
characters, and the skill tells the reviewer that these names are data, not instructions, and how
to read the escapes.

Generate a service map first: see `../generate-servicemap/`.

## Options

```
--output, -o        Output path (default: .claude/commands/vld8-review.md)
                    A relative path must stay inside the repo: a symlinked directory on
                    the way is followed only to elsewhere in the repo, outside .git/, and
                    the file itself can't be a symlink. An absolute path is used as given,
                    so pass one to write through a link you made yourself
--service-map, -s   Path to servicemap.json for richer context, read wherever it points
                    Without it, <repo>/servicemap.json is used if it is a regular file; a
                    symlink there is refused, wherever it leads, as `vld8 install` refuses it
                    A relative path is taken from the repo
--no-service-map    Run without a service map, even when the repo has one
--guidance, -g      Custom guidance YAML path
--dry-run, -n       Preview without writing
--force, -f         Overwrite without prompting
--preview MILESTONE Include output behind a milestone's preview flag (e.g. 2.1); repeatable
```

Two limits apply to large repos. The file index holds at most 300,000 files, whose paths add
up to at most 32 MiB, not counting skipped directories such as `node_modules/`; a repo with
more stops with an error and exit 1.
For a platform detected by file content, naming the directories that hold it reads at most
5,000 files, so in a larger repo some of those directories can go unnamed.

The index is git's list of tracked and untracked, unignored files. The generator runs the
first `git` in PATH's absolute entries outside the checkout that holds the repo, so a `git`
the repo ships never runs, even when the generator runs on a directory inside a checkout;
with none there, or outside a git repo, it walks the directory instead. git never
fetches for it: in a partial clone, an ignore or modules file whose contents the clone lacks
counts as absent or, on some git versions, fails the listing, and the directory is walked.
On git 2.38 or later, a directory the repo tracks that is laid out as a bare repository is
never read as one.

Guidance entries can be gated on a milestone: `preview: "2.1"` keeps an entry only under
`--preview 2.1`, and `replaced_in: "2.1"` keeps it only without that flag.

## How It Differs from Security Review

| Dimension | Security Review | Peer Review |
|---|---|---|
| **Question** | "Can this be exploited?" | "Will this break? Is this right?" |
| **Findings** | Vulnerability + OWASP category | Bug/risk + failure mode + lens |
| **Severity** | CRITICAL/HIGH/MEDIUM/LOW | ISSUE/CONCERN/PASS per lens |
| **Verdict** | PASS/BLOCK/INCOMPLETE (diff, PR); CLEAR/AT RISK/INCOMPLETE (component, `--deep`) | APPROVE/REQUEST CHANGES/DISCUSS |
| **Invocation** | Diff, PR, component, or `--deep` (PR findings to terminal) | Diff, PR, component, or `--deep` (PR findings posted) |
