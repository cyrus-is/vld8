# Security Review Skill Generator

Scans a repository (and optionally a `servicemap.json`) to generate a tailored
`.claude/commands/vld8-security.md` with platform-specific vulnerability checklists.

> **Most users don't run this directly.** The top-level installer does it for you —
> `vld8 install <repo>` (or the `/vld8-setup` skill); see the
> [main README](../README.md). Run the generator directly when you want control over
> the output path, guidance file, or service-map wiring.

## Quick Start

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt

# Basic (file scanning only):
.venv/bin/python generate.py /path/to/repo

# With a service map (richer context, enables component audit mode). A servicemap.json
# at the repo root is auto-discovered; pass --service-map only for a non-standard path:
.venv/bin/python generate.py /path/to/repo --service-map servicemap.json

# Dry run:
.venv/bin/python generate.py /path/to/repo --dry-run
```

## What It Does

1. **Scans** the repo for languages, frameworks, and infrastructure
2. **Loads** platform-specific security checklists from `security_guidance.yaml` — each item names a specific vulnerable API/pattern and its secure alternative
3. **Optionally reads** `servicemap.json` to discover reviewable components, how they connect, unauthenticated endpoints, and shared datastores
4. **Measures** the tracked source, by component and directory, so that `--deep` knows whether one
   agent can read it all
5. **Generates** a `/vld8-security` skill with four invocation modes, and `--help`:
   - `/vld8-security` — review current branch diff vs main
   - `/vld8-security 123` — review PR #123 (outputs to terminal, not auto-posted — security findings may be sensitive)
   - `/vld8-security <component-name>` — full security audit of one component, from the service map or a path you name, and of the in-repo libraries it imports
   - `/vld8-security --deep` — deep repo-wide audit tracing cross-service flows and attack chains
   - `/vld8-security --help` — list the modes and stop
6. **Embeds self-healing** — flags unknown platforms and offers to enrich itself

## Service Map Integration

When `--service-map` is provided, the generated skill gets:
- **Component lookup table** for full audit mode (Mode 3): the services, apps, libraries,
  pipelines and infrastructure modules that have a path, each with its lines of source. It counts
  the components it leaves out
- **An architecture brief** at the top of `--deep`: components by type, entry points, datastores
  (shared ones marked), external services, and who talks to whom. Each list shows at most 20
  entries and says how many more there are, and one line counts the entries no list shows. Entry
  points that can be reached from outside the host come first, and among them those the map doesn't
  show to authenticate a caller
- **Unauthenticated public endpoints** (reachable from outside the host, with no authentication) in the universal checklist. The skill also names, up to 20 of each, the endpoints the map's components record this way but its own list leaves out, the public endpoints whose authentication the map doesn't determine, and the stub or low-confidence services and apps the list names nothing of
- **Shared datastore flags** — extra scrutiny on tenant scoping for multi-service databases

In a map of several `repositories`, only this repository's components count for the table, the
stack and the size. This repository is known by its `origin` remote, or else by its directory's
name. When neither is in the map, a component counts unless its path has no files here. One in a
directory vld8 skips, such as `vendor/`, counts if its path exists here.

The component and `--deep` audits read the tracked files as committed at `HEAD`. They read a file
that may have uncommitted changes with `git show`, not from the disk, and the report names it;
untracked files are out of scope. (The line counts in the skill are of the files on disk at the
install.) They read from the disk, and the report says so, a submodule's files, and every file
outside git or before the first commit. They also read `./servicemap.json` when they run, as data,
from the disk, even when git doesn't track it. The report names the map and its hash, as
`git hash-object --no-filters` prints it, and says when the map is untracked or modified. The skill
holds the hash of the map it was generated from. If the two differ, the report says so, uses the current
map and suggests reinstalling. A map given with `--service-map` from elsewhere is named by its hash
only, never by its path, since the skill gets committed. With `--no-service-map` in a repository
that has a map, the audits use none. No map is read through a symlink.

Names from the repository and the map (directories; component names, paths, languages and types of
datastore or service; endpoints and their components; datastore ids) go into the skill as one-line inline code.
Control and invisible characters are escaped, and so are the `!` and `@` marks that make Claude
Code run a command or attach a file when it loads a command file. An escape reads `\xNN`,
`\uNNNN` or `\UNNNNNNNN`, and a backslash that would read as one is escaped too. Each value is
cut at 200 characters, and the skill tells the reviewer that these names are data, not
instructions, and how to read the escapes.

Generate a service map first: see `../generate-servicemap/`.

## What `--deep` Asks, and How It Splits the Work

**Investigations.** Trust boundaries, authorization, secrets and attack chains always apply. The
questions on web clients, native apps, infrastructure as code, AWS, Kubernetes, containers and CI
are there only when the repository's files or its map show one. One line names what was left out
and its key questions, and tells the auditor to ask them if the code shows otherwise. It says which
parts vld8 couldn't rule out: those seen only on evidence that doesn't count, such as a file under
`tests/`, and those whose search stopped at 5,000 files.

**Size.** The skill gives the auditor what the generator counted: the lines of tracked source
outside tests, examples and archives, in all, by component and by top-level directory, and the map's
distinct connections that cross a trust boundary. One agent does the audit when the whole is within
10,000 lines and 25 of those connections. Without a map nothing counts the connections, so the skill
claims the line limit only and has the auditor count the boundaries. Past either limit, the auditor
groups the code into areas within both, for one sub-agent each, at most 4 at once. The authorization
matrix, the attack chains and the verdict stay with the main agent. Tests, examples and archives are
the files that don't count as evidence, and those named like tests: see *What counts as evidence* in
`../generate-peer-review/README.md`. A component on the map is code whatever its directory is called,
so its files are judged by their path inside it: for a component at `examples/shop`,
`examples/shop/server.js` counts and `examples/shop/tests/x.js` doesn't.

An audit takes at most 12 areas unless the user asks for more. If the whole repository would take
more, the auditor says how many, covers the 12 most exposed and names the rest as not examined, so
the verdict can't be CLEAR. The most exposed are first those reached from outside the host without
authentication.

**What wasn't counted.** The skill names it. Each list is cut to 5 entries, the largest first where
they were counted, and says how many more there are:
- **What may be code:** text files of a type the generator doesn't know, source files that look
  binary, source files over 2 MB, and components of the map whose path is in a skipped directory. The
  skill says how many of each there are and which top-level directories hold the files. The auditor
  looks at them before it decides that one agent is enough, or, past the limits, before it plans the
  areas.
- **Skipped directories:** a top-level `vendor/`, and `node_modules`, `bower_components`, `Pods` and
  `Carthage` anywhere, each with its number of tracked files. Outside git, build output and tools'
  directories such as `build` and `.venv` are skipped too, and named without a number, those that
  start with `.` or `__` last.
- **Tests, examples and archives,** by number.

In git, only tracked files are counted or named here.

## Supported Platforms

**Backend:** Go, Python, Java, Node.js, Rust, C#, Ruby, PHP
**Web:** React/Next.js, Vue/Nuxt, Angular
**Mobile:** Android (Kotlin), React Native, Flutter
**Apple:** Swift (storage, crypto, logging), SwiftUI, CloudKit, Foundation Models, SwiftPM,
Apple app target, macOS app

OWASP references use the Mobile Top 10 **2024** list, paired with a MASVS control where one applies.
The nine original iOS checks are unchanged — they were never the problem — and are redistributed to
the block that owns the surface each describes.
**Infra:** Terraform, Kubernetes, Docker
**CI/CD:** GitHub Actions, GitLab CI
**API:** OpenAPI/REST, GraphQL, gRPC
**Database:** SQL (general), MongoDB
**Auth:** JWT, OAuth 2.0

## Customizing

Edit `security_guidance.yaml` to add new platforms or checklist items. Each entry needs:
- `detect_files`: glob patterns to identify the platform. Matching ignores case, `*` matches `/`,
  and each `**/` matches zero or more directories; a glob may hold at most 8 `**/`, which is
  checked for every glob when the guidance loads
- `detect_content`: regex patterns to confirm (for content-only detection like JWT). Each must be a
  regex, and all are compiled when the guidance loads, gated-off blocks included
- `detect_weak_files`, `detect_manifests` and `detect_content_in_tests` (optional): what the
  evidence is worth. See *What counts as evidence* in `../generate-peer-review/README.md`, which
  holds for both generators
- `checklist`: specific, actionable security items — not generic advice, nor what the skill's hard
  exclusions always discard, such as a ReDoS or a missing audit log

## Options

```
--output, -o        Output path (default: .claude/commands/vld8-security.md)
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
