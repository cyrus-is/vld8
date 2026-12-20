# vld8

[![Release](https://img.shields.io/github/v/release/cyrus-is/vld8?label=release)](https://github.com/cyrus-is/vld8/releases/latest)
[![PyPI](https://img.shields.io/pypi/v/vld8?label=pypi)](https://pypi.org/project/vld8/)

Dev tooling for [Claude Code](https://claude.ai/code): Cyrus's toolbox. vld8 installs three tools into your repo as Claude Code commands:

- **Map** (`/vld8-map`) crawls your repo into `servicemap.json`, a topology of its services, datastores and connections. The reviews use it as context.
- **Review** is two commands generated for the platforms your repo actually uses: a principal-engineer code review (`/vld8-review`) and a security review (`/vld8-security`).
- **MCP review** (`/vld8-mcp`) audits an MCP server before you trust it with tools, data and credentials.

```bash
pip install vld8
vld8 install .    # adds /vld8-map, /vld8-review, /vld8-security, /vld8-mcp and /vld8-setup to .claude/commands/
```

> **Upgrading from Scrutineer?** vld8 is the same toolkit under a new name, and the `scrutineer` package is no longer maintained.
>
> 1. Install vld8 the way you installed scrutineer: `pip install vld8`, `pipx install vld8` or `uv tool install vld8`.
> 2. Run `vld8 install` in each repo. It replaces the `/scrutineer-*` commands with `/vld8-*` ones and moves the old files to `.claude/scrutineer-backup/`. It only moves files scrutineer wrote, so your edits aren't lost. It also renames `.claude/scrutineer-mcp-suppressions.json` to `.claude/vld8-mcp-suppressions.json`.
> 3. On the command line, `scrutineer servicemap …` is now `vld8 map …`.
>
> Until you switch, `pip install -U scrutineer` gets a final release that installs vld8 and forwards the old `scrutineer` command to it.

## The tools

### Map: `/vld8-map`

An agentic crawl of your repository that writes `servicemap.json`. The file is a machine-readable topology of the repo's services, apps, libraries, datastores and infrastructure, and how they connect.

The crawl has four phases:
1. **Discovery:** find every component (services, apps, libraries, infrastructure, datastores).
2. **Deep dive:** each component's endpoints, auth, config and dependencies.
3. **Trace connections:** how the components talk to each other (HTTP, gRPC, queues, databases, plus `process`, `ipc`, and `file` boundaries, CLI-mediated `http` calls with `via`, and container `mounts`), with `evidence[]` line hashes.
4. **Assemble:** validate and write `servicemap.json` (schema 1.2.0), with a confidence score on each entry. Findings and security observations are reported separately and never written into the map.

Re-running it updates the map in place. Fields marked `"manual_override": true` are kept, and connections that belong to other repos are preserved, but the crawl's evidence rules still apply to their `evidence[]`. In a component the crawl found, an entry that has moved is re-pointed and hashed again. An entry with no valid hash gets the one `vld8 map hash` supplies, or, where it can't supply one, as for an entry citing another repo or in a stale component, is deleted, and the crawl's report lists it. The connection or field itself stays. The schema is in [`references/schema.md`](references/schema.md), and `vld8 map validate servicemap.json` checks a map against it (`--check-evidence [--repo PATH] [--strict]` recomputes `evidence[]` SHA-256 line hashes offline to detect moved or drifted citations).

The map is useful on its own as architecture documentation, and it feeds the reviews:
- the code review uses its components to scope component reviews and to split large diffs;
- the security review lists the map's intentionally unauthenticated endpoints and shared datastores, and uses its components to scope component reviews.

### Review: `/vld8-review` and `/vld8-security`

`vld8 install` generates both commands from your repo. Detection decides which platform guidance each command carries, and it looks only at files git would commit, so build output and gitignored files don't count. After your stack changes, or once you have a service map, regenerate with `vld8 install --force`.

Both commands take the same four modes:

```
/vld8-review                     # the current branch's diff against main
/vld8-review 123                 # pull request #123
/vld8-review <component-name>    # a whole service or app (from the service map, or a directory you name)
/vld8-review --deep              # repo-wide, tracing flows across services
```

`/vld8-security` takes the same arguments.

**Code review** (`/vld8-review`) reviews like a principal engineer, across 8 lenses:

| Lens | What it asks |
|------|---------------|
| Production Reliability | Will this survive real traffic, failures and edge cases? |
| Correctness | Does the logic do what it claims? |
| Data Integrity | Can data be lost, corrupted or desynchronized? |
| Error Handling | Are errors caught, surfaced and recoverable? |
| Architecture | Does this fit the system's patterns and boundaries? |
| Operability | Can you debug, monitor and deploy this safely? |
| Performance | Will this scale? Any hidden N+1s, unbounded queries or hot paths? |
| Maintainability | Will someone understand this in 6 months? |

- **Verify before judging.** It starts by finding your repo's own gate. That can be a gate script (`run-gate.sh`, `scripts/gate.sh`, `scripts/ci.sh` or `bin/ci`), a Makefile `check` or `ci` target, a justfile `check` recipe, or the CI workflow that gates merge. It runs that gate and stops if the build is red. On a green build, it doesn't report anything the toolchain already proved. Platform-specific cheap checks exist so far for Swift and Python.
- **Size the diff first.** Past about 150 files or 20 commits, it splits the review into parts, along the service map when there is one, and it checks that the base branch isn't stale.
- **Platform guidance** for each detected platform: pre-flight checks, focus areas and change-type signals.
- **It reports on itself.** Every finding names the check behind it. A closing Check Performance section lists:
  - checks that fired wrongly;
  - checks that had nothing to match;
  - findings no check covered.
- **In PR mode** it posts its findings as a single PR comment with `gh pr comment`. The other modes print to the terminal.

**Security review** (`/vld8-security`) hunts for exploitable vulnerabilities, in four stages:
1. **Threat model:** attack surface, trust boundaries, blast radius and the auth model.
2. **Universal checklist:** 9 areas, including auth, injection, secrets, crypto, rate limiting and dependencies.
3. **Platform checklists:** each item comes with a secure alternative and an OWASP reference. Mobile items use the Mobile Top 10 (2024) and MASVS.
4. **Agentic analysis:** tracing input from entry to storage, auditing auth boundaries, and reasoning about attack chains.

Findings are rated CRITICAL, HIGH, MEDIUM or LOW. Security findings always stay in your terminal, PR mode included, because they may be sensitive.

**Platform coverage.** The two reviews share most of their platform guidance. The security review carries more blocks.

| Area | Code review | Security review |
|---|---|---|
| Backend | Go, Python, Java, Node.js / JavaScript / TypeScript, Rust, C# / .NET, Ruby, PHP | same |
| Web | React / Next.js, Vue.js | adds Angular |
| Mobile | Android (Kotlin/Java) | adds React Native, Flutter (Dart) |
| Apple | Swift (language and concurrency), SwiftUI, Swift Package Manager, Apple app targets, macOS apps, CloudKit sync, Apple on-device AI (Foundation Models), Swift Testing | same, except Swift Testing |
| Infrastructure | Terraform, Docker, GitHub Actions | adds Kubernetes, GitLab CI |
| API | OpenAPI / REST, GraphQL | adds gRPC / Protocol Buffers |
| Database | SQL | adds MongoDB |
| Auth | — | JWT, OAuth 2.0 |
| **Blocks** | **25** | **33** |

When a review meets code that no checklist covers, it flags the gap and drafts candidate checks in its output. See [Customizing](#customizing) to keep them.

### MCP review: `/vld8-mcp`

A standalone auditor for MCP servers, the `npm audit` equivalent for the [Model Context Protocol](https://modelcontextprotocol.io). Installing an MCP server grants it tool access, data access, and usually a live credential. `/vld8-mcp` lets you inspect that trust decision **before** the server runs. It reviews an *external* server, not your repo, so it needs no generate step and no service map. The evidence comes from a Python analyzer (`vld8 mcp analyze`), and the judgment comes from the skill.

It reports **two independent ratings**, because a server can be perfectly secure and still want to read every message you've ever sent:

- **Security verdict:** `SAFE / CAUTION / BLOCK`.
- **Data-sensitivity rating:** `MINIMAL / LIMITED / SENSITIVE / HIGHLY_SENSITIVE`, or `UNKNOWN` when no tool surface was captured. A server whose tools couldn't be enumerated therefore never reads as low-risk by default.

**Static passes.** These never start the server, call a tool or fetch a URL:
1. **Config review:** install, transport, secret and scope problems, including a credential or cleartext URL hidden in a command argument (for example `mcp-remote http://…`). It also covers *provenance* (can the reviewed code be tied to what actually runs?) and *containment*.
2. **Tool-surface review:**
   - each tool is classified allow, ask or deny, and each hit carries the matched *evidence* and a *confidence*;
   - it records the data categories each tool touches;
   - schema-intent signals expose a tool with a benign name but a powerful schema;
   - a **tool-poisoning scan** looks for hidden instructions in tool descriptions.
3. **Source review:** handler injection, secret handling, exfiltration paths and obfuscation. Source is fetched safely by `vld8 mcp fetch`: it resolves through registry APIs, verifies integrity and extracts with sanitized paths. It never runs a package manager or executes fetched code.
4. **Finding self-review:** an optional false-positive sweep (`vld8 mcp validate`) re-examines each candidate against its own evidence. It can only suppress, and every suppression records its reason.

**Behavioral pass.** This one is opt-in, and it *does* run the server:

5. **Behavioral capture** (`vld8 mcp capture`, gated behind `--run`) answers *what does it actually do?* rather than *what does it claim?*
   - It compares the `tools/list` the server really serves with the one you reviewed, and reports any difference as `manifest_drift`.
   - It scans tool return values for prompt injection.
   - With `--probe`, it gives every credential-shaped environment variable a unique canary value, and gives the server a throwaway `HOME` full of decoy credential files. It then calls each tool, with network traffic routed to a sink that records it and never forwards it.
   - A canary that turns up in a tool result shows secrets access the tools never declared. A canary in an outbound request is `secret_in_egress`, which proves exfiltration.
   - The server never inherits your environment or receives a real credential. Every record states its own coverage, so finding nothing is never reported as clean.

On top of these passes:
- **Toxic combinations:** capabilities that are tolerable alone but together form an attack, such as secrets access plus network egress. They're gated on severity and confidence, so one weak signal can't produce a false HIGH.
- **Approval drift:** what your client already auto-approves compared with what the review recommends.
- **Suppressions that expire:** findings bind to a SHA-256 digest, so a false-positive suppression in `.claude/vld8-mcp-suppressions.json` expires as soon as the server's config or tool surface changes.

See [`mcp-review/README.md`](mcp-review/README.md) for the full design.

## How the tools fit together

```
/vld8-map ──→ servicemap.json ──┬──→ /vld8-review     (generated by vld8 install)
                                └──→ /vld8-security   (generated by vld8 install)

/vld8-mcp    standalone: audits an external MCP server; no map, no generate step
/vld8-setup  crawls the map, then runs the installer from inside Claude Code
```

The service map is optional. Without it, both reviews still work, but they can't do component reviews or trace flows across services.

## Install

### From the shell

```bash
pip install vld8                                      # or pipx install vld8 / uv tool install vld8
vld8 install /path/to/your-repo                       # reuse servicemap.json if present, else skip it
vld8 install /path/to/your-repo --no-service-map      # ignore any existing servicemap.json (map-less)
vld8 install /path/to/your-repo --crawl               # also crawl a service map with a headless `claude -p`
vld8 install /path/to/your-repo --crawl --run-build-tools  # let that crawl run the repo's build tools
vld8 install /path/to/your-repo --service-map m.json  # use an existing map
vld8 install /path/to/your-repo --force               # overwrite existing commands (e.g. to regenerate)
vld8 install /path/to/your-repo --follow-claude-link  # write through your own .claude link out of the repo
```

`vld8 install` uses `servicemap.json` at the repo root if there is one; pass `--no-service-map` to generate map-less skills anyway.

A repo you install into may come from someone else, and `git clone` recreates the symlinks it tracks, so `vld8 install` won't write through one the repo could have brought:

- A `.claude/` or `.claude/commands/` that is a symlinked directory is followed when it leads somewhere inside the repo other than `.git/`, at each step of the way. One that leads out of the repo, say into your dotfiles, stops the install before it writes anything, and the error says where the link leads. If you made that link yourself, re-run with `--follow-claude-link` to write through it. A link into `.git/`, a nested repository's `.git/`, or any other directory in the repo that git would open as a git directory (such as one `git init --separate-git-dir` put there), is refused even then, and so is a `--crawl` that changes where either directory leads. A `--crawl`'s file tools may write nothing under `.claude/`, whether by that path or by where a `.claude/` or `.claude/commands/` link leads. A shell command isn't covered by that, so the install also compares, before and after the crawl, what a later Claude Code session loads from `.claude/`: what `.claude/commands/` holds, `settings.json`, `settings.local.json` and `CLAUDE.md`, and the `hooks/`, `skills/`, `agents/`, `rules/` and `output-styles/` directories with what they hold. Each entry is compared by name, type, size, modification time and inode, without following a link, and `settings.json`, `settings.local.json` and `CLAUDE.md` also by the device, inode, size and modification time of what a link there leads to. The install refuses if any was added, removed or changed while the crawl ran, by the crawl or by anything else, and a crawl that fails, times out or leaves no map says so after its own error. Scripts the settings name elsewhere under `.claude/`, such as a `statusLine` command's script or a hook command in `.claude/scripts/`, aren't compared. So leave the repo's `.claude/` alone while a crawl runs: a change there from another Claude Code session, such as the `settings.local.json` it writes when you answer a prompt with "don't ask again", or from a hook that writes there, refuses the crawl. The install lists those entries only when a crawl is to run, and refuses before the crawl when one of those directories holds more than 10,000 entries, as a `.claude/hooks` or `.claude/skills` holding an installed `node_modules` or `.venv` can: remove those, or install without `--crawl`. It also refuses before the crawl when it can't read one of those directories, or a directory in one: make it readable, or install without `--crawl`. A crawl refused for a change under `.claude/` leaves no map either: the one it wrote is removed, since a re-run would reuse it.
- A command file that is a symlink is reported and left alone, and the install exits non-zero.
- A `servicemap.json` at the root that is a symlink, wherever it leads and even when it names nothing, stops the install before it writes anything, without printing where it leads: no vld8 command reads the repo's own map through a link (see **Service maps** under the review commands). Replace the link with the map itself, or pass `--service-map` with the map's path: a map you name is used wherever it is, through a link too, since you chose it.
- `--crawl` hands `claude -p` the text of vld8's own map skill, not a `/vld8-map` command the repo could supply as a command or project skill, and runs it with the repo's project settings (hooks, permissions), skills, commands and MCP servers turned off. It runs in Claude Code's `dontAsk` permission mode, whatever default your settings name, so a tool use that no rule allows is denied: a `bypassPermissions` or `acceptEdits` default doesn't carry over to the unattended crawl. That needs a Claude Code whose `claude --help` lists `dontAsk` among `--permission-mode`'s choices; an older `claude` refuses the option, and the crawl fails with exit 1. Tool permissions come from your user settings, plus rules that allow the skill's `vld8 map` commands, reading vld8's schema, the skill's `go list` command (unless `go` is denied, below), and writing `servicemap.json` at the repo's root, and no other file (a `?` or `\` in the repo's path can't be written exactly in that rule, so it matches any one character there, and the rule also covers the same file in a directory whose path differs only in that character), so you need no rule naming vld8's path, its schema or the map. The crawl runs in the repo, so an empty or relative PATH entry, or one inside the repo, or the checkout that holds it, such as a project virtualenv's, would find a program the repo ships: `claude` is found in PATH's other entries only, and the crawl gets PATH without those entries, and no `PYTHONPATH`. A version manager's shim picks its Go from files in the repo, so vld8 asks the `go` on PATH, from `/`, where its Go is and puts that Go first in the crawl's PATH, with `GOTOOLCHAIN=local`, `GOPROXY=off` and `GONOPROXY=none` set; a `go` that won't say is denied, and the crawl reads the Go modules as text. The crawl denies git: `git` and git's own programs (`git-*`, `scalar` and `gitk`), by any path or with variables set before them, even when your user settings allow git with a rule such as `Bash(git:*)`, since a deny rule beats an allow rule. That holds against rules that allow git by name; a rule that allows any command, such as a bare `Bash`, also lets through git spelled so no rule matches it, such as `$'git'`, or `GIT` on a case-insensitive filesystem. A `go` command your settings allow runs with `-buildvcs=false` after your `GOFLAGS`, so it runs no git to stamp a build. vld8's own commands still run git: `vld8 map hash` as vld8 runs it in a repo it doesn't trust, and `vld8 map validate --check-evidence`, without `--repo-name`, runs `git remote get-url origin` in the crawl's environment. The skill would otherwise take the repo's name from git, so vld8 looks it up before the crawl as `vld8 map hash` does, from the repo's `origin` remote or else its directory's name, and passes it to the skill when it starts with a letter or digit and holds only letters, digits, `.`, `_` and `-`. A repo can hold a bare repository as ordinary files, whose config can name programs for git to run, so the git `claude` runs itself, which no rule covers, runs with `safe.bareRepository=explicit` and opens no bare repository it finds by itself. Git reads that setting from 2.38 on. When the git on the crawl's PATH is older, says no version, or isn't there, vld8 first looks through the repo, without following links, for a directory git would open as a repository (one holding a `HEAD`, and `objects` and `refs` or a `commondir`, in any case or by any name the filesystem takes for them), and the crawl doesn't start if it finds one, holds more than 500,000 directories, or has one it can't list: upgrade git to 2.38 or later to crawl that repo. It skips each directory named `.git`, in any case, and what it holds: git can't check out such a directory, so any there was made locally, and a git that reads `safe.bareRepository` opens one too. It checks the repo as it is when the crawl starts, so it holds only while the crawl's rules keep it so: see the deny list's best-effort note in the next item, on what broad allow rules in your user settings let through. `safe.bareRepository=explicit` goes after any git settings your environment carries, which can't undo it: `GIT_CONFIG_PARAMETERS` is dropped, and so are the `GIT_CONFIG_COUNT` entries when the count isn't plain digits (git also takes `+1` or ` 1`, which vld8 drops) or names an entry that isn't set. An entry your shell profile adds is outside vld8's reach. An installed vld8's commands in the crawl run with `python -E`, and so do the scripts vld8 runs itself, such as the map validator, and the review-skill generators `vld8 install` runs, so a `PYTHONPATH` can't lead them into the repo. A crawl still running after 2 hours, or one you interrupt or stop with SIGTERM to vld8, is stopped: `claude` gets 30 seconds to end the commands it started before it is killed, or is killed at once on a second SIGTERM, which can leave the commands it started running, and any map it left is removed, not used, as it is when `claude` exits non-zero. SIGKILL to vld8 can't be caught, and leaves `claude` running.
- `--crawl` runs with the repo's build tools denied, since they run code from the repo: `swift`, `xcodebuild`, `npm`, `pnpm`, `yarn`, the tools that run a repo's npm scripts or tasks (`turbo`, `nx`, `lerna`, `npm-run-all`, `run-s` and `run-p`, Rush and moon), `cargo` and the Rust tools rustup installs beside it, `make`, Gradle, Maven, Bazel, MSBuild, `go run`, `go test`, `go generate` and `go tool`. The crawl reads the repo's build manifests (`Package.swift`, Xcode projects, `package.json` workspaces, `Cargo.toml`) as text instead. For a repo you trust, such as your own, `--run-build-tools` lets the crawl run them, which gives an exact module graph when a manifest computes its targets. For Go, the crawl runs `go list` either way, with `GOTOOLCHAIN=local`, `GOPROXY=off`, `GONOPROXY=none` and `-buildvcs=false`, so it downloads nothing and runs none of the repo's code or version-control configuration: the crawl allows that one command, as the skill writes it, and sets those variables for a `go` your settings allow another way. The infrastructure and hosting CLIs `cdk`, `cdktf`, `pulumi`, `sst`, `firebase`, `netlify`, `vercel`, `terraform`, `tofu`, `terragrunt`, `sam`, `serverless`, `amplify` and `wrangler` are denied too, and so is Next.js's `next`: commands such as `cdk synth`, `pulumi preview` and `terraform plan` run the repo's code, and `next`'s commands load the repo's `next.config.*` (`next` alone runs `next dev`). So are `bun` and `deno`, which run a repo's scripts as npm does, Python's test runners, task runners, installers and build tools, each whole, since each has more commands that build the project than a rule could name (`pytest`, `tox`, `nox`, `pip`, `uv`, `uvx`, `poetry`, `pipenv`, `hatch`, `pdm`, `pipx`, `pyproject-build`), which run the repo's code or its project's scripts, and `go env -w` and `-u`, which would rewrite your own Go settings. Each tool is denied by the names and aliases its packages are known to install, as its npm package's `bin` map, its Python package's scripts and its documentation give them: its other commands (such as `vc` for `vercel`, `ntl` for `netlify`, `sls` for `serverless`, `ampx` for Amplify Gen 2, `wrangler2`, pnpm's `pn` and `pnx`, and `hatchling`), its names with a version or a distribution's suffix (such as `pip3.13`, `gmake`, `gnumake`, `pytest-3.14`, `node-22` or golang.org/dl's `go1.22.0`), and the programs it runs for its subcommands (such as `cargo-clippy`, `swift-build`, `dotnet-ef` or `nix-build`); `vld8/servicemap.py` lists them. `make`, Gradle, Maven, Bazel, MSBuild, the `go` subcommands that run code, the `go` flags that name a program to run (`-toolexec`, `-vettool`, `-fixtool`, and `-extld` or `-extar` in `-ldflags`), and those commands stay denied even with `--run-build-tools`. So do the programs that run a command or code handed to them, as text or as their arguments, or a file's text as commands, which would carry a denied command past its rule, each by its known names too: the shells (`sh -c` and the like), `eval`, `exec`, `source`, `.` and `builtin`, and `busybox`; `env` and the wrappers that set variables for a command (`cross-env`, `dotenv`, `dotenvx` and `env-cmd`); the programs that run the command they're given, from macOS (`caffeinate`, `arch`, `sandbox-exec` and `taskpolicy`), util-linux (`script`, `setsid`, `setarch`, `unshare`, `su`, `ionice`, `taskset`, `chrt`, `flock` and the like) and coreutils (`stdbuf`, `chroot`, and GNU's `g`-named copies such as `gtimeout`), and `sudo`, expect's `unbuffer` and `expect`, and moreutils' `chronic`, `pee` and the like; the version managers and environment loaders `mise`, `asdf`, `volta`, `direnv`, `fnm`, `nodenv`, `pyenv`, `rbenv`, `pkgx`, `pixi`, `rye` and `nix`, each whole, and the secret loaders `op` and `doppler`; `find -exec` or `-ok`; `watch`, `parallel`, `concurrently` and `nodemon`; `awk`; `node`, with `tsx`, `ts-node` and `vite-node`; `perl` and `ruby`, with perl's `cpan`, `prove` and `xsubpp` and ruby's `irb`, `erb`, `rake`, `gem`, `bundle`, `rdbg` and `rbs`, each by any name that starts so (such as `perl5.34` or `gem3.3`); the other Pythons, `pypy` and `graalpy`; and a `python` of any version running code from `-c` (also in a cluster such as `-Ec '…'`), or a module that runs one of the tools above, after `-m` or joined to it (`-mpytest`): `pytest`, `py.test`, `pip`, `tox`, `nox`, `uv`, `build`, `poetry`, `hatch`, `pdm`, AWS SAM's `samcli`, `dotenv`, `xonsh`, and the PyPI packages' `deno`, `vercel` and `nodejs`. A rule matches a command by its first words, or by a pattern for one spelled with options first; it also matches the program named by its path, with variables set before it, or with its quotes removed, and a flag's rule matches it anywhere in a command. If one would match the crawl's own `vld8 map` or `go list` command, as when the repo's path holds `-toolexec`, the crawl doesn't start, and says which rule. `--run-build-tools` lifts vld8's deny but grants nothing: in the `dontAsk` mode, the build tools run only if your user settings allow them. The deny list is a best-effort backstop for what the skill says never to run: it narrows what a broad allow rule in your user settings lets through, and no more. A name the list doesn't hold still gets through: a name in another letter case on a case-insensitive filesystem (on macOS's default APFS, `MAKE build` runs `make` and no rule matches it; that holds for every rule, git's included), a binary renamed or copied under another name, a distribution's name for a tool that the list missed, or a tool the list doesn't name. A python script isn't denied, so a broad rule such as `Bash(python3:*)` lets the crawl run the repo's scripts (a rule naming `.py` would also deny the skill's own commands for a repo such as `discord.py`), nor is python code joined to an option cluster with no space before its quote, as in `python3 -Ic"…"`, or given through a pipe, nor a module named after an option cluster, as in `python3 -Im pytest`. `go env -w` is denied, but the Go settings that can make `go` run a program from a variable or a file, such as `CC`, `CGO_LDFLAGS`, `GOROOT` and `GOENV`, or gccgo's `-gccgoflags` in `GOFLAGS`, can't be seen by a rule that reads a command's text, so for those the crawl relies on the skill's own rule. Since a rule matches a command by its first words, a program that runs another hides it from that program's rule, as in `npx cdk synth`, `turbo run build` or `cross-env CI=1 next build`, so the runners above are denied whole. Those that run a command handed to them, and `bun`, `bunx` and `deno`, are denied either way. The npm ecosystem's package managers and script runners are denied only without `--run-build-tools`: with it, they and the repo's npm scripts can start any of the CLIs above when your user settings allow them. A runner the list doesn't name can start them too, with the flag or without it. So the control is the crawl's `dontAsk` mode together with your own allow rules: the crawl runs a program only when your user settings allow it, and the deny list only narrows what a broad allow rule lets through.

### Preview output

A change to what the reviews look for, how they rate it, or how they report it ships behind a preview flag until it has been measured (see the [roadmap](docs/ROADMAP.md)). To try a milestone's changes early:

```bash
vld8 install /path/to/your-repo --force --preview 2.1
```

The regenerated commands end with a comment naming the `vld8` version and preview milestone(s), and the installer says whether it took effect. Re-running `--preview` without `--force` succeeds when the existing review commands already carry that same `vld8` version and exact milestone set; otherwise pass `--force` to regenerate. To go back to the default, reinstall with `--force` and without `--preview`. `vld8 install --help` lists the milestones that have a preview. 2.1's changes land behind its flag one at a time, so until the first one ships, the flag only adds that comment.

### From Claude Code

`/vld8-setup`, which `vld8 install` also installs, does the same job from inside Claude Code: Claude crawls the service map itself, then runs the installer, so the review commands come out map-aware. It crawls by vld8's own map skill, the file `vld8 map skill` names, never by a `/vld8-map` the repo brings with it. Re-run it whenever you want a fresh map and regenerated reviews. It takes `--no-servicemap`, `--force`, `--run-build-tools` and `--preview MILESTONE` too.

### Commands the skills use

The installed skills reach vld8's bundled scripts through the CLI, so they work in any repo:

```bash
vld8 mcp analyze|fetch|validate|capture [args]             # the MCP review scripts
vld8 map validate servicemap.json [--check-evidence]       # check a map (and optional evidence hashes)
vld8 map hash --repo DIR --map PATH [--repo-name NAME]     # print hashes for this repo's evidence[] with no valid sha256, outside stale components, as --check-evidence computes them
vld8 map schema                                            # print the schema's path
vld8 map skill                                             # print the path of vld8's own /vld8-map skill
vld8 map check-path PATH [--repo DIR]                      # check where a map path leads, as /vld8-map does, and print it exactly; exits 1 on a location it can't print exactly
vld8 map links --repo DIR                                  # list a repo's symlinks, each after `path: `, which /vld8-map leaves unread; a dir/ (every node_modules, an unreadable dir, or dirs listed whole to fit) stands for all beneath it; exits 1 on an unprintable name or INCOMPLETE
```

### CLI helpers

These are 2.1's review commands. No installed skill calls them yet: the review skills switch to them behind `--preview 2.1` (see the [roadmap](docs/ROADMAP.md)), and until then their output may change between releases.

```bash
vld8 checks (--changed PATH... | --diff RANGE) [--lens code|security|both] [--repo PATH]  # select guidance checks
vld8 review prepare (--diff RANGE | --pr NUMBER | --component NAME | --deep) [--lens code|security] [--tier fast|deep] [--base-ref REF] [--config FILE] [--service-map FILE] [--spec FILE] [--evidence FILE]... [--fetch-issues] [--budget CHARS] [--untrusted] [--state-dir DIR] [--run-id ID] [--repo PATH]  # write prepare.json and prompt.md
vld8 review size (--diff RANGE | --pr NUMBER) [--repo PATH] [--service-map PATH]          # size a diff or PR
vld8 review report --findings m.json [--prepare p.json] [--prior old.json] [--repo PATH] [--format md|json|sarif] [--out FILE]  # verify, merge, and render findings
```

`vld8 checks --diff` and `vld8 review size` take any directory in the working tree as `--repo` and use its top level, which also names the `repo` in `vld8 checks`' output; a directory in no working tree, such as a bare repository, is used as given. `vld8 checks --changed` paths are relative to `--repo` as given. `vld8 checks` reads the changed files a guidance block's `detect_content` patterns apply to, each once, to match them, and lists those it doesn't scan in `oversizedPaths` and `contentCapPaths` (see **Files not scanned for content** below).

`vld8 review prepare` writes `prepare.json`, and `prompt.md` for `--tier deep`, to a new directory under `<git-common-dir>/vld8/runs/<tree-id>/<run-id>/` (or under `--state-dir`, which must be outside the working tree or in its git common dir). It refuses a `--run-id` that already exists.

- **Repository:** `--repo` (default: the current directory) can be any directory in the working tree; vld8 uses its top level.
- **What's reviewed:** `prepare.json` lists the files in scope, grouped by partition, and `prompt.md` gives the `git diff` command for the change. The tree ID names the reviewed tree. For `--diff REF` with a single ref, that is the index plus uncommitted changes to tracked files, because that's what `git diff REF` compares; `prompt.md` diffs `REF` against that saved tree, so following it touches neither the index nor the working tree. The files in scope, their line counts and the deleted files come from that saved tree too, so edits made while prepare runs change none of them. File names come from the change, so `prompt.md` lists each file whose name needs shell quoting with its blob id, to read with `git cat-file blob`, as the name it shows may have characters escaped; it marks a *(symlink)*, whose blob is the path it points to, so a finding cites the file it points to; a *(submodule)*, which has no blob; and a file the reviewed tree doesn't hold as *(not found)*, which the runner reviews from the diff, saying so in its report. Its git commands take names as given, not composed to another Unicode form as git on macOS does. It tells the runner to single-quote any name or search pattern it puts in a command itself, and to mark a path it gives `git grep` as literal.
- **Files not scanned for content:** check selection scans a changed file's contents for some checks' patterns, up to 1 MiB a file, and up to 64 MiB or 10,000 files read in a run. A file past either cap is still in scope and reviewed, but checks only its contents would select may be missing. The two caps are reported side by side, the same way: `vld8 checks` lists the files as `oversizedPaths` (over 1 MiB) and `contentCapPaths` (past the run's cap), and `prepare.json` counts each in `coverage.checks` (`oversizedPathsCount` and `contentCapPathsCount`, a sample in `oversizedPathsSample` and `contentCapPathsSample`, and `oversizedPathsTruncated` and `contentCapPathsTruncated`) and as an unruled entry, `content-oversized` or `content-cap`, with a reason and the count. Each reason and count also go in the prompt's warnings, the printed summary's `warnings`, and on stderr as `WARNING:`. The run isn't partial, and a report can still approve.
- **Paths vld8 won't print:** a changed or tracked path whose name vld8 won't print, or that isn't a plain repo-relative path (a control character, a backslash, bytes that aren't UTF-8, more than 1,024 characters), is left out and counted, not fatal. `vld8 checks` and `vld8 review size` report the count as `unsafePathCount`, and `prepare.json` lists it as an `unsafe-path` unruled entry and marks the run partial. A report of such a run can't approve: its verdict is `INCOMPLETE`, or `REQUEST CHANGES` when a finding already blocks, with exit code `2` either way and the reason. The same goes for a run with more than 5,000 changed files (tracked files, for a component or whole-repo review), past which prepare lists the rest as a `file-cap` unruled entry. prepare counts every changed file (every tracked file, for a component or whole-repo review) as git lists it, so a change or repository of any size is capped this way rather than refused; `vld8 checks --diff` and `vld8 review size` refuse a change whose list of files is over 10 MiB, saying so. `--tier fast` exits `2` for both. Context left out of the packet to fit its budget still lets a report approve, with a warning.
- **Service maps:** `vld8 review size`, `vld8 review prepare` (every mode), `vld8 install`, `vld8 map check-path` and the generators read a service map by one policy:
  - **Which map:** `--service-map` names one; otherwise the repo's own `servicemap.json`. `review size` and `review prepare` read that at the review's base, where rules come from (see **Where rules and config come from**), never from the working tree or the PR's head: the left side of the range for `--diff`, the PR's base for `--pr`, `HEAD` for `--component` and `--deep`. For `--pr`, `review size` fetches nothing: it reads the map at the base commit `gh` names (`baseRefOid`), and when the clone lacks that commit, or `gh` can't say, it sizes without a map, with a warning. `install` and the generators read the map at the repo root.
  - **Size and nesting:** at most 50 MiB, nested at most 256 levels deep, the caps of `vld8 map validate`.
  - **Symlinks:** the repo's own `servicemap.json` is never read through a symlink, wherever it leads: `review size` and `review prepare` ignore one with a warning, and `install`, `map check-path` and the generators refuse it. `review size` and `review prepare` read no `--service-map` through a link either, as they read none of their input files through one; `install` and the generators read a `--service-map` you name wherever it points, since you chose it.
  - **Strict JSON:** a duplicate key, or `NaN` or `Infinity`, is refused in a map that declares schema 1.2 or later. A map that declares an older schema is read as vld8 2.0.1 read it, the key's last value winning, with a warning; `vld8 map validate` reports it the same way, and the generators always read it so, with a warning.
  - **What is left out:** a component whose label (its `name`, else its `id`) has a control character, a tab or U+2028 included, or an unpaired surrogate, or is longer than 128 characters, is ignored; so is a component path vld8 won't take as repo-relative, from its component. In a map of several `repositories`, components whose `source_repo` names another one are ignored; this checkout is named as `vld8 map hash` names it, by its `origin` remote, then its directory's name. When neither names one of the map's repositories, every component is used, with a warning. The generators don't narrow by repository. Stubs and `external` components are never partitioned or scoped by.
  - **Saying so:** whatever is ignored is named in a warning, never dropped silently: `review size` prints each on stderr as `WARNING:` and lists them in its output's `warnings`, beside `serviceMap` (`source`, `ref`, `path`, as in `prepare.json`'s `coverage.serviceMap`); `review prepare` lists them in `prepare.json`'s `coverage.warnings` and the prompt's warnings, and in its printed summary's `warnings`, and prints each on stderr. The repo's own map, when it can't be used at all, is ignored with a warning and the run goes on without it; a `--service-map` you name that can't be used is an error. `--component` naming an ignored component says why, and naming one when the map was ignored says why the map was.
  - `vld8 map validate` refuses what the review commands ignore: a label or path they won't use, and, from schema 1.2, the JSON they refuse; below 1.2 those are warnings.
- **Components and partitions:** a service-map component whose path is `.` covers the whole repository, so `--component` works on it. When sizing, files are partitioned by component. With a map that has no root component, files no component holds go to one `other` partition (`unmapped` when a component is named `other`, then `unmapped-2` and so on). With a root component, there are no such files: the files that only the root holds are partitioned by directory, as they are without a map, so a root app's own code isn't lumped into one partition.
- **Where rules and config come from:** rules files and `.vld8.toml` are read from a base ref, never from a PR's tree. That's `--base-ref` when given; otherwise the PR's base branch for `--pr`, the left side of the range for `--diff`, and `HEAD` of your own checkout for `--component` and `--deep`. `--base-ref` doesn't change what's diffed. A ref name that more than one ref answers to is refused, with the refs it can mean: `main` when there is both a branch and a tag of that name, where git would pick the tag, a name that is also the start of an object id, or one in `git describe` form (`v1.2-3-g<commit id>`), or a name no ref has exactly, which git can still read as another ref, such as `Main` for a branch `main` on a case-insensitive file system. Name the one you mean in full, such as `refs/heads/main`, or give a full commit id; `@{-N}` is refused too. `vld8 checks --diff` and `vld8 review size` refuse such names the same way. `prepare.json` records the base's commit as `coverage.baseRef`, and the full name it was reached by as `coverage.baseRefName` (for `--pr`, the base branch as the PR's remote names it), and `prompt.md` shows both. `--config` reads a `.vld8.toml` outside the repository instead, and `--service-map` reads a map from a path you name.
- **PRs:** `--pr` fetches the PR head and its base branch from the PR's remote and reads both as git objects, so the diff doesn't depend on a stale local `origin/<base>` and nothing from the PR is checked out. If either can't be fetched, it exits `2` rather than guess from local refs. A shallow clone with no common history with the PR also exits `2` (deepen it with `git fetch --unshallow`); for genuinely unrelated histories the diff is two-dot, with a warning.
- **Untrusted trees:** on a fork's or a bot's PR, or with `--untrusted`, nothing from the PR's tree is run or read as config, and `--spec` and `--service-map` must be outside the repository. With `--untrusted`, `--component` and `--deep` read no rules or config unless you give `--base-ref`.
- **The repository's git config:** `vld8 checks`, `vld8 review size`, `vld8 review prepare` and `vld8 review report` run git without the commands the repository's own config names: no hooks, `core.fsmonitor`, filter drivers, credential helpers, `core.askPass`, `core.sshCommand`, `gpg.program` (which git's `netrc` credential helper runs) or `uploadpack` from it. Your global config's credential helpers and filters still apply, with two exceptions: a filter you define without a `process` command is switched off, running nothing, where the repository's config sets one; and git-lfs is switched off in a repository whose own config names an lfs extension or custom transfer program. Inside a working tree, git never treats a directory as a bare repository, as tracked files can lay one out, config included (`safe.bareRepository=explicit`, which git 2.38 and later honour); a bare repository named as `--repo` that is in no working tree, or that a working tree holds but doesn't track, works as before. A `--repo` that is a checkout's `.git` directory, or a directory in it such as a submodule's or a linked worktree's git directory, is used only as a git directory, with no working tree, and programs are found outside that whole checkout, even when its `.git` links to a git directory elsewhere, and outside any checkout that git directory is in; where git gives it a working tree (its `core.worktree`, a linked worktree's `config.worktree`, or a linked worktree made inside `.git`), `vld8 checks`, `vld8 review size` and `vld8 review prepare` refuse it: vld8 reviews only a working tree outside `.git`. `vld8 review report` still reads the reviewed tree's git objects from such a `--repo`. On disk, it refuses a `--repo` that is a git directory (a `.git` directory or a bare repository) or is inside one, but reads a linked worktree made inside `.git`, which has its own `.git` file, like any other working tree (see **Checking findings**). Where git's working tree isn't the checkout that holds `--repo`, as a repository's own `core.worktree` can make it, `vld8 checks`, `vld8 review size` and `vld8 review prepare` refuse to run; on disk, `vld8 review report` runs no git and reads only files under `--repo`. These commands find `git` and `gh` only in PATH's absolute directories outside the repository, and run them with PATH cut down to those, so an empty or relative PATH entry, or one inside the repository, can't name a program the repository ships; a missing one is named, and the command exits as it does when it fails. The repository's own config doesn't steer where or how git fetches, or what your credential helper does: its `http.sslVerify`, `http.cookieFile`, `http.saveCookies`, `http.followRedirects`, `http.delegation`, `credential.protectProtocol` and `credential.sanitizePrompt` are replaced by your global value or git's default. What it may still set, for any URL or all of them: `http.extraHeader` (`actions/checkout` sets one), `http.emptyAuth`, `http.proactiveAuth`, `http.userAgent`, `http.version`, and the `http` settings for retries, timeouts, connection reuse, parallel requests (`http.maxRequests`) and buffer sizes; `credential.username` and `credential.useHttpPath`, which choose among your credentials for the remote's host; and `url.<base>.pushInsteadOf`. Any other `http` or `credential` setting, `url.<base>.insteadOf`, `remote.<name>.proxy` or `proxyAuthMethod`, or `fetch.bundleURI` in the repository's config stops a fetch, with the setting's name, and turns off a partial clone's fetches of missing objects; to use one, move it to your global config. Git Credential Manager writes no trace. Fetches, including a partial clone's fetch of a missing object, go over https, ssh or to a local path only; a partial clone whose own config names an `uploadpack` doesn't fetch missing objects at all. On a partial clone, the commands `prompt.md` gives don't fetch missing objects, and it gives no checkout command. vld8 needs git 2.31 or later. A git older than the May 2024 security releases (2.45.1, or 2.39.4, 2.40.2, 2.41.1, 2.42.2, 2.43.4 or 2.44.1 on older lines) fetches over https or ssh only, and vld8 refuses a partial clone whose config names an `uploadpack` there; where such a git must not fetch a missing object, vld8 allows it no transport at all. vld8 doesn't write your index: git's optional locks are off, and a diff of the working tree refreshes a copy of the index, which vld8 makes only of a regular file of at most 1 GiB that isn't sparse and starts with git's index signature. Uncommitted changes inside a submodule aren't part of a diff (a submodule whose commit changed still is). git never prompts for credentials: a fetch that needs them gets them from your credential helper or fails at once, and git runs no askpass program, whether `GIT_ASKPASS`, `SSH_ASKPASS` or `core.askPass` names one. ssh's own prompts, for a host key or a key passphrase, still appear.
- **Evidence:** each `--evidence` file is accepted only when it names the reviewed tree ID. Findings in vld8's JSON evidence format for the selected `--lens` become code findings and count toward `--tier fast`'s exit code, as they count in `vld8 review report`: a code finding's check is its basis, so an `ISSUE` blocks without one; SARIF results are only shown to the reviewer as a preview. The printed summary counts accepted and rejected evidence files, so a gate can tell "nothing found" from "no evidence accepted". Up to 16 files, each of at most 10 MiB:
  - **vld8's JSON format** is an object with `schemaVersion` `"1.0"`, `treeId`, and, all optional, `tools` (names of the tools that ran), `exclusions` and `findings`. Each finding is a finding as [`vld8/schemas/findings-v1.json`](vld8/schemas/findings-v1.json) defines it, with `source` `"code"`. Any other key, or a finding that isn't valid, fails the run, exiting `2`, except that a finding whose only fault is a file name vld8 won't print, or one that isn't a path from the repository's top level (an absolute path, a drive letter, backslashes), is left out with a warning and the rest of the file is used; its files are listed as an `evidence-unsafe-path` unruled entry, so `--tier fast` exits `2` and a report of the run can't approve, as for a changed file vld8 won't print. Have the tool write paths from the repository's top level.
  - **SARIF** must be version 2.1.0 and carry the tree ID as `properties.treeId`, at the top level or on every run. A file with an invocation that doesn't report `executionSuccessful: true` is rejected, as one with another tree ID is: it is listed with the reason and otherwise ignored, since a tool that failed proves nothing.
  - **Which tree ID:** the tree the tool ran on, which must be the reviewed tree: `git rev-parse <commit>^{tree}` for the PR's head commit (`--pr`), the right side of a range (`--diff A..B`), or `HEAD` (`--component`, `--deep`). For a single-ref `--diff`, it's the saved working tree, which is `git rev-parse HEAD^{tree}` when nothing is changed or staged; otherwise run prepare once and take `treeId` from its `prepare.json`. In GitHub Actions, a `pull_request` workflow checks out a merge commit of the PR into its base by default, whose tree usually differs from the PR head's (they match only when the base has nothing the PR lacks), so evidence stamped there is usually rejected. Run the tools on a checkout of the PR head (`actions/checkout` with `ref: ${{ github.event.pull_request.head.sha }}`) and stamp that tree; don't stamp the head's tree on results from the merge checkout, since they describe other code.
  - **`exclusions`** names what the evidence rules out, in strings of up to 128 characters, such as checks a type checker already passed. prepare lists them in `prepare.json` and in `prompt.md`, which tells the reviewer not to report a finding one of them covers; vld8 suppresses nothing by them itself. A rejected file's exclusions are not listed.
- **Linked issues:** `--fetch-issues` (or `[prepare].fetch_linked_issues`) applies to `--pr` only, and `--tier fast` never fetches them.
- **Checking findings:** with `--prepare`, `vld8 review report` reads each cited file from `--repo`'s git objects at the reviewed tree, so nothing from that tree is checked out, later edits or another checkout don't change the result, and nothing is fetched, even in a partial clone. If the repository doesn't have that tree, or `--prepare`'s tree ID isn't a git object ID, it checks the files on disk instead, with a warning in every output format; if git fails, it exits `2`. Without `--prepare`, it checks the files on disk. On disk, no git is run and only files under `--repo` are checked: a cited path is looked for under `--repo`, and also with any leading folders that name `--repo` itself from above it dropped. So with `--repo services/foo`, `services/foo/a.py` (a path from the top of a monorepo, where `vld8 review prepare`'s paths start) and `foo/a.py` (from an earlier round run with `--repo services`) both find `services/foo/a.py`, while the top's own `README.md` is out of reach. The folders are matched by what they are, not how they're spelled, so case and Unicode form follow your filesystem, and a symlink in their place doesn't match. A citation holds when any of those files has its lines; a prior finding's code is there when any of them holds it, and gone only when none does. A path from an earlier round run with a deeper `--repo`, such as `a.py` from `--repo services/foo` reviewed now with `--repo services`, is read as `services/a.py`, so where that file isn't there the prior finding counts as gone: run the report with the same `--repo` each round. A prior finding also counts as gone when its path reaches `--repo` only through a symlinked folder above it, or through folders outside a bind mount of part of the checkout, since no folder above `--repo` matches those. On disk, it refuses a citation into a `.git` directory, or into any other directory git would open as a git directory (such as one `git init --separate-git-dir` put there), and a `--repo` that is a git directory (a `.git` directory or a bare repository) or is inside one, exiting `2`: give `--repo` a working tree, or `--prepare` with a tree in it. A linked worktree made inside `.git` has its own `.git` file, and is read on disk like any other working tree. `--prior` takes the previous round's findings file or its JSON report. A prior finding that would still block, and whose quoted code is still in the reviewed file, or can't be checked, must be repeated, disputed or closed in `--findings`, else the report is `INCOMPLETE`, exit `2`. The prompt from `vld8 review prepare` doesn't carry prior findings, so whoever runs the review has to rule on them. A prior finding's code counts as gone when its file is gone, is now a directory or a submodule, or no longer holds the quote; on disk, in every file its path may name. It can't be checked, and the finding stays unverified, in these cases:
  - the files were read from disk because `--repo` lacks the reviewed tree or its objects, and the code isn't there (run the report with a `--repo` that has them);
  - the cited path is a symlink (cite the file it points to: a finding with the same check ID and quote has the same fingerprint, so it rules on the prior one);
  - the path is under a symlinked folder (on disk, one inside `--repo`), or, in the reviewed tree, under a submodule, whose code the tree doesn't hold (review that code where it lives, and leave the finding out of `--prior`); on disk, an initialized submodule's files are read like any others;
  - in the reviewed tree, the path, or a folder above it, has a mode git doesn't recognize; on disk, it is a FIFO, a socket or a device (rule on the finding in `--findings`);
  - the file is over 5 MiB or 200,000 lines, or can't be read, for example for its permissions (make it readable, or rule on the finding in `--findings`);
  - the report has already searched 64 Mi characters of files for prior findings' code, or has read 1,000 files from the reviewed tree one at a time, as it does once the cited files add up to more than 64 MiB or 10,000 files (rule on the rest in `--findings`, or carry fewer prior findings in `--prior`).
- **Output size:** prepare refuses, exiting `2`, to write a `prepare.json` larger than the 10 MiB `vld8 review report` reads. Evidence findings are most of what can make it that large: the error says to give fewer or smaller `--evidence` files when they gave findings, and to review a smaller part of the change.
- **Interrupted runs:** on SIGTERM or Ctrl-C, prepare stops the git commands it is running, removes its temporary files and refs, and removes a run directory it hadn't finished writing, so the same `--run-id` can be used again; on SIGTERM it then exits as SIGTERM would. `--pr` fetches into temporary refs under `refs/vld8/tmp/`, which prepare deletes as it ends, on SIGTERM or Ctrl-C too, and tries once more if git doesn't delete one, as when a signal sent to the whole process group ends git. One left behind more than an hour, as SIGKILL or a failed delete can leave it, is deleted by the next `--pr` run, which leaves a symbolic ref there alone.
- **Report files:** `vld8 review report` reads `--findings`, `--prepare` and `--prior` only as regular files, never through a symlink. It writes `--out` atomically and refuses a symlink, a directory or a name with control characters there; an existing file keeps its permission bits, never a setuid, setgid or sticky bit.

### Exit codes

| Command | `0` | `1` | `2` |
|---|---|---|---|
| `vld8 install` | installed, or nothing to write | an error, or a command that couldn't be generated, copied or given its preview | a usage error |
| `vld8 map validate` | the map is valid; warnings don't count | the map has errors | the file can't be read, isn't a regular file, is over 50 MiB, isn't JSON or nests too deeply; a usage error |
| `vld8 map hash`, `check-path`, `links`, `schema` and `skill` | done | refused or failed; for `links`, also an incomplete list | a usage error |
| `vld8 mcp analyze`, `fetch` and `validate` | done | an error, such as a malformed input file | a usage error |
| `vld8 mcp capture` | captured, or (without `--run`) the plan printed | an error | the server wasn't captured: the record says `captured: false`; a usage error |
| `vld8 checks` and `vld8 review size` | done | failed, including a change too large for them or output that can't be written | a usage error |
| `vld8 review prepare` | prepared | blocking code findings (`--tier fast` only) | failed, or (`--tier fast`) changed files left out of scope; a usage error |
| `vld8 review report` | APPROVE | REQUEST CHANGES | INCOMPLETE, invalid input, changed files left out of the review, or a failure; `2` wins over `1` |

A command stopped by a signal ends as that signal would, so a shell reports `128` plus the signal's number: `130` for Ctrl-C, `143` for SIGTERM. Some clean up first: `vld8 review prepare` (see **Interrupted runs**), `vld8 install --crawl`, which stops the crawl's `claude` and exits `143` on SIGTERM, and `vld8 mcp capture`, which stops the server and what it started.

### From a clone

```bash
git clone https://github.com/cyrus-is/vld8 && cd vld8
pip install -e .            # the vld8 CLI, running from this checkout
```

Each tool also runs on its own from the clone:

```bash
python generate-peer-review/generate.py /path/to/your-repo --output .claude/commands/vld8-review.md
python generate-security-review/generate.py /path/to/your-repo --output .claude/commands/vld8-security.md
cp generate-servicemap/SKILL.md /path/to/your-repo/.claude/commands/vld8-map.md
cp mcp-review/SKILL.md /path/to/your-repo/.claude/commands/vld8-mcp.md
```

Both generators use `servicemap.json` at the repo root when it's present and a regular file; one that is a symlink, wherever it leads, even nowhere, is refused, as `vld8 install` refuses it (see **Service maps** above). Pass `--service-map PATH` for a map stored somewhere else, which is read wherever it points, or `--no-service-map` to skip it. Both also take `--preview MILESTONE`.

A relative `--output` follows a symlinked directory on the way only to somewhere else in the repo outside `.git/`, and outside any other directory git would open as a git directory (such as one `git init --separate-git-dir` put there), since `git clone` recreates the symlinks a repo tracks; one that leads out of the repo or into a git directory stops the generator before it writes anything. To write through a link you made yourself, pass an absolute `--output`.

## Requirements

- Python 3.14+ and `pyyaml>=6.0`, which pip installs for you.
- [Claude Code](https://claude.ai/code) to run the commands.
- `git` 2.31 or later; 2.38 or later for the protection against tracked directories laid out as bare repositories. Detection reads git's file list, and falls back to walking the directory outside a git repo.
- [`gh`](https://cli.github.com) for PR mode in both reviews.
- The `claude` CLI for `vld8 install --crawl`, one whose `--permission-mode` accepts `dontAsk`.

## Customizing

Three YAML files drive the tools:

- **`generate-peer-review/peer_review_guidance.yaml`:** for the code review, the platform detection rules, pre-flight checks, focus areas, change-type signals and verification ladders.
- **`generate-security-review/security_guidance.yaml`:** for the security review, the platform detection rules and the vulnerability checklists, with OWASP references and secure alternatives.
- **`mcp-review/mcp_risk_guidance.yaml`:** for the MCP analyzer, the config problems, sensitive environment-variable patterns, capability and data-sensitivity taxonomies, and tool-poisoning patterns.

Edit them in a clone installed with `pip install -e .`, then run `vld8 install --force` to regenerate the review commands. The generators only detect platforms these files describe. Drafts from a review's coverage gaps aren't written back automatically, so add the ones worth keeping here. If a change would help everyone, open a PR.

To check generated skills against the checked-in golden snapshots (or intentionally regenerate them after output changes):

```bash
python tests/test_snapshots.py           # verify generated skills match tests/snapshots/golden/
python tests/test_snapshots.py --update  # regenerate checked-in golden files
```

## Agent support

vld8 supports **Claude Code** only. Support for Cursor, Gemini CLI and OpenAI Codex CLI is planned but not started; it's tracked in the [Multi-tool support milestone](https://github.com/cyrus-is/vld8/milestone/1).

## License

MIT
