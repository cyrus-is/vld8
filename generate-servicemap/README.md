# generate-servicemap

A Claude Code skill that performs a deep, phased crawl of a repository and produces a machine-readable `servicemap.json` — mapping every service, app, library, data store, external dependency, infrastructure resource, CI/CD pipeline, and inter-service connection.

> **Most users don't copy this manually.** The top-level installer places the skill for you —
> `vld8 install <repo>`, or the `/vld8-setup` skill which also runs the crawl; see the
> [main README](../README.md). The setup below is for installing the skill by hand. The default
> output is `./servicemap.json`; the `tools/` path below is just an example of pointing `--path`
> elsewhere.

## Setup

1. Copy `SKILL.md` into your repo's `.claude/commands/` directory (rename to `vld8-map.md`).
2. Install the vld8 CLI (`pip install vld8`). The skill reads the schema from the path that
   `vld8 map schema` prints, which is the copy bundled with the CLI, or from `references/schema.md`
   in a clone of the vld8 repo. It doesn't look for a schema next to the output, so there's nothing
   else to copy.

## Usage

From Claude Code in your repo:

```
# Default: writes to ./servicemap.json
/vld8-map

# Specify output path: writes to tools/servicemap.json
/vld8-map --path tools/servicemap.json
```

The skill checks `--path` with `vld8 map check-path --repo <repo root>`, run from where you started
`/vld8-map`, before it reads or writes the map, and then uses only the location that prints. The repo
root is `--repo` when you pass it, and otherwise the directory you started in; `vld8 install --crawl`
and `/vld8-setup` pass it. Without the CLI, the skill runs `<python> -E -P -m vld8 map check-path`
for an installed vld8, or `PYTHONPATH=<clone> <python> -P -m vld8 map check-path` from a clone,
with Python 3.14 or later. A relative
`--path`, or an absolute one inside the repo, must stay inside the repo, outside `.git/`. A `--path`
that is a symlink is refused; replace the link with a regular file or pass another `--path`. So is one
whose location holds a control, bidi or tag character, which can't be printed exactly.

The skill tells the crawl to read only inside the repo, apart from vld8's schema and the map at
`--path`: to skip a path from the repo's text that is absolute, starts with `~` or climbs out with
`..`, and to read nothing under `.git/` or through any symlink that `vld8 map links` lists. That is
an instruction to the model, and defence in depth, not a sandbox. #230 tracks crawling a copy of
the tree that holds no symlinks, which would make it structural.

`vld8 map links` lists every `node_modules`, and every directory it can't read, as one line
ending in `/`, without looking inside.
When the repo's links don't fit in its output, it lists as few directories whole as it needs to,
and counts them. A directory listed whole, other than a `node_modules`, is left out of the map,
and the crawl's report names each one. The crawl stops, and tells you why, in three cases:
- **A name it won't print:** the name of a path it would print holds a hidden, control or
  formatting character, or bytes that aren't text, or the path starts the way one of its other
  lines does (`complete:`, `listed whole:`, `INCOMPLETE` or `ERROR:`). Rename it, or install
  without a map (`vld8 install` without `--crawl`).
- **`INCOMPLETE`:** the links don't fit even with directories listed whole, there are more than
  100,000 of them to list, or more than 500,000 directories to walk. Remove generated trees from
  the checkout, or install without a map.
- **An encoding error:** the output's encoding can't carry a name. Run with a UTF-8 locale.

Installed without a map, the review skills work without cross-service context, and you can add a
map later with `/vld8-map` and `/vld8-setup`.

The crawl reads the repo's build manifests (`Package.swift`, Xcode projects, `package.json`
workspaces, `Cargo.toml`) as text. Running build tools such as `swift package dump-package` runs
code from the repo, so it does that only when you pass `--run-build-tools`, for a repo you trust:

```
/vld8-map --run-build-tools
```

For Go it always runs `go list`, with `GOTOOLCHAIN=local`, `GOPROXY=off`, `GONOPROXY=none` and
`-buildvcs=false`, so it downloads nothing and runs none of the repo's code or version-control
configuration.

## What it produces

A `servicemap.json` (schema v1.2.0) containing:

- **Components**: services, apps, libraries, infrastructure modules, CI/CD pipelines, data stores, external dependencies — each with language, framework, endpoints, auth/authz detail, env vars, container config, observability surface, confidence scores, and optional `evidence[]` line hashes
- **Connections**: every inter-component relationship (HTTP with optional `via`, gRPC, database, queue, pub/sub, `process`, `ipc`, `file`, `infrastructure` with optional `mounts`, etc.) with protocol details, auth requirements, confidence, and optional `evidence[]`
- **Metadata**: summary statistics, shared datastores, unauthenticated endpoints, unmonitored services, low-confidence detections, repo staleness

## Downstream consumers

The service map is consumed by both review generators at generate time, and by the generated skills at review time:
- **generate-peer-review** — lists the reviewable components (name, type, path, language) for Mode 3, uses connection counts to name the most-connected components for Mode 4, and partitions oversized diffs along component boundaries
- **generate-security-review** — lists the reviewable components, and adds the map's unauthenticated public endpoints and shared datastores to the universal checklist
- **The generated skills** — tell the reviewer to read `servicemap.json` for cross-service flows in Modes 3 and 4

Platform detection does not use the map; both generators detect platforms from the repo's files.

## Validation

After generating, validate the output (optionally checking `evidence[]` hashes offline; pass
`--repo <repo-root>` when the map sits in a subdirectory such as `tools/servicemap.json`):

```bash
vld8 map validate path/to/servicemap.json --check-evidence --repo . [--repo-name NAME] [--strict]
```

From a clone of the vld8 repo, `python3 generate-servicemap/validate_servicemap.py` takes the same
arguments.

It also warns about any string in the map that looks like a credential: a URL with a password, a
setting or field named for a password, secret, token or API key, a bearer token, a private key, or a
token such as a GitHub, GitLab, AWS or Stripe key. The warning names the field and the kind of
credential, never the value, and no other message repeats a value that looks like one. The map
should name a secret by where it is read from, such as `DATABASE_URL`.

To keep false alarms down, some credentials go unflagged: a password of letters only, written as
`password: word` with more words after it, reads as prose (`password: hashed with bcrypt`); a
placeholder word as a URL's password (`postgres://u:changeme@h`) reads as a placeholder; and a
secret, token or key setting counts only when its value looks like a generated key, not a
secret-store reference (`arn:aws:…`, `projects/…/secrets/…`) or dashed words.

A map that declares a schema version below 1.2 is held to the rules 1.2 added only as warnings, so
a map that validated with an older vld8 still validates; see "Schema 1.2 rules" in the schema.
`--strict` turns changed, missing or unreadable citations into errors, except in a stale
component's evidence, which the skill keeps as it was so its drift stays visible: that stays a
warning, so a correct incremental map can pass `--strict`.

The skill writes each `evidence[]` entry without its hash, then runs
`vld8 map hash --repo <repo root> --map <map location>`. That reads the map's citations for this repo
that have no valid hash yet and prints each one's hash, computed with the validator's own code, so
no file name passes through a shell command. An entry that already has a valid hash, and all of a
stale component's evidence, are left alone, so `--check-evidence` still reports their drift. An
entry left alone with no valid hash has no baseline to keep, so the skill deletes it and says so. The command reads only files relative to the repo root, follows a symlink only within the
repo and outside `.git` (as `--check-evidence` now does too), reads a file only up to the
validator's 2 MiB cap, and never writes the map.

## Incremental updates

Re-running the skill with an existing `servicemap.json` at the target path triggers an incremental update:
- New components are added
- Existing components are re-crawled and updated
- Components not found in the latest crawl are marked `stale` (not deleted)
- Fields with `manual_override: true` are preserved
