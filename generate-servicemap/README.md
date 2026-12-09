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

To keep false alarms down, some credentials go unflagged:

- a password setting or field (`password:`, `pwd=`, `"db_password": …`) whose value is empty or
  names where the password comes from: a variable, template, format verb or redaction mark
  (`${DB_PASSWORD}`, `{{ … }}`, `%s`, `<…>`, `***`), a path, a call or subscript
  (`os.getenv(…)`), a constant or accessor (`DB_PASSWORD`, `settings.DB_PASSWORD`), or a word
  such as `true`, `no` or `none`;
- a password setting written `name: word`, the word letters only and more words after it, which
  reads as prose (`password: hashed with bcrypt`);
- a URL's password that is empty or names one: a template, format verb or redaction mark, a
  variable (`${DB_PASSWORD}`, `$DB_PASSWORD`), an environment variable's name with an underscore
  (`DB_PASSWORD`), or a placeholder word (`password`, `pass`, `passwd`, `pwd`, `secret`,
  `changeme`, `xxx`), as in `postgres://u:changeme@h`;
- a secret, token or key setting or field (`client_secret:`, `api_key=`, `"auth_token": …`,
  Azure's `AccountKey=` and `SharedAccessKey=`, and the value after `Bearer`) unless its value
  looks like a generated key, as below.

A setting is a name, then `=`, `:`, `=>` or Go's and make's `:=`, then its value. A quoted value
runs to its quote. An unquoted one ends at whitespace, `;`, `,`, `}` or a quote, and a password's
at `&` too. A secret's ends where a query string's next parameter (`&name=`) or a shell's next
command (`&&`) starts, and each later parameter is judged as a setting of its own, so a key in
`?callback=https://…&api_key=…` is flagged and `?api_key=$API_KEY&q=a+b` isn't. The one exception
is a value of Django's key shape, 50 characters of `get_random_secret_key()`'s alphabet, which may
hold `&` and is judged whole.

A secret's value is split at whitespace into words, and a word is cut at the same `&name=` or `&&`
unless it has Django's key shape. A word that names where a secret is kept is passed over: one that
starts with `arn:`, `vault:`, `ssm:`, `sm:`, `secretsmanager:`, `gcp:`, `gcpsm:`, `azure:`,
`azurekv:`, `keyvault:`, `env:`, `file:`, `k8s:` or `kubernetes:` (in any case), or that holds a
URL (`<scheme>://`, the scheme a letter then letters, digits, `+`, `.` or `-`, as in `s3://` or
`h2c://`, except `base64://`, which is Laravel's `base64:` key) or a digest (`sha1:`, `sha256:`,
`sha384:`, `sha512:`, `md5:`). Any other prefix, such as `prod:` or `base64:`, is judged with the
rest of the word. Any other word looks like a key when it:

- holds a UUID, or starts with a known key's prefix: `django-insecure-`, Google's `ya29.` and
  `GOCSPX-`, SendGrid's `SG.`, Mailgun's `key-` and 32 more characters, or Okta's `00` and 40 more;
- has Django's key shape and three or more of its symbols other than `-` and `_`;
- has 16 or more letters and digits and three or more kinds of symbol among `!`, `#`, `$`, `%`,
  `^`, `&`, `*`, `=`, `+` and parentheses, which count as one;
- has a stretch of 16 or more characters made of segments that don't read as words, a segment
  being a run of letters and digits: two segments are in one stretch when a single other character
  stands between them, and a stretch takes in a single other character at the word's start or end;
- has 16 or more characters, capitals and lower case, a digit or one of `+`, `/`, `=`, `-`, `.`
  and `~`, at most one other character for every 4 letters and digits (`=` padding at the end not
  counted in either), and half of its letters and digits in segments that don't read as words; or
- has 32 or more letters and digits, at most one other character for every 8 of them (`=` padding
  at the end not counted), and two fifths of them in segments that don't read as words.

A segment of one to three characters reads as words only when it is two or three letters of one
case with a vowel (`api`, `us`, `IF`), so a number of up to three digits doesn't. A longer one
reads as words when it is all digits, a number; or when it isn't hex in one case with a digit in it
and eight or more characters long, and its pieces, split where it changes between capitals, lower
case and digits (`DbPassword2026` is `Db`, `Password`, `2026`), average 3.5 characters or more; it
doesn't start with digits before letters (`3des`); no digits sit between letters except a
version's (`DbV2Credentials`); at most one piece is two or more capitals, unless the segment is all
capitals; no single capital comes before letters (`ATimer`); and no piece of letters holds a pair
of letters that no English word does, lacks a vowel (`y` counting as one) at four or more letters,
or has six consonants in a row, except an acronym of up to five capitals (`HTTPS`), which may. The
pairs are `bx`, `cj`, `cx`, `fq`, `gq`, `gx`, `hx`, `jc`, `jf`, `jg`, `jx`, `jz`, `kx`, `pz`,
`qb`, `qc`, `qd`, `qf`, `qg`, `qh`, `qj`, `qk`, `qm`, `qp`, `qv`, `qw`, `qx`, `qy`, `qz`, `vh`,
`vj`, `vq`, `vt`, `vw`, `vx`, `wx`, `xj`, `zj`, `zq` and `zx`, in either case; pairs common in
software names, such as the `ql` of `sql` and the `js` of `json`, are left out. A key of letters of
one case only can't be told from words, so it isn't held to the bar below: of 32 random lower-case
letters, a few in a hundred are missed.

Measured with `tests/test_servicemap.py`'s key benchmark, which runs on every test run, draws its
keys from SHA-256 so they are the same on every Python, and fails above 2% missed in a class. Of
1,000 random keys in each of its 27 classes, it misses at most 16 (16 letters of both cases), 70
in all, and none in 11 of the classes. The classes are 16 or 32 lower-case letters and digits; 16,
24 or 32 base62 characters; 32 or 40 hex digits; 16 to 21 url-safe base64 characters, and 16 to 21
base64 characters; 16 base32 characters; 16 letters of both cases; 20 characters of PagerDuty's
alphabet; `secrets.token_urlsafe(16)` and `token_urlsafe(32)`; Mailgun's `key-` keys; Django's
`get_random_secret_key()`; and Google's `GOCSPX-` secrets. In a run of 20,000 keys a class, the
worst were 16 letters of both cases, at 1.3%, and 16 base32 characters, at 0.9%. It misses no key
of the known shapes the benchmark generates (npm, Twilio, SendGrid, Google OAuth, AWS secret access
keys, Okta, Shopify, DigitalOcean, Azure storage keys, Linear, Discord bot tokens, UUIDs, GUIDs in
braces, Laravel's `base64:` keys, and a key behind a word such as `prod:`), as a field, a setting
or a query string's parameter; in a run of 400,000 AWS secret access keys, it missed 3, about one
in 130,000. It flags none of its 51 secret-store references, URLs, names, image tags and
versions, among them `projects/…/secrets/StripeApiKey/versions/3`,
`secret/data/ordersService/prod2026`, ARNs, `s3://` URLs, `${…}` forms, Kubernetes pod names and
`OrdersServicePassword2`, nor any of its 18 query strings and shell lines whose secret settings hold
a variable, a placeholder or a comparison.

It does flag some values that are no key, when one is the value of a secret: a name with digits
between letters or many short pieces (`AWSAccessKeyIdForOrders2`, `OrdersDB2024Q3RotationKey`,
`SimpleXMLRPCServer`), a call with short names (`base64url(sha256(x))`), hex such as a commit
hash, base64 of text, and a run of the alphabet. Of the 14,120 distinct identifiers of 12 or more
characters in CPython 3.14's standard library outside its tests, it flags 59 (0.42%), 27 of them
with no digit; ten of the 59 are runs of the alphabet such as `abcdefghijklmnopqrstuvwxyz`. Of the
library's 656 module paths there, it flags none.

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
