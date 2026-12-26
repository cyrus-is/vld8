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

Its arguments, all optional:
- `--path PATH`: where to write the map (default: `./servicemap.json`).
- `--repo DIR`: the root of the repo to map (default: the directory you start in).
- `--repo-name NAME`: the repo's name in the map (default: from its git remote, else its
  directory's name). `vld8 install --crawl` passes it, since its crawl runs no git.
- `--run-build-tools`: let the crawl run the repo's build tools (see below).

The skill checks `--path` with `vld8 map check-path --repo <repo root>`, run from where you started
`/vld8-map`, before it reads or writes the map, and then uses only the location that prints. The repo
root is `--repo` when you pass it, and otherwise the directory you started in; `vld8 install --crawl`
and `/vld8-setup` pass it. Without the CLI, the skill runs `<python> -E -P -m vld8 map check-path`
for an installed vld8, or `PYTHONPATH=<clone> <python> -P -m vld8 map check-path` from a clone,
with Python 3.14 or later. A relative
`--path`, or an absolute one inside the repo, must stay inside the repo. One that resolves inside the
repo, however it is spelled, must stay outside `.git/` and any other directory git would open as a
git directory, such as one `git init --separate-git-dir` put there. No `--path`, relative or
absolute, may pass through a symlinked directory in the repo on the way, wherever that link leads:
name the directory it leads to instead. A `--path`
that is a symlink is refused; replace the link with a regular file or pass another `--path`. So is one
whose location holds a control, bidi or tag character, which can't be printed exactly.

The skill tells the crawl to read only inside the repo, apart from vld8's schema and the map at
`--path`: to skip a path from the repo's text that is absolute, starts with `~` or climbs out with
`..`, and to read nothing under `.git/` or through any symlink that `vld8 map links` lists. That is
an instruction to the model, and defence in depth, not a sandbox. #230 tracks crawling a copy of
the tree that holds no symlinks, which would make it structural.

`vld8 map links` prints each path after `path: `, so no name can pass for one of its other
lines. It lists every `node_modules`, and every directory it can't read, as one line ending in
`/`, without looking inside.
When the repo's links don't fit in its output, it lists as few directories whole as it needs to,
and counts them. A directory listed whole, other than a `node_modules`, is left out of the map,
and the crawl's report names each one. The crawl stops, and tells you why, in three cases:
- **A name it won't print:** the name of a path it would print holds a control, bidi or tag
  character, or bytes that aren't text. Rename it, or install without a map (`vld8 install`
  without `--crawl`).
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

Run directly, `/vld8-map` first checks `PATH`, as `/vld8-setup` does: it stops, and says which
entry, if one is empty, relative, or inside the repo or the checkout that holds it, since a command
looked up through it could run a program the repo ships. It also stops on an entry it can't follow
to the end, such as a broken link, which could come to lead inside. It runs `go` by an absolute
path outside both, asking a version manager's shim from outside the repo where its Go is, and
without one it reads the Go modules as text. `vld8 install --crawl` makes these checks itself
instead: it takes the entries inside the repo or its checkout, and the empty and relative ones, out
of the crawl's `PATH`, and finds Go before the crawl starts.

## What it produces

A `servicemap.json` (schema v1.2.0) containing:

- **Components**: services, apps, libraries, infrastructure modules, CI/CD pipelines, data stores, external dependencies — each with language, framework, endpoints, auth/authz detail, env vars, container config, observability surface, confidence scores, and optional `evidence[]` line hashes
- **Connections**: every inter-component relationship (HTTP with optional `via`, gRPC, database, queue, pub/sub, `process`, `ipc`, `file`, `infrastructure` with optional `mounts`, etc.) with protocol details, auth requirements, confidence, and optional `evidence[]`
- **Metadata**: summary statistics, shared datastores, unauthenticated endpoints, unmonitored services, low-confidence detections, repo staleness

## Downstream consumers

The service map is consumed by both review generators at generate time, and by the generated skills at review time:
- **generate-peer-review** — lists the reviewable components (name, type, path, language) for Mode 3, uses connection counts to name the most-connected components for Mode 4, and partitions oversized diffs along component boundaries
- **generate-security-review** — lists the reviewable components with their lines of source, opens `--deep` with an architecture brief, takes the stack and the trust boundaries from it, and adds its unauthenticated public endpoints, what that list may leave out, and the shared datastores to the universal checklist
- **The generated skills** — tell the reviewer to read `servicemap.json` for cross-service flows in Modes 3 and 4; `/vld8-security`'s report also names the map's hash and says when it has changed since the install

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
setting or field named for a password, secret, token or API key, a bearer token, an Azure shared
access signature, a private key, or a token such as a GitHub, GitLab, AWS or Stripe key. The
warning names the field and the kind of credential, never the value, and no other message repeats
a value that looks like one. The map should name a secret by where it is read from, such as
`DATABASE_URL`.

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
  Azure's `AccountKey=` and `SharedAccessKey=`, and the value after `Bearer` or
  `SharedAccessSignature`) unless its value looks like a generated key, as below.

A setting is a name, then `=`, `:`, `=>`, Go's and make's `:=`, or make's `?=` or `+=`, then its
value. A quoted value runs to its quote. An unquoted one ends at whitespace, `,`, `}` or a quote,
and a password's at `;` or `&` too. An Azure shared access signature is flagged under any name: a
`sig=` of 40 or more base64 or url-safe base64 characters of both cases, percent-escaped or not, in
a URL, query string or connection string, as in Azure Storage's and in Logic Apps' and Power
Automate's trigger URLs; and the value after `SharedAccessSignature` and a space, `=` or `:` when it
looks like a key.

A secret's value is split at whitespace into words, and a word at each `&&`, a shell's next command,
into pieces. A piece's first `#` starts its fragment. A piece is a query string when every `&`, `;`
and `&amp;` in it, and the `#` of its fragment, starts a parameter: a name of letters, digits, `_`,
`.`, `$`, `-` and percent-escapes, with any `[…]` after it, then `=` (`page=2`, `page[size]=20`,
`page%5Bsize%5D=20`); or, when another parameter has such a name and `=`, a flag of letters, `_` and
`-` alone (`&debug`). When a fragment isn't parameters (`#/orders/42`, `#L10-L20`) but the rest of
its piece is a query string with a parameter after its first, the fragment is left out and the rest
judged as a query string, so an id in the fragment (`#/orders/<UUID>`) doesn't pass for a key. Nor,
then, is a key standing alone as a URL's fragment judged once the URL already has a query string: a
key in a `#access_token=` parameter is, but a bare `#<key>` isn't. In a query string, the first
parameter is judged on its own, and of the others only the value of one whose name is a secret's
(`api_key`, `access_token`, `client_secret`, as for a field) or `sig`, an Azure shared access
signature's; one with an empty value, and a flag, are skipped. So a key in
`?api_key=…&callback=https://…` or `?token=v1&sig=…` is flagged, and
`?api_key=$API_KEY&callback[url]=https://…&debug`, `?api_key=$API_KEY#step=details`,
`?api_key=$API_KEY&page=2#/orders/42`, `?api_key=$API_KEY&page=2#id=<UUID>` and
`?token=REDACTED&id=<UUID>` aren't. Any other piece, such as `…#/route?next=…`, is judged whole.
What is judged is passed over when it names where a secret is kept: when it starts with `arn:`,
`vault:`, `ssm:`, `sm:`, `secretsmanager:`, `gcp:`, `gcpsm:`, `azure:`, `azurekv:`, `keyvault:`,
`env:`, `file:`, `k8s:`, `kubernetes:` or Azure's `@Microsoft.KeyVault(` (in any case); when it
starts with a URL (`<scheme>://`, or `<scheme>%3A%2F%2F` percent-escaped, the scheme a letter then
letters, digits, `+`, `.` or `-`, as in `s3://` or `h2c://`, except `base64://`, which is Laravel's
`base64:` key); when it is a variable (`$TOKEN`, `${TOKEN}`); when it holds a digest (`sha1:`,
`sha256:`, `sha384:`, `sha512:`, `md5:`); or when it is a Kubernetes pod's name, a Deployment's
(`orders-api-7c9f8d6b54-x2k4p`: a lower-case name, `-`, 6 to 10 characters of
`bcdfghjklmnpqrstvwxz2456789`, `-` and 5 more) or a StatefulSet's (`postgres-0`: a lower-case name,
`-`, then 1 to 5 digits), unless that name is itself a key by one of the last four rules below, as a
Databricks token's `dapi…` before its `-2` is. Any other prefix, such as `prod:` or `base64:`, is
judged with the rest.

A word that starts with a known key's prefix is a key, whatever follows. So is a part of a word
between `;`s that is 50 characters of Django's `get_random_secret_key()` alphabet, which has `&`,
`#` and `=`, when two or more of its characters are among `!`, `@`, `#`, `$`, `%`, `^`, `*` and
parentheses, unless it reads as a query string (two or more `&name=value`, each name of letters,
digits, `_`, `.`, `$` and `-`, no other `=` and no `#`). Anything else that is judged looks like a
key when it:

- holds a UUID, or starts with a known key's prefix: `django-insecure-`, Google's `ya29.` and
  `GOCSPX-`, SendGrid's `SG.`, Mailgun's `key-` and 32 more characters, or Okta's `00` and 40 more;
- has 16 or more characters, 12 or more of them letters and digits, and three or more kinds of
  symbol among `!`, `@`, `#`, `$`, `%`, `^`, `&`, `*`, `=`, `+` and parentheses, which count as
  one;
- has a stretch of segments that don't read as words, a segment being a run of letters and digits
  and two segments being in one stretch when a single other character stands between them, that
  holds 16 or more letters and digits; or, when the stretch has capitals and lower case, 16 or more
  characters, counting those between its segments and a single other character at its start or
  end (a pod name's lower-case `66b6c48dd5-4jw2p` is neither);
- has 16 or more characters, capitals and lower case, a digit or one of `+`, `/`, `=`, `-` and
  `~`, at most one other character for every 4 letters and digits (`=` padding at the end not
  counted in either), and half of its letters and digits in segments that don't read as words; or
- has 32 or more letters and digits, at most one other character for every 8 of them (`=` padding
  at the end not counted), and two fifths of them in segments that don't read as words.

For all but the first, a percent-escape (`%2F`) counts as one character between segments.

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
one case only can't be told from words, nor a key of digits only from a number, so neither is held
to the bar below: of 32 random lower-case letters, a few in a hundred are missed. Nor is a key of
letters, digits and symbols under 20 characters: drawn as the benchmark draws its keys, 20,000 each,
it missed 7.16% of 16 characters of letters, digits and `!@#$%^&*`, and 2.56% of 18.

Measured with `tests/test_servicemap.py`'s key benchmark, which runs on every test run, draws its
keys from SHA-256 so they are the same on every Python, and fails above 2% missed in a class of
5,000 keys, enough that a class near the bar doesn't pass or fail by the luck of one draw. Of 5,000
random keys in each of its 30 classes, it misses at most 84 (64 characters of the WordPress-salt
alphabet), 478 in all, and none in 10 of the classes. The classes are 16 or 32 lower-case letters
and digits; 16, 24 or 32 base62 characters; 32 or 40 hex digits; 16 to 21 url-safe base64
characters, and 16 to 21 base64 characters; 16 base32 characters; 16 letters of both cases; 20
characters of PagerDuty's alphabet; 20 or 32 characters of letters, digits and `!@#$%^&*`, a
password manager's symbols; 64 characters of the WordPress-salt alphabet;
`secrets.token_urlsafe(16)` and `token_urlsafe(32)`; Mailgun's `key-` keys; Django's
`get_random_secret_key()`; and Google's `GOCSPX-` secrets. It misses no key of the 27 known shapes
it generates, 500 of each, as a field, a setting, quoted or not, or a query string's first
parameter, with `&page[size]=20&debug#step=details` after it (but for a key holding `&` or `#`,
which a query string escapes): npm, Twilio, SendGrid, Google OAuth, AWS secret access keys, Okta,
Shopify, DigitalOcean, Azure storage keys, five forms of Azure shared access signature (account,
service, user delegation, one with a leading `?`, and Service Bus's
`SharedAccessSignature sr=…&sig=…`), Linear, Databricks tokens with a `-N` suffix and without,
Discord bot tokens, UUIDs, GUIDs in braces, Laravel's `base64:` keys, a key behind a word such as
`prod:`, `django-insecure-` and a Django key, and four of the classes above. Nor does it miss any of
the 3 forms of shared access signature it generates under names that are no secret's, 500 of each,
as text, a setting and a field: an Azure Storage connection string with
`SharedAccessSignature=sv=…&sig=…`, a SAS URL, and a Logic Apps trigger URL, whose `sig=` is
url-safe base64. It flags none of its 55 secret-store references, URLs, names, image tags and
versions, among them `projects/…/secrets/StripeApiKey/versions/3`,
`secret/data/ordersService/prod2026`, ARNs, Key Vault references, `s3://` URLs, `${…}` forms,
Kubernetes pod names, `cfg.Stripe.ApiKey` and `OrdersServicePassword2`, nor any of its 26 query
strings and shell lines whose secret settings hold a variable, a placeholder or a comparison. Nor
does it flag any of 1,000 Kubernetes pod names of 55 common deployments with a 9-character pod
template hash, or of 1,000 with a 10-character one, of 1,000 query strings whose value after
`token=` is 50 characters, a Django key's length, or of 1,000 query strings whose secret holds a
placeholder followed by an id (a UUID, a commit hash or an ETag) among other parameters, some with
`[…]`, percent-escaped or not, or flags, and perhaps a fragment, of parameters or not
(`#/orders/12`, `#L42`), or holding an id of its own (`#/orders/<UUID>`, `#/items/<ObjectId>`,
`#diff-<SHA-256>R42`). Of the 3,136 dotted accessors it builds (`cfg.Stripe.ApiKey`), it flags 84
(2.7%), and it fails above 3%.

`python tests/test_servicemap.py --key-benchmark 20000` runs the same benchmark at 20,000 values a
class. It printed: 1.75% missed of 64 characters of the WordPress-salt alphabet, 1.24% of 16 letters
of both cases, 1.17% of 20 characters of letters, digits and `!@#$%^&*`, 0.92% of 16 base32
characters, at most 0.60% of each other class, and 5 of the 20,000 Django keys; of the known shapes,
1 of 20,000 Django keys missed and no other key, AWS secret access keys and `django-insecure-` keys
included; no shared access signature missed; and no pod name or query string flagged. At
`--key-benchmark 1000000` it printed 147 of the 1,000,000 Django keys missed, and 157 of the Django
keys among the known shapes, about one in 6,600; of the other known shapes, 17 AWS secret access
keys, 4 Databricks tokens and 2 with a `-N` suffix, 4 `token_urlsafe(32)` keys, 2 keys behind a
word, 1 Laravel `base64:` key, and at most 8 of each form of shared access signature, all of which
the `sig=` check still flags as text, a setting or a field; still no shared access signature under a
name that is no secret's missed; and still no pod name or query string flagged.

It does flag some values that are no key, when one is the value of a secret: a name with digits
between letters or many short pieces (`AWSAccessKeyIdForOrders2`, `OrdersDB2024Q3RotationKey`,
`SimpleXMLRPCServer`), a call with short names (`base64url(sha256(x))`), shell arithmetic
(`RETRIES=$((RETRIES+1))`), command substitution in an assignment
(`export GITHUB_TOKEN=$(cat /run/secrets/x)`), a hash route with a query string of its own after a
query of one parameter, as AngularJS and Vue's hash mode write them
(`?token=REDACTED#/orders?page=2&sort=desc`: of 3,000 such values with two or three parameters in
the hash, all were flagged), an address with `+`, `@` and `=` (`ops+alerts@example.com?x=1`), a
dotted accessor of short names (`ctx.Cfg.Db.ApiKey`), hex such as a commit hash, base64 of text, and
a run of the alphabet. Measured once, on CPython 3.14.7's standard library, outside its `test`,
`tests` and `idle_test` directories: of the 14,120 distinct identifiers of 12 or more characters in
its `.py` files (each match of `[A-Za-z_][A-Za-z0-9_]*`), it flags 58 (0.41%), 27 of them with no
digit; ten of the 58 are runs of the alphabet such as `abcdefghijklmnopqrstuvwxyz`. Of those files'
656 paths, it flags none.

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
entry left alone with no valid hash has no baseline to keep, so the skill deletes it and says so. The command reads cited files only relative to the repo root, follows a symlink only within the
repo and outside `.git` (as `--check-evidence` now does too), reads a file only up to the
validator's 2 MiB cap, and never writes the map.

## Incremental updates

Re-running the skill with an existing `servicemap.json` at the target path triggers an incremental update:
- New components are added
- Existing components are re-crawled and updated
- Components not found in the latest crawl are marked `stale` (not deleted)
- Fields with `manual_override: true` are preserved, except `evidence[]`, which follows the skill's evidence rules: in a component the crawl found, an entry that has moved is re-pointed and hashed again, and the others are hashed, left alone or deleted as above. Such a component still gets the mechanical schema 1.2 fixes the skill makes in other repos' entries, such as a `path`'s leading `./` dropped, and, in one of the crawled repo's components, its `last_crawled`, `stale` and `stale_since` follow the crawl as that repo's other components' do
