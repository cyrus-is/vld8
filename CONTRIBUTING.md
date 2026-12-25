# Contributing to vld8

Contributions are welcome! All PRs require approval before merging.

## What to contribute

The highest-impact contributions are additions to the guidance YAML files:

- **New platforms** — Add detection rules, pre-flight checks, and focus areas for languages/frameworks not yet covered
- **New checks** — Add vulnerability patterns, review focus areas, or change-type signals for existing platforms
- **Improved patterns** — Refine detection regexes, fix false positives, or improve severity calibrations

### Adding a new platform

**Peer review** (`generate-peer-review/peer_review_guidance.yaml`):

```yaml
your_platform:
  name: "Your Platform"
  detect_files: ["*.ext", "config_file"]
  detect_content: ["^import your_platform"]
  detect_manifests: ["**/config_file"]  # a manifest or entry point; see below
  preflight_checks:
    - id: your-platform-common-bug
      title: "Description of the check"
      pattern: "What to look for"
      failure_mode: "What goes wrong"
      fix: "How to fix it"
      lens: correctness  # one of the 8 lenses
      severity: issue     # issue, concern, or pass
  focus_areas:
    - area: "Area name"
      description: "What to focus on and why"
      lens: production-reliability
  change_type_signals:
    - type: "database-migration"
      patterns: ["migrations/", "*.sql"]
```

**Security review** (`generate-security-review/security_guidance.yaml`):

```yaml
your_platform:
  name: "Your Platform"
  detect_files: ["*.ext", "config_file"]
  checklist:
    - id: your-platform-vuln
      title: "Vulnerability name"
      pattern: "What the vulnerable code looks like"
      secure_alternative: "What to do instead"
      owasp: "A01:2021 Broken Access Control"
      severity_if_found: HIGH  # CRITICAL, HIGH, MEDIUM, LOW
```

In both files, a block for a programming language lists its manifests and entry points in `detect_manifests`, so a couple of stray scripts in a large repo don't load its checklist. If one of its `detect_files` is a file other tools use too, list it in `detect_weak_files`, and give `detect_content` a pattern that shows the file is the platform's. See *What counts as evidence* in [`generate-peer-review/README.md`](generate-peer-review/README.md).

Both generators self-heal — if they detect an unknown platform in a repo, they'll flag it. If you see that happen, consider contributing the platform.

### Service map schema

The service map schema is documented in `references/schema.md`. If you're proposing schema changes, update both the reference doc and `generate-servicemap/validate_servicemap.py`.

## How to submit

1. Fork the repo
2. Create a branch (`git checkout -b add-scala-platform`)
3. Make your changes
4. Test by running the generator against a repo that uses the platform you're adding
5. Open a PR with a description of what you added and why

## Tests and coverage

The suites are plain scripts, listed in `.github/workflows/test.yml`. Run the ones in `tests/` from the repo root and the ones in `mcp-review/tests/` from `mcp-review/`, each with `python tests/<name>.py`.

On a pull request, CI also requires at least 80% of the changed lines in `vld8/`, `generate-*/`, `mcp-review/` and `legacy/` to be covered (see [ENGINEERING.md](ENGINEERING.md)). The suites run under `coverage run`, which also measures the scripts they start as subprocesses. To reproduce the gate on Python 3.14:

```bash
PIP_CONSTRAINT=requirements/ci-constraints.txt \
  pip install --require-hashes --only-binary=:all: pyyaml coverage diff-cover
for t in tests/test_*.py; do coverage run "$t" || break; done
# The coverage config and data file live at the repo root.
(cd mcp-review && for t in tests/test_*.py; do
  COVERAGE_RCFILE=../pyproject.toml VLD8_ROOT=.. coverage run "$t" || break
done)
coverage combine
coverage xml
diff-cover coverage.xml --compare-branch=origin/staging --fail-under=80  # your PR's base branch
```

If a change can't reasonably be covered, ask for the `coverage-override` label and give a one-line justification in the PR description. CI skips the gate while the label is on. Don't write assertions just to clear the bar.

## Code style

- YAML: 2-space indent, quoted strings for patterns and descriptions
- Python: Follow existing style, no additional dependencies without discussion
- Keep check descriptions actionable — "what to look for" not "this might be bad"

## Questions?

Open an issue.
