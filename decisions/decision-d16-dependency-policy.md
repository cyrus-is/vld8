---
title: "D16: dependency policy"
status: decided
date: 2026-12-09
summary: "Adopt a newer dependency or runtime whenever it meets the supply-chain bar: at least a week old, hash-pinned, with provenance where the ecosystem supports it, maintained, licence-compatible, and covered by Dependabot."
---

# D16: dependency policy

**Decided by Cyrus on 2026-12-09.** Design: [§17, Decisions](../docs/plans/2026-11-24-code-first-engine.md#17-decisions), and the tree-sitter row of [§16, Risks](../docs/plans/2026-11-24-code-first-engine.md#16-risks).

## Context

vld8 is a public package that reads other people's repositories, and it publishes to PyPI from CI. Its runtime needs only PyYAML, but CI and the release build install more: the build backend, ruff, coverage tools and their dependencies. The code-first engine will add tree-sitter and its grammars as an extra for the languages stdlib `ast` doesn't cover (D10).

`ENGINEERING.md` sets the portfolio's supply-chain baseline: as few dependencies as possible, pinned Actions, committed lockfiles, a minimum package age of about a week, and weekly Dependabot review with a default lean to take updates. On 2026-11-24 Cyrus added the rule behind [D15](decision-d15-python-floor.md): never keep old tech for continuity, and adopt newer tech whenever it meets the supply-chain requirements. D16 states those requirements.

## Decision

Adopt a newer dependency or runtime whenever it meets the supply-chain bar:
- **at least a week old,** counted from its upload, before it's pinned;
- **pinned with hashes** in `requirements/ci-constraints.txt`, which CI and the publish workflow apply through `PIP_CONSTRAINT` with `--require-hashes`;
- **published with provenance** (Trusted Publishing or attestations) where the ecosystem supports it;
- **actively maintained;**
- **licence-compatible;**
- **covered by Dependabot.**

tree-sitter and its grammars are checked against this bar before they move from an extra into the default install.

## Rationale

Staying on an old version keeps its known defects and makes each later upgrade bigger, so the default is to move forward, and the bar decides when.

Alternatives considered:
- **Hold pinned versions, and update only for a security fix.** Rejected by Cyrus's rule: continuity is no reason to stay on old tech.
- **Take each release as soon as it lands.** Rejected: the week's wait is `ENGINEERING.md`'s cooling-off period, time for a poisoned release to be found before vld8 takes it.
- **Require provenance from every dependency.** Not chosen as a hard rule: some packages vld8 needs have never published attestations, PyYAML, its only runtime dependency, and ruff, the formatter `ENGINEERING.md` names, among them. Each unattested pin is listed in the constraints file with the role that justifies it.
- **Version ranges without hashes.** Rejected: a hash pin refuses a replaced artifact, and `PIP_CONSTRAINT` applies the pins to isolated builds too.

## Consequences

- `requirements/ci-constraints.txt` records the pinning rules, and each package's licence and provenance. Since 2026-12-25 it no longer gives pin dates, upload dates or held-back releases: Dependabot moves the pins but not the comments, so those went stale. `git blame` has the day a pin moved, and PyPI has the upload date.
- Dependabot opens a grouped weekly PR against `staging` for pip and for GitHub Actions, each with a 7-day cooldown. Actions stay pinned to commit SHAs.
- The bar governs what vld8 adopts, and what CI and releases build with. A user's install still resolves the package's own requirement: the PyYAML floor in `pyproject.toml`, which since 2026-12-25 is the same one the standalone tools state.
- A new dependency also needs a reason: the standard library comes first (`ENGINEERING.md`).
