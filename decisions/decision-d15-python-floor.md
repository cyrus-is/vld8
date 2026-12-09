---
title: "D15: Python floor 3.14"
status: decided
date: 2026-11-24
summary: "vld8 requires Python 3.14 or later from 2.0.2, and CI tests 3.14 and 3.15. 2.0.1 is the last release for Python 3.10 to 3.13."
---

# D15: Python floor 3.14

**Decided by Cyrus on 2026-11-24,** with the code-first engine design; shipped by #142 (for #124), merged on 2026-11-25. Design: [§17, Decisions](../docs/plans/2026-11-24-code-first-engine.md#17-decisions).

## Context

vld8 2.0.1 supports Python 3.10 and later, and its CI tested 3.10 and 3.13. The code-first engine reads its config as TOML through the standard library's `tomllib` (design §10), which Python 3.10 lacks, and vld8's only runtime dependency is PyYAML.

Cyrus set the rule on 2026-11-24: "We should never be partial to old tech for the sake of continuity. We can always adopt newer tech provided it meets our supply chain requirements." [D16](decision-d16-dependency-policy.md) states those requirements.

## Decision

- `requires-python` is `>=3.14`. Python 3.14 was released on 2025-10-07.
- CI tests Python 3.14 and 3.15 (released 2026-10-09, the newest stable release). The required checks on `staging` and `main` are `test (3.14)` and `test (3.15)`.
- The floor ships in 2.0.2, a patch release: `requires-python` keeps older interpreters on 2.0.1, and the release notes say first that 2.0.1 is the last release for Python 3.10 to 3.13, as the roadmap's version rules require.

## Rationale

Alternatives considered:
- **Keep 3.10,** 2.0.1's floor. Rejected by the rule above. It would also need a TOML dependency, or config in another format, for what `tomllib` does.
- **3.11,** the oldest Python with `tomllib`. Rejected by the same rule: support for older interpreters isn't a reason in itself. It would also keep the pre-3.14 idioms #142 removed.
- **3.15,** the newest stable release. Not chosen: when the floor was set, PyYAML, vld8's only runtime dependency, had no release with Python 3.15 wheels that was a week old (6.0.4 cleared that bar on 2026-11-27), so 3.15 couldn't be the only supported version under D16's bar. CI tests it beside 3.14.

## Consequences

- Users on Python 3.10 to 3.13 stay on vld8 2.0.1; pip won't install 2.0.2 there.
- Code can use 3.14's standard library and syntax. `.vld8.toml` is read with `tomllib`.
- Raising the floor again follows the same path: a patch release, with the last compatible release named first in its notes.
- The frozen `scrutineer` forwarding package keeps its own floor, since it only forwards to vld8.
