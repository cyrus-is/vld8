---
title: "D12: servicemap.json stays complete and readable on its own"
status: decided
date: 2026-12-09
summary: "The service map stays a self-contained, checked-in document. vld8's fact cache is private and rebuildable, and nothing in the map depends on it."
---

# D12: `servicemap.json` stays complete and readable on its own

**Decided by Cyrus on 2026-12-09.** Design: [§7, The service map](../docs/plans/2026-11-24-code-first-engine.md#7-the-service-map), [§6, Facts](../docs/plans/2026-11-24-code-first-engine.md#6-facts) and [§17, Decisions](../docs/plans/2026-11-24-code-first-engine.md#17-decisions).

## Context

The code-first engine adds a fact cache: a SQLite file in the git common dir that holds only what code extracted, can be rebuilt from the code, and belongs to one clone (design §6). From 2.4, the map crawl reads candidate edges and listeners from it (§7). That raises the question of where the system's topology lives: in the checked-in map, or in the cache, with the map as a view over it.

The map is read in places the cache never reaches:
- on GitHub, where people read it as architecture documentation and review changes to it;
- across repos: a multi-repo map names other repositories' components and keeps their connections (`repositories[]`, `source_repo`, stubs);
- for stacks with no extractor: extractors cover the Tier 1 languages only, and the crawl maps everything else from text;
- by the generated review skills and the review commands, which read it from the repo.

## Decision

`servicemap.json` stays complete and readable on its own: on GitHub, across repos, and for stacks with no extractor.
- **Everything the map records is in the file:** components and edges, and from 2.4 listeners (D17), each with its values and its `evidence[]` (repo, file, line range, and a hash of those lines). Reading it needs no fact cache, no vld8 and no particular checkout.
- **A value that rests on code carries the source text it rests on** wherever a bare value would mislead, such as a listener address's `expr` (§7), so the map reads alone.
- **The fact cache is a private cache, not a second map.** It holds only rows code extracted, never human or model content. It doesn't hold the component a fact belongs to either: that is an interpretation, so it lives in the map.
- **The map can be checked against the code offline,** from the map and the repo alone: `vld8 map validate --check-evidence` recomputes each evidence hash.

## Rationale

The map is the system's terrain. People and every review read it, and it is the one artifact that crosses repo boundaries. A document that resolves only against one clone's private cache can't serve the readers above.

Alternatives considered:
- **The map as a view over the fact cache,** holding references into it and rendered on demand. Rejected: the cache is private to a clone and rebuilt at will, so on GitHub, in another repo, or for a stack with no extractor the map would be unreadable, and someone reviewing a change to the map couldn't see what changed.
- **Checking the fact cache in, or merging its rows into the map.** Rejected: facts change with every edit and can be rebuilt from the code. Checked in, they would churn and conflict on every merge, and they would bury the map's human and model content (rulings, confidence, notes) under machine rows.
- **Keeping the map a thin routing layer,** as it began: the review generators read four fields from it (restructure plan §2). Rejected: the design needs a map that can be checked against the code (goal G4), and that holds the business rules as implemented (2.4's terrain).

## Consequences

- Map schema revisions stay additive and carry what a reader needs: schema 1.2's edge types and `evidence[]`, which ship in 2.0.2, and 2.4's `listeners[]`, each with its evidence and source text.
- Some code-derived content exists twice: as facts in the cache, and as the crawl's rulings, with evidence, in the map. That's accepted, since the cache is private and rebuildable, and the map is the record.
- Findings never go in the map (§7): a checked-in map in a public repo would publish them.
