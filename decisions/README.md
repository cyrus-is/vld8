# Decision records

One record per decision that is expensive to reverse, as `ENGINEERING.md` asks: what was decided, the alternatives and why, and what follows. Each is named `decision-<slug>.md`, and the design section it records is linked from it.

| Record | Decision | Status | Design |
|---|---|---|---|
| [D12](decision-d12-self-contained-map.md) | `servicemap.json` stays complete and readable on its own | Decided (Cyrus, 2026-12-09) | Code-first engine §7, §17 |
| [D15](decision-d15-python-floor.md) | Python floor 3.14; CI tests 3.14 and 3.15 | Decided (Cyrus, 2026-11-24) | Code-first engine §17 |
| [D16](decision-d16-dependency-policy.md) | Adopt newer dependencies whenever they meet the supply-chain bar | Decided (Cyrus, 2026-12-09) | Code-first engine §16, §17 |

The code-first engine design is `docs/plans/2026-11-24-code-first-engine.md`. Its other decisions (D9–D11, D13, D14, D17) are still to be recorded here (#174), as are the MCP auditor, the rename and the positioning (#49). D18 is recorded by its plan, `docs/plans/2026-12-04-crypto-inventory.md`.
