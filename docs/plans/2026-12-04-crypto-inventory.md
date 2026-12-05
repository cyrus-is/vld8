# Plan: a library and crypto inventory by component (D18)

**Status:** decided by Cyrus on 2026-12-04 as D18, in the reduced form that #232's research-desk sizing recommended. This plan records the decision. Each step's exact rules are settled in its implementation issue, when it's built.
- It builds on 2.2's facts and checks in the code-first engine design (`docs/plans/2026-11-24-code-first-engine.md`), whose §6 lists the new fact kind and whose §17 lists D18.
- `docs/ROADMAP.md` lists both steps under 2.2.

## Goal

**Say which component uses which library and which algorithm, and how exposed that component is.** A dependency scanner says *that* a repository depends on a crypto library. vld8 can say which component calls which algorithm, and whether that component faces the internet or sits on a trust boundary. A migration needs that to set its order: the internet-facing payment service before an internal batch job. "Where do we use library X?" is also the first question in every supply-chain incident (log4j, xz), crypto or not.

## Why now

From primary sources, as read on 2026-12-04 (#232):
- **NIST IR 8547** (final, October 2026) deprecates ECDSA, EdDSA, RSA, and DH or ECDH key establishment after 2030, P-256 included, and disallows them after 2035.
- **The NSA advisory of 2026-12-02,** for national security systems, says to inventory elliptic curves other than P-384 or P-521.
- **EO 14412** (2026-06-22): §5(d) has CISA and NIST publish minimum elements for a CBOM, due about 2027-03-19. §6 starts a FAR rule for contractors to meet NIST FIPS, post-quantum included, by 2030.
- **OMB M-26-15** (2026-06-24) asks agencies for cryptographic inventories built with SCA, SAST and network scanning, feeding a central CBOM and prioritised by exposure.
- **Format:** CycloneDX standardises CBOM (1.6), and 1.7 adds an algorithm registry.

**What this doesn't claim:**
- No law yet requires a developer to produce a code-level CBOM by a given date. The pressure lands first on federal agencies and their contractors.
- Chrome's planned distrust of ECDSA P-256 CA keys, from 2027-03-15, is fixed by replacing certificates, which a code scanner never sees. Mozilla has set no date.
- The sizing found the gap to be context more than detection: which system, how exposed, what to fix first. Joining crypto use to the map's components is what supplies it.

## What D18 decides

**1. Libraries by component (2.2, #238, about one PR).**
- It reuses the lockfile parsing that 2.2's OSV code findings need (#237, design §5), its one dependency. Whichever lands first builds the parser.
- Each library is joined to the map's components through their `path`s, so the map answers "where do we use library X?". The join happens at map or report time, since component is not a fact (design §6). How a lockfile shared by several components is attributed is settled in the step's issue.

**2. A `crypto_use` fact (2.2, #239, about one or two PRs per language).**
- **It rides on 2.2's import and call extractors** (#131), one language at a time, once each exists: Python first (stdlib `ast`: `hashlib`, pyca/cryptography, PyJWT and jose, `ssl`), then Swift (CryptoKit, Security, CommonCrypto), then TypeScript (`node:crypto`, jose, WebCrypto). Cyrus chose this order because the sizing found no open tool that covers Swift or TypeScript source.
- **Observed columns are source text:** the library call and its call site, and the text that gives its algorithm, curve or key size, and mode. Under §6's split of columns by kind, a literal is observed as text, and whether it's the value in effect is a derived reading.
- **Derived columns:** whether the use is weak, and whether it's quantum-vulnerable, each with its method and a confidence.
- **Exposure is a join, not a fact.** The component, and whether it sits on an internet-facing or trust-boundary edge, come from the map at map or report time.
- **Named blind spots,** listed in the coverage table (design §8's `blind_spots`): TLS and server config, cloud KMS key specs in infrastructure code, JWT library defaults, crypto supplied at runtime, and crypto inside transitive libraries.
- **Review flags, behind the 2.2 preview:** a change that adds ECB, a static IV, a hard-coded key, MD5 or SHA-1 used for security, or new RSA, ECDSA or ECDH key generation. They come from comparing facts before and after the change (design §6), as candidates the model rules on (design §5), since whether a hash protects anything or a key is a test vector takes judgment.
- **A small seeded fixture corpus** per language measures recall.

**Held: the CycloneDX CBOM export (#240, Later).** It waits until CISA publishes the CBOM minimum elements under EO 14412 §5(d), due about 2027-03-19. Then vld8 emits CycloneDX 1.7, with component, trust boundary and exposure as properties.

## Alternatives considered

- **Leave it to specialist tools.** That loses the component and trust-boundary context, which is what vld8 adds.
- **Libraries only, no crypto facts.** Cheap and broadly useful, but it misses where an algorithm is actually chosen.
- **A separate tool.** It would duplicate the facts and the map.
- **#232's first shape, with the CBOM export after 2.4.** Held instead: the minimum elements that set its content aren't published yet.

## How to back out

Each step is additive: a join over the map, then a fact kind and its review flags behind the 2.2 preview. Either can be dropped without touching the review engine. The export isn't built.

## Risks

| Risk | Mitigation |
|---|---|
| Static detection misses crypto chosen in TLS config, JWT libraries, cloud key services or at runtime | Named blind spots in the coverage table; derived columns carry a confidence |
| It delays the 2.1–2.4 main line | Both steps reuse machinery 2.2 builds anyway and land after it; the export is held |
| The replay (#125) drops candidate lists from 2.2 | The review flags follow its outcome; the inventory still ships |
| Noisy flags, such as MD5 for a cache key | Flags are candidates the model rules on, not findings |
| The guidance behind "weak" or "quantum-vulnerable" moves | Each derived column names its method, so a revision changes the method, not the observed facts |
