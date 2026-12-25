# Plan: a library and crypto inventory by component (D18)

**Status:** decided by Cyrus on 2026-12-04 as D18, in the reduced form that #232's research-desk sizing recommended. This plan is D18's record; there's no `decisions/` file, since D18 is additive and reversible. Each step's exact rules are settled in its implementation issue, when it's built.
- It builds on 2.2's facts and checks in the code-first engine design (`docs/plans/2026-11-24-code-first-engine.md`), whose §6 lists the new fact kind and whose §17 lists D18.
- `docs/ROADMAP.md` lists both steps under 2.2, and the held export under Later.

## Goal

**Say which component uses which library and which algorithm, and how exposed that component is.** A dependency scanner says *that* a repository depends on a crypto library. vld8 can say which component calls which algorithm, and what the map records about that component's exposure. In 2.2 that signal is partial: the map shows a component as reachable from outside the cluster only where its ingress or Kubernetes service type records it. An ingress or LoadBalancer can be internal, and schema 1.2 doesn't record which. Trust boundaries come with 2.4's terrain. An endpoint's `public` flag is a reachability signal too, since #244 settled that it means reachable from outside the host. A migration needs that to set its order: the internet-facing payment service before an internal batch job. "Where do we use library X?" is also the first question in every supply-chain incident (log4j, xz), crypto or not.

## Why now

From primary sources, as read on 2026-12-04 (#232):
- **NIST IR 8547** (final, October 2026) deprecates ECDSA, EdDSA, RSA, and DH or ECDH key establishment after 2030, P-256 included, and disallows them after 2035.
- **The NSA advisory of 2026-12-02,** for national security systems, says to inventory elliptic curves other than P-384 or P-521.
- **EO 14412** (2026-06-22): §5(d) has CISA and NIST publish minimum elements for a CBOM, due about 2027-03-19. §6 starts a FAR rule for contractors to meet NIST FIPS, post-quantum included, by 2030.
- **OMB M-26-15** (2026-06-24) asks agencies for cryptographic inventories built with SCA, SAST and network scanning, feeding a central CBOM, and asks agencies to prioritise migration by risk: high-impact systems, HVAs, and other systems with highly sensitive data, such as data expected to remain mission-sensitive in 2030.
- **Format:** CycloneDX standardises CBOM (1.6), and 1.7 adds an algorithm registry.

**What this doesn't claim:**
- No law yet requires a developer to produce a code-level CBOM by a given date. The pressure lands first on federal agencies and their contractors.
- Chrome's planned distrust of ECDSA P-256 CA keys, from 2027-03-15, is fixed by replacing certificates, which a code scanner never sees. Mozilla has set no date.
- The sizing found the gap to be context more than detection: which system, how exposed, what to fix first. Joining crypto use to the map's components supplies which system and what the map records about its exposure; data classifications (2.4) add more.

## What D18 decides

**1. Libraries by component (2.2, #238, about one PR).**
- It reuses the lockfile parsing that 2.2's OSV code findings need (#237, design §5), its one dependency. Whichever lands first builds the parser.
- Each library is joined to the map's components through their `path`s, so the map answers "where do we use library X?". The join happens at map or report time, since component is not a fact (design §6). How a lockfile shared by several components is attributed is settled in the step's issue.

**2. A `crypto_use` fact (2.2, #239, about one or two PRs per language).**
- **It rides on 2.2's import and call extractors** (#131), language by language as each exists: Python (stdlib `ast`: `hashlib`, pyca/cryptography, PyJWT and jose, `ssl`), Swift (CryptoKit, Security, CommonCrypto) and TypeScript (`node:crypto`, jose, WebCrypto). Cyrus chose the order Python, Swift, TypeScript (#232). The sizing included Swift and TypeScript because no open crypto-inventory tool covers their source. Whether a language's step waits for the one before it is Cyrus's call, raised in #239.
- **Observed columns are source text:** the library call and its call site, the text that gives its algorithm, curve or key size, and mode, and the source text of its key and IV or nonce arguments. #239 settles whether a literal key's text is stored or only its reading source, so the inventory doesn't reprint secrets. It follows the readings model Cyrus chose on 2026-12-04 (#131, #210; design §6): a literal is observed as text, and the value in effect is a derived reading, labelled by where the literal sits. #239 settles how `crypto_use` adopts #210's reading sources.
- **Derived columns:** those readings, including readings of the key and IV (whether each is a literal), whether the algorithm or its parameters are weak, and whether they're quantum-vulnerable, each with its method and a confidence.
- **Exposure is a join, not a fact.** At map or report time, each use is joined to its component and to what schema 1.2 records about that component: `kubernetes.ingress`, and a `kubernetes.service_type` of LoadBalancer or NodePort (reachable from outside); endpoints marked `public` (reachable from outside the host, with or without authentication, as #244 settled; a map crawled before vld8 2.0.4 may use an older reading); and `container.exposed_ports` (a port the Dockerfile declares with `EXPOSE`, not necessarily reachable). Trust boundaries join when 2.4's trust translation points land, and listeners when D17's `listeners[]` does. A use in a library component, or in no component, is attributed to the components that reach it, as #239 settles.
- **Named blind spots,** listed with every inventory answer and in the review's coverage table (the `blind_spots` field, #138): TLS and server config, cloud KMS key specs in infrastructure code, JWT library defaults, crypto supplied at runtime, and crypto inside transitive libraries.
- **Review flags, behind the 2.2 preview:** a change that adds ECB, a static IV, a hard-coded key, MD5 or SHA-1 used for security, or new RSA, ECDSA or ECDH key generation. They come from comparing facts before and after the change (#132), as candidates the model rules on (design §5), since whether a hash protects anything or a key is a test vector takes judgment. Like every 2.2 candidate list, they're subject to the replay (#125).
- **A small seeded fixture corpus** per language measures recall.

**Held: the CBOM export (#240, Later).** It waits until CISA publishes the CBOM minimum elements under EO 14412 §5(d), due about 2027-03-19. When they publish, the export is planned against them; CycloneDX 1.7 is today's candidate.

## Alternatives considered

- **Leave it to specialist tools.** That loses the component and exposure context, which is what vld8 adds.
- **Run an existing crypto scanner through 2.2's SARIF orchestration (#135)** and join its results to components. A complement, not a replacement: where a repo already runs one, its results can join to components the same way, as can Semgrep or CodeQL rules for weak `node:crypto` use. But the sizing found no open crypto-inventory tool that covers Swift or TypeScript source.
- **Libraries only, no crypto facts.** Cheap and broadly useful, but it misses where an algorithm is actually chosen.
- **A separate tool.** It would duplicate the facts and the map.
- **#232's first shape, with the CBOM export after 2.4.** Held instead: the minimum elements that set its content aren't published yet.

## How to back out

- **Step 1** is a join computed at map or report time. #238 decides whether it also writes an additive map field. Without one, dropping step 1 touches neither the review engine nor the map. With a map field, the field stays optional and is ignored or dropped in a later schema revision; old maps keep validating. If step 1 built the shared lockfile parser, the parser stays, since #237's OSV findings use it.
- **Step 2** is a fact kind and its review flags. While the flags sit behind the 2.2 preview, dropping them is clean; once 2.2's default flips, dropping them changes review output. If #239 gives the inventory a map field, it backs out as step 1's does.
- **The export** isn't built.

## Risks

| Risk | Mitigation |
|---|---|
| Static detection misses crypto chosen in TLS config, JWT libraries, cloud key services or at runtime | Named blind spots, with every inventory answer and in the review's coverage table; derived columns carry a confidence |
| It delays the 2.1–2.4 main line | Both steps reuse machinery 2.2 builds anyway and land after it; the export is held. Whether #238 and #239 must land before 2.2's default flip is an open call for Cyrus |
| The replay (#125) drops candidate lists from 2.2 | The review flags follow its outcome; the inventory still ships |
| Noisy flags, such as MD5 for a cache key | Flags are candidates the model rules on, not findings |
| The guidance behind "weak" or "quantum-vulnerable" moves | Each derived column names its method, so a revision changes the method, not the observed facts |
