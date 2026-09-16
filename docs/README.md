# PrivacyLayer — Engineering Documentation

Self-sovereign identity platform: user-owned credentials, zero-knowledge selective disclosure, DPDP Act 2023-native consent.
This documentation set supersedes the pitch-deck architecture (`privacylayer.pdf`) and is the **source of truth for the production build**.

## Documents

| Doc | Contents |
|---|---|
| [STATUS.md](STATUS.md) | **Machine-checked** table of what is built vs designed. `packages/core/test/status.test.ts` fails the build if a ✅ row cites a test that does not exist |
| [00_PROJECT_OVERVIEW.md](00_PROJECT_OVERVIEW.md) | **Start here.** What the project is, the problem it solves, why the obvious fixes fail, the problem stated precisely, what is built and what is not — plus a glossary |
| [01_IMPLEMENTATION_PLAN.md](01_IMPLEMENTATION_PLAN.md) | 24-week production plan: phases, milestones, security gates, risk register, team |
| [02_ARCHITECTURE.md](02_ARCHITECTURE.md) | Improved architecture: dual-rail credentials (BBS+ + Groth16 predicates), OpenID4VC flows, off-chain consent transparency log, key management & recovery — with diagrams and a change-log vs. the deck |
| [03_RESEARCH_SURVEY.md](03_RESEARCH_SURVEY.md) | 60-entry survey of papers/SoKs/standards + consolidated gap analysis (G1–G12) mapped to design decisions |
| [04_SECURITY_HARDENING.md](04_SECURITY_HARDENING.md) | Threat model (STRIDE + LINDDUN), 18 exploit/backdoor classes found in the original design and their fixes, ceremony design, secure SDLC gates, residual risks |
| [05_TECH_STACK.md](05_TECH_STACK.md) | **Final production tech stack** with justifications and deck-correction table |
| [06_DEGREE_TRUST_PERSPECTIVE.md](06_DEGREE_TRUST_PERSPECTIVE.md) | Candid perspective piece: does the degree-credential trust model actually hold up? |
| [07_SECURITY_FIXES.md](07_SECURITY_FIXES.md) | Running log of security fixes applied to the code, each with the problem, the change, and verification evidence |
| [08_AGE_AND_LOGIN_IDENTITY.md](08_AGE_AND_LOGIN_IDENTITY.md) | Deep-dive report on the two headline use cases: age verification and decentralized login |
| [09_IMPROVEMENT_BACKLOG.md](09_IMPROVEMENT_BACKLOG.md) | **What's missing or wrong in the code right now** — prioritized backlog of what to implement, what to change, and what's merely worth improving |
| [10_DEVICE_LOSS_AND_RECOVERY.md](10_DEVICE_LOSS_AND_RECOVERY.md) | Design (not yet code) for "I got a new phone": why the key is never transferred, the four recovery anchors, recovery policies + rotation statements, and the attacks they must survive |
| [11_ROADMAP.md](11_ROADMAP.md) | **What to build next and in what order** — the dependency graph between remaining items, the decisions still unmade, the standing rules earned from things that went wrong, and a prompt for resuming this work in a fresh session |
| [SIH_26125_ANALYSIS.md](SIH_26125_ANALYSIS.md) | Analysis of SIH PS 26125 (BEL — blockchain identity/access/asset platform): the approach, the alternatives, and how PrivacyLayer's on-chain philosophy differs |
| [12_FUTURE_UPGRADE_PLAN.md](12_FUTURE_UPGRADE_PLAN.md) | **Start here for the next phase.** Verified audit of what is actually built (MEMORY.md is stale in 3 places), the strategic reframe from standalone product to integration layer, the tech-stack decision, a four-tier plan with gates, and the open decisions that need a human |
| [13_INTEGRATION_ARCHITECTURE.md](13_INTEGRATION_ARCHITECTURE.md) | **How this plugs into systems that already exist** — the OIDC bridge, the browser Digital Credentials API, Aadhaar/DigiLocker and the DPDP 2027 deadline, why email is a single point of failure, the cloud-data question, the air-gapped enterprise profile, and where blockchain actually belongs |
| [14_CREDENTIAL_CARRIER_AND_RECOVERY.md](14_CREDENTIAL_CARRIER_AND_RECOVERY.md) | **NFT, blockchain, or a card?** How Tangem works and what transfers to credentials, the carrier option space, why NFT-as-identity fails, the phone-primary/card-as-recovery-root design, and the complete loss/theft/transfer/death matrix |
| [15_IMPLEMENTATION_TASKS.md](15_IMPLEMENTATION_TASKS.md) | **The execution runbook** — atomic, pre-decided tasks with exact files, specs, verification commands and risk markers; hand this to an implementing agent. Includes the real test baseline and the environment traps |

## The five headline corrections from the deck

1. **Polygon Mumbai is dead** (shut down April 2024) → Amoy for test, Polygon PoS for prod — and only Merkle roots on-chain, never per-user events.
2. **Hyperledger Aries is archived** (April 2025) → Credo-TS / ACA-Py under the OpenWallet Foundation, Askar storage.
3. **The on-chain consent log was a privacy backdoor** (public correlation oracle + GDPR/DPDP erasure conflict) → off-chain Merkle transparency log, root-anchored.
4. **JWT-VC + Groth16 alone does not give unlinkability** (the exact flaw cryptographers flagged in the EU's EUDI wallet) → BBS+ unlinkable credentials as the default rail; Groth16 kept only for predicate proofs, with a public trusted-setup ceremony and audited circuits.
5. **Shamir 3-of-5 key reconstruction recreated the single point of failure** → guardian-approved revoke-and-reissue; keys never leave secure hardware.

## Reading order

New to the project → **00** → 02.
Picking up development → **09** (what is broken) → **11** (what order to fix it in).
Planning the next phase / integration work → **12** → **13** → **14**.
Actually implementing it → **15** (read its §0 first).
Product/architecture review → 02 → 05 → 01.
Security review → 04 → 02.
Academic grounding / KLEOS submission → 03.
