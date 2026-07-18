# PrivacyLayer — Engineering Documentation

Self-sovereign identity platform: user-owned credentials, zero-knowledge selective disclosure, DPDP Act 2023-native consent.
This documentation set supersedes the pitch-deck architecture (`privacylayer.pdf`) and is the **source of truth for the production build**.

## Documents

| Doc | Contents |
|---|---|
| [01_IMPLEMENTATION_PLAN.md](01_IMPLEMENTATION_PLAN.md) | 24-week production plan: phases, milestones, security gates, risk register, team |
| [02_ARCHITECTURE.md](02_ARCHITECTURE.md) | Improved architecture: dual-rail credentials (BBS+ + Groth16 predicates), OpenID4VC flows, off-chain consent transparency log, key management & recovery — with diagrams and a change-log vs. the deck |
| [03_RESEARCH_SURVEY.md](03_RESEARCH_SURVEY.md) | 60-entry survey of papers/SoKs/standards + consolidated gap analysis (G1–G12) mapped to design decisions |
| [04_SECURITY_HARDENING.md](04_SECURITY_HARDENING.md) | Threat model (STRIDE + LINDDUN), 18 exploit/backdoor classes found in the original design and their fixes, ceremony design, secure SDLC gates, residual risks |
| [05_TECH_STACK.md](05_TECH_STACK.md) | **Final production tech stack** with justifications and deck-correction table |

## The five headline corrections from the deck

1. **Polygon Mumbai is dead** (shut down April 2024) → Amoy for test, Polygon PoS for prod — and only Merkle roots on-chain, never per-user events.
2. **Hyperledger Aries is archived** (April 2025) → Credo-TS / ACA-Py under the OpenWallet Foundation, Askar storage.
3. **The on-chain consent log was a privacy backdoor** (public correlation oracle + GDPR/DPDP erasure conflict) → off-chain Merkle transparency log, root-anchored.
4. **JWT-VC + Groth16 alone does not give unlinkability** (the exact flaw cryptographers flagged in the EU's EUDI wallet) → BBS+ unlinkable credentials as the default rail; Groth16 kept only for predicate proofs, with a public trusted-setup ceremony and audited circuits.
5. **Shamir 3-of-5 key reconstruction recreated the single point of failure** → guardian-approved revoke-and-reissue; keys never leave secure hardware.

## Reading order

Product/architecture review → 02 → 05 → 01.
Security review → 04 → 02.
Academic grounding / KLEOS submission → 03.
