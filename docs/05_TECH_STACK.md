# PrivacyLayer — Final Production Tech Stack

> **This is the production stack, not the demo stack.** Every row states why it was chosen and, where relevant,
> what it replaces from the pitch deck (several deck components are dead or deprecated as of 2026 — see §7).

---

## 1. Mobile Wallet

| Layer | Final choice | Why |
|---|---|---|
| Framework | **React Native 0.7x + Expo (prebuild / dev-client)** — based on **OWF Bifold Wallet** patterns | Cross-platform (Android first, iOS Phase 2); Bifold is the production-proven OWF wallet codebase; Expo *managed* workflow alone can't host native crypto modules, so prebuild is mandatory |
| Agent / credential logic | **Credo-TS (OpenWallet Foundation)** ≥0.6 | Successor of Aries Framework JavaScript; supports W3C VC 2.0, AnonCreds-as-W3C, OpenID4VC and DIDComm v2; resolvers for did:key/peer/web/webvh/indy/cheqd out of the box |
| Secure storage | **Aries Askar** (via Credo) | Hardware-key-wrapped, encrypted store for VCs/receipts; replaces deprecated Indy SDK wallet |
| Key store | **Android Keystore + StrongBox / iOS Secure Enclave** via native modules (Kotlin/Swift) | Non-exportable, key-level biometric enforcement (`setUserAuthenticationRequired`), attestation for issuers |
| ZK proving | **mopro** (Rust bindings) + **rapidsnark** for Groth16; **@digitalbazaar / IETF BBS implementation (BLS12-381)** for the BBS+ rail | Native proving is 3–20× faster than snarkjs-in-JS; BBS+ derivation is ms-fast on all devices |
| Presentation transport | **OpenID4VP / OpenID4VCI / SIOPv2** (primary), **DIDComm v2** (P2P/offline), QR + NFC as carriers | Standards-aligned with eIDAS 2.0 / EUDI HAIP; signed requests kill QR-swap phishing |
| Device integrity | **Play Integrity API / Apple App Attest**, root-detection (freeRASP-class) | Wallet attestation for high-assurance issuance |

## 2. Cryptography

| Purpose | Final choice |
|---|---|
| Credential format | **W3C Verifiable Credentials Data Model 2.0** |
| Unlinkable signatures | **BBS+ — IETF CFRG BBS draft, Data Integrity `bbs-2023` cryptosuite**, BLS12-381 |
| Predicate ZKPs | **circom 2.x + snarkjs ≥0.7 (Groth16, BN254)**; circuits: `age_gte`, `income_range`, `set_membership` |
| Ceremony | Public perpetual **Powers of Tau** (phase 1) + transcript-verifiable **phase-2 MPC** per circuit, drand beacon |
| Interop export | **SD-JWT VC (IETF)** projection (flagged linkable) |
| Circuit assurance | **Circomspect + Picus + zkFuzz** in CI + external audit |
| Wallet/issuer signatures | Ed25519 / P-256 (enclave-bound) |
| Encryption | AES-256-GCM (Askar) on device; TLS 1.3 + pinning in transit; HPKE for DIDComm |

## 3. Issuer & Verifier side

| Component | Final choice | Why |
|---|---|---|
| Issuer service | **Node.js 22 LTS + TypeScript + NestJS**, embedding **Credo-TS** agent (alt: **ACA-Py** for Python-shop issuers) | Typed, testable, long-term-supported; Credo/ACA-Py are the two OWF production agents |
| Issuer keys | **Cloud KMS + HSM** (AWS KMS/CloudHSM or GCP Cloud HSM, India region) | Non-exportable issuer keys, dual control, rotation (deck had keys on the API box — V10) |
| Verifier SDK | **TypeScript npm package** (10-line integration, kept from deck) wrapping OpenID4VP request building, proof verification, trust-registry + status checks | The deck's best idea, preserved and hardened: data-minimization enforced in the request builder |
| Status/revocation | **W3C Bitstring Status List v1.1**, published to object storage + CDN | Herd privacy; no phone-home; accumulator upgrade path |
| Trust registry | Signed JSON registry (ToIP TRAIN-style) served from **did:webvh** domain, version hash anchored on-chain | Verifier/issuer legitimacy without ledger reads |
| Database | **PostgreSQL 17** (operational data only — zero PII invariant), KMS envelope encryption | Deck's Postgres kept, role corrected |
| Cache/queue | **Redis** (nonce/session state, rate limits) | OpenID4VP nonce lifecycle |

## 4. Ledger layer

| Component | Final choice | Why |
|---|---|---|
| Anchoring chain | **Polygon PoS mainnet** (prod) / **Polygon Amoy** (test) | **Mumbai is dead (April 2024)** — deck corrected; Amoy is its official successor |
| Contract | Single ~40-line **Solidity** anchor contract (Merkle roots + registry version hashes only), Foundry-tested, Slither-clean, audited | Nothing per-user on-chain — the deck's on-chain consent log is removed (V1) |
| Holder DIDs | **did:key / did:peer** (pairwise) | Free, unlinkable, erasable |
| Issuer DIDs | **did:webvh** (fallback did:web) | Verifiable key history, no gas |
| Optional interop | did:indy (**Indy-on-Besu** track), did:cheqd, did:ethr via Credo resolvers | Blockchain-agnostic promise kept honestly |

## 5. Platform / DevOps

| Area | Final choice |
|---|---|
| Packaging | Docker (distroless images, cosign-signed) |
| Orchestration | **Kubernetes** (EKS/GKE, **India region** for DPDP data-residency) — Railway dropped for prod |
| IaC | Terraform + reviewed PRs |
| CI/CD | GitHub Actions: lint → tests → Semgrep/CodeQL → circuit gates (Circomspect/Picus/zkFuzz) → SBOM (CycloneDX) → signed artifacts |
| Observability | OpenTelemetry + Grafana/Prometheus/Loki (logs contain no PII/DIDs in cleartext) |
| Secrets | Cloud secret manager; OIDC-federated CI (no long-lived keys) |
| Mobile security testing | MobSF + Frida-based dynamic tests pre-release |
| Docs/specs | Markdown in-repo + OpenAPI for issuer/verifier APIs |

## 6. Languages (final)

| Language | Where |
|---|---|
| TypeScript | Wallet app logic, issuer/verifier services, SDK, consent manager |
| Kotlin / Swift | Native key-store, biometrics, proving bindings |
| Rust | mopro proving core (prebuilt), performance-critical crypto glue |
| Circom | ZK circuits |
| Solidity | Anchor contract only |
| Python | Optional ACA-Py issuer profile + DevOps tooling |

## 7. Corrections vs. the pitch deck (summary)

| Deck (demo) | Status in 2026 | Production replacement |
|---|---|---|
| Polygon **Mumbai** | ❌ Shut down April 2024 | Polygon **Amoy** (test) / Polygon PoS (prod) |
| **Hyperledger Aries 0.4** | ❌ Archived April 2025 | **Credo-TS / ACA-Py** under OpenWallet Foundation |
| **Indy SDK** wallet | ❌ Deprecated | **Aries Askar** |
| **IPFS via Infura** | ❌ Public service deprecated/restricted; privacy anti-pattern | No server-side doc store; on-device + user-held encrypted backup |
| On-chain Solidity **consent log** | ❌ GDPR/DPDP-incompatible, correlation oracle | Off-chain Merkle transparency log, root-anchored |
| JWT-VC (linkable) | ⚠️ Works but tracks users | **VC 2.0 + BBS+**, SD-JWT VC only for interop |
| Groth16 for everything | ⚠️ Trusted-setup + linkability burden | BBS+ default rail; Groth16 only for predicates, ceremony + audits |
| Shamir 3-of-5 **key reconstruction** | ⚠️ Recreates single point of failure | Guardian-approved **revoke + re-issue**; keys never leave hardware |
| Railway deployment | ⚠️ Demo-grade | Kubernetes, India-region, IaC |
| W3C VC **1.1** | ⚠️ Superseded | **VC Data Model 2.0** |

**Kept from the deck (good calls):** React Native wallet · circom/snarkjs skills · Node.js issuer · PostgreSQL · npm Verifier SDK with 10-line integration · JSON-LD schema-driven credential scaling · QR/NFC UX · Polygon as the (corrected) anchoring chain · DPDP-first positioning.
