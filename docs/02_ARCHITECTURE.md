# PrivacyLayer — Production Architecture (v2, Improved)

> Supersedes the architecture on slides 2, 4, 6 and 7 of the pitch deck. Every change from the deck is justified in §1.
> Research grounding: gap IDs (G1–G12) refer to [03_RESEARCH_SURVEY.md §8](03_RESEARCH_SURVEY.md).

---

## 1. What changed from the deck, and why

| # | Deck said | Problem | Final decision |
|---|---|---|---|
| 1 | Ledger: **Polygon Mumbai** | Mumbai was **shut down April 2024** (replaced by Amoy) | Test: **Polygon Amoy** · Prod: **Polygon PoS mainnet** for the single anchoring contract — and only Merkle roots, never events per user (G5) |
| 2 | **Hyperledger Indy + Aries 0.4** | Aries archived (April 2025); ecosystem moved to **OpenWallet Foundation** | **Credo-TS** (OWF) agent framework + **Askar** secure storage; Indy optional via did:indy resolver only if a partner requires it |
| 3 | File storage: **IPFS via Infura** | Infura IPFS is deprecated/restricted; public IPFS pinning of user docs is a privacy anti-pattern | **No server-side document store at all.** Documents live on-device (encrypted); VC carries only a salted content digest. Optional user-controlled encrypted backup (§7) |
| 4 | Consent log: **immutable on-chain Solidity log** | On-chain per-user events = public correlation oracle + GDPR/DPDP erasure conflict (G5) | Off-chain **append-only Merkle transparency log**; only the tree root is anchored on-chain; user holds signed consent receipts |
| 5 | ZKP: **Groth16-only for everything** | Trusted-setup backdoor risk (G2); linkability not solved by SNARK alone (G1); slow on low-end phones (G8) | **Dual-rail**: BBS+ (unlinkable selective disclosure, no trusted setup) + Groth16 **only** for predicate proofs (age/range/membership), with public MPC ceremony + audited circuits |
| 6 | VC format: JWT + JSON-LD 1.1 | Plain JWT-VC is fully linkable (issuer signature = tracking cookie) | **W3C VC Data Model 2.0** with **Data Integrity BBS cryptosuite** (primary) + **SD-JWT VC** export for interop with eIDAS/EUDI-style verifiers |
| 7 | Presentation: QR + NFC (unspecified protocol) | Ad-hoc QR flows are replay/phishing-prone | **OpenID4VP + OpenID4VCI + SIOPv2** (nonce, audience, origin binding) as primary; DIDComm v2 for peer-to-peer/offline |
| 8 | DB: "PostgreSQL encrypted, key from user private key" | Incoherent: server DB can't be keyed from a key that never leaves the device | PostgreSQL holds **only issuer/verifier operational data** (no PII beyond what an issuer already owns); per-tenant encryption via cloud **KMS + HSM-backed issuer keys** |
| 9 | Recovery: Shamir 3-of-5 reconstructs the key | Reconstruction recreates the single point of failure (G7) | **Recovery = revoke + re-issue to a new device key** approved by 3-of-5 guardians; hardware keys are never exportable, so nothing to reconstruct |
| 10 | "Deploy on Railway" | Fine for demo; no data-residency, no VPC, no compliance story for DPDP | **Docker + Kubernetes on an India-region cloud** (data-residency), IaC via Terraform (see [05_TECH_STACK.md](05_TECH_STACK.md)) |

---

## 2. System overview

```mermaid
flowchart TB
    subgraph DEVICE["USER DEVICE — the only place PII exists in cleartext"]
        W[Wallet App - React Native + native crypto modules]
        SE[Secure Enclave / StrongBox<br/>non-exportable keys, biometric-gated]
        ST[Askar encrypted store<br/>VCs, consent receipts, doc blobs]
        ZK[Proving engine - mopro/rapidsnark<br/>Groth16 predicates + BBS+ derived proofs]
        W --> SE
        W --> ST
        W --> ZK
    end

    subgraph ISSUER["ISSUER SERVICE (university / bank / employer)"]
        IA[Issuer Agent - Credo-TS<br/>OpenID4VCI endpoint]
        HSM[KMS/HSM - issuer signing keys]
        SL[Status List publisher<br/>Bitstring Status List]
        IA --> HSM
        IA --> SL
    end

    subgraph VERIFIER["VERIFIER (employer / bar / bank)"]
        VS[Verifier SDK - npm<br/>OpenID4VP request + proof verify]
        TRC[Trust Registry client]
        VS --> TRC
    end

    subgraph PLATFORM["PRIVACYLAYER PLATFORM — zero PII by construction"]
        TR[Trust Registry<br/>signed issuer allowlist, did:webvh]
        CM[Consent Manager<br/>DPDP-aligned receipts + revocation]
        TL[Transparency Log<br/>append-only Merkle tree of consent/key events]
        CDN[Status List CDN cache<br/>herd privacy, no phone-home]
    end

    subgraph CHAIN["LEDGER — Polygon PoS (Amoy for test)"]
        AN[Anchor contract:<br/>Merkle roots + trust-registry version hashes ONLY]
    end

    IA -- "1. OpenID4VCI: signed VC (BBS+)" --> W
    VS -- "2. OpenID4VP request (nonce, aud, purpose)" --> W
    W -- "3. Derived BBS+ proof / Groth16 predicate" --> VS
    VS -- "resolve issuer DID + registry check" --> TR
    VS -- "status check (cached)" --> CDN
    SL --> CDN
    W -- "signed consent receipt hash" --> CM
    CM --> TL
    TL -- "root (hourly batch)" --> AN
    TR -- "registry version hash" --> AN
```

**Invariants (the architecture enforces, not policy):**
1. Cleartext PII exists **only** on the user's device.
2. Nothing per-user, per-credential, or per-presentation is ever written on-chain — only aggregate Merkle roots and registry version hashes.
3. Private keys are generated inside Secure Enclave/StrongBox and are **non-exportable**; every signature is biometric-gated.
4. The verifier learns exactly the disclosed attributes / predicate result and **cannot link** two presentations of the same credential (BBS+ rail).
5. Every data exchange is preceded by a **signed consent artifact** naming purpose, scope, and expiry (DPDP §6 alignment).

---

## 3. Identity & DID strategy

| Role | DID method | Rationale |
|---|---|---|
| Holder (user) | `did:key` / `did:peer` (pairwise, per-relationship) | No ledger writes, free, GDPR-erasable, prevents cross-verifier correlation by DID reuse |
| Issuer | `did:webvh` (verifiable history; falls back to `did:web`) | Institutional trust maps naturally to their domain; key-rotation history is verifiable; no gas |
| Trust registry | `did:webvh` + on-chain version hash | Registry tampering detectable against the anchored hash |
| Optional partner interop | `did:indy`, `did:cheqd`, `did:ethr` via Credo resolvers | Swap-in without core changes (blockchain-agnostic, as the deck promised) |

A **pairwise holder DID per relationship** is the single most effective anti-correlation measure (G1) and costs nothing.

**Implementation status:** the issuer row's `did:web` fallback is built (Fix 3
— an issuer proves domain control by serving a DID Document at
`/.well-known/did.json`; a verifier resolves it via a hybrid cached/live
policy with mismatch detection, `packages/verifier-sdk/src/didWebResolver.ts`).
The stronger `did:webvh` form — tamper-evident, independently verifiable
key-rotation history — is **not yet built** for either the issuer or the trust
registry row; both currently rely on `did:web`'s weaker guarantee (the
domain's *current* key, with no provable history of prior ones). See
[`07_SECURITY_FIXES.md`](07_SECURITY_FIXES.md) for what's shipped vs. designed.

## 4. Credential & proof rails

### Rail A — BBS+ selective disclosure (default, ~90% of use cases)
- Issuer signs VC 2.0 credential with the **Data Integrity BBS cryptosuite** (IETF CFRG BBS, BLS12-381).
- Holder derives a **fresh, unlinkable proof per presentation**, revealing only requested attributes.
- No trusted setup; proof derivation is milliseconds even on low-end devices (G8 fallback rail).

### Rail B — Groth16 predicate proofs (thresholds only)
- Circuits: `age_gte(dob, threshold, nonce, aud)`, `income_range`, `set_membership` — small, fixed, auditable.
- Circuit inputs bind the **verifier's nonce and audience** as public inputs → proof is single-use, non-replayable (fixes the deck's replay hole).
- Keys from public Powers-of-Tau + transcript-verifiable phase-2 MPC ([04 §3.1](04_SECURITY_HARDENING.md)).
- Proving via **mopro/rapidsnark** native bindings (3–20× faster than snarkjs-in-WebView; FibRace data: <5s on ≥3GB-RAM devices).
- Devices below the floor: degrade to Rail A disclosure of the attribute with user consent, never delegated proving (privacy).

### Interop export
- **SD-JWT VC** projection of the same credential for verifiers that only speak the eIDAS/EUDI stack — with an explicit UI warning that this rail is linkable (per the Cryptographers' Feedback, G1).

## 5. Protocol flows

### 5.1 Issuance (OpenID4VCI)
```mermaid
sequenceDiagram
    participant U as User Wallet
    participant I as Issuer (Credo-TS + HSM)
    U->>I: Authorization (issuer's existing auth, e.g. student SSO)
    I->>U: Credential offer (deep link / QR)
    U->>U: Generate pairwise did:key in Secure Enclave
    U->>I: Credential request + proof-of-possession (key binding)
    I->>I: Sign VC 2.0 (BBS+) via HSM, allocate status-list index
    I->>U: VC delivered over TLS + encrypted channel
    U->>U: Store in Askar; write consent receipt (issuance scope)
```
Holder binding is cryptographic (key in enclave), not biometric-template-based — no biometrics ever leave the device.

### 5.2 Verification (OpenID4VP)
```mermaid
sequenceDiagram
    participant V as Verifier SDK
    participant U as User Wallet
    participant T as Trust Registry / Status CDN
    V->>U: Presentation request (nonce, aud, purpose, requested claims) — signed
    U->>T: (cached) verifier registration check
    U->>U: Consent screen: WHO asks, WHAT, WHY, HOW LONG
    U->>U: Derive BBS+ proof or Groth16 predicate (nonce+aud bound)
    U->>V: Verifiable Presentation
    V->>T: Issuer in trust registry? Credential status (cached list)?
    V->>V: Verify signatures/proof + nonce + audience + expiry
    V-->>U: Result; wallet stores signed consent receipt
```
The verifier request itself is **signed and registered** (verifier accountability — mirrors eIDAS 2.0 relying-party registration), which blunts QR-swap phishing ([04 §5.2](04_SECURITY_HARDENING.md)).

### 5.3 Consent & audit (DPDP-aligned, off-chain)
1. Every grant/deny/revoke produces a **consent receipt**: `{holder DID, verifier DID, purpose, claims, timestamp, expiry, sig}`.
2. Wallet keeps the receipt; a **blinded hash** goes to the Consent Manager.
3. Consent Manager appends it to a Merkle **transparency log**; hourly root anchored to Polygon.
4. Disputes: user reveals their receipt; inclusion proof against the anchored root gives non-repudiation **without** a public per-user trail (G5, G10).
5. Revocation of consent is an API call + receipt; data fiduciaries get the DPDP-mandated audit surface.

## 6. Revocation
- **Now:** W3C Bitstring Status List v1.1 — one bit per credential in ≥131k-entry lists (herd privacy), published by issuers, mirrored on a CDN so issuers never see who checks (G6).
- **Roadmap:** pairing-based dynamic accumulator (VB20/ALLOSAUR class) for fully unlinkable non-revocation proofs inside Rail B circuits.

## 7. Key management & recovery (replaces "Shamir reconstructs the key")
> Expanded in [10_DEVICE_LOSS_AND_RECOVERY.md](10_DEVICE_LOSS_AND_RECOVERY.md), which covers the half this section does not: DID-Auth **accounts** have no issuer to re-issue them, so revoke-and-reissue cannot recover a login. That doc adds recovery policies, rotation statements, multi-device enrolment, and two traps — consent receipts cannot be reconstructed from the blinded log, and BBS+ link secrets change the model.

- Device keys: P-256 in Secure Enclave (iOS) / StrongBox-backed Keystore (Android), **non-exportable**, biometric-gated per signature; BLS12-381 holder-binding keys wrapped by an enclave key.
- **Recovery model (G7):** losing the phone loses the keys — by design. Recovery is:
  1. User pre-designates 3-of-5 **guardians** (contacts/institutions) whose approvals are threshold-verified (FROST-style threshold signature over a recovery request).
  2. On approval, the old holder DID's credentials are **revoked** (status list flip) and issuers **re-issue** to the new device key. Encrypted credential *metadata* backup (never keys) can restore the wallet's shape instantly.
  3. Result: no reconstructable master secret exists anywhere, ever.
- Issuer keys: HSM-held (cloud KMS/CloudHSM), rotation policy + `did:webvh` rotation history, dual-control ceremonies.

## 8. Platform services (all zero-PII)
| Service | Tech | Stores |
|---|---|---|
| Trust Registry | Node/TS, signed JSON (ToIP TRAIN-style), did:webvh | Issuer/verifier DIDs, schemas, governance metadata — public data only |
| Consent Manager | Node/TS microservice | Blinded receipt hashes + Merkle tree — no identities |
| Status CDN | CDN + object storage | Public status lists |
| Anchor contract | Solidity (~40 lines, audited) on Polygon PoS | 32-byte roots + version hashes |
| Schema registry | JSON-LD / SD-JWT VC type metadata, versioned in git + signed releases | Public schemas ("new credential in minutes" — kept from the deck, now with signed governance) |

## 9. Scalability path (kept from deck, corrected)
- New credential type = new signed JSON-LD schema + status-list allocation → minutes, zero code (unchanged ✓).
- Verifier integration = npm SDK, ~10 lines (unchanged ✓).
- Chain-agnostic: the only chain dependency is the 40-line anchor contract → portable to any EVM chain, Indy-on-Besu, or cheqd (improved ✓).
- Horizontal scaling: stateless services on Kubernetes; status lists are static files (CDN-scale); the ledger is not in any hot path — **verification works fully offline** with cached lists/registry (new ✓).
