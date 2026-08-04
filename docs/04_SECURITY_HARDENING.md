# PrivacyLayer — Security Hardening: Threat Model, Exploits & Backdoor Elimination

> Defensive security analysis of PrivacyLayer's own architecture. Enumerates every exploit class and backdoor vector
> found in the original (deck) design, and the control that eliminates it in the v2 architecture
> ([02_ARCHITECTURE.md](02_ARCHITECTURE.md)). Gap IDs reference [03_RESEARCH_SURVEY.md §8](03_RESEARCH_SURVEY.md).

---

## 1. Threat model

**Assets:** holder private keys · verifiable credentials (PII) · issuer signing keys · ZKP proving/verification keys · consent receipts · trust registry integrity · user behavioral metadata (who verified what, when — as sensitive as the data itself, per the Aadhaar analyses).

**Adversaries:**
| Adversary | Capability | Primary goals |
|---|---|---|
| A1 Remote attacker | Network MITM, phishing, malicious apps | Steal credentials, replay presentations |
| A2 Malicious verifier | Runs legitimate-looking verification flows | Over-collect, correlate users across services |
| A3 Colluding verifiers + data brokers | Share presentation transcripts | Deanonymize / build profiles (linkability) |
| A4 Compromised/curious issuer | Sees issuance; controls status list | Track credential usage; issue fraudulent VCs |
| A5 Insider / compromised platform | Access to PrivacyLayer servers & DB | Harvest PII (must be structurally impossible) |
| A6 Ceremony/supply-chain attacker | Contributes to trusted setup; poisons dependencies | Plant a soundness backdoor; exfiltrate keys |
| A7 Device thief / malware on device | Physical access, root/jailbreak | Extract keys, clone wallet |
| A8 State-scale observer | Ledger + network surveillance | Mass correlation via on-chain/DNS/traffic metadata |

**Methodology:** STRIDE per component for security + **LINDDUN** per data flow for privacy (the method used in the EUDI wallet privacy evaluation, survey #55). Both run as gates in the SDLC (§7).

---

## 2. Exploits & backdoors found in the deck design → fixes

| ID | Flaw in deck design | Exploit scenario | Severity | Fix (v2) |
|---|---|---|---|---|
| V1 | **On-chain Solidity consent log** (per-user events) | A3/A8 read the public chain: full graph of who consented to which verifier, forever; erasure impossible (DPDP/GDPR breach) | **Critical** | Off-chain Merkle transparency log; only roots anchored; blinded receipt hashes (G5) |
| V2 | **Groth16 trusted setup unaddressed** | A6 controls the phase-2 ceremony (or subverts the published CRS) → forges "age≥18" proofs for anyone, undetectably — the Zcash BCTV14 class | **Critical** | Public perpetual Powers-of-Tau + transcript-verifiable phase-2 MPC ≥20 independent contributors; verification-key pinning in wallet & SDK; subversion-ZK property documented (§3.1) |
| V3 | **JWT-VC everywhere** | A3 correlates the issuer's signature bytes across verifiers → every presentation of the same VC is linkable (EUDI's criticized flaw) | **High** | BBS+ derived proofs (fresh per presentation) as default rail (G1); SD-JWT only as flagged interop export |
| V4 | **Unspecified QR presentation flow** | A1 swaps a merchant's QR (QRLjacking): wallet presents to attacker's endpoint; or replays a captured presentation | **High** | OpenID4VP with signed requests, verifier registration, `nonce` + `aud` bound into BBS+ proof and as Groth16 **public inputs**; presentations expire in seconds |
| V5 | **"DB encrypted with key from user private key"** (incoherent) + server-side PII assumptions | A5 dumps Postgres → PII harvest | **High** | Zero-PII platform invariant; DB holds operational data only; per-tenant KMS envelope encryption |
| V6 | **Shamir 3-of-5 reconstructs the master key** | A1 phishes 3 guardians → reconstructs key **off-device**; or the reconstruction device is malware-infected | **High** | Recovery = threshold-approved revoke + re-issue; no reconstructable secret exists (G7); FROST threshold approval, guardian requests rate-limited + delayed 48h with user notification |
| V7 | **IPFS document storage (Infura)** | Encrypted blobs are public & permanent; future key leak = permanent PII disclosure; Infura service itself deprecated | **Medium** | No public document store; on-device docs; optional user-held encrypted backup with keys wrapped by enclave |
| V8 | **Circuits written once, never verified** | Under-constrained circom circuit lets A1 prove `age≥18` with any DOB (silent forgery — the dominant real-world SNARK bug class) | **Critical** | CI: Circomspect + Picus (determinism proof) + zkFuzz on every change; external audit before production keys (G3) |
| V9 | **Hand-rolled on-chain/off-chain verifiers** | Weak Fiat-Shamir (not hashing full statement) → proof forgery ("Frozen Heart" class) | **High** | Only maintained snarkjs/rapidsnark verifiers; full-statement hashing asserted in tests; no custom Solidity verifier (nothing user-facing verifies on-chain) (G4) |
| V10 | **Issuer key on an API server** | A4/A5 steals issuer key → mass-issues fraudulent degrees; ecosystem trust collapses | **Critical** | HSM/KMS non-exportable issuer keys, dual-control, rotation via did:webvh history; trust-registry key-compromise flag + status-list mass revocation runbook |
| V11 | **Ledger reads in verification hot path** | A8 ties DID-resolution/status queries to verification events (phone-home metadata) | **Medium** | CDN-cached status lists & registry snapshots; offline verification; no issuer-side resolution callbacks (G6, G9) |
| V12 | **React Native holds keys in JS** | A7 with root/malware reads JS heap or AsyncStorage → key/credential theft | **High** | Keys only in Secure Enclave/StrongBox via native modules; Askar (libsodium-class) encrypted store; biometric gate per signature; Play Integrity/DeviceCheck attestation; root-detection with graceful degradation |
| V13 | **npm/Expo supply chain** | A6 poisons a transitive dep (event-stream/xz pattern) → key exfiltration in a wallet update | **High** | Locked + provenance-verified installs (npm provenance/Sigstore), Socket/OSV scanning, SBOM (CycloneDX), reproducible builds, two-person release review, minimal dependency budget for wallet crypto paths |
| V14 | **Deep links / credential-offer links** | A1 crafts `openid-credential-offer://` link → wallet auto-accepts attacker's offer or presents to attacker | **Medium** | App-link domain verification, explicit user confirmation with verifier identity from trust registry, no auto-accept |
| V15 | **Biometric "gating" misconception** | A7 bypasses UI-level biometric check (hooking) if biometrics only guard the screen, not the key | **Medium** | `setUserAuthenticationRequired(true)`-style **key-level** biometric enforcement in Keystore/Enclave — the OS, not the app, enforces it |
| V16 | **Status list as tracking channel** | A4 serves per-holder unique status URLs → phone-home on every verification | **Medium** | Status lists ≥131k entries (herd privacy), fixed URLs, CDN-mirrored, wallet pre-fetches on schedule not on presentation |
| V17 | **Correlatable holder DID reuse** | A3 joins presentations by shared `did:key` | **High** | Pairwise DIDs per relationship (§3 of architecture); BBS+ hides even the credential identifier |
| V18 | **Trust registry spoofing** | A1 poisons DNS/registry mirror → wallet trusts a fake "issuer" | **High** | Registry signed (did:webvh keys) + version hash anchored on-chain; wallets verify signature chain, not just TLS |

### Implementation status vs. design

The V10 and V18 rows above describe the target end-state, not a changelog. As
of this writing, concretely implemented in code (see
[`07_SECURITY_FIXES.md`](07_SECURITY_FIXES.md) for the full writeup and
verification evidence of each):

| Row | Implemented | Still open |
|---|---|---|
| V10 (issuer key) | Persistent, non-ephemeral issuer key required outside dev — fails closed in production (`ISSUER_SEED`, Fix 4). `did:web` issuer identity binds the key to a domain (Fix 3). | HSM/KMS custody, dual-control, and `did:webvh` **verifiable rotation history** remain unimplemented — today, rotating a key is just publishing a new `did.json`, with no tamper-evident history of prior keys. |
| V18 (trust registry spoofing) | Registry writes require an authenticated bearer token; fail closed if unconfigured (Fix 2). did:web issuer keys can be resolved live from the issuer's own domain instead of being trusted purely on the registry's word, with mismatch detection (Fix 3). | The registry's own signing key is still `did:key`, not `did:webvh` — no independently-verifiable history for it. On-chain version-hash anchoring (`updateTrustRegistry`) is written and tested but nothing calls it yet. |

## 3. Cryptographic controls

### 3.1 Trusted-setup ceremony (eliminating the V2 backdoor)
1. **Phase 1:** reuse the public perpetual Powers-of-Tau (Ethereum KZG / PSE transcripts) — never run our own phase 1.
2. **Phase 2 (per circuit):** open, permissionless contribution window (Nikolaenko et al. model); ≥20 independent contributors incl. at least 2 external institutions; every contribution transcript published and machine-verifiable (`snarkjs zkey verify` in CI); final beacon from a public randomness source (drand).
3. **Key pinning:** verification keys embedded in wallet/SDK releases, hash published in the signed trust registry and anchored on-chain — a swapped vkey fails closed.
4. **Circuit freeze:** any circuit change ⇒ new ceremony ⇒ new audit. Circuits are deliberately tiny (age/range/membership) to keep this cheap.
5. **Exit path:** new predicates target a transparent or universal-setup system evaluated at Phase 3 (measured against mobile proving budgets) so the ceremony burden shrinks over time.

### 3.2 Parameters & primitives
| Purpose | Primitive | Notes |
|---|---|---|
| Holder/issuer signatures | Ed25519 / P-256 (enclave) | P-256 where enclaves don't do Ed25519 |
| BBS+ rail | BLS12-381, IETF CFRG BBS draft | Standards-track; unlinkable derived proofs |
| SNARK rail | Groth16 over BN254 (circom/snarkjs v0.7+) | BN254 ≈ 100-bit security — acceptable now, migration flag set; nonce+aud as public inputs |
| Transport | TLS 1.3 + certificate pinning (wallet↔issuer/verifier) | HPKE for DIDComm v2 payloads |
| At-rest (device) | AES-256-GCM via Askar, key wrapped by enclave key | Argon2id for any password-derived fallback |
| At-rest (server) | KMS envelope encryption, per-tenant DEKs | No PII regardless (defense in depth) |
| Hashing/commitments | SHA-256 / Poseidon (in-circuit) | Salted, domain-separated |
| PQ note | BBS+/BLS and BN254 are not PQ-safe | Crypto-agility layer: suite identifiers versioned in schemas; PQ migration tracked as roadmap risk, aligned with NIST PQC and W3C cryptosuite evolution |

## 4. Platform & API hardening

> **Implemented (baseline):** [`packages/service-hardening`](../packages/service-hardening/) — security headers, a bounded in-process rate limiter (10 admin attempts / 15 min, 300 requests / min global), deny-by-default CORS, pseudonymized audit logging, opaque error responses, and slowloris timeouts, mounted in all three services. **Still design-only:** OAuth 2.1 + DPoP, mTLS, JSON-schema validation per endpoint, and a *shared* rate-limit store (the current limiter is per process, so N replicas means N× the limit).

- **AuthN/Z:** OAuth 2.1 + DPoP sender-constrained tokens for issuer/verifier APIs; mTLS between internal services; least-privilege service accounts.
- **Input handling:** strict JSON schema validation on every endpoint; JSON-LD processing sandboxed (remote-context fetching **disabled** — contexts pinned & versioned, killing a known VC parsing/SSRF vector).
- **Rate limiting & anti-enumeration** on issuance and consent endpoints; audit logging (operational logs contain DIDs' blinded hashes only).
- **Secrets:** cloud secret manager; no secrets in env files or images; short-lived credentials in CI.
- **Infra:** IaC (Terraform) reviewed like code; private subnets; egress-restricted workloads; container images minimal + signed (cosign); K8s policies (no privileged pods, read-only FS).

## 5. Wallet (mobile) hardening
1. Key-level biometric enforcement (V15), StrongBox/Secure Enclave attestation verified at issuance (issuer refuses software-only keystores for high-assurance credentials).
2. Play Integrity / App Attest on sensitive operations; root/jailbreak detection → high-assurance credentials locked, wallet still readable (availability vs security balance).
3. Screenshot/screen-recording blocking on credential screens; clipboard never used for secrets.
4. **QR/link anti-phishing (V4/V14):** every request shows verifier's registry-verified name + purpose; unknown verifiers get a strong warning; requests are origin-bound (OpenID4VP `client_id` schemes with signed request objects).
5. Encrypted metadata-only backup (no keys, no raw docs by default) — restore requires guardian-approved re-issuance flow.
6. Reproducible builds published with hashes; app-store metadata monitored for clone/fake wallets (the most common real-world SSI attack today).

## 6. Privacy controls (LINDDUN mapping)
| LINDDUN threat | Control |
|---|---|
| Linkability | BBS+ unlinkable proofs; pairwise DIDs; herd-privacy status lists; no on-chain user events |
| Identifiability | Predicate proofs (age≥18, not DOB); data-minimization defaults in SDK request builder (verifiers must declare purpose per claim) |
| Non-repudiation (unwanted) | Consent receipts are holder-controlled; presentations are audience-bound so they can't be shown to third parties as evidence |
| Detectability | Uniform traffic patterns for wallet sync; status prefetch on schedule |
| Disclosure of information | On-device-only PII; E2E encrypted channels; zero-PII platform |
| Unawareness | Consent screen shows who/what/why/how-long; receipt history in wallet |
| Non-compliance | DPDP consent-manager alignment; erasure by design (off-chain logs, salted blinded hashes); DPIA maintained |

## 7. Secure SDLC & verification gates
| Gate | Tooling | Blocking condition |
|---|---|---|
| Circuit CI | circom `--inspect`, Circomspect, **Picus**, **zkFuzz**, unit tests w/ adversarial witnesses | Any finding = no merge |
| Code CI | ESLint security rules, Semgrep, CodeQL, secret scanning | Criticals block |
| Dependencies | OSV/Socket scan, license check, SBOM diff | New dep needs review |
| Mobile | MobSF baseline, dynamic hooking tests (Frida) pre-release | High findings block |
| Contracts | Slither + manual review (anchor contract only, ~40 lines) | Any finding blocks |
| Pre-prod | External audits: (a) cryptographic protocol, (b) circuits, (c) mobile app pentest | Sign-off required |
| Runtime | Bug bounty (post-launch), incident-response runbooks: issuer-key compromise, ceremony dispute, mass-revocation, wallet CVE | Tabletop before pilot |

## 8. Residual risks (stated honestly)
1. **Device compromise before key generation** (supply-chain malware on the phone) defeats all wallet guarantees — mitigated only partially by attestation.
2. **Verifier-side over-collection after disclosure**: once an attribute is revealed, cryptography can't stop copying; mitigated by predicate-first design + legal consent artifacts.
3. **BN254 security margin** (~100-bit) and non-PQ primitives: acceptable today, tracked with a crypto-agility plan.
4. **Guardian collusion (3-of-5)** can trigger fraudulent recovery: mitigated by 48h delay + notification to all devices/channels + issuer-side re-verification for high-assurance credentials.
5. **Traffic analysis at scale** (A8) can still infer usage patterns; mitigations (batching, uniform sync) reduce but don't eliminate.
