# STATUS — what is built, what is not

**This file is machine-checked.** `packages/core/test/status.test.ts` parses the
table below and fails the build if any row marked ✅ names a test file that does
not exist on disk.

That check exists because claims in this project have drifted from reality twice
(see [`../MEMORY.md`](../MEMORY.md) §7.20). A table nobody verifies becomes
another place for drift to hide; this one cannot silently rot.

**Rules for editing:**

- A row is ✅ **only** if a test in this repository exercises the property.
- The `Enforcing test` column must be a real path, relative to the repo root.
- If a property is designed but not implemented, it is ❌ with `—` as the test.
  Do not mark something ✅ because the interface exists.
- Adding a claim to the README or docs without adding a row here is the exact
  failure this file prevents.

| Property | Status | Enforcing test |
|---|---|---|
| Ed25519 sign/verify | ✅ built | `packages/core/test/crypto.test.ts` |
| ECDSA P-256 sign/verify | ✅ built | `packages/core/test/p256.test.ts` |
| Entropy mixing on the key path | ✅ built | `packages/core/test/entropy.test.ts` |
| did:key (Ed25519 + P-256), pairwise DIDs | ✅ built | `packages/core/test/did.test.ts` |
| did:web issuer identity | ✅ built | `packages/core/test/didWeb.test.ts` |
| W3C VC 2.0 issue/verify (`eddsa-jcs-2022`) | ✅ built | `packages/core/test/vc.test.ts` |
| W3C VC 2.0 issue/verify (`ecdsa-jcs-2019`) | ✅ built | `packages/core/test/vc.test.ts` |
| Cross-curve confusion rejected | ✅ built | `packages/core/test/vc.test.ts` |
| Selective disclosure (SD-JWT style) | ✅ built | `packages/core/test/vc.test.ts` |
| Merkle transparency log + inclusion proofs | ✅ built | `packages/core/test/merkle.test.ts` |
| Bitstring status list (herd-privacy revocation) | ✅ built | `packages/core/test/statusAndConsent.test.ts` |
| Consent receipts (salted, holder-signed) | ✅ built | `packages/core/test/statusAndConsent.test.ts` |
| Presentation binding (nonce + audience + expiry) | ✅ built | `packages/core/test/presentation.test.ts` |
| Replay resistance | ✅ built | `packages/verifier-sdk/test/attacks.test.ts` |
| Forged-credential rejection | ✅ built | `packages/verifier-sdk/test/attacks.test.ts` |
| Trust registry required (fail-closed) | ✅ built | `packages/verifier-sdk/test/verify.test.ts` |
| did:web resolution fails closed on key mismatch | ✅ built | `packages/verifier-sdk/test/didWebResolver.test.ts` |
| Recovery policies + DID rotation | ✅ built | `packages/core/test/recovery.test.ts` |
| Account survives device loss (`policy.subject`) | ✅ built | `packages/login-sdk/test/accountRecovery.test.ts` |
| DID Auth login | ✅ built | `packages/login-sdk/test/login.test.ts` |
| Admin endpoints authenticated (issuer) | ✅ built | `packages/issuer-service/test/adminAuth.test.ts` |
| Admin endpoints authenticated (registry) | ✅ built | `packages/trust-registry/test/adminAuth.test.ts` |
| Durable state survives restart | ✅ built | `packages/issuer-service/test/durability.test.ts` |
| Storage backend refuses silent downgrade | ✅ built | `packages/storage/test/storage.test.ts` |
| Service hardening (headers, rate limit, CORS) | ✅ built | `packages/service-hardening/test/hardening.test.ts` |
| Groth16 `age_gte` predicate proof | ✅ built | `packages/circuits/test/ageProver.test.ts` |
| Age predicate independently recomputed by verifier | ✅ built | `packages/verifier-sdk/test/agePredicate.test.ts` |
| On-chain anchoring (roots only) | ✅ built | `packages/anchor-client/test/anchorClient.test.ts` |
| OIDC bridge: full authorize/present/token flow | ✅ built | `packages/oidc-bridge/test/bridge.test.ts` |
| OIDC bridge: pairwise `sub` (RPs cannot correlate) | ✅ built | `packages/oidc-bridge/test/bridge.test.ts` |
| OIDC bridge: stores nothing after login | ✅ built | `packages/oidc-bridge/test/bridge.test.ts` |
| OIDC bridge: id_token `alg` pinned (no `none`/substitution) | ✅ built | `packages/oidc-bridge/test/bridge.test.ts` |
| OIDC bridge: HTTP service + hardening | ✅ built | `packages/oidc-bridge/test/server.test.ts` |
| **BBS+ unlinkability** | ❌ **not built** | — |
| **`set_membership` circuit caller** | ❌ **not built** | — |
| **Native secure keystore (StrongBox/Enclave)** | ❌ **not built** | — |
| **SD-JWT VC wire format** | ❌ **not built** | — |
| **ISO mdoc format** | ❌ **not built** | — |
| **Aadhaar / DigiLocker issuance** | ❌ **not built** | — |

---

## The honest summary

**Delivered:** credentials that are issued, held, selectively disclosed,
verified, revoked and recovered — with replay resistance, fail-closed trust
decisions, zero server-side PII, and a ZK predicate proof for age. Two signature
curves. All of it tested.

**Not delivered:** unlinkability across verifiers (needs BBS+ — until then the
issuer signature is a stable correlation handle), hardware-backed keys on the
wallet, and every integration surface that would let an outside party actually
consume this (see [`13_INTEGRATION_ARCHITECTURE.md`](13_INTEGRATION_ARCHITECTURE.md)).
