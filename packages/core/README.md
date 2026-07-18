# @privacylayer/core

The protocol + crypto foundation. **Zero runtime dependencies** — everything is
built on Node's built-in `crypto` and `zlib`, so it is auditable and has no
supply-chain surface in the security-critical path
([04_SECURITY_HARDENING V13](../../docs/04_SECURITY_HARDENING.md)).

## Modules

| Area | Exports | Notes |
|---|---|---|
| Encodings | `base58btcEncode/Decode`, `bytesToB64u`, … | did:key base58btc, base64url |
| Hashing | `sha256`, `sha256B64u`, `randomSalt` | SHA-256 / SHA-512 |
| Signatures | `generateEd25519`, `ed25519Sign/Verify` | Ed25519 via Node crypto |
| AEAD | `aesGcmSeal/Open` | AES-256-GCM device-storage layer |
| DID | `createHolderKey`, `encodeDidKey`, `decodeDidKey` | did:key, **pairwise** per relationship |
| VC | `issueCredential`, `verifyCredential` | W3C VC 2.0 + Data Integrity (`eddsa-jcs-2022`) |
| Selective disclosure | `packSubject`, `selectDisclosures`, `verifyDisclosures` | SD-JWT-style, salted digests |
| Merkle log | `MerkleLog`, `verifyInclusion` | RFC 6962 domain separation |
| Status | `BitstringStatusList` | W3C Bitstring Status List (herd privacy) |
| Consent | `createConsentReceipt`, `receiptLogLeafHex` | DPDP-aligned, holder-signed |
| Presentation | `createPresentationRequest`, `buildPresentation`, `verifyPresentationBinding` | OpenID4VP nonce+audience binding |

## The two credential rails

- **Default here:** Ed25519 Data Integrity + hash-based selective disclosure — real, correct, linkable across colluding verifiers (interop rail).
- **Production default:** BBS+ (`bbs-2023`) derived proofs — **unlinkable** (gap G1). It implements the same `addProof` / `verifyProof` / presentation surface, so it drops in without touching callers.

```bash
npm test -w @privacylayer/core
```
