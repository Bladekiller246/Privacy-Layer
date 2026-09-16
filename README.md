# PrivacyLayer

**User-owned self-sovereign identity.** Prove facts about yourself — your degree,
that you're over 18 — without handing over your data. Credentials live on your
device; verifiers learn the minimum; there is **zero server-side PII by
construction**.

> *"Your identity should work like cash — yours to carry, yours to share, yours to control."*

This repository is the working implementation of the design in [`docs/`](docs/).
It is a Node/TypeScript monorepo whose security-critical core runs on **Node's
built-in crypto with zero runtime dependencies**, plus real ZK circuits, a Solidity
anchor contract, backend services, a verifier SDK, and a mobile-wallet core.

```
$ npm test        # 253 tests, real Ed25519 / P-256 / VC / Merkle / status / replay-protection / recovery
$ npm run demo    # full issuance → selective-disclosure presentation → verify → consent anchoring
```

---

## What it does (in one demo)

`npm run demo` runs this, end to end, with no mocked cryptography:

1. **Issuer** (KJ Somaiya) issues a degree credential to a **pairwise** holder DID.
2. **Verifier** (a placement company) sends a **data-minimized** request (every claim needs a purpose).
3. **Wallet** discloses **only `degree`** — not date of birth, name, GPA, or any other DID — and signs a **consent receipt**.
4. The receipt's **blinded hash** is appended to an off-chain **Merkle transparency log**; only the root is anchored on-chain.
5. **Verifier** checks the presentation: nonce+audience binding, issuer signature, **trust registry**, and **revocation status**.
6. Issuer **revokes** the credential → the same presentation is now **rejected**.
7. An **age ≥ 18** zero-knowledge witness is built — the verifier would learn only `true/false`.

## Monorepo layout

| Package | What it is | Runtime deps |
|---|---|---|
| [`packages/core`](packages/core) | DID:key, W3C VC 2.0 issue/verify, selective disclosure, Merkle transparency log, bitstring status list, consent receipts, OpenID4VP binding | **none** (Node built-ins) |
| [`packages/circuits`](packages/circuits) | Groth16 circuits `age_gte` + `set_membership` (nonce/audience-bound), ceremony + build pipeline, JS reference | circomlib, snarkjs (dev) |
| [`packages/contracts`](packages/contracts) | `PrivacyLayerAnchor.sol` — stores only Merkle roots + version/vkey hashes | Foundry (dev) |
| [`packages/verifier-sdk`](packages/verifier-sdk) | ~10-line verifier integration: build request, verify presentation, trust-registry + status checks | core |
| [`packages/issuer-service`](packages/issuer-service) | OpenID4VCI-style issuance + status-list publishing (Express) | core, express |
| [`packages/consent-manager`](packages/consent-manager) | Off-chain Merkle transparency log service (Express) | core, express |
| [`packages/trust-registry`](packages/trust-registry) | Signed, versioned issuer/verifier allow-list (Express) | core, express |
| [`packages/service-hardening`](packages/service-hardening) | Express hardening shared by the three services: security headers, bounded rate limiting (admin endpoints included), deny-by-default CORS, pseudonymized audit logs | **none** (express is a peer) |
| [`apps/wallet`](apps/wallet) | React Native / Expo wallet; UI-agnostic logic in `src/walletCore.ts` (tested) | core, circuits, sdk |

## Quickstart

> Full step-by-step instructions (laptop, services, circuits, contracts, and the
> mobile app + when you need Android Studio) are in **[RUN.md](RUN.md)**.

```bash
npm install
npm run typecheck     # tsc over the whole monorepo
npm test              # unit tests (core, verifier-sdk, circuits reference, wallet-core)
npm run demo          # end-to-end walkthrough

# run the services (separate terminals)
npm run issuer        # :4001  OpenID4VCI issuance + status list
npm run consent       # :4002  Merkle transparency log
npm run registry      # :4003  signed trust registry
```

Circuits (needs the [circom](https://docs.circom.io) toolchain) and contracts
(needs [Foundry](https://book.getfoundry.sh)) have their own build/test in their
package READMEs.

## Security posture (how the deck's flaws were fixed)

The pitch deck's architecture had exploitable gaps. Each is closed here and
documented in [`docs/04_SECURITY_HARDENING.md`](docs/04_SECURITY_HARDENING.md).
Fixes applied after a later implementation-level audit (fail-open defaults,
missing endpoint auth, issuer identity) are tracked with verification evidence
in [`docs/07_SECURITY_FIXES.md`](docs/07_SECURITY_FIXES.md):

| Deck design | Problem | Fix in this code |
|---|---|---|
| On-chain consent log | public per-user correlation oracle + GDPR/DPDP erasure conflict | Off-chain Merkle log ([`core/merkle`](packages/core/src/merkle/merkleTree.ts)); only roots on-chain ([`PrivacyLayerAnchor.sol`](packages/contracts/src/PrivacyLayerAnchor.sol)) |
| Groth16 trusted setup unaddressed | ceremony compromise ⇒ forged proofs | Public transcript-verifiable phase-2 ([`ceremony.sh`](packages/circuits/scripts/ceremony.sh)) + pinned vkeys on-chain |
| Under-constrained circuits | silent claim forgery | nonce/audience bound + bit-constrained paths ([circuits](packages/circuits/circuits)); CI gate: Circomspect+Picus+zkFuzz |
| Replayable QR presentations | captured proof reused elsewhere | nonce + audience bound into every presentation ([`openid4vp.ts`](packages/core/src/presentation/openid4vp.ts)) — see the replay test |
| JWT-VC everywhere (linkable) | issuer signature = tracking cookie | Selective disclosure is built and tested. **BBS+ unlinkability is designed but NOT yet implemented** — the suite-agnostic interface is in place; until it lands the issuer signature is still a correlation handle (see [Status](#status)) |
| Shamir key reconstruction | recreates the single point of failure | recovery = revoke + re-issue; keys never leave hardware ([`SecureKeystore.ts`](apps/wallet/app/native/SecureKeystore.ts)) |
| Trust by ledger presence | registry/DNS spoofing | signed, versioned registry, version-hash anchored ([`trust-registry`](packages/trust-registry)); admin writes require an authenticated bearer token and did:web issuer identity binds a name to a domain it must control ([`07_SECURITY_FIXES.md`](docs/07_SECURITY_FIXES.md) Fix 2 / Fix 3) |

## Documentation

Start at [`docs/README.md`](docs/README.md):
[Implementation Plan](docs/01_IMPLEMENTATION_PLAN.md) ·
[Architecture](docs/02_ARCHITECTURE.md) ·
[Research Survey (60 sources)](docs/03_RESEARCH_SURVEY.md) ·
[Security Hardening](docs/04_SECURITY_HARDENING.md) ·
[Tech Stack](docs/05_TECH_STACK.md).

## Status

Reference implementation of the protocol and services. The cryptographic suite
in this code is Ed25519 + hash-based selective disclosure — real and correct,
and what every test and the demo exercise.

**BBS+ (`bbs-2023`) is the intended production rail and is NOT implemented
yet.** The suite-agnostic `DataIntegrity` / presentation interfaces it needs are
in place, but until it lands an issuer signature remains a stable correlation
handle across verifiers, so *unlinkability* is a design property here rather
than a delivered one. Native ZK proving (mopro/rapidsnark) is likewise not
wired.

What is and is not built, with file references, is tracked honestly in
[`docs/09_IMPROVEMENT_BACKLOG.md`](docs/09_IMPROVEMENT_BACKLOG.md); the
production stack is in [`docs/05_TECH_STACK.md`](docs/05_TECH_STACK.md).

## License

MIT — see [LICENSE](LICENSE).
