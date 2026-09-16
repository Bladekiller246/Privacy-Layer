# 02 — Implementation Guide & Future Scope

> **What this document is.** [`01_RESEARCH_SURVEY.md`](01_RESEARCH_SURVEY.md)
> told you *what exists*. This one tells you **how to build it, here, in this
> codebase** — with file paths, code sketches, the order to do things in, and
> what "done" looks like for each.
>
> It also answers the question the survey doesn't: **what is the actual product
> a real person uses?** That's §7.

**Assumed reading:** [`../MEMORY.md`](../MEMORY.md) (the codebase map). Entry
numbers like `#23` refer to [`01_RESEARCH_SURVEY.md`](01_RESEARCH_SURVEY.md).

---

## Contents

1. [How to use this document](#1-how-to-use-this-document)
2. [The build order, and why](#2-the-build-order-and-why)
3. [Tier 0 — Fix what's broken (weeks 1–3)](#3-tier-0--fix-whats-broken-weeks-13)
4. [Tier 1 — Make it real (weeks 4–12)](#4-tier-1--make-it-real-weeks-412)
5. [Tier 2 — Make it interoperable (months 4–6)](#5-tier-2--make-it-interoperable-months-46)
6. [Tier 3 — Make it exceptional (months 7–12)](#6-tier-3--make-it-exceptional-months-712)
7. [**The end-user product**](#7-the-end-user-product)
8. [Complete future-scope catalogue](#8-complete-future-scope-catalogue)
9. [Anti-goals: what NOT to build](#9-anti-goals-what-not-to-build)

---

## 1. How to use this document

Each item follows the same shape:

> **What you're building** — in one sentence, no jargon.
> **Why** — what breaks or is missing without it.
> **Where** — the exact files.
> **How** — numbered steps, with code where it helps.
> **Done when** — a testable definition of finished. No vibes.
> **Effort** — S (≤1 day) · M (2–5 days) · L (1–3 weeks) · XL (>1 month)

**If you are new to the codebase**, do §3 in order. Those tasks are small, they
touch most of the system, and by the end you'll know your way around.

---

## 2. The build order, and why

The instinct is to start with the exciting thing (BBS+, zero-knowledge, the
mobile app). **That is the wrong order**, for a specific reason:

> **Everything about revocation and transparency is theatre until state survives
> a restart.**

Right now, if you revoke a credential and the issuer restarts, **the revocation
silently disappears**. You can build the world's best unlinkable credential
system on top of that and it will still be broken. So:

```
Tier 0  Fix what's broken        ── weeks 1–3   ── small, unblocking
   │
Tier 1  Make it real             ── weeks 4–12  ── persistence, hardware, ceremony
   │
Tier 2  Make it interoperable    ── months 4–6  ── standards, so others can use it
   │
Tier 3  Make it exceptional      ── months 7–12 ── BBS+, and the research wins
```

**One deliberate exception:** BBS+ (#23) is a Tier 3 item by dependency, but if
your goal is a *research contribution* or a *privacy-first pitch* rather than a
shipped product, promote it. It is the thing that makes this project distinctive.
Just know you're trading shippability for distinctiveness, and choose on purpose.

---

## 3. Tier 0 — Fix what's broken (weeks 1–3)

Nine tasks. All small. Together they close every known-broken thing.

### 3.1 Rename the project folder ⚠️ **do this first**

**What:** Remove the `&` from the repository's absolute path.
**Why:** Every `npm run` script and every native module build fails under this
path — `cmd.exe` splits the path at `&`. See [`../MEMORY.md`](../MEMORY.md) §5.0.
**How:**
```powershell
Rename-Item "<parent>\my&folder" "my_folder"   # remove the & from the path
```
Then reinstall normally (no `--ignore-scripts` needed):
```bash
cd /path/to/Privacy-Layer && npm install
```
**Done when:** `npm run typecheck && npm test && npm run demo` all work verbatim
as README.md documents them.
**Effort:** S (5 minutes, unblocks everything)

### 3.2 Upgrade to Node 22

**Why:** `.nvmrc` and CI both say 22; you have 20. `node --test` glob expansion
is a Node 22 feature, so `npm test` can't find its own test files on 20.
**How:** Install Node 22 LTS. If you use `nvm-windows`: `nvm install 22 && nvm use 22`.
**Done when:** `npm test` (not the shell-expanded workaround) prints
`# tests 184 # fail 0`.
**Effort:** S

### 3.3 Give the trust registry a persistent key 🔴 **highest value in Tier 0**

**What:** A `REGISTRY_SEED` env var, so the registry's DID survives a restart.
**Why:** [`trust-registry/src/server.ts:73`](../packages/trust-registry/src/server.ts#L73)
calls `createHolderKey()` — a **fresh key every start**. Two failures:
1. Verifiers cache the signed snapshot and check it against `registryDid`.
   Restart → new DID → **every cached signature fails**.
2. `snapshot.version` resets to 1, but `PrivacyLayerAnchor.updateTrustRegistry`
   reverts `StaleVersion` unless the version strictly increases. After one
   restart, **on-chain anchoring is permanently broken**.

This is exactly the bug Fix 4 fixed for the issuer, never applied to the
registry — and the registry's own file header calls it "the trust root of the
whole system."

**Where:** `packages/trust-registry/src/server.ts`, `.env.example`
**How:**

1. Add a seed resolver mirroring
   [`resolveIssuerSeed`](../packages/issuer-service/src/issuer.ts#L176) exactly:

```ts
// packages/trust-registry/src/seed.ts
import { hexToBytes } from "@privacylayer/core";

export interface RegistrySeedEnv { REGISTRY_SEED?: string; NODE_ENV?: string }

/**
 * Resolve a PERSISTENT 32-byte registry signing seed.
 * Same contract as resolveIssuerSeed: malformed throws, absent throws in
 * production, absent in dev returns undefined (caller warns).
 */
export function resolveRegistrySeed(env: RegistrySeedEnv = process.env): Uint8Array | undefined {
  const hex = (env.REGISTRY_SEED ?? "").trim();
  if (hex) {
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
      throw new Error("REGISTRY_SEED must be exactly 64 hex characters (a 32-byte seed)");
    }
    return hexToBytes(hex);
  }
  if (env.NODE_ENV === "production") {
    throw new Error(
      "REGISTRY_SEED is required in production: an ephemeral key changes the registry DID on every restart, invalidating every cached snapshot signature",
    );
  }
  return undefined;
}
```

2. Use it:
```ts
const registrySeed = resolveRegistrySeed(process.env);
if (!registrySeed) console.warn("[trust-registry] WARNING: no REGISTRY_SEED — ephemeral key, DID changes on restart");
const registryKey = registrySeed ? holderKeyFromSeed(registrySeed) : createHolderKey();
```

3. Document `REGISTRY_SEED` in `.env.example` beside `REGISTRY_ADMIN_TOKEN`.
4. **Also fix the version reset:** either persist `snapshot.version` (3.4 below)
   or, if an anchor client is configured, read `trustRegistryVersion()` on boot
   and start above it.

**Done when:** a test starts the service twice with the same `REGISTRY_SEED` and
asserts the DID is identical, and a snapshot signed by run 1 verifies in run 2.
**Effort:** S

### 3.4 Persistence — the storage interface

**What:** Make state survive a restart.
**Why:** See §2. Also [`../MEMORY.md`](../MEMORY.md) §7.2.
**Where:** all three services.
**How:**

1. Define the interface in a new `packages/storage/src/index.ts`:

```ts
export interface ConsentStore {
  append(leaf: Uint8Array): Promise<number>;
  allLeaves(): Promise<Uint8Array[]>;   // for rebuilding the tree on boot
  size(): Promise<number>;
}

export interface IssuerStore {
  putOffer(o: CredentialOffer): Promise<void>;
  takeOffer(id: string): Promise<CredentialOffer | undefined>;  // atomic claim
  getStatusBit(i: number): Promise<boolean>;
  setStatusBit(i: number, revoked: boolean): Promise<void>;
  nextStatusIndex(): Promise<number>;
}

export interface RegistryStore {
  getSnapshot(): Promise<Snapshot | undefined>;
  putSnapshot(s: Snapshot): Promise<void>;
}
```

2. Implement with **SQLite** (`better-sqlite3` — synchronous, zero-config, one
   file). Don't reach for Postgres yet; you don't need it.
3. **Rebuild the Merkle log on boot** from `allLeaves()`.
4. **Fail loudly in production** when no store is configured — same pattern as
   `ISSUER_SEED`.
5. `takeOffer` must be **atomic** — today `offer.claimed = true` after `issue()`
   is a race under concurrency.

**⚠️ Consider first:** Trillian (#140) already solves persistent Merkle logs with
consistency proofs, sharding and monitoring. Evaluate before hand-rolling.

**Done when:** a test appends a leaf, records the root, kills the process,
restarts, and proves the original inclusion proof still verifies against the
recorded root. **This test is the definition of done.**
**Effort:** M

### 3.5 Incremental Merkle tree + consistency proofs

**What:** Stop rebuilding the whole tree on every call; add RFC 6962 consistency
proofs.
**Why:** `root()` and `proof()` each copy the leaf array and reduce it level by
level — O(n) per call, so serving the log is O(n²) over n appends. And **without
consistency proofs an anchored root is unusable once the log grows** — which the
code comments already admit.
**Where:** [`packages/core/src/merkle/merkleTree.ts`](../packages/core/src/merkle/merkleTree.ts)
**How:**
1. Maintain a stack of perfect-subtree roots; append becomes O(log n).
2. Cache level arrays; invalidate incrementally.
3. Add:
```ts
consistencyProof(oldSize: number, newSize: number): ProofStep[];
export function verifyConsistency(
  oldRoot: string, oldSize: number,
  newRoot: string, newSize: number,
  steps: ProofStep[],
): boolean;
```
4. Have `verifyInclusion` also sanity-check `proof.leafIndex` and
   `proof.treeSize` against the steps, instead of ignoring them.
**Done when:** a test appends 1,000 leaves, and proves an inclusion proof from
leaf 5 (taken at size 10) reconciles with the root at size 1,000 via a
consistency proof.
**Effort:** M

### 3.6 Harden `apps/demo-web`

**What:** Apply the same middleware the other three services use.
**Why:** It has none — verified live, `GET /health` returns Express's default
HTML error page. See [`../MEMORY.md`](../MEMORY.md) §7.6.
**Where:** [`apps/demo-web/src/server.ts`](../apps/demo-web/src/server.ts)
**How:**
```ts
import { hardenApp, notFound, errorHandler, applyServerTimeouts } from "@privacylayer/service-hardening";

const app = express();
hardenApp(app, { service: "demo-web" });        // BEFORE routes
app.use(express.json({ limit: "256kb" }));
app.use(express.static(publicDir));
// ... routes ...
app.use(notFound());                             // AFTER routes
app.use(errorHandler());

applyServerTimeouts(app.listen(PORT, "127.0.0.1", () => { ... }));  // loopback only
```
Add `"@privacylayer/service-hardening": "*"` to its `package.json` dependencies.
**Done when:** `GET /nope` returns `{"error":"not found"}` as JSON, and security
headers are present.
**Effort:** S

### 3.7 Document the three CORS env vars

**What:** Add `ISSUER_ALLOWED_ORIGINS`, `REGISTRY_ALLOWED_ORIGINS`,
`CONSENT_ALLOWED_ORIGINS` to `.env.example`.
**Why:** All three are read by the code and documented **nowhere**. CORS is
deny-by-default, so a developer wiring a browser wallet hits a silent failure
with no discoverable knob.
**How:** Under each service's section:
```bash
# Comma-separated exact origins allowed to read this service cross-origin.
# UNSET = no cross-origin reads at all (deny by default). "*" is never emitted.
# ISSUER_ALLOWED_ORIGINS=https://wallet.example,https://demo.example
```
**Done when:** every `process.env.*` read in the services appears in `.env.example`.
**Effort:** S

### 3.8 Pad `_sd` with decoy digests

**What:** Hide *how many* claims are hidden.
**Why:** `_sd` is an array whose length is visible. A credential with 12 hidden
fields is distinguishable from one with 3 — a real fingerprint (#39).
**Where:** [`packages/core/src/vc/selectiveDisclosure.ts`](../packages/core/src/vc/selectiveDisclosure.ts)
**How:** In `packSubject`, pad to a fixed bucket size with random digests:
```ts
const PAD_TO = 16; // fixed bucket; decoys are indistinguishable from real digests
const _sd = disclosures.map((d) => d.digest);
while (_sd.length < PAD_TO) _sd.push(sha256B64u(randomSalt(32)));
_sd.sort();
```
Decoys are safe: `verifyDisclosures` only checks that *presented* digests are in
`_sd`, never that all of `_sd` is accounted for.
**Done when:** a test asserts credentials with 2 and 9 claims produce identical
`_sd` lengths.
**Effort:** S ← **great first contribution**

### 3.9 Test Groth16 proof malleability

**What:** Assert a re-randomised proof can't be reused.
**Why:** Groth16 proofs are malleable — anyone can turn a valid proof into a
*different-looking* valid proof for the same statement (#71). Any logic that
de-duplicates by proof bytes is exploitable.
**Where:** `packages/verifier-sdk/test/agePredicate.test.ts`
**How:** Generate a proof, verify it, then confirm that the *request nonce* — not
the proof bytes — is what prevents reuse. Add an explicit comment recording the
conclusion.
**Done when:** the test exists and documents the reasoning.
**Effort:** S

### 3.10 Housekeeping (batch these)

| Task | Where | Effort |
|---|---|---|
| Delete or use the dead `leaves` array | [`consent-manager/src/server.ts:39`](../packages/consent-manager/src/server.ts#L39) | S |
| Add a `test` script to `trust-registry/package.json` | that file | S |
| Move `audit-poc*.ts` to `scripts/audit/`, drop the "temporary" header | `scripts/` | S |
| Typecheck `apps/wallet/app/native/` (pure TS, no RN imports) | `tsconfig.json` | S |
| Sign releases with Sigstore `cosign` (#147) | `.github/workflows/` | S |
| Switch to Perpetual Powers of Tau (#43) | [`ptau.sh`](../packages/circuits/scripts/ptau.sh) | S |
| Report SE vs TEE, not a boolean (#167) | [`SecureKeystore.ts`](../apps/wallet/app/native/SecureKeystore.ts) | S |
| Make CI gates match the docs (#7.12 in MEMORY) | `ci.yml` + `docs/04` | S |

---

## 4. Tier 1 — Make it real (weeks 4–12)

### 4.1 Native secure keystore (Android + iOS)

**What:** Replace the `SecureKeystore` *interface* with a real implementation.
**Why:** Threat model items V12/V15 rest entirely on it, and it doesn't exist.
**Where:** [`apps/wallet/app/native/SecureKeystore.ts`](../apps/wallet/app/native/SecureKeystore.ts)

**⚠️ Read this before starting — it changes your design:**
Secure Enclaves support **ECDSA P-256**. They do **not** support Ed25519 (which
this entire codebase uses) or BBS. You must choose:

| Option | What it gives | What it costs |
|---|---|---|
| **A. Switch holder keys to P-256** | Real hardware binding today | Rewrite `didKey.ts` for P-256 multicodec; lose Ed25519's simplicity |
| **B. Keep Ed25519 in software, hardware-wrap it** | No code changes | Key exists in memory during signing — **weaker, and be honest about it** |
| **C. Two-layer: hardware P-256 device key attests a software Ed25519 credential key** | Hardware root of trust, Ed25519 credentials | More complex; the credential key is still software |

**Recommendation: Option C.** The device key (which authenticates *you*) gets
hardware protection; the credential key is derived and can be re-issued if
compromised. This matches how passkeys work and it's honest about what's
protected.

**How:**
1. Kotlin module — `KeyGenParameterSpec.Builder` with:
   - `.setIsStrongBoxBacked(true)` (fall back gracefully if unavailable)
   - `.setUserAuthenticationRequired(true)` ← **the OS enforces biometrics at the
     key level, not the UI level. This is the actual security property.**
   - `.setInvalidatedByBiometricEnrollment(true)` ← so an attacker enrolling their
     own fingerprint destroys the key
2. Swift module — `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave` and
   an access control of `.biometryCurrentSet`.
3. Implement `isHardwareBacked()` to return a **level** (`"strongbox" | "tee" |
   "software"`), not a boolean (#167).
4. Wire into `walletCore.ts` behind an interface so tests keep using raw keys.
**Done when:** a key generated on a real device cannot be exported, and signing
prompts for biometrics.
**Effort:** L

### 4.2 Issuer-side attestation

**What:** The issuer refuses to issue high-value credentials to software-only keystores.
**Why:** The other half of 4.1. Without it, hardware protection is voluntary.
**Where:** `packages/issuer-service/src/issuer.ts`
**How:**
1. Wallet calls `attest(handle, challenge)`; sends the certificate chain with the
   credential request.
2. Issuer verifies the chain to the Google/Apple attestation root, checks the
   key's declared properties, and checks the challenge matches.
3. Reject if the assurance level is below the credential type's requirement.

**⚠️ Privacy warning:** naive Android Key Attestation **includes a device
identifier**. You would be adding a tracking vector to a privacy product. Read
DAA (#37) and either use the ID-less attestation variants or process attestation
in a way that doesn't retain the identifier.
**Done when:** an emulator (software keystore) is refused; a real device is accepted.
**Effort:** L

### 4.3 Production trusted-setup ceremony

**What:** A real, public, multi-party phase-2 ceremony.
**Why:** Current ceremony is a dev contribution — one participant. **If that
participant kept their randomness, they can forge every age proof forever,
undetectably.**
**Where:** [`packages/circuits/scripts/ceremony.sh`](../packages/circuits/scripts/ceremony.sh)
**How:**
1. Switch phase 1 to Perpetual Powers of Tau (#43).
2. Recruit **≥10 external participants** — ideally people with no relationship to
   each other or to you. Safe if *one* is honest.
3. Each publishes their contribution hash and an attestation.
4. Publish the full transcript so anyone can verify the chain.
5. Pin the resulting vkey hash on-chain via `pinCircuitVkey`.
**Done when:** the transcript is public, independently verifiable, and the vkey
hash on-chain matches `ageGteVkeyHash()`.
**Effort:** M (mostly coordination) — **a non-negotiable production gate**

### 4.4 KMS-backed signing

**What:** Issuer and anchor keys move to a managed KMS.
**Why:** `ISSUER_SEED` and `ANCHOR_DEPLOYER_PRIVATE_KEY` are raw secrets in env
vars — they leak via any env dump, crash log, or `ps` output.
**Where:** `issuer.ts`, [`anchor-client/src/index.ts`](../packages/anchor-client/src/index.ts)
**How:**
1. Define a signer interface:
```ts
export interface Signer {
  publicKey(): Promise<Uint8Array>;
  sign(message: Uint8Array): Promise<Uint8Array>;
}
```
2. `LocalSeedSigner` for dev; `KmsSigner` for production.
3. For the anchor client, accept an `ethers.Signer` instead of a private-key string.
**Done when:** production config contains **no private key material**, only KMS
key ARNs/IDs.
**Effort:** M

### 4.5 Verifier entitlement enforcement

**What:** The wallet refuses requests asking for more than the verifier is
registered for.
**Why:** We enforce *purpose* per claim (good, and unusual) but not *entitlement*.
A registered verifier can currently ask for anything (#172).
**Where:** trust registry + [`walletCore.ts`](../apps/wallet/src/walletCore.ts)
**How:**
1. Extend the registry `Entry` with `allowedClaims?: string[]`.
2. In `respondToRequest`, after authenticating the request, check every requested
   claim against the verifier's registry entitlement.
3. Throw with a clear message on over-asking.
**Done when:** a test shows a verifier registered for `["degree"]` is refused
when it asks for `dateOfBirth`.
**Effort:** M ← **excellent demo material; judges and customers immediately get it**

### 4.6 Benchmarks on real phones

**What:** Measure proving performance across the device spectrum.
**Why:** The design is justified by "keeps proving fast on low-end phones" and
**nobody has measured it** (#68).
**How:** Measure `age_gte` (99 constraints) and `set_membership` (4,863) for
proof-generation time, verification time, proof size, and peak memory — on a
flagship Android, a ~₹10,000 Android, and an iPhone. Publish the table in
`packages/circuits/README.md`.
**Done when:** the table exists with real numbers and named devices.
**Effort:** M ← **cheap credibility; also a publishable contribution**

### 4.7 Recovery enforcement state machine

**What:** Actually enforce the delay/notification window.
**Why:** [`policy.ts`](../packages/core/src/recovery/policy.ts) *computes*
`effectiveAt` correctly but nothing enforces it — there is no scheduler, no
notification, no veto endpoint. `docs/10` Phases 2–4.
**How:** A pending-recovery table, a scheduled job that applies rotations at
`effectiveAt`, push notifications to all registered devices, and a veto endpoint
any authorised device can call.
**Done when:** a test simulates a thief-initiated recovery and shows another
device can veto it inside the window.
**Effort:** M

---

## 5. Tier 2 — Make it interoperable (months 4–6)

**The theme:** stop being a self-contained system. Interop is what turns a
project into infrastructure.

### 5.1 SD-JWT VC wire format ← **best interop ROI**

**What:** Serialise credentials as SD-JWT VC (#106, #107).
**Why:** Our selective disclosure is *already SD-JWT-flavoured* — same salted
`[salt, name, value]` triples, same digest approach. Making it wire-compatible is
mostly serialisation, and it unlocks a large and growing ecosystem.
**How:**
1. `packages/core/src/vc/sdjwt.ts` with `toSdJwt(credential, disclosures)` and
   `fromSdJwt(compact)`.
2. Format: `<jwt>~<disclosure1>~<disclosure2>~...~<kb-jwt>`.
3. Map our presentation binding onto **KB-JWT** (#108) — same nonce/audience
   semantics, different container.
4. Test against a third-party SD-JWT library.
**Done when:** a credential issued by us verifies in an independent SD-JWT VC
implementation.
**Effort:** M

### 5.2 OpenID4VCI conformance

**What:** Make the issuer a conformant OpenID4VCI issuer (#111).
**Why:** Any standards-compliant wallet could then receive our credentials.
**Where:** [`packages/issuer-service/src/server.ts`](../packages/issuer-service/src/server.ts)
**How:** Add `/.well-known/openid-credential-issuer` metadata, credential offer
URIs (`openid-credential-offer://...`) with QR encoding, a token endpoint for the
pre-authorised code grant, and proof-of-possession (`jwt` proof type) on the
credential request.
**Done when:** a reference wallet (e.g. the EUDI reference implementation) can
complete issuance against our service unmodified.
**Effort:** L

### 5.3 OpenID4VP conformance

**What:** Same for presentations (#112).
**Where:** [`verifier-sdk`](../packages/verifier-sdk/), [`openid4vp.ts`](../packages/core/src/presentation/openid4vp.ts)
**How:** `request_uri` support, DCQL query format (#118), `vp_token` response,
`client_id_scheme` handling. **Keep the purpose-per-claim requirement** — it's a
genuine differentiator; layer it on top rather than dropping it.
**Done when:** a reference wallet responds to our request and our SDK verifies it.
**Effort:** L

### 5.4 Browser Digital Credentials API ← **strategically important**

**What:** Support `navigator.credentials.get({digital: ...})` (#119).
**Why:** **This is how web verification becomes mainstream.** Instead of "scan
this QR code," a website calls an API and the OS shows a wallet picker — exactly
the passkeys UX. Any web product plan must account for it.
**Where:** [`verifier-sdk`](../packages/verifier-sdk/)
**How:** A browser adapter that uses the API when available and falls back to
QR/deep-link otherwise. On the wallet side, register as a credential provider.
**Done when:** a demo website triggers the native wallet picker in a supporting
browser.
**Effort:** M

### 5.5 W3C VC test suite conformance

**What:** Pass the official test suite (#103).
**Why:** "We implement the spec" is worth vastly more with a badge.
**How:** Run the W3C VC 2.0 and Data Integrity test suites; fix what fails;
publish results.
**Done when:** results are published and linked from the README.
**Effort:** M

### 5.6 ECDSA-SD cryptosuite ← **the stepping stone to BBS+**

**What:** Implement `ecdsa-sd-2023` (#33).
**Why:** Selective disclosure with **no new cryptographic primitives** and
compatibility with ECDSA-only secure hardware. It does *not* give unlinkability
— but it's a fraction of the effort of BBS+ and it exercises the entire
multi-suite code path, which BBS+ will then reuse.
**Where:** new `packages/core/src/vc/ecdsaSd.ts`
**How:**
1. Refactor [`dataIntegrity.ts:84`](../packages/core/src/vc/dataIntegrity.ts#L84)
   from hard-rejecting to **dispatching on `cryptosuite`**. ← *this refactor is
   the real value; do it here, benefit from it forever*
2. Implement per-claim ephemeral-key signing + a base-key signature over the
   ephemeral public keys.
3. Add suite selection to `issueCredential`.
**Done when:** a credential can be issued and verified under either suite, chosen
by a parameter.
**Effort:** M

---

## 6. Tier 3 — Make it exceptional (months 7–12)

### 6.1 BBS+ unlinkability 🌟 **the flagship**

**What:** Implement the `bbs-2023` cryptosuite (#23, #24).
**Why:** Read §0.2 of the survey. In one line: **today, the issuer's signature is
a tracking cookie you cannot delete.** BBS+ removes it. This closes the exact
flaw cryptographers publicly criticised in the EU's own wallet (#190) — meaning
a shipped BBS+ implementation does something the EU wallet does not.

**Where:** new `packages/core/src/vc/bbs2023.ts`; touches `dataIntegrity.ts`,
`issue.ts`, `openid4vp.ts`, `walletCore.ts`, `verifier-sdk`.

**How — in strict order:**

1. **Dependency.** `npm i @noble/curves -w @privacylayer/core`.
   Audited, no transitive deps, **no native build** (which matters —
   see [`../MEMORY.md`](../MEMORY.md) §5.0). Update the package description,
   which currently promises zero runtime dependencies.

2. **Primitives**, following the IETF draft exactly:
```ts
export function bbsKeyGen(ikm: Uint8Array): BbsKeyPair;
export function bbsSign(sk: Uint8Array, header: Uint8Array, messages: Uint8Array[]): Uint8Array;
export function bbsVerify(pk: Uint8Array, sig: Uint8Array, header: Uint8Array, messages: Uint8Array[]): boolean;
/** The magic: a fresh, randomised proof revealing only `disclosedIndexes`. */
export function bbsProofGen(pk: Uint8Array, sig: Uint8Array, header: Uint8Array,
  ph: Uint8Array, messages: Uint8Array[], disclosedIndexes: number[]): Uint8Array;
export function bbsProofVerify(pk: Uint8Array, proof: Uint8Array, header: Uint8Array,
  ph: Uint8Array, disclosedMessages: Map<number, Uint8Array>): boolean;
```

3. **⚠️ Validate against the draft's test vectors before writing anything else
   that depends on this.** A subtly wrong BBS implementation still "works" — it
   signs and verifies against itself — while being insecure and non-interoperable.
   Test vectors are the only way to catch that.

4. **Message mapping.** BBS signs a *list*. Decide how a credential's claims map
   to that list. RDFC-1.0 (#31) is the standards-correct answer but heavy;
   **for v1, define a simple deterministic per-claim serialisation** and accept
   reduced JSON-LD interop. Document the choice.

5. **Suite dispatch.** Requires the `dataIntegrity.ts` refactor from §5.6 — do
   ECDSA-SD first and this step is already done.

6. **Presentation path.** `buildPresentation` calls `bbsProofGen` rather than
   revealing disclosures.

7. **Pseudonyms (#26).** Without them, unlinkable login can't maintain an
   account. Add per-verifier pseudonyms and wire into `login-sdk`.

8. **Prove the property.** A test that generates two presentations of the *same*
   credential and asserts the proofs share no common bytes and cannot be linked.
   **That test is the whole point of the feature.**

**Done when:** the interop test in step 3 passes, and the unlinkability test in
step 8 passes.
**Effort:** L (realistically 3–4 weeks with the interop testing done properly)

### 6.2 PLONK migration — decide deliberately

**What:** Move from Groth16 to a universal trusted setup (#44).
**Why:** Groth16 needs **a new ceremony per circuit**. If PrivacyLayer will ever
have more than 2–3 circuits, you're signing up for a multi-week coordination
exercise every time you add one.
**How:** snarkjs supports PLONK; change setup and the prove/verify calls in
[`ageProver.ts`](../packages/circuits/src/ageProver.ts).
**Trade-off:** proofs grow ~200 → ~500 bytes, verification slightly slower.
**Decide by:** how many circuits are on the roadmap. >3 → migrate.
**Effort:** M

### 6.3 Bulletproofs for `age_gte` — evaluate seriously

**What:** Replace the Groth16 age circuit with a Bulletproof range proof (#48).
**Why:** `age_gte` **is** a range proof. Bulletproofs need **no trusted setup at
all** — which would delete `build.sh`, `ceremony.sh`, `ptau.sh`, the entire
ceremony coordination burden, and the 14 skipped tests in one move.
**How:** Prototype and benchmark against the Groth16 path: proof size, prove
time, verify time, all on a real phone.
**Decide by:** whether verification latency is acceptable. Bulletproof
verification is slower and scales with range size.
**Effort:** L — **but potentially a large simplification of the whole project**

### 6.4 CRLite-style revocation cascades 🌟 **research contribution**

**What:** Compress all issuers' revocations into one small daily artifact (#128).
**Why:** At scale, per-issuer status lists become many megabytes each. A Bloom
filter cascade compresses *everything* into something small enough to ship daily
— with **better** privacy (no per-check query at all).
**How:** `packages/core/src/status/cascade.ts` implementing the cascade
construction, plus a build job and a wallet-side daily fetch.
**Done when:** a cascade over 1M synthetic credentials with 1% revoked is under
1MB with zero false positives on the known set.
**Effort:** L ← **novel in the SSI space; publishable**

### 6.5 Oblivious HTTP for status fetches

**What:** Fetch status lists without revealing your IP (#135).
**Why:** Even with perfect credential privacy, the CDN sees your IP and fetch
timing.
**How:** Route wallet status fetches through an OHTTP relay.
**Effort:** M ← **excellent privacy-per-effort**

### 6.6 Threshold issuance

**What:** No single key can issue a credential (#21, #150).
**Why:** Today, stealing the issuer key means minting any degree from that
university. FROST removes the single point of failure — **without ever
reconstructing the key** (unlike Shamir).
**Effort:** XL

### 6.7 Post-quantum hybrid mode

**What:** Sign with Ed25519 **and** ML-DSA (#179, #184).
**Why:** Identity data has a decades-long shelf life; harvest-now-decrypt-later is
a real threat for exactly this data class.
**How:** A `hybrid-eddsa-mldsa-2026` suite carrying both signatures. Measure the
size impact — ML-DSA signatures are ~2.4KB and **a QR code holds ~3KB**, so the
transport may need to change.
**Effort:** L

---

## 7. The end-user product

Everything above is engineering. **This section is what a real person actually
experiences** — because that's the thing that has to be good.

### 7.1 The three products, and who each is for

This is not one product. It's three, with different users and different buyers.

| Product | User | Buyer | What it does |
|---|---|---|---|
| **PrivacyLayer Wallet** | Individuals | Free (subsidised) | Holds credentials, proves facts |
| **PrivacyLayer Verify** | Businesses | Businesses (per check) | "Verify with PrivacyLayer" button/SDK |
| **PrivacyLayer Issue** | Institutions | Institutions (licence) | Issue credentials to your members |

**The wallet is free forever.** It has to be — the holder side is the hard side
of the two-sided market (#196), and charging users would kill adoption. Revenue
comes from Verify and Issue. This is the same shape as payment networks: cards
are free, merchants pay.

### 7.2 The wallet — what a user actually sees

**First run (target: under 60 seconds)**

1. Install → open. **No account. No email. No phone number.** Nothing to sign up
   for — the wallet generates keys locally.
2. "Secure your wallet" → biometric setup. One tap. This is the *only* setup step.
3. "Add a recovery method" → **strongly recommended, skippable but nagged.**
   Options, in the order to present them:
   - **Add a second device** (best — makes loss a non-event)
   - **Add trusted contacts** (guardians)
   - **Save a recovery key** (offline)
4. Empty wallet with one clear call to action: *"Add your first credential."*

**The critical UX insight:** the value is invisible until they hold a credential.
So the onboarding must *end* with a credential in the wallet, not with an empty
one. Partner with one issuer for the first-run flow.

**Holding credentials**

- A card list. Each card shows: issuer name and logo, credential type, validity,
  and a status dot (valid / expiring / revoked).
- Tap a card → see every field, and **who you've shown each field to, and when.**
  That history is the user-facing payoff of the consent receipts. **It is the one
  screen that makes the whole product's value visible** — no other identity app
  can show you this, because they don't have the receipts.

**Presenting a credential — the core moment**

The user is at a website or a shop counter. They scan a QR (or the browser
invokes the wallet directly via the Digital Credentials API, #119).

The consent screen appears. **This screen is the entire product.** It must show,
without scrolling:

```
┌─────────────────────────────────────────┐
│  🏢  Placement Co.                       │
│      ✓ Verified relying party            │
│                                          │
│  wants to know:                          │
│                                          │
│  ✅ Your degree                          │
│     Why: "Role eligibility"              │
│                                          │
│  🔒 They will NOT learn:                 │
│     your name · date of birth · GPA      │
│     · any other credential               │
│                                          │
│  This permission lasts: one time         │
│                                          │
│  [ Share ]            [ Decline ]        │
└─────────────────────────────────────────┘
```

Design principles, each with a reason:

- **Show what is *not* shared.** Users cannot appreciate data minimisation
  abstractly; showing the withheld fields makes it concrete and is the moment
  they understand the product.
- **Show the purpose, verbatim from the verifier.** We already *require* it in
  code — surface it.
- **"Verified relying party" comes from the trust registry.** An unregistered
  verifier gets a prominent warning, not a green tick.
- **Biometric confirmation for sensitive claims** — and enforced at the *key*
  level, so a spoofed UI overlay (#177) still cannot produce a signature.
- **Never a dialog the user learns to dismiss.** Consent research (#178) is
  unambiguous: click-through consent is not consent, and our entire DPDP story
  depends on it being real.

**Age verification — the simplest, most important flow**

```
"Prove you're over 18"  →  [Face ID]  →  ✓ Done
```

Two taps. Nothing shared but one bit. **This is the flow to demo, always** — it
takes five seconds and everyone immediately understands why it's better than
uploading a passport photo.

**Login**

"Sign in with PrivacyLayer" → biometric → in. No password, no email, no OTP.
Same familiarity as passkeys, which is exactly the point (#155).

### 7.3 Verify — what a business integrates

The promise is a ten-line integration, and
[`examples/ten-line.ts`](../packages/verifier-sdk/examples/ten-line.ts) already
delivers it. The product wraps that with what a business actually needs:

- **A hosted verification endpoint** so they don't run infrastructure.
- **A dashboard**: checks performed, pass/fail rates, cost. **Deliberately no
  personal data in it** — that is the selling point, and it should be visible in
  the product.
- **A button/SDK** for web, iOS, Android.
- **Webhooks** for verification results.
- **Compliance artifacts**: an audit trail proving they verified without storing
  PII. For a regulated buyer, this document is often what closes the sale.

### 7.4 Issue — what an institution runs

- **Admin console**: define credential types, issue individually or in bulk (CSV
  upload of a graduating class), revoke.
- **Bulk issuance**: 5,000 students at once, each getting a QR/link.
- **Revocation**: one click, and it propagates through the status list.
- **Their own branding** on the credential card in wallets.
- **Analytics**: how many issued, how many claimed. **Deliberately not** "where
  they were used" — the issuer *cannot* know that, and saying so explicitly is a
  feature to advertise, not a limitation to hide.

### 7.5 The complete user journey

```
Asha graduates from KJ Somaiya.

1. University's admin console issues 5,000 degree credentials.
   Asha gets an email: "Claim your digital degree."

2. She installs PrivacyLayer Wallet. 60 seconds, no signup.
   Taps the link. Degree lands in her wallet. Biometric confirm.

3. She applies to Placement Co. Their form has
   "Verify with PrivacyLayer." She taps it.

4. Consent screen: "Placement Co. wants to know: your degree.
   They will NOT learn: your name, DOB, GPA."  →  Share.

5. Placement Co. sees: degree = B.Tech Computer Engineering. Verified.
   They store: nothing.

6. Later she buys something age-restricted online.
   "Prove you're over 18" → Face ID → done. One bit shared.

7. She loses her phone. She has a second device registered.
   She opens the wallet there — everything is present.
   The old device is deauthorised.

8. Six months on, she opens "Sharing history" and sees exactly who
   asked for what, and when. Nobody else can see that list.
```

**Step 8 is the retention hook.** Steps 3–6 are the utility. Step 7 is what stops
this being terrifying to depend on.

---

## 8. Complete future-scope catalogue

Everything that could be built, grouped. Survey entries in brackets.

### Cryptography
BBS+ unlinkable credentials [#23] · Per-verifier pseudonyms [#26] · Blind
issuance [#25, #2] · ECDSA-SD [#33] · Threshold issuance [#21, #150] ·
Post-quantum hybrid [#184] · Accumulator revocation [#6, #127] · Delegatable
credentials [#14] · Anonymous credentials from ECDSA [#34]

### Zero-knowledge
PLONK universal setup [#44] · Bulletproof range proofs [#48] · Nullifiers [#81] ·
`set_membership` caller or Semaphore adoption [#82] · Noir rewrite [#61] ·
Native mobile proving via mopro [#66] · Picus formal verification [#74] ·
Predicate library: income ranges, geography, set membership

### Protocols and interop
SD-JWT VC [#106] · OpenID4VCI [#111] · OpenID4VP [#112] · SIOPv2 [#113] ·
DCQL [#118] · Browser Digital Credentials API [#119] · ISO mDL [#109] ·
DIDComm v2 [#121] · AnonCreds interop [#120] · W3C test suite [#103]

### Identity infrastructure
did:webvh with key history [#90] · KERI evaluation [#93] · DID resolution
spec conformance [#96] · Hierarchical deterministic pairwise DIDs [#160] ·
did:jwk [#102]

### Revocation and status
CRLite cascades [#128] · Short-lived credentials [#130] · Suspension vs
revocation [#138] · Revocation transparency [#132] · PIR status queries [#134]

### Transparency and accountability
Merkle consistency proofs [#144] · Trillian adoption [#140] · Key transparency
for the registry [#141] · Sigstore release signing [#147] · Reproducible
builds [#175]

### Keys and recovery
Native secure keystore [#152] · Attestation [#153, #154] · WebAuthn/passkey
substrate [#155, #156] · Security-key recovery [#157] · Recovery enforcement
state machine [#158] · Encrypted backup [#176] · KMS signing [#162]

### Privacy engineering
Decoy `_sd` padding [#39] · Oblivious HTTP [#135] · Everlasting privacy
review [#35] · Formal unlinkability definitions [#40] · Privacy Pass
tokens [#136]

### Product and platform
Browser extension for web verification · Desktop wallet · Verifier dashboard ·
Issuer admin console · Bulk issuance · Multi-language (Hindi + regional) ·
Offline presentation over NFC/BLE · Credential sharing between family members ·
Organisational credentials (employee badges)

### Compliance
DPDP compliance mapping [#187] · GDPR DPIA [#188] · Governance framework [#198] ·
Third-party security audit · Certification (FIPS/Common Criteria) for key
handling [#163]

---

## 9. Anti-goals: what NOT to build

Equally important, and cheaper to decide now than to undo later.

**❌ Don't put anything personal on-chain — ever.**
Not encrypted, not hashed, not "just an identifier." Hashes of low-entropy values
are brute-forced instantly, and the right to erasure is not satisfiable on an
immutable ledger (#189). The current architecture is right. Defend it against
every "but it would be convenient" suggestion.

**❌ Don't add a "recovery service" that holds keys.**
The moment a service can recover your key, it can *use* your key — and it becomes
the honeypot the whole design avoids. This is exactly why Shamir reconstruction
was rejected (#149). Recovery moves *authority*, never keys.

**❌ Don't build a token or put this on a new chain.**
It adds regulatory risk, user friction, and volatility to a product whose entire
value is trustworthiness. The anchor contract stores 32-byte commitments and
should stay that boring. Also seriously evaluate whether a chain is needed at all
(#93).

**❌ Don't build issuer analytics that reveal where credentials are used.**
Issuers will ask for it. The answer is "we architecturally cannot, and that's
what you're buying." The moment you can answer it, you've rebuilt the
surveillance system.

**❌ Don't add a "trust score" or reputation system.**
It sounds useful and it recreates centralised gatekeeping with worse
accountability.

**❌ Don't chase every DID method.**
`did:key` for holders and `did:web`/`did:webvh` for issuers covers essentially
every real use case. Each extra method is permanent maintenance and attack surface.

**❌ Don't optimise the demo.**
[`apps/demo-web`](../apps/demo-web/) is excellent at what it does — explaining the
system. It is not the product. Effort spent polishing it beyond clarity is effort
not spent on §7's real product.

---

## Where to go next

→ **[`03_PRODUCTION_READINESS_PLAN.md`](03_PRODUCTION_READINESS_PLAN.md)** — what
"production" actually means, and the gates to get there.
→ **[`04_DEPLOYMENT_GUIDE.md`](04_DEPLOYMENT_GUIDE.md)** — where to run it.
→ **[`05_SCALING_AND_BUSINESS_MODEL.md`](05_SCALING_AND_BUSINESS_MODEL.md)** — who
pays, and how this reaches a million people.
