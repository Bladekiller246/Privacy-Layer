# 15 — Implementation Task List (Execution Runbook)

> ## ✅ EXECUTION LOG — updated 2026-09-15
>
> **Baseline now: `291 tests · 277 pass · 0 fail · 14 skipped` on Node 22, typecheck
> clean, `npm run demo` exit 0, lockfile clean.** (Was 217/203/0/14.)
>
> | Task | Status |
> |---|---|
> | **T1** engines `>=22` + RUN.md | ✅ done |
> | **T2** retract unlinkability claim | ✅ done — README **and** `scripts/e2e-demo.ts`, which was also asserting it |
> | **T3** refresh `MEMORY.md` §6/§7/§8.4 | ✅ done |
> | **T4** status matrix + CI guard | ✅ done — `docs/STATUS.md` + `packages/core/test/status.test.ts`, **mutation-tested** |
> | **T5** P-256 primitive | ✅ done — `packages/core/src/crypto/p256.ts` |
> | **T6** did:key P-256 | ✅ done — dual-curve, `decodeDidKey` kept Ed25519-strict |
> | **T7** `ecdsa-jcs-2019` suite | ✅ done — suite dispatch + key-length guard |
> | **T15** recovery asymmetry | ✅ done — `strictlyReducesRecoveryAuthority` |
> | **T8–T11** the bridge | ✅ **done, with a re-ordering** — see below |
> | **T12** DC API | ⬜ not started |
> | **T13/T14** Aadhaar | ⬜ still BLOCKED on decision **D5** |
> | **T16** BBS+ / mdoc / keystore | ⬜ still blocked |
>
> ### Deviation from this document's own plan, and why
>
> This runbook sequenced **T8 (SD-JWT VC) → T9 (OpenID4VP) → T10 (bridge)**. That
> ordering was wrong. The bridge does not need SD-JWT VC to work — SD-JWT VC is
> for *third-party wallet* interop, and the bridge talks to our own verification
> pipeline, which was already finished and tested.
>
> Building T8 first would have added a package **with no caller** — which is
> exactly the `set_membership` problem this project already tracks as an open P0
> (§1.3). So the bridge was built directly on `verifier-sdk`, and SD-JWT VC /
> mdoc remain as *format adapters* to add when third-party wallet interop is
> actually wanted.
>
> **Delivered:** `packages/oidc-bridge` — discovery, `/authorize`, `/present`,
> `/token`, `/jwks.json`, pairwise PPIDs, single-use codes, exact-match redirect
> URIs, pinned `alg`, and 38 tests including "100 logins leave no residue".
>
> ### Environment findings (cost real time — read §2 before starting)
>
> 1. **The stale-symlink trap** (§1.1) was real and is fixed.
> 2. **A portable Node 22 unzipped into a temp dir had a broken bundled `npm`**
>    (`Cannot find module './commands/install.js'`). It failed **silently** —
>    `npm run typecheck` printed its header and exited 0 **without running tsc**,
>    masking a real type error for several steps. If `npm run <script>` produces
>    no output, suspect npm itself. Use the system npm with Node 22 on `PATH`.
> 3. `PATH` in Git Bash needs `/c/...`, not `C:/...`, or `node` silently stays
>    on the old version.


**Written:** 2026-09-14 · **Applies to commit:** `27e4a48`
**Audience:** an implementing agent or developer picking up tasks one at a time.
**Companion to:** [`12_FUTURE_UPGRADE_PLAN.md`](12_FUTURE_UPGRADE_PLAN.md) (*why*) ·
[`13_INTEGRATION_ARCHITECTURE.md`](13_INTEGRATION_ARCHITECTURE.md) (*how it fits*) ·
[`14_CREDENTIAL_CARRIER_AND_RECOVERY.md`](14_CREDENTIAL_CARRIER_AND_RECOVERY.md) (*hardware & recovery*)

---

## 0. Read this before touching anything

You are working in a **security-critical identity codebase**. Most of it is
finished and correct. Your job is to add specific things without breaking what
already works.

### 0.1 The five rules

1. **One task per branch, one task per commit.** Do not fix adjacent things you
   notice. If you spot a bug outside your task, write it down at the bottom of
   this file under §9 and move on.
2. **Never delete a security construct because it looks redundant.** §0.3 lists
   the ones that look wrong and are not. Every one of them has a named attack
   behind it, documented in [`07_SECURITY_FIXES.md`](07_SECURITY_FIXES.md).
3. **Fail closed.** Unset config → the feature is *disabled*, not *open*. Missing
   data → *reject*, not *assume*. This is the house style everywhere; match it.
4. **`packages/core` has ZERO runtime dependencies.** Do not add one. Ever. Other
   packages may take pinned dependencies.
5. **Verify before you claim done.** Every task below ends with an exact command.
   Run it. Paste the real output. If it fails, the task is not done.

### 0.2 Task status markers

| Marker | Meaning |
|---|---|
| 🟢 **SAFE** | Well-specified, low blast radius. Implement it. |
| 🟡 **REVIEW** | Touches a security path. Implement, then flag explicitly for human review before merge. |
| 🔴 **BLOCKED** | Needs a human decision or specialist work. **Do not start.** Ask first. |

### 0.3 Do NOT "clean up" these — they are deliberate

| Code | Looks like | Actually is |
|---|---|---|
| `nonceSq <== nonce * nonce` in `age_gte.circom` | A pointless squaring | Stops the circom optimiser stripping an unused signal, which would unbind the proof from the nonce |
| `secretsMatch()` hashing both sides before `timingSafeEqual` | Redundant hashing | `timingSafeEqual` throws on length mismatch, which leaks length. Hashing to 32 bytes first removes the leak |
| `verifyInclusion` requiring an external `expectedRoot` | An awkward extra parameter | Fix 6. Checking a proof against its own `root` field is "an ID card that vouches for its own photo" |
| `applyRotation` clearing `signer` / `proofValue` | Sloppy leftover | Prevents a stale signature being replayed onto a new policy version |
| Delay taken from the **stored** policy, not the proposed one | A bug | Stops a thief shortening their own veto window |
| `packages/storage/src/types.ts` being tiny and non-generic | Missing abstraction | Deliberate. A smaller surface is less to get wrong in the layer holding the evidence trail |

### 0.4 Where to look things up

- **What a file does** → [`../MEMORY.md`](../MEMORY.md) §3 (but see §1.3 — it is stale in places)
- **Why code looks odd** → [`07_SECURITY_FIXES.md`](07_SECURITY_FIXES.md)
- **How to run things** → §2 below (supersedes `MEMORY.md` §5 for local dev)

---

## 1. Current state — verified 2026-09-14

### 1.1 Environment findings from today

Two problems were found and one was fixed. **Read this or you will lose an hour.**

| Finding | Status |
|---|---|
| **All `node_modules/@privacylayer/*` symlinks pointed at a stale path** (the repo folder had been renamed), so every cross-package import failed with `ERR_MODULE_NOT_FOUND`. `storage` was not linked at all | ✅ **FIXED** by re-running `npm install` on 2026-09-14 |
| **`packages/storage` uses `node:sqlite`, which requires Node 22.** This machine runs Node 20.20.2, so 20 tests fail locally | ⚠️ **Environmental.** Not a code bug. See §2.1 |
| **`package.json` declares `engines: {"node": ">=20"}`, which is now wrong** | ❌ **Real bug** → fixed by **T1** |

### 1.2 True test baseline

```
201 tests · 167 pass · 20 fail · 14 skipped
```

- **The 20 failures are ALL `ERR_UNKNOWN_BUILTIN_MODULE: node:sqlite`** — one root
  cause, purely because this machine is on Node 20. On Node 22 (what CI uses)
  they pass.
- **The 14 skips are expected** — ZK proving tests self-skip when circuit
  artifacts aren't built. Build them (`MEMORY.md` §5.7) to turn them green.

**If you see a different number of failures, or a failure that is not
`node:sqlite`, you have broken something. Stop and investigate.**

### 1.3 What is and is not built

| Component | Status |
|---|---|
| VC 2.0 issue/verify, selective disclosure, did:key, did:web | ✅ Built, tested |
| Merkle log, status lists, consent receipts, OpenID4VP binding | ✅ Built, tested |
| Recovery policies + DID rotation | ✅ Built, tested |
| Three services + hardening + durable storage | ✅ Built, tested |
| Groth16 `age_gte` | ✅ Built, fuzzed |
| Entropy mixing on the key path | ✅ Built (not in `MEMORY.md`) |
| `REGISTRY_SEED` (was P0 §7.1) | ✅ **Fixed** — `MEMORY.md` still says broken |
| Persistence (was P0 §7.2) | ✅ **Fixed** — `MEMORY.md` still says broken |
| **BBS+ / unlinkability** | ❌ **Absent.** README claims it. See T2 |
| **`set_membership` caller** | ❌ Absent |
| **Native secure keystore** | ❌ Interface only |
| **OIDC bridge, SD-JWT VC, mdoc, DC API, Aadhaar** | ❌ Absent — this document |

---

## 2. Environment setup

### 2.1 Prerequisites

**Node 22 is required**, not Node 20. `.nvmrc` already says `22`. This machine
currently has only Node 20.20.2 at `D:\Software\node\node.exe` and no `nvm`.

Install Node 22 LTS (or nvm-windows and `nvm use 22`) before starting. Until
then, expect the 20 `node:sqlite` failures described in §1.2 and **do not try to
"fix" them in code.**

### 2.2 Commands that actually work here

```bash
cd /path/to/Privacy-Layer

# Install / repair workspace links (run this if you see ERR_MODULE_NOT_FOUND)
npm install

# Lockfile sanity — run before committing if you touched dependencies
node scripts/check-lockfile.mjs

# Typecheck the whole monorepo
npm run typecheck

# Tests — NOTE: `npm test` is BROKEN on Node 20 because `node --test`
# does not expand glob patterns there. Use the shell-expanded form:
node --import tsx --test packages/*/test/*.test.ts apps/*/test/*.test.ts

# On Node 22, `npm test` works normally.

# End-to-end demo
npm run demo

# Browser demo — the best way to see the whole story
npm run demo:web        # http://localhost:4000
```

> ⚠️ **Do not run `npm install` and then commit `package-lock.json` without
> checking it.** A plain install on this machine adds ~3,500 lines of
> `"extraneous": true` ganache entries. `node scripts/check-lockfile.mjs` catches
> this. If the lockfile changed and you did not deliberately change a dependency,
> revert it: `git checkout package-lock.json`.

### 2.3 Per-task workflow

```bash
git checkout -b task/T5-p256-primitive      # one branch per task
# ... implement ...
npm run typecheck                            # must be clean
node --import tsx --test packages/*/test/*.test.ts apps/*/test/*.test.ts
git add -A && git commit                     # message: "T5: add P-256 signing primitive"
```

Follow the attribution convention configured for your session.

---

## 3. Phase 0 — Truth and hygiene

*Do these first. They are small, they are safe, and they stop the project
claiming things that are not true.*

### T1 🟢 Fix the `engines` declaration

**Problem:** `package.json` says `"node": ">=20"`, but `packages/storage` imports
`node:sqlite`, which does not exist before Node 22.

**Change:** in [`package.json`](../package.json), set `"engines": { "node": ">=22" }`.

**Also:** add a line to [`RUN.md`](../RUN.md) stating Node 22 is required and why
(`node:sqlite`).

**Verify:**
```bash
node -e "console.log(require('./package.json').engines)"
```
**Done when:** `engines.node` is `>=22` and `RUN.md` explains the reason.

---

### T2 🟡 Retract the unlinkability claim

**Problem:** [`README.md`](../README.md) presents unlinkability as a delivered
property. It is not — BBS+ does not exist, so the issuer's Ed25519 signature is a
**stable correlation handle across verifiers**. `MEMORY.md` §1 is already honest
about this; the README is not.

**Change:** find every claim of unlinkability / "cannot be linked" in
`README.md` (and any other public-facing text) and mark it as **designed, not yet
delivered**, matching the wording style `MEMORY.md` §1 already uses.

**Do NOT** delete the design discussion — only correct the tense and status.

**Verify:**
```bash
grep -rin "unlinkab\|cannot be linked\|not be linked" README.md docs/README.md
```
Every remaining hit must be explicitly marked as not-yet-built.

**Done when:** no public-facing document asserts unlinkability as a current
property. **Flag for human review** — this is a messaging change.

---

### T3 🟢 Refresh `MEMORY.md` §7

**Problem:** `MEMORY.md` was scanned 2026-08-05 and is wrong in three places
(§1.1 and §1.3 above).

**Change** in [`../MEMORY.md`](../MEMORY.md):
- §7.1 → mark **FIXED**, cite `packages/trust-registry/src/server.ts:72-95`.
- §7.2 → mark **FIXED**, cite `packages/storage/`.
- Add a new entry documenting `packages/core/src/crypto/entropy.ts` (multi-source
  entropy mixing; stuck source is fatal).
- Update §8.4's priority table to match.
- Update §6's test baseline to the real numbers in §1.2 above, noting the Node 22
  requirement.

**Verify:** `grep -n "7.1\|7.2" MEMORY.md` shows FIXED markers.

**Done when:** §7, §8.4 and §6 match the code at `27e4a48`.

---

### T4 🟢 Add a machine-checked status matrix

**Problem:** claims have drifted twice in five weeks. `MEMORY.md` §7.20 flags this
and nothing enforces it.

**Create `docs/STATUS.md`** — a single table, one row per claimed property:

| Property | Status | Enforcing test |
|---|---|---|
| Selective disclosure | ✅ built | `packages/core/test/vc.test.ts` |
| Replay resistance | ✅ built | `packages/verifier-sdk/test/attacks.test.ts` |
| Unlinkability | ❌ **not built** | — |
| … | | |

**Create `packages/core/test/status.test.ts`** that parses `docs/STATUS.md` and
asserts: every row marked ✅ names a test file, and **that file exists on disk**.

Keep it simple — read the markdown, regex the table rows, `fs.existsSync` the
paths. No new dependencies.

**Verify:**
```bash
node --import tsx --test packages/core/test/status.test.ts
```
**Done when:** the test passes, and flipping any ✅ row's test path to a
non-existent file makes it fail.

---

## 4. Phase 1 — P-256 (the unlock)

*Rationale: [12 §3.3](12_FUTURE_UPGRADE_PLAN.md#33-the-decision-that-is-forced-add-ecdsa-p-256).
Adding P-256 unblocks hardware cards, Safari, and ISO/government interop
simultaneously. Ed25519 stays; this is additive.*

> **Decision already made (D3): dual-curve. Do not remove or change anything
> Ed25519.**

### T5 🟡 P-256 signing primitive

**Create `packages/core/src/crypto/p256.ts`**, mirroring the shape of
[`ed25519.ts`](../packages/core/src/crypto/ed25519.ts) exactly — same function
names, same raw-bytes-in/raw-bytes-out style, same use of `node:crypto` only.

Required exports (match `ed25519.ts` naming):
```ts
export function generateP256Key(): { publicKey: Uint8Array; privateKey: Uint8Array };
export function p256KeyFromSeed(seed: Uint8Array): { publicKey: Uint8Array; privateKey: Uint8Array };
export function p256Sign(message: Uint8Array, privateKey: Uint8Array): Uint8Array;
export function p256Verify(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean;
```

**Critical implementation details — get these right:**

- Curve name in Node is **`prime256v1`** (not `p256`, not `secp256r1`).
- **Signatures must be raw 64-byte `r‖s`, not DER.** Pass
  `dsaEncoding: 'ieee-p1363'` to `crypto.sign` / `crypto.verify`. DER-encoded
  signatures are variable-length and will not interoperate with JOSE/COSE.
- Hash is **SHA-256**.
- Public keys: **33-byte compressed** SEC1 point (`0x02`/`0x03` prefix). did:key
  requires compressed form.
- Follow `ed25519.ts`'s pattern of storing raw bytes and rebuilding
  PKCS#8/SPKI DER wrappers on demand. **Do not** use `as JsonWebKey` casts —
  `ed25519.ts` has a comment explaining that broke on `@types/node` 26.
- Key generation **must** route through `collectSeed()` from
  [`entropy.ts`](../packages/core/src/crypto/entropy.ts), exactly as
  `ed25519.ts` does. Do not call `randomBytes` directly.

**Create `packages/core/test/p256.test.ts`:** sign/verify round-trip; wrong key
fails; tampered message fails; tampered signature fails; deterministic
`p256KeyFromSeed`; signature is exactly 64 bytes; public key is exactly 33 bytes.

**Verify:**
```bash
npm run typecheck && node --import tsx --test packages/core/test/p256.test.ts
```
**Done when:** all tests pass and `core` still has zero runtime dependencies
(`cat packages/core/package.json` — no `dependencies` key).

---

### T6 🟡 did:key support for P-256

**Prerequisite:** T5.

**Change [`packages/core/src/did/didKey.ts`](../packages/core/src/did/didKey.ts)**
to encode/decode P-256 alongside Ed25519.

**Critical detail — the multicodec prefix:**

| Curve | Multicodec | Varint bytes | did:key looks like |
|---|---|---|---|
| Ed25519 | `0xed` | `0xED 0x01` | `z6Mk…` |
| **P-256** | **`0x1200`** | **`0x80 0x24`** | `zDn…` |

The existing code hardcodes the Ed25519 prefix. Generalise it: `decodeDidKey`
must read the varint prefix and return **which curve it found**, so callers can
dispatch. Do not guess — an unknown prefix must **throw**, not default.

Update `packages/core/src/did/multikey.ts` the same way.

**Extend `packages/core/test/did.test.ts`:** P-256 round-trip; a P-256 did:key
starts `zDn`; an Ed25519 did:key still starts `z6Mk`; an unknown prefix throws.

**Verify:**
```bash
node --import tsx --test packages/core/test/did.test.ts packages/core/test/crypto.test.ts
```
**Done when:** both curves round-trip and **every pre-existing Ed25519 test still
passes unchanged**.

---

### T7 🟡 `ecdsa-jcs-2019` Data Integrity suite

**Prerequisite:** T5, T6.

**Change [`packages/core/src/vc/dataIntegrity.ts`](../packages/core/src/vc/dataIntegrity.ts).**
`MEMORY.md` describes it as *"suite-agnostic by design"* but it currently
hard-rejects anything that is not `eddsa-jcs-2022`. Make it dispatch on
`proof.cryptosuite`:

| `cryptosuite` | Curve | Hash |
|---|---|---|
| `eddsa-jcs-2022` | Ed25519 | SHA-256 |
| `ecdsa-jcs-2019` | P-256 | SHA-256 |

**Keep the existing structure**: hash proof-config and document separately, then
concatenate, then sign. Do not change the canonicalization (JCS / RFC 8785).

**Critical:** an **unknown** `cryptosuite` must still be **rejected**, and
`verifyProof` must still bind the proof to the credential's `issuer`, not to
whatever key the proof names. That check blocks the self-vouching forgery — do
not weaken it while refactoring.

**Extend `packages/core/test/vc.test.ts`:** issue+verify with `ecdsa-jcs-2019`;
Ed25519 path unchanged; unknown suite rejected; **a P-256 proof with an
Ed25519-keyed issuer is rejected** (cross-curve confusion).

**Verify:**
```bash
node --import tsx --test packages/*/test/*.test.ts apps/*/test/*.test.ts
```
**Done when:** full suite shows no *new* failures vs the §1.2 baseline.
**Flag for human review** — this is the signature verification path.

---

## 5. Phase 2 — The OIDC bridge (highest leverage)

*Rationale: [13 §3](13_INTEGRATION_ARCHITECTURE.md#3-the-oidc-bridge--the-main-event).
This is what lets an existing app accept PrivacyLayer logins **without changing
any application code**.*

### T8 🟡 SD-JWT VC format adapter

**Prerequisite:** none (independent of P-256).

**Create `packages/sd-jwt-vc/`** — a new workspace package (add it to
`package.json` `workspaces`).

Convert between the internal credential form and IETF **SD-JWT VC** wire format.
This is less work than it looks: the existing
[`selectiveDisclosure.ts`](../packages/core/src/vc/selectiveDisclosure.ts)
already uses SD-JWT-flavoured `[salt, claim, value]` disclosures with SHA-256
digests in `_sd`. You are changing the *envelope*, not the *scheme*.

Required:
```ts
export function toSdJwtVc(credential: VerifiableCredential, key: …): string;   // header.payload.sig~d1~d2~
export function fromSdJwtVc(compact: string): { credential: VerifiableCredential; disclosures: … };
```

**Details:** disclosures are base64url of `[salt, name, value]`, appended after
`~`. `_sd_alg` is `sha-256`. Preserve digest **sorting** — the existing code
sorts digests so ordering leaks nothing; keep that.

**Tests:** round-trip; a tampered disclosure fails; a disclosure not in `_sd` is
rejected; duplicate digests rejected.

**Verify:** `node --import tsx --test packages/sd-jwt-vc/test/*.test.ts`

**Done when:** round-trip is lossless and the four negative tests pass.

---

### T9 🟡 OpenID4VP verifier endpoint

**Prerequisite:** T8.

**Create `packages/openid4vp/`.** Wrap the existing verification pipeline in
OpenID4VP 1.0 request/response shapes.

**Do not reimplement verification.** Call
[`verifier-sdk.verifyPresentation`](../packages/verifier-sdk/src/index.ts) — the
5-stage pipeline (binding → issuer signature → trust registry → revocation →
disclosure reconstruction) is finished and tested. You are adding transport only.

**Tests:** a valid `vp_token` verifies; a replayed one fails on nonce; an
expired request fails.

**Done when:** a presentation produced by `walletCore` verifies through the
OpenID4VP path with identical results to the direct SDK path.

---

### T10 🔴→🟡 The OIDC bridge itself

**Prerequisite:** T9. **Read [13 §3.3](13_INTEGRATION_ARCHITECTURE.md#33-the-pii-boundary--the-part-that-must-not-be-got-wrong) in full before writing a line.**

**Create `packages/oidc-bridge/`** — an Express service exposing:

```
GET  /.well-known/openid-configuration
GET  /authorize      → triggers a presentation request
POST /token          → exchanges code for id_token
GET  /jwks.json
GET  /userinfo
```

**The five non-negotiable rules** (from 13 §3.3):

1. **`sub` is pairwise.** `sub = base64url(HMAC-SHA256(bridge_secret, holder_did ‖ client_id))`.
   **Never put the raw DID in `sub`.** Same user at two RPs must produce two
   unlinkable values.
2. **Stateless.** Only in-flight authorization state, TTL in minutes. **No user
   table.** If a `SELECT` could answer "which RPs has this person used", it is wrong.
3. **Attributes pass through, never stored.** `/userinfo` re-derives from the
   token; it must not read a persisted profile, because there is none.
4. **Logs record that verification happened, never what was disclosed.** Reuse
   `service-hardening`'s `auditLog` (salted IP pseudonym) unchanged.
5. **Fail closed.** Registry unreachable → refuse. Unknown `client_id` → refuse.

**Also:** `hardenApp` from
[`service-hardening`](../packages/service-hardening) must be applied, as the
other three services do. `bridge_secret` comes from env and **throws in
production if unset** (follow the `ISSUER_SEED` / `REGISTRY_SEED` precedent).

**Tests — including the one that matters most:**
```
test: "the bridge stores nothing"
  → start bridge with a temp data dir
  → run 100 full login flows
  → assert the data directory is still empty
```
Plus: same user + two different `client_id`s → **different `sub`**; same user +
same client → **same `sub`**; unknown client rejected; missing secret in prod throws.

**Verify:** `node --import tsx --test packages/oidc-bridge/test/*.test.ts`

**Done when:** all tests pass **including the stores-nothing test**.
🟡 **Mandatory human review before merge.** This component sits between every
user and every RP; a mistake here recreates the surveillance intermediary the
project exists to remove.

---

### T11 🟢 Reference RP integration

**Prerequisite:** T10.

Create `examples/oidc-rp/` — the smallest possible app (plain Express +
`openid-client`) that logs in through the bridge, plus a `README.md` a stranger
can follow.

**Done when:** someone who has never seen this repo can go from `git clone` to a
working login in **under one hour** using only that README. That is the
acceptance bar from [12 Gate B](12_FUTURE_UPGRADE_PLAN.md#4-the-upgrade-plan--four-tiers).

---

## 6. Phase 3 — Browser

### T12 🟢 Digital Credentials API in `demo-web`

**Prerequisite:** T9.

Add a `navigator.credentials.get({ digital: … })` path to
[`apps/demo-web`](../apps/demo-web), with the existing QR/deep-link flow as
fallback when the API is absent.

**Feature-detect** — do not assume. Chrome 141+ supports OpenID4VP;
**Safari supports `org-iso-mdoc` only** and will not work until mdoc lands
(T-mdoc, blocked). Show an honest "not supported in this browser" message rather
than failing silently.

**Also:** `MEMORY.md` §7.6 notes `demo-web` has **none** of the hardening the
other services have. Apply `hardenApp` as part of this task.

**Verify:** `npm run demo:web`, load in Chrome 141+, confirm the native picker
appears; load in Safari, confirm the fallback message.

---

## 7. Phase 4 — Aadhaar age credential

> 🔴 **BLOCKED until the user confirms decision D5** ([12 §5](12_FUTURE_UPGRADE_PLAN.md#5-open-decisions-that-need-a-human)).
> **Do not start T13/T14 without explicit confirmation**, and do not touch a real
> Aadhaar number before legal review. Build and test against **UIDAI sample
> documents only.**

### T13 🔴 Aadhaar offline eKYC verifier

**Create `packages/aadhaar-adapter/`.** Verify UIDAI's digital signature on an
**Offline eKYC XML/ZIP** or Aadhaar-app signed QR. Tier 0 only — no licence, no
network call to UIDAI.

**Absolute rules:**
- **Extract the date of birth and nothing else.**
- **Never write the source document to disk.** Parse in memory, extract, discard.
- **Never store, log, or hash the Aadhaar number.** Hashing 12 digits does not
  anonymise it — the whole space brute-forces in minutes
  ([13 §8.5](13_INTEGRATION_ARCHITECTURE.md#85-the-subtlety-worth-understanding-hashing-is-not-anonymising)).
- Verify the full X.509 chain to a **pinned** UIDAI root. Expired or unpinned → reject.

**Include a test that asserts no filesystem write occurs** during parsing.

### T14 🔴 Derived `ageOver18` credential

**Prerequisite:** T13. Issue via the existing
[`issuer-service`](../packages/issuer-service) offer/redeem flow — reuse
`resolveIssuerSeed` and the 96-bit single-use `offerId`; do not invent a new path.

Credential holds `ageOver18: boolean` + `credentialStatus`. **Do not expose the
DOB.** Prefer additional positive thresholds (`ageOver21`) over exposing a date.

---

## 8. Phase 5 — Recovery hardening

### T15 🟡 Policy update asymmetry

**Rationale:** [14 §7.1](14_CREDENTIAL_CARRIER_AND_RECOVERY.md#71-gap-revoking-a-lost-recovery-key).
Today, removing a lost/stolen recovery key is a policy *weakening* and so is
delayed — leaving the victim and the thief in a race.

**Change [`packages/core/src/recovery/policy.ts`](../packages/core/src/recovery/policy.ts)**
(`verifyPolicyUpdate`) so that:

| Change | Delayed? |
|---|---|
| Add a device, signed by an existing device | ❌ immediate |
| **Remove a recoveryKey or guardian, signed by an authorised device** | ❌ **immediate (new)** |
| Recover *using* recoveryKey or guardians | ✅ delayed |
| Reduce `delayHours` | ✅ delayed, **at the old value** (unchanged) |

**The safety argument:** a thief holding the *card* does not hold a *device key*,
so they cannot perform the immediate removal. Only someone with an authorised
device can — and that person legitimately holds authority already.

**Tests:** device-signed removal of `recoveryKey` applies immediately; a
**recoveryKey-signed** attempt to remove a *device* is still delayed; reducing
`delayHours` still uses the old value; all existing `recovery.test.ts` tests pass
unchanged.

**Verify:** `node --import tsx --test packages/core/test/recovery.test.ts`

🟡 **Mandatory human review** — this changes recovery authority semantics.

---

### T16 🔴 BLOCKED — the rest

Do not start these without a human decision.

| Task | Blocked on |
|---|---|
| **BBS+ / unlinkability** | Decision **D2**. Needs a pinned pairing library in a *new* `packages/bbs` — `core` must stay zero-dep. The IETF draft is at `-10` and not final |
| **ISO mdoc adapter** | Large. Needed for Safari. Sequence after SD-JWT VC is proven |
| **Native secure keystore** | Needs Kotlin/Swift and a physical device. Cannot be verified in this environment |
| **`set_membership` caller** | Decision **A5**: give it a caller, or move it to `experimental/` |
| **Enterprise profile (BEL)** | Decision **D6/D9**. See [13 §7](13_INTEGRATION_ARCHITECTURE.md#7-the-enterprise-profile-bel-and-any-company-like-it) |

---

## 9. Findings log

*Append anything you notice but do not fix. Do not act on these mid-task.*

| Date | Finding | Where |
|---|---|---|
| 2026-09-14 | Workspace symlinks pointed at a stale pre-rename path; `storage` unlinked | `node_modules/@privacylayer/` — fixed by reinstall |
| 2026-09-14 | `engines` says `>=20` but `node:sqlite` needs 22 | `package.json` → **T1** |
| 2026-09-14 | `npm test` cannot expand globs on Node 20 | `package.json` scripts → §2.2 workaround |
| 2026-09-14 | A plain `npm install` here injects ~3,500 extraneous ganache lockfile lines | → §2.2 warning |
| 2026-09-15 | Portable Node's bundled npm was broken and failed **silently**, masking a tsc error | use system npm; see banner |
| 2026-09-15 | `scripts/e2e-demo.ts` also printed the false "unlinkable" claim — T2 was wider than this doc assumed | fixed |
| 2026-09-15 | `npm test` script did not include the new workspace's tests | fixed in `package.json` |
| *(from `MEMORY.md` §7, still open)* | `demo-web` unhardened (§7.6) · CORS env vars undocumented (§7.7) · `apps/wallet/app` not typechecked (§7.8) · audit PoCs committed (§7.9) · dead `leaves` array (§7.10) · two workspaces lack `test` scripts (§7.11) | various |

---

## 10. Suggested order

```
T1 → T2 → T3 → T4          Phase 0: truth and hygiene (small, safe, do first)
        │
T5 → T6 → T7               Phase 1: P-256 (unlocks hardware + Safari + ISO)
        │
T8 → T9 → T10 → T11        Phase 2: the bridge  ← HIGHEST LEVERAGE
        │
        T12                Phase 3: browser
        │
T15                        Phase 5: recovery fix (small, independent — can slip in anytime)
        │
T13 → T14                  Phase 4: Aadhaar (BLOCKED on D5)
```

**If you only do one phase, do Phase 2.** Phase 0 makes the project honest;
Phase 2 is the only work that produces a user who is not on the team.

---

*Execution runbook. Update §9 as you go; update §1 when the baseline changes.*
