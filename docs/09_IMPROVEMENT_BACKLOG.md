# 09 — Improvement Backlog (what to implement, what to change)

**Status date:** 2026-08-01 · **Basis:** a read of the working tree at `156d6b7`
plus the uncommitted CI fixes.

This is a *working backlog*, not a plan. [01_IMPLEMENTATION_PLAN](01_IMPLEMENTATION_PLAN.md)
says what the production track looks like; [04_SECURITY_HARDENING](04_SECURITY_HARDENING.md)
says what the design promises; [07_SECURITY_FIXES](07_SECURITY_FIXES.md) logs
what was fixed after audit. This file says what is **actually missing or wrong in
the code right now**, in the order it is worth touching.

Every item names the file it lives in, so nothing here is aspirational hand-waving.

- **P0** — the code claims it, or depends on it, and it isn't there. Fix before anyone calls this production.
- **P1** — real risk or real drift, but nothing is lying about it today.
- **P2** — makes the project better/faster/cheaper to work on.

Effort: **S** ≤1 day · **M** 2–5 days · **L** 1–3 weeks · **XL** >1 month.

---

## 1. Where the code actually is

Worth stating plainly, because the backlog only makes sense against it:

| Area | Real today | Not there yet |
|---|---|---|
| Credential core | Ed25519 + JCS Data Integrity, selective disclosure, Merkle log, status lists, consent receipts — no runtime deps, 169 tests green | BBS+ unlinkability |
| Circuits | `age_gte` + `set_membership` compile, ceremony + live Groth16 prove/verify round trip in CI; `age_gte` range-checked and fuzzed to a verdict | `set_membership` has no TS caller and has never been fuzzed to completion; Picus not wired |
| Services | Issuer, consent, registry — all three run, authenticated admin writes | No persistence, no HTTP hardening |
| Contracts | `PrivacyLayerAnchor.sol` + Foundry tests + deploy script | KMS signer, deployment runbook |
| Wallet | `walletCore.ts` logic is tested; RN screens exist | Native keystore module, attestation, native proving |
| Recovery | Multi-device accounts, recovery policies, rotation by device / offline key / m-of-n guardians ([`core/src/recovery/`](../packages/core/src/recovery/), 28 tests) | The delay/notification state machine that would *enforce* the veto window; offline mnemonic; encrypted backup — [10_DEVICE_LOSS_AND_RECOVERY](10_DEVICE_LOSS_AND_RECOVERY.md) Phases 2–4 |

---

## 2. P0 — needed for the claims to hold

| # | Item | Where | Effort |
|---|---|---|---|
| 2.1 | BBS+ (`bbs-2023`) unlinkable rail | [`core/src/vc/dataIntegrity.ts`](../packages/core/src/vc/dataIntegrity.ts) | L |
| 2.2 | Durable storage for all three services | [`consent-manager`](../packages/consent-manager/src/server.ts), [`issuer-service`](../packages/issuer-service/src/issuer.ts) | M |
| 2.3 | Wire `set_membership` to TypeScript, or label it experimental | [`circuits/src/`](../packages/circuits/src/) | M |
| 2.4 | HTTP hardening on the three Express services | all `*/src/server.ts` | S |
| 2.5 | Native secure keystore + issuer-side attestation check | [`wallet/app/native/SecureKeystore.ts`](../apps/wallet/app/native/SecureKeystore.ts) | L |

### 2.1 BBS+ is the documented production default and does not exist

[README](../README.md) says the unlinkable rail "plugs into the same
`DataIntegrity` / presentation interfaces", and `dataIntegrity.ts:8` says BBS
"replaces in production". Today `verifyProof` hard-rejects anything that isn't
`eddsa-jcs-2022` (`dataIntegrity.ts:84`). Until BBS+ lands, **the issuer's
signature is a stable correlation handle across every verifier** — the exact flaw
the deck was criticised for (gap G1). The suite-agnostic interface is genuinely
in place, so this is additive work: a `bbs-2023` suite module, a selective
disclosure path that derives a proof instead of revealing a signature, and the
presentation code choosing a suite. Nothing else has to move.

Interim, if BBS+ won't land soon: say so in the README status line instead of
describing it as the default.

### 2.2 Every service loses everything on restart

`consent-manager/src/server.ts:38` is `const leaves: Uint8Array[] = []`; the
issuer keeps `statusList`, `offers`, and `issuedIndex` in instance fields
(`issuer.ts:58-62`). Consequences that matter beyond "it's a demo":

- A restart **empties the transparency log** while the anchored Merkle root stays on-chain forever → previously anchored roots become unprovable, which is worse than never anchoring.
- A restart **resets the status list**, so revocations silently disappear. Revocation that forgets is a security bug, not a persistence gap.

Needs: a storage interface + one real backend (SQLite or Postgres), log
reconstruction on boot, and a test that kills and restarts the service and
proves an earlier inclusion proof still verifies against the anchored root.
`ISSUER_SEED` already set the precedent of failing loudly in production
(`issuer.ts:183`) — do the same when no durable store is configured.

### 2.3 `set_membership` is fuzzed, compiled, ceremonied — and unreachable

4863 constraints get built, phase-2'd and mutation-fuzzed on every CI run, and no
TypeScript anywhere constructs a witness for it (`ageReference.ts` mentions it
only in prose). Either build the caller — Poseidon Merkle tree builder, prover,
and a `verifier-sdk` predicate mirroring [`agePredicate.ts`](../packages/verifier-sdk/src/agePredicate.ts) —
or drop it to "experimental" in the package README table so the CI cost is an
explicit choice.

### 2.4 The services have no HTTP hardening at all

No `helmet`, no rate limiting, no CORS policy, no body-size cap, no request
logging — grepping for any of them across `packages/` returns nothing. The admin
bearer tokens added in [Fix 2 / Fix 5](07_SECURITY_FIXES.md) are therefore
**unthrottled**: an attacker gets unlimited guesses. This is the cheapest P0 in
the list (an afternoon) and closes the gap between §4 "Platform & API hardening"
in the hardening doc and the code.

### 2.5 The wallet's hardware guarantees are an interface

`SecureKeystore.ts` is a well-specified TypeScript interface plus a note saying
"wire this to react-native-keychain / a StrongBox module". Threat-model items
V12/V15 rest entirely on it, and the issuer-side half (refusing software-only
keystores at issuance via attestation) doesn't exist either. Both halves, or the
claims come down.

---

## 3. P1 — real risk, or docs that no longer match the code

| # | Item | Where | Effort |
|---|---|---|---|
| 3.1 | Verify downloaded artifacts (ptau, circom binary) against pinned hashes | [`ci.yml`](../.github/workflows/ci.yml), [`ceremony.sh`](../packages/circuits/scripts/ceremony.sh) | S |
| 3.2 | Pin zkFuzz to a reviewed commit | [`ci.yml`](../.github/workflows/ci.yml) | S |
| 3.3 | Pin third-party actions to commit SHAs + Dependabot | [`ci.yml`](../.github/workflows/ci.yml) | S |
| 3.4 | Decide whether Slither actually blocks | [`ci.yml`](../.github/workflows/ci.yml) | S |
| 3.5 | Add the linting/SAST the SDLC table already promises | repo-wide | M |
| 3.6 | KMS/HSM signer for the anchor client | [`anchor-client/src/index.ts`](../packages/anchor-client/src/index.ts) | M |
| 3.7 | Wire Picus into the circuit gate | [`ci.yml`](../.github/workflows/ci.yml) | M |
| 3.8 | Fix stale claims in README/RUN | [`README.md`](../README.md), [`RUN.md`](../RUN.md) | S |

### 3.1 The trusted-setup story has an unverified download in it

CI fetches a 19 MB `powersOfTau28_hez_final_14.ptau` over HTTPS and feeds it
straight into phase 2, and now also fetches a prebuilt `circom` binary. TLS
authenticates the *host*, not the *artifact*. For a project whose headline claim
is "we eliminated the trusted-setup backdoor", pinning and checking a SHA-256 for
both (Hermez publishes ptau hashes) is a one-hour change with outsized narrative
value. Do the same in `ceremony.sh` so local runs are covered too.

### 3.1b Fuzz `set_membership` to an actual verdict

Run #17 fuzzed it for 20 minutes and reached generation 21 of 500 before the
step timed out; CI now runs a deliberately bounded smoke fuzz. `age_gte`'s
missing range checks ([Fix 8](07_SECURITY_FIXES.md)) were a *soundness* bug that
static linting did not catch and fuzzing found in generation 0 — the same class
of bug in a 4863-constraint Merkle circuit would be found the same way, or not
at all. Needs an out-of-band campaign (a long-running job or a local overnight
run) with the result recorded, before anyone generates a production key for it.

### 3.2 zkFuzz is cloned from an unpinned `main`

`git clone --depth 1 …/zkFuzz.git` then `cargo install --path` builds whatever
`main` is that morning, and the new `~/.cargo/bin` cache then **freezes that
unreviewed commit indefinitely**. A security gate whose fuzzer is a moving target
isn't reproducible. Pin a SHA, put it in the cache key.

### 3.3 Third-party actions run at floating tags

`crytic/slither-action@v0.4.2` and `foundry-rs/foundry-toolchain@v1` are mutable
refs with write access to a security-critical build. Pin all non-`actions/*` uses
to full commit SHAs and let Dependabot propose bumps.

### 3.4 Slither is advisory but documented as blocking

[04 §7](04_SECURITY_HARDENING.md) says "any finding blocks" for contracts; the
job sets `continue-on-error: true`. Same for `npm audit … || true` versus
"criticals block". Pick one per gate and make the doc and the YAML agree —
either is defensible, silently disagreeing isn't.

### 3.5 No ESLint, no Semgrep, no CodeQL, no secret scanning

The SDLC table lists all four; the repo has none (no eslint config, no CodeQL
workflow). CodeQL and secret scanning are near-free on GitHub. ESLint with
`eslint-plugin-security` on a zero-runtime-dep crypto codebase is worth the
afternoon.

### 3.6 Anchor key comes from the environment

`anchor-client/src/index.ts:43` already documents the intent ("KMS-held in
production, never in process env long-term"). Make the signer pluggable so a KMS
signer can be dropped in, and add the deployment runbook — key compromise here
rewrites the anchor's trust assumptions.

### 3.7 Picus

The documented gate is Circomspect → **Picus** → zkFuzz. Picus is the only one of
the three that actually proves determinism/uniqueness, and it's the one that
isn't running. Needs a Docker-capable runner step (`docker run veridise/picus`);
nothing else in the job depends on it, so it can be added independently.

### 3.8 Stale claims

- README:16 and RUN.md:54 both say **"46 tests"**; the suite is **169**.
- README's status section presents BBS+ as the production default (see 2.1).
- The circuits README's CI table is current as of today's fixes — keep it that way, it's the one place the gate is described honestly.

A cheap structural fix: one **claim → code → test → CI evidence** matrix (a new
`10_STATUS_MATRIX.md`, or a section here) that gets updated in the same PR as the
code. Drift happened three times already; a checklist beats good intentions.

---

## 4. P2 — worth doing, nothing breaks if you don't

**CI / velocity**

- **Path filters.** A docs-only push currently runs the full ZK job (~4 min cold). `paths:` on the circuits job, or a `changed-files` guard, cuts most runs to seconds.
- **Split lint from the heavy pipeline.** Circomspect needs neither circom nor the ceremony; as its own job it fails in ~1 min instead of after the tool builds.
- **Coverage.** `node --test --experimental-test-coverage` with a floor, reported per package. 169 tests is meaningless without knowing what they cover.
- **`npm ci --prefer-offline --no-audit --no-fund`** in all four jobs — a few seconds each, free.
- **A macOS runner** if the wallet ever gets an iOS build.

**Testing depth**

- **Property-based tests** (fast-check) for the Merkle tree, bitstring status list, and selective disclosure — these are exactly the shapes where hand-written cases miss the interesting inputs.
- **Adversarial witnesses for `set_membership`** as unit tests (`pathIndices` not in {0,1}, swapped siblings, a leaf that isn't in the tree) so under-constraint regressions fail in `npm test`, not only in the CI gate. The `age_gte` half of this landed with [Fix 8](07_SECURITY_FIXES.md) — out-of-range `dobDays`/`cutoffDays` are now covered — and it is worth noting that those tests exist *because* a fuzzer found the bug, not because anyone predicted it.
- **Restart/durability test** once 2.2 lands (see above).
- **Cross-service integration test** — issuer → wallet → verifier → consent → anchor in one process, asserting the failure modes, not just the happy path the demo already covers.

**Interop / credibility**

- Run the **W3C VC 2.0 test suite** and an **OpenID4VP** conformance profile. "We implement the spec" is worth much more with a test-suite badge.
- **Benchmarks**: proving time on a mid-range Android, verification latency, presentation size. The design justifies its shape ("keeps proving fast on low-end phones", gap G8) with numbers nobody has measured yet.

**Developer experience**

- **Docker Compose** for the three services + demo-web, so RUN.md's multi-terminal dance becomes one command.
- **Release hygiene**: changesets/tags, and publish the CycloneDX SBOM as a release asset rather than a per-run artifact.
- **OSV or Socket scanning** to replace advisory-only `npm audit`.

---

## 5. Suggested order

1. **This week, cheap and high-value:** 2.4 (HTTP hardening), 3.1 (artifact hashes), 3.2/3.3 (pin fuzzer + actions), 3.8 (stale claims). All small, all reduce either risk or embarrassment.
2. **Next:** 2.2 (persistence) — everything about revocation and transparency is theatre until state survives a restart.
3. **Then:** 3.5 + 3.4 (SAST in, gates honest), 3.7 (Picus) — completes the SDLC table for real.
4. **The big rocks, pick by audience:** 2.1 (BBS+) if the pitch is privacy/unlinkability; 2.5 + native proving if the pitch is a shippable wallet; 2.3 if `set_membership` is part of the story at all.
5. **Ongoing:** P2 testing depth, and the status matrix so §3.8 never recurs.

---

## 6. Explicitly out of scope here

Device loss and recovery has its own design doc —
[10_DEVICE_LOSS_AND_RECOVERY.md](10_DEVICE_LOSS_AND_RECOVERY.md) — whose Phase 1
is now implemented, closing the one hole revoke-and-reissue can never reach: a
DID-Auth **login** has no issuer, so before this a lost phone meant a
permanently lost account. Phases 2–4 (mnemonic, delay/notification enforcement,
encrypted backup) are tracked there rather than duplicated here.

BBS+ issuer tooling, mopro/rapidsnark bindings, and the pilot/production phases
are covered by [01_IMPLEMENTATION_PLAN](01_IMPLEMENTATION_PLAN.md). This file only tracks the
delta between **what the repository claims today** and **what the code in it
does** — when an item here is done, delete it from here rather than letting it
rot into another status claim.
