# 11 — Development Roadmap

**Last updated:** 2026-08-04 · **Suite:** 217 tests green · **Branch discipline:** `<type>/<short-kebab-description>`

Three documents describe forward work and they are not the same thing:

| Doc | Answers |
|---|---|
| [01_IMPLEMENTATION_PLAN](01_IMPLEMENTATION_PLAN.md) | What a funded 24-week production track would look like |
| [09_IMPROVEMENT_BACKLOG](09_IMPROVEMENT_BACKLOG.md) | What is missing or wrong **right now**, with file references |
| **11_ROADMAP** (this file) | **What order to build in, what blocks what, and which decisions are unmade** |

This one is for the question "what do I do next, and what will it break?" Items
leave 09 when they are done; they leave this file when they ship.

---

## 1. Where the code actually is

Built and tested as of today:

| Area | State |
|---|---|
| Credential core | Ed25519 + JCS Data Integrity, selective disclosure, Merkle transparency log, status lists, consent receipts, **multi-source entropy on the key path** — zero runtime dependencies |
| Circuits | `age_gte` (99 constraints, range-checked) + `set_membership` (4863), real ceremony + live Groth16 round trip in CI, Circomspect + bounded zkFuzz gate |
| Services | Issuer, consent, registry — hardened HTTP surface, **durable state via SQLite**, admin endpoints rate-limited, persistent identities |
| Recovery | Multi-device accounts, recovery policies, rotation by device / offline key / m-of-n guardians |
| Contracts | `PrivacyLayerAnchor.sol`, Foundry tests, Slither in CI (advisory) |
| Wallet | `walletCore.ts` logic tested; RN screens exist; **no native layer** |

Deliberately **not** built, and stated as such everywhere it matters: BBS+
unlinkability, native keystore/attestation, native proving, recovery Phases 2–4,
Picus.

---

## 2. The sequence

Ordered by what unblocks what, not by size.

### Phase A — Unlinkability (the headline claim)

**2.1 BBS+ (`bbs-2023`)** — the largest single item, and the one the project's
privacy story rests on. Until it lands, an issuer signature is a stable
correlation handle across every verifier, which is the exact flaw the docs
criticise in the EU wallet.

- **Blocked on a decision:** see §4.1 (link secret vs re-issue).
- **Structure:** new `packages/bbs` depending on `@noble/curves` (MIT; audited by Trail of Bits 2023, Kudelski 2023, Cure53 2024; one transitive dependency). `packages/core` stays literally zero-dependency; `dataIntegrity.ts` gains a pluggable suite registry.
- **Steps:** KeyGen/Sign/Verify against the IRTF draft's published test vectors → ProofGen/ProofVerify → the `bbs-2023` cryptosuite → issuance and presentation wiring.
- **Unblocks:** proper holder binding (audit finding #1, credentials currently behave as bearer tokens).
- **Watch:** pairing performance on mobile (gap G8) — measure before committing the wallet to it.

### Phase B — The wallet becomes real

**2.3 Native keystore + issuer-side attestation.** Two halves, and neither is
worth much alone:

1. Kotlin/Swift module putting holder keys in StrongBox / Secure Enclave, non-exportable, biometric-gated — and registering a hardware **entropy source** (Fix 9), because React Native has no `node:crypto` and the usual substitute is a polyfill.
2. Issuer refuses credentials for keys that cannot prove hardware origin. This is what makes a fleet-wide generator flaw *detectable* rather than discovered by watching wallets drain — Coinkite had no way to know which keys were affected.

**Native proving (mopro/rapidsnark).** Groth16 in JS on a mid-range Android is
the untested assumption behind gap G8. Benchmark first; the number decides
whether the predicate rail is viable as designed.

### Phase C — Recovery, finished

[10_DEVICE_LOSS_AND_RECOVERY](10_DEVICE_LOSS_AND_RECOVERY.md) Phases 2–4:

- **Phase 2** — offline recovery key (BIP39-style mnemonic, public half registered).
- **Phase 3** — the pending-recovery state machine that actually **enforces** `effectiveAt`, notifies every device, and accepts a veto. Today that window is a value in a return type, not a control.
- **Phase 4** — encrypted backup: credentials, salts, the pairwise DID map, and **consent receipts** (without them the blinded log is unprovable to the user who needs it).

### Phase D — The gate finishes its own checklist

The SDLC table in [04 §7](04_SECURITY_HARDENING.md) promises things the repo
does not yet do:

- **Fuzz `set_membership` to a verdict.** It has never completed a run; `age_gte`'s soundness bug was found in generation 0, so this is not a formality.
- **Picus** (formal determinism/uniqueness) — the only one of the three circuit tools that proves rather than samples. Needs a Docker-capable runner.
- **ESLint security rules, Semgrep, CodeQL, secret scanning** — all promised, none present.
- **Decide whether Slither blocks.** The doc says any finding blocks; the job says `continue-on-error`.
- **Branch protection** with required checks — note the ZK gate is path-filtered and must *not* be marked required as-is (see `circuits.yml`).

### Phase E — Operability

- **KMS/HSM signer** for the anchor client; the deployer key is currently a hex string in the environment.
- **Deployment runbook** + a real testnet deployment (Polygon Amoy) with the anchor contract and pinned vkey hashes.
- **`set_membership` wired to TypeScript** (2.2) or demoted to experimental — it is compiled, ceremonied and fuzzed on every CI run with no caller.
- **Docker Compose** for the three services so RUN.md is one command.

### Phase F — Credibility

- **W3C VC 2.0 test suite** and an **OpenID4VP** conformance profile. "We implement the spec" is worth far more with a badge than with a paragraph.
- **On-device benchmarks**: proving time, verification latency, presentation size. The design justifies its shape with claims nobody has measured.
- **External audit** of the protocol, the circuits, and the mobile app — the precondition [04 §7](04_SECURITY_HARDENING.md) sets before production keys exist.

---

## 3. What blocks what

```
BBS+ ──────────────► holder binding (audit #1) ──► recovery link-secret policy
  │
  └──► link secret ──► encrypted backup (Recovery Phase 4)

native keystore ──┬──► hardware entropy source (Fix 9 completion)
                  └──► issuer attestation ──► fleet-wide key-flaw detection

native proving ───► viability of the Groth16 predicate rail on real phones

durable storage ──► DONE ──► recovery Phase 3 (pending-state needs somewhere to live)
```

Two of these are worth internalising: **BBS+ before recovery Phase 4** (the
backup's contents depend on whether a link secret exists), and **benchmarks
before committing the wallet to either proving rail**.

---

## 4. Open decisions

Recorded because making them implicitly is how a design gets worse quietly.

### 4.1 BBS+ link secret: backup, or re-issue?

A link secret is a portable secret the holder must keep across devices. Unlike a
hardware key it cannot be regenerated; unlike a credential it cannot be re-issued
alone. So either:

- **it lives in the encrypted backup**, inheriting that backup's threat model; or
- **recovery re-issues every credential** against a fresh link secret, which makes issuer cooperation mandatory for every recovery.

**Must be decided before Phase A starts**, not after.

### 4.2 Where does pending-recovery state live?

Each counterparty holding its own pending rotations keeps the architecture
serverless, at the cost of every relying party implementing the delay. A shared
coordinator is easier and reintroduces a central party. ([Doc 10 §7](10_DEVICE_LOSS_AND_RECOVERY.md))

### 4.3 The zero-dependency policy

`core` has no runtime dependencies and that is a real security property, not a
vanity metric. BBS+ needs BLS12-381, which Node does not provide. The proposed
answer — isolate the dependency in `packages/bbs` so `core`'s claim stays true
verbatim — should be confirmed as policy, because the same question returns for
every future primitive.

### 4.4 ganache

It is a devDependency of `anchor-client` that drags in ~300 transitive packages,
including the macOS-only binary behind two CI outages. Worth asking whether the
anchor tests could use a lighter devnet.

---

## 5. Standing rules

These came out of things that actually went wrong here, and they apply to every
item above:

1. **Never treat a small hole as small.** The Coldcard loss was a single generator on the wrong code path for five years.
2. **Fail closed.** A missing generator, an absent storage path, an unconfigured registry seed — all crash rather than degrade.
3. **Assert the code path, not the output.** Statistical tests cannot see a small seed space; a known-answer test can see a substituted source.
4. **Say what a defence does *not* cover**, in the same breath as what it does.
5. **Verify before claiming.** Every "done" here was typechecked, tested, and where possible executed end to end.
6. **Delete finished items** from 09 rather than letting them rot into status claims.

---

## 6. Prompt for continuing this work

Paste this into a fresh session to resume with the right context and habits.

```text
I'm working on PrivacyLayer, a self-sovereign identity monorepo at
Desktop/Project(cyber)/privacy-layer (Node/TypeScript, npm workspaces, its own
git repo — the parent directory is a separate repo, do not stage from there).

Read docs/00_PROJECT_OVERVIEW.md first, then docs/09_IMPROVEMENT_BACKLOG.md
(what is broken now) and docs/11_ROADMAP.md (what order to build in and which
decisions are open). docs/07_SECURITY_FIXES.md is the log of security fixes
with reproductions.

How I want you to work:

- Never treat a small security hole as unimportant, and never trade security
  for convenience. Prefer failing closed, mixing independent sources, and
  asserting the code path over checking outputs. Offer the thorough fix, not
  the cheap one.
- State plainly what a defence does NOT cover, in the same breath as what it
  does. Do not oversell.
- Verify before claiming: typecheck (npx tsc -p tsconfig.json), npm test, and
  npm run demo. Do not report something as working that you have not run.
- Work on a branch named <type>/<short-kebab-description>, never an opaque name.
- I am on Windows/PowerShell: draft commit messages to .git/commitmsg.txt and
  hand me `git commit -F .git/commitmsg.txt`. Do not run git commit yourself.
  No Co-Authored-By trailer.
- When you finish an item, delete it from 09_IMPROVEMENT_BACKLOG.md rather than
  marking it done, and update the test count wherever it appears.

Current state: 217 tests green. Durable storage, HTTP hardening, entropy
mixing, recovery Phase 1, and the ZK circuit gate are all in. Not built: BBS+
unlinkability, native keystore/attestation, native proving, recovery Phases
2-4, Picus.

Start by telling me what you find in the backlog and roadmap, and what you
think the next item should be — then wait for me to pick.
```

The last line matters: a fresh session should read the state and *propose*,
not assume this file is still accurate. Check it against the code.
