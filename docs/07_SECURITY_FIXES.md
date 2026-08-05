# 07 — Security Fixes Log

> A running record of security fixes applied to the codebase, why each mattered,
> what changed, and how it was verified. Fixes originate from a full-source audit
> of the ~2,900-line TypeScript surface (see the "Audit findings" table at the
> bottom for the complete list, including what is still open).

The audit surfaced two classes of problem worth separating:

- **Fail-open defaults** — verification that silently downgraded to "accepted"
  when an optional argument was omitted. The most dangerous class in a trust
  system, because everything *looks* like it works.
- **Missing authentication** — dev endpoints whose "production hardening" lived
  only in code comments and nothing enforced.

Fixes 1 and 2 below close the highest-priority items in both classes.

---

## Fix 1 — Verifier SDK fails closed

**Audit findings:** #2 (verify passes with no trust registry), #6 (revocation
silently unchecked).
**Files:** `packages/verifier-sdk/src/index.ts`, `packages/verifier-sdk/examples/ten-line.ts`

### The problem

`verifyPresentation` treated issuer trust and revocation as *optional*. Omitting
them still returned `verified: true`:

- With no `trustRegistry`, a **self-issued** credential passed. Proven in
  `scripts/audit-poc.ts`: an attacker generated their own issuer and wrote
  themselves a "PhD Astrophysics" that verified.
- With no status list supplied, revocation was skipped and a revoked credential
  passed.

A valid signature only proves *someone* controls a key — it says nothing about
whether that key belongs to an institution the verifier trusts. So neither check
may be skippable by omission.

Worst part: the flagship `examples/ten-line.ts` — the advertised integration —
modelled the *insecure* call. Whatever the example shows is what integrators paste.

### The change

- `VerifyOptions.trustRegistry` is now **required** — enforced as a TypeScript
  type *and* a runtime guard (the SDK is consumed from plain JS too). Omitting it
  returns `verified: false` with an explicit reason.
- `requireStatus` now **defaults to `true`** (fail closed). A credential is
  rejected unless it declares a status *and* the matching list was supplied, so
  "not revoked" is a check rather than an assumption. Opt out explicitly with
  `requireStatus: false` where you knowingly accept unknowable revocation state.
- `examples/ten-line.ts` rewritten to show the trust registry and status lists
  as part of the minimal integration.

### Verification

- `scripts/audit-poc.ts` now reports: omitting the registry → `verified: false`,
  reason *"requires options.trustRegistry"*; self-appointed issuer → `verified:
  false`, reason *"not in trust registry"*.
- New regression tests in `packages/verifier-sdk/test/verify.test.ts`:
  - *fail closed: verifyPresentation without a trust registry is rejected*
  - *fail closed: a declared status with no list supplied is rejected by default*

---

## Fix 2 — Trust registry authenticates writes

**Audit finding:** #4 (anyone can register any DID under any name).
**Files:** `packages/trust-registry/src/server.ts`, `.env.example`

### The problem

`POST /admin/entry` accepted `{did, name, role}` from anyone who could reach the
port — no authentication. Because verifiers never contact an issuer directly, a
forged entry here is **undetectable downstream**: an attacker could register
their own freshly-generated DID under the name "KJ Somaiya", and every degree
they mint would then verify with a perfect signature, offline, with no way to
notice. This endpoint is the trust root of the whole system.

### The change

- `POST /admin/entry` now requires `Authorization: Bearer $REGISTRY_ADMIN_TOKEN`,
  compared in **constant time** (`timingSafeEqual` over SHA-256 digests, so the
  comparison can't leak the token length or a prefix via timing).
- With **no token configured the admin API is disabled** (HTTP 503) — an
  unauthenticated write path is never the default (fail closed).
- Startup logs which mode is active; `.env.example` documents generating a token.

### Verification

Confirmed live:

| Case | Response |
|---|---|
| No `REGISTRY_ADMIN_TOKEN` set | **503** — writes disabled, registry stays empty |
| Token set, no `Authorization` header | **401** — no mutation |
| Token set, wrong token | **401** — no mutation |
| Token set, correct token | **200** — entry written |

New regression tests in `packages/trust-registry/test/adminAuth.test.ts`:
- *no REGISTRY_ADMIN_TOKEN configured: writes are disabled entirely*
- *token configured: unauthenticated and wrong-token writes are rejected*

---

## Fix 3 — did:web issuer identity + hybrid resolver

**Audit gap:** issuer identity was `did:key`-only — a self-generated key where
the key *is* the identifier. Anyone can mint one; the name "KJ Somaiya" existed
only as a label in the trust registry, never cryptographically bound to the
institution. This is the direct answer to "how does an issuer prove its name
isn't fake" — Fixes 1/2/4 make the *registry* trustworthy; this fix makes the
*issuer's identity itself* prove domain control.
**Files:** `packages/core/src/did/multikey.ts` (new), `packages/core/src/did/didWeb.ts`
(new), `packages/issuer-service/src/issuer.ts`, `packages/issuer-service/src/server.ts`,
`packages/verifier-sdk/src/didWebResolver.ts` (new), `.env.example`

### The problem

`did:key:z6Mk…` is self-asserting: the DID string itself contains the public
key, so anyone can generate a valid one in milliseconds. Nothing about the
identifier ties it to a real-world institution — that binding lived entirely in
a registry entry's `name` field, written by a human operator (Fix 2 makes that
write *authenticated*, but it's still a manual assertion, not a proof).

### The change

**Identity: did:web.** An issuer can now be configured with
`didMethod: "web"` + a `didWebAuthority` (e.g. `kjsomaiya.ac.in`). Its DID
becomes `did:web:kjsomaiya.ac.in`, and `/.well-known/did.json` serves a real DID
Document containing its Ed25519 key. Resolving this DID means *fetching it from
the institution's own domain* — impersonating the name now requires controlling
that domain, not registering a string. did:web **requires** a persistent seed
(Fix 4): an identity bound to a domain cannot regenerate on restart.

**Resolution: a hybrid policy, not a forced choice.** A verifier's registry
entry can carry a *pinned* key (`publicKeyMultibase`, offline-safe) alongside
the did:web identity. `DidWebResolver` decides where the key bytes come from:

| Policy | Key source | Registry membership check |
|---|---|---|
| `cached` | pinned key only | **always mandatory, in every policy** |
| `liveWithFallback` (default) | fetch live; fall back to pinned if unreachable | ″ |
| `liveRequired` | fetch only; fails closed if unreachable | ″ |

Critically, **the registry allow-list is never bypassed by any policy** — only
the *source of the key bytes* changes. A verifier cannot configure "trust
whatever the live domain says" instead of the registry, because that would
reopen the lookalike-domain attack (`kjsomaiya-verify.com` gets a perfectly
valid did:web too; only the registry knows which domain is real).

**Mismatch fails closed.** If a live-fetched key disagrees with the registry's
pinned key — a rotated key the registry hasn't caught up to, or a spoof — the
resolver does not guess. It returns no key at all, so verification rejects with
"issuer key unavailable" rather than silently trusting either candidate.

**Freshness without per-check network chatter.** Live results are cached with a
TTL (default 1h) so verification doesn't fetch on every single presentation —
a per-check fetch would let the issuer's server log "someone verified my DID
just now" (server access logs, not "which holder" — far weaker than the
phone-call leak Fix-1-era design already avoids, but unnecessary chatter worth
not generating).

`refreshRegistrySnapshot(snapshot, resolver)` is the integration point: it
runs *before* constructing the `TrustRegistryClient` handed to
`verifyPresentation` — the same pattern already used for pre-fetching
`statusLists` — so the core synchronous verification pipeline needed **zero
changes**.

### Verification

- 27 new tests, **all exercising real code paths — no mocked crypto, and the
  network tests use real local HTTP servers, not a mocked `fetch`**:
  - `packages/core/test/didWeb.test.ts` (12) — DID↔URL encoding (including the
    percent-encoding edge case a first draft got wrong and this caught),
    document build/parse, deterministic key derivation.
  - `packages/verifier-sdk/test/didWebResolver.test.ts` (9) — all three
    policies, mismatch detection, TTL caching (asserts the second resolve makes
    zero network calls), and an end-to-end case tracing a mismatch through
    `refreshRegistrySnapshot` into `TrustRegistryClient.resolveIssuerKey`
    returning `undefined` while `isTrustedIssuer` stays `true` (proving
    membership is never affected by a key mismatch).
  - `packages/issuer-service/test/didWebIssuer.test.ts` (6) — did:web identity
    derivation, the persistent-seed and authority requirements, and that the
    served document's key round-trips to the issuer's actual signing key.
- **Live end-to-end smoke test**, not just units: booted the real issuer HTTP
  server with `ISSUER_DID_METHOD=web`, confirmed `/.well-known/did.json` served
  a correct document, then pointed the real `DidWebResolver` (no pinned key —
  pure live bootstrap) at it and confirmed it resolved the exact signing key
  over an actual network request.
- `npm run demo` (the existing did:key e2e path) still passes unchanged —
  did:web is additive, not a replacement.

### Honest limit (unchanged by this fix, and won't be closed by any fix)

did:web proves **control of a domain**, not that the domain *is* the real
institution. `kjsomaiya.ac.in` vs a lookalike `kjsomaiya-verify.com` both
produce a perfectly valid did:web identity. That distinction is — and can only
be — the trust registry's job: curating which *exact* domains are genuine. The
finished picture is two halves working together: **did:web proves who controls
a domain; the registry says which domains are real institutions.** Neither
alone is sufficient; this fix completes the pairing that Fix 2 started.

---

## Fix 4 — Stable issuer key

**Audit finding:** ephemeral issuer key (Medium). Also the prerequisite for the
`did:web` work (Fix 3).
**Files:** `packages/issuer-service/src/issuer.ts`, `packages/issuer-service/src/server.ts`, `.env.example`

### The problem

The issuer server constructed its key with no persistent seed, so
`createHolderKey()` minted a fresh random key — and therefore a new DID — on
every process start. After a restart the issuer's DID no longer matched the
credentials it had signed or its trust-registry entry, so **every
previously-issued credential silently failed verification** and the issuer
dropped out of the registry.

### The change (additive — nothing existing breaks)

- New `resolveIssuerSeed(env)` reads a persistent 32-byte `ISSUER_SEED` (hex):
  valid → decoded; malformed → **throws** (a misconfiguration must not fall
  through to a silent ephemeral key); absent in dev/test → `undefined`
  (ephemeral fallback); absent in **production → throws**.
- The server passes the resolved seed to `IssuerService` and logs a loud warning
  when running ephemeral.
- Existing callers (demo, `e2e-demo`, tests) construct issuers without a seed and
  keep working unchanged — within a single run the key is already stable, so
  they are unaffected. The only behavioural change is the intended one: the DID
  now survives a restart.

### Verification

- Unit tests (`packages/issuer-service/test/issuer.test.ts`): a fixed seed
  reproduces the DID; no seed yields differing DIDs; the resolver decodes valid
  hex, returns undefined in dev, throws in production, and rejects malformed hex.
- Live, process-separated: the same `ISSUER_SEED` produced the **identical DID
  across two separate server starts**; two seedless starts produced different
  DIDs; production + no seed **refused to start** with a clear error.

---

## Fix 5 — Issuer service authenticates admin actions

**Audit finding:** #3 (issuer service mints credentials without authentication).
**Files:** `packages/issuer-service/src/server.ts`, `packages/core/src/crypto/constantTime.ts`
(new), `packages/trust-registry/src/server.ts`, `.env.example`

### The problem

`POST /credential-offer` accepted arbitrary `{types, claims}` from anyone who
could reach the port — no authentication — and the resulting offer, once
redeemed via `POST /credential`, carries the **real issuer signature**. Anyone
who could reach the service could mint a perfectly signed "KJ Somaiya" degree
with whatever claims they chose. `POST /admin/revoke` was equally open —
anyone could cancel anyone else's credential by index.

### The change — and the deliberate scope decision

`POST /credential-offer` and `POST /admin/revoke` now require
`Authorization: Bearer $ISSUER_ADMIN_TOKEN`, same constant-time-compared,
fail-closed-when-unconfigured pattern as the trust registry (Fix 2). The
comparison itself was pulled out of the registry's server into
`packages/core/src/crypto/constantTime.ts` (`secretsMatch`) so both services
share one implementation instead of two copies drifting apart.

**`POST /credential` is deliberately left ungated by this token.** This is the
holder-facing OpenID4VCI redemption step (the `pre-authorized_code` grant) —
gating it with the *issuer's admin* secret would hand every holder that
secret, which defeats the point of having one. Its actual security is the
`offerId` itself: 96 bits of randomness (`randomSalt(12)`) and single-use
(`issuer.ts` rejects a second redemption with 409). `ISSUER_ADMIN_TOKEN`
protects the step *before* this one — deciding what an offer may contain in
the first place. This mirrors how real OpenID4VCI issuers work: the
authorization gate sits at offer creation, not at redemption.

### Verification

Confirmed live:

| Case | Response |
|---|---|
| No `ISSUER_ADMIN_TOKEN` set | **503** on both `/credential-offer` and `/admin/revoke` |
| Token set, no `Authorization` header | **401** on both |
| Token set, wrong token | **401** on both |
| Token set, correct token | **200** — offer created / revocation applied |
| `POST /credential` with **no** `Authorization` header at all, correct `offerId` | **200** — a real signed credential is returned, proving the holder flow is unaffected |
| Redeeming the same `offerId` a second time | **409** — single-use enforced independently of admin auth |

New regression tests in `packages/issuer-service/test/adminAuth.test.ts` (4):
- *no ISSUER_ADMIN_TOKEN configured: /credential-offer and /admin/revoke are disabled entirely*
- *token configured: unauthenticated and wrong-token admin calls are rejected*
- *POST /credential (holder redemption) works WITHOUT the admin token — offerId is the authorization*
- *token configured: /admin/revoke round-trips correctly with auth*

`packages/trust-registry/test/adminAuth.test.ts` re-run unchanged after the
`secretsMatch` extraction to confirm the refactor didn't alter its behavior.

---

## Fix 6 — `verifyInclusion` requires a trusted root, not the proof's own field

**Audit finding:** #5 (`verifyInclusion` validates against the proof's own supplied root).
**Files:** `packages/core/src/merkle/merkleTree.ts`, `packages/consent-manager/src/server.ts`,
`packages/core/test/merkle.test.ts`, `packages/core/test/statusAndConsent.test.ts`,
`packages/consent-manager/test/verify.test.ts` (new), `apps/demo-web/src/demo.ts`,
`scripts/e2e-demo.ts`, `scripts/audit-poc2.ts`

### The problem

```ts
export function verifyInclusion(leafData: Uint8Array, proof: InclusionProof): boolean {
  let hash = hashLeaf(leafData);
  for (const step of proof.steps) { /* recompute the chain */ }
  return bytesToHex(hash) === proof.root;   // <-- proof.root is PART OF proof
}
```

`proof.root` is attacker-controlled whenever a proof travels over an untrusted
channel (an HTTP request body, most concretely). Checking a recomputed hash
against a field *inside the same object being checked* proves only that the
proof is internally self-consistent — not that it corresponds to any real log.
`scripts/audit-poc2.ts` demonstrated the exact attack: fabricate a leaf that
was never logged, set `proof.root` to that leaf's own hash with zero real
Merkle steps, and it "verified" every time. Concretely, this meant a forged
consent receipt — "the holder consented to X" — could be fabricated and would
pass the consent-manager's own `/verify` convenience endpoint, which passed a
client-supplied `proof` straight into the old function with no independent
root of its own.

### The change

- `verifyInclusion(leafData, proof, expectedRoot)` — `expectedRoot` is now a
  **required** third parameter. The function checks the recomputed hash
  against exactly that value and nothing inside `proof`. `InclusionProof.root`
  still exists (set by `MerkleLog.proof()` from its own trusted state — useful
  metadata) but its docstring now says explicitly: never use this as the
  verification target.
- **`packages/consent-manager`'s `POST /verify`** — the actual network-facing
  instance of this bug — now requires the caller to supply `expectedRoot` in
  the request body (400 if omitted). It deliberately does **not** silently
  substitute the server's own current `log.root()`: doing so would (a)
  reintroduce an implicit trust decision the caller never made, and (b) be
  outright *wrong* once the log has grown past the proof's original tree
  size — see the honest limitation below.
- Every other call site (`demo.ts`, `e2e-demo.ts`, both core test files)
  updated to pass the caller's own trusted root — in every case, the caller
  already had a `MerkleLog` instance of its own and could call `.root()`
  directly; none needed new plumbing.

### Honest limitation surfaced while implementing this

`MerkleLog.proof()` always recomputes against the **current** leaf array, so a
proof cached from an earlier `POST /consent` response goes stale once the log
grows further — the tree structure above the leaf shifts as siblings change.
This implementation has **no consistency-proof support** (the RFC 6962
mechanism for proving an older tree is a prefix of a newer one). That's why
`/verify` requires the caller to state `expectedRoot` explicitly rather than
the server picking its own current root: the server silently assuming "my
current root is what you meant" would produce false rejections for genuinely
included leaves once other consent events had been appended since. This is a
distinct, pre-existing design limitation from the root-forgery bug this fix
closes — worth fixing separately if this log is expected to grow continuously
in production (fetch a fresh proof via `GET /proof/:index` before verifying,
or add real consistency-proof support).

### Verification

- `scripts/audit-poc2.ts` rewritten to show both directions: the forged proof
  now returns `false` against the real trusted root, and a genuine proof still
  returns `true` — confirming the fix closes the hole without breaking real
  verification.
- New test in `packages/core/test/merkle.test.ts`: *a forged proof.root does
  not help — verification checks the CALLER's expectedRoot, not the proof's
  own field* — the permanent regression test for finding #5.
- New `packages/consent-manager/test/verify.test.ts` (6 tests, real HTTP
  server): genuine proof verifies; missing `expectedRoot` → 400; a fabricated
  proof.root does NOT make a forged proof verify; a genuine proof is rejected
  against a *wrong* `expectedRoot` (proving the caller's stated root is what's
  actually authoritative); out-of-range proof lookup → 404.
- Live, real server: `POST /consent` → `POST /verify` with the correct root →
  `verified:true`; same proof against a wrong root → `verified:false`; no
  `expectedRoot` supplied → `400`.
- `npm run demo` unaffected — its consent-anchoring step now passes its own
  `consentLog.root()`, unchanged in observable behavior.

---

## Fix 7 — Poseidon replaces the wallet's weak nonce/audience hash

**Files:** `packages/circuits/src/ageReference.ts`, `apps/wallet/src/walletCore.ts`

### The problem

`fieldFromString` (mapping a request's `nonce`/`audience` into a BN254 field
element for the age_gte circuit's public inputs) was a non-cryptographic
FNV-style fold. Collisions were easy to construct — which would let a Groth16
age proof be bound to the wrong session/verifier, defeating the whole point of
the nonce+audience public-input binding.

### The change

`fieldFromString` now does SHA-256(string) → reduce mod the BN254 field prime
→ Poseidon over that single field element (`poseidon-lite`, zero transitive
dependencies — swapped in from an initial `circomlibjs` attempt that pulled in
an outdated, vulnerable bundled `ethers` v5 + `elliptic`). It moved from the
wallet into `packages/circuits`, since the **verifier** must independently
recompute the exact same mapping to check a proof's public signals are bound
to its own request (Fix: age predicate verification, below) — two separate
implementations could otherwise drift.

### Verification

3 new wallet tests: deterministic for the same request, stays within the
BN254 field, distinct requests map to distinct field elements. `npm run demo`
unaffected.

---

## Age predicate: real Groth16 proving + verification (report → code)

**Files:** `packages/circuits/src/ageProver.ts` (new), `packages/verifier-sdk/src/agePredicate.ts` (new)

`08_AGE_AND_LOGIN_IDENTITY.md` scoped this as architecture-only. This wires it
into real, working code: `proveAgeGte`/`verifyAgeGteProof` (Node/reference
Groth16 prover via snarkjs — the path a native mobile prover must agree with)
and `verifyAgePredicate` (binds a proof to a specific request).

**A real gap closed while building this:** nothing previously stopped a
holder from proving `age ≥ 18` against a **self-chosen** `cutoffDays` — since
`dobDays` is private, an unconstrained cutoff lets any DOB "qualify." The
verifier now independently computes the expected cutoff for the exact
`age_gte_<N>` threshold the request asked for for the same `at` reference
date, and rejects on mismatch — the holder no longer picks their own cutoff.

**A real infrastructure gap also closed:** `packages/circuits` had a fully
written ceremony pipeline (`build.sh`, `ceremony.sh`, `prove.mjs`) that had
simply never been run. Running it produced real `age_gte_final.zkey` /
`age_gte_vkey.json` artifacts and a genuine, verified Groth16 proof.

### Verification

11 new tests (5 circuits, 6 verifier-sdk) — real proofs, no mocked
cryptography: qualifying and non-qualifying DOBs (a proof of *not* qualifying
is still a cryptographically valid proof — callers must check both `verified`
and `qualifies`), tampered proofs, replay across verifiers, wrong-threshold
rejection, expired requests. One real bug caught in the process: snarkjs's
curve implementation opens a worker-thread pool it never closes, hanging
`node --test` after all assertions passed — fixed with a `releaseProverResources()`
cleanup, not a `process.exit()` hack.

---

## DID Auth login (report → code): `@privacylayer/login-sdk`

**Files:** new package `packages/login-sdk`, `apps/wallet/src/walletCore.ts` (`didAuthRespond`)

"Sign in with your own key" instead of "Sign in with Google" — the other half
of `08_AGE_AND_LOGIN_IDENTITY.md` Part 2, now real code. Confirmed exactly as
predicted: `buildPresentation`/`verifyPresentationBinding` need no
credentials at all, so login is a `PresentationRequest` with `requested: []`
and a `VerifiablePresentation` with zero attached credentials — the same
audited binding primitive verifier-sdk uses for credential presentations, no
new cryptography.

### Verification

18 new tests (7 login-sdk, 4 new wallet) — happy path; replay across RPs;
impersonation (signed by one holder, relabeled as another's DID — proves the
verifier resolves the REAL key from the claimed DID rather than trusting the
field); expired challenge; stable pairwise DID across repeat logins to the
same RP.

---

## On-chain anchor: wired for real (`@privacylayer/anchor-client`)

**Files:** new package `packages/anchor-client`, `packages/trust-registry/src/server.ts`, `packages/consent-manager/src/server.ts`

`PrivacyLayerAnchor.sol` was written and tested but nothing in TypeScript ever
called it. `AnchorClient` is a thin ethers.js wrapper (`updateTrustRegistry`,
`anchorConsentRoot`, `pinCircuitVkey`); wiring is **opt-in** — unset `ANCHOR_*`
env and behavior is byte-for-byte what it was before (verified explicitly).
When configured: `POST /admin/entry` fires a background anchor of the new
registry version (never blocking the HTTP response on chain latency);
`POST /admin/anchor` (registry) and `POST /anchor` (consent-manager) trigger
an explicit/retry anchor.

No Foundry (`forge`/`anvil`) available in this environment, so this is
verified against a **local devnet**: `solc` compiles the real
`PrivacyLayerAnchor.sol` source (pinned to solc 0.8.24, matching
`foundry.toml` exactly), `ganache` runs a real local chain. Same client,
same ABI, same calls as pointing at Amoy/mainnet — only the RPC URL and key
change. (`ganache`'s own transitive dependencies carry real vulnerabilities —
all traced and confirmed isolated to its dev-only, non-network-exposed
tooling; see `packages/anchor-client/package.json`.)

### What real chain interaction actually caught

- **A genuine nonce race under ganache's instamine**, unrelated to the
  contract: rapid sequential transactions from one signer occasionally hit a
  stale "pending" nonce. Fixed by wrapping the signer in ethers'
  `NonceManager` (tracks nonces locally rather than re-querying the provider
  each send) — a real robustness improvement, not a test-only workaround.
- **The contract's `StaleVersion` guard genuinely fires** when `/admin/entry`'s
  background auto-anchor and a manual `/admin/anchor` retry race for the same
  version — proven live, and pinned as its own regression test: the on-chain
  rollback protection this project has described since the architecture docs
  is not just written, it is now exercised and confirmed working.
- **The real `age_gte` verification-key hash** (from the ceremony run above)
  was pinned on-chain and read back exactly — closing the loop between the
  age-predicate work and the anchor contract's `pinCircuitVkey`.

### Verification

15 new tests across 3 packages, all against real deployed bytecode and real
transactions: contract deploy, `updateTrustRegistry` write + read + reject
(via a static call, not a spent transaction) on rollback, monotonic
`anchorConsentRoot` epochs, `pinCircuitVkey` with the real vkey hash, the
disabled-path (no `ANCHOR_*`) leaving both services' core behavior
unchanged, and the double-anchor race.

---

## Circuit CI security gate: enabled

**Files:** `.github/workflows/ci.yml`, `packages/circuits/README.md`

The `circuits` CI job was `if: false` since inception. Enabled with
Circomspect (static under-constraint lint) + a full real
compile → phase-2 ceremony → prove → verify round trip + zkFuzz (mutation
fuzzing). **Picus is explicitly not wired** — Veridise ships it as a Docker
image and its own docs advise against building from source; add it once a
Docker-capable runner is confirmed available.

### Honesty about what was and wasn't verified

A local Windows dev-machine Rust/mingw linker failure (unrelated to these
specific tools — it fails linking *any* fresh crate) blocked installing
Circomspect/zkFuzz **in this session**. The actual CI target is
`ubuntu-latest`, a Linux runner where this class of failure doesn't apply and
`cargo install` is each tool's own standard, documented method. Everything
downstream of a successful install **was** verified for real: the
Circomspect exit-code semantics were confirmed against its source (fails on
any finding, by design, no flag needed — an earlier `--allow warning` guess
was wrong and corrected), zkFuzz's CLI/library-path flags were confirmed
against its README, the Powers-of-Tau URL was corrected after the originally
guessed one returned 403, and the corrected URL was downloaded and proven to
produce a working phase-2 setup against the real `age_gte.r1cs`. Confirm the
`circuits` job goes green on its first real CI run.

---

## Supporting changes (same batch)

These landed alongside the fixes and are part of the same hardening pass:

- **Attack suite moved into CI.** The `demo-web` browser app's six attack
  scenarios (forge, tamper, replay, revoked, expired, forged-request) were
  migrated into `packages/verifier-sdk/test/attacks.test.ts` and one wallet test,
  so security coverage no longer depends on the demo existing. The browser demo
  was then restored — the attacks now run in *both* places.
- **Pipeline display bug fixed.** Verification short-circuits at the first
  failure, so later checks may never run. The demo's pipeline view rendered
  unreached checks as "failed", identical to ones that actually rejected — e.g. a
  revoked credential falsely showed the *disclosure* stage as failed. `PipelineStage`
  is now `pass` / `fail` / `skipped`, derived from the `"unchecked"` sentinels the
  SDK already returns. (Found *because* of Fix 1: the new status gate made an
  audit PoC appear to pass by rejecting before it reached the code under test —
  the same root cause, an earlier check masking a later one.)
- **Perspective doc** added — `06_DEGREE_TRUST_PERSPECTIVE.md`.

---

## Overall verification

- `npm run typecheck` — clean across the monorepo (now 10 packages + 2 apps).
- `npm test` — **139/139 pass**. 39 new in this batch (3 Poseidon, 5 age-proof
  Groth16, 6 age-predicate binding, 7 login-sdk, 3 wallet DID-Auth,
  9 anchor-client, 3+3 anchor wiring); 87 new cumulatively since the very
  first fail-closed/registry-auth fixes.
- Live registry and live issuer service both return 503 / 401 / 200 as tabled
  above; `POST /credential` confirmed working with **no** auth header at all.
- Live did:web loop: real issuer server → real HTTP fetch → real resolver →
  correct key, over an actual network request.
- Live consent-manager: `POST /verify` returns `true` for a genuine proof
  against the correct root, `false` against a wrong root, and `400` when
  `expectedRoot` is omitted.
- Live on-chain: real Solidity compiled, deployed, and called against a local
  chain — registry version + consent root + circuit vkey hash all written and
  read back correctly; the `StaleVersion` rollback guard fires for real.
- Live Groth16: a real age_gte proof generated and verified end-to-end via
  the ceremony pipeline that had never actually been run before this pass.
- Demo happy path verifies and discloses only `degree`; all six attacks are still
  rejected with the expected reason strings; `npm run demo` (did:key path)
  unaffected by the did:web work.

---

## Fix 8 — Range-check the age comparator's inputs (forgeable age proof)

**Files:** `packages/circuits/circuits/age_gte.circom`,
`packages/circuits/test/ageProver.test.ts`, `.github/workflows/ci.yml`

**Found by:** zkFuzz, CI run #17 — the first run in which the circuit gate
actually executed end to end. Reported as
`UnderConstrained (Unexpected-Input)` on `main.le.lt`, in **generation 0**.

### The problem

`age_gte` compared two 32-bit day counts with `LessEqThan(32)` but never
constrained them to be 32-bit. circomlib's comparator evaluates
`in[0] + 2^32 - in[1]` **in the field** and reads bit 32 of the result; that is
only a comparison when both inputs are `< 2^32`. `dobDays` is a *private* input,
so the prover chooses it freely — including a field element near the modulus
that wraps the subtraction.

Impact: **anyone could forge "I am over 18"**. Not a witness-generation quirk —
a complete Groth16 proof that verifies against the real verification key, with
`valid = 1`, for a holder with no qualifying date of birth at all.

### Reproduction (before the fix)

Verifier's cutoff `14078`; an honest 6-year-old correctly fails; `dobDays = p-1`
forges the claim:

```
honest 6-year-old (must be valid=0): witness OK | valid=0 | proof verifies=true
forged  dobDays = p-1  (must be rejected): witness OK | valid=1 | proof verifies=true
```

### The change

Both comparands are constrained to 32 bits before the comparison:

```circom
component dobBits = Num2Bits(32);
dobBits.in <== dobDays;
component cutoffBits = Num2Bits(32);
cutoffBits.in <== cutoffDays;
```

`cutoffDays` is public and verifier-chosen, so it was the less exposed of the
two — it is range-checked anyway, because "the verifier is honest" is not a
constraint. Cost: **35 → 99 constraints**. Nothing downstream changed: the
public signal order (`[valid, cutoffDays, nonce, audienceHash]`) is untouched,
so `agePredicate.ts` and the wallet are unaffected.

### The gate bug this exposed (arguably the more important half)

The finding was reported and **the CI step passed anyway**. zkFuzz exits 0
unless the circuit fails to *parse*; a counterexample appears only in its stdout
report, so the `|| exit 1` guard could never fire. The job only went red because
the fuzz step hit a timeout on the *other* circuit. The step now greps the
report for `Counter Example` / `NOT SAFE` and fails on it.

A security gate that cannot fail is worse than no gate, because it is
load-bearing in exactly the way people assume it isn't.

### Verification

- Exploit script re-run after the fix: `REJECTED at witness generation -> Assert Failed. Error in template Num2Bits_0`.
- Honest round trip still passes: `public signals: [ '1', '14078', ... ] | proof verifies: true`.
- Two adversarial regression tests added (out-of-range `dobDays`, out-of-range `cutoffDays`) — `npm test` is now 141 tests, all passing, and they fail loudly if the range checks are removed.
- Full rebuild + phase-2 ceremony re-run against the real `_14` ptau after the constraint-count change.

### Not yet closed

`set_membership` has **not** been fuzzed to completion — run #17 timed out at
generation 21/500 on it. Its comparison surface is much smaller (`IsZero` over
the full field is range-independent, and `pathIndices` are already bit-
constrained), so the same class of bug is not expected, but "not expected" is
not "verified". The bounded CI budget in `zkfuzz.ci.json` is a smoke test; a
deep campaign against `set_membership` is owed before any production key.

---

## Fix 9 - Mix entropy sources on the key path (Coldcard class)

**Files:** `packages/core/src/crypto/entropy.ts` (new),
`packages/core/src/crypto/ed25519.ts`, `packages/core/src/crypto/hash.ts`,
`packages/core/test/entropy.test.ts`

**Prompted by:** the Coinkite/Coldcard theft of ~1,800 BTC (~$116M) in July
2026. Not a fix for a bug found in this codebase - a defence against the class
of bug, added because the class is fatal and silent.

### What happened there

Coldcard firmware v4.0.0 (March 2021) generated seeds from a weak software PRNG
instead of the hardware TRNG on the same board. The TRNG was never broken; it
simply left the code path. Every seed it produced was a well-formed key, every
signature verified, and the entropy space collapsed to roughly 2^40 - brute
forced offline, no malware, no physical access. Undetected for five years, then
7,300 addresses drained in under an hour.

### Why our previous position was not good enough

Every byte of randomness in this repo came from a single generator
(`node:crypto` `randomBytes` / `generateKeyPairSync`). That generator is sound,
and the audit found no `Math.random`, no seeded PRNG, no test backdoor. But
"one sound source" is exactly what Coinkite had, and the failure was not that
the source went bad - it was that a different source silently took its place.

The gap that made this concrete rather than theoretical: `apps/wallet` depends
on `@privacylayer/core`, and `core` imports `node:crypto`. **React Native has no
`node:crypto`.** The day the wallet ships, something must supply crypto, and the
usual React Native answer is a polyfill - the exact substitution that killed
Coldcard, in the exact place we generate holder keys.

### The change

1. **Mixing.** `collectSeed()` derives key material from EVERY registered source at once, SHA-256 over a name-tagged, length-prefixed concatenation. If any single source is sound, the output is sound - so one path degrading cannot weaken a key.
2. **Fail closed.** Fewer than two sources, a source that throws, wrong length, a stuck (all-identical) source, or two sources returning identical bytes: all refuse to produce key material. A missing generator is a crash, never a downgrade.
3. **Full-width draws.** Every source is drawn at 256 bits regardless of the request, so a 16-byte salt is mixed from no less material than a key - and the stuck-source check has enough bytes to be meaningful.
4. **Nonces and salts too.** `randomBytes`/`randomSalt` route through the same mixer. A weak consent-receipt salt makes the blinded transparency log guessable; a weak presentation nonce makes replay predictable. Same class, same defence.
5. **Platforms ADD sources.** A React Native build registers a StrongBox/Secure-Enclave source and it is mixed WITH the OS CSPRNG, never substituted for it. "We have good hardware" is what Coldcard could say the whole time.

### What this does NOT do, stated plainly

It does not detect a source with a small seed space. **No output test can** - a
PRNG seeded with 40 bits produces output that passes every statistical test
there is; the weakness lives in the seed space, invisible downstream. Health
checks catch a source that is DEAD, never one that is merely SMALL. Mixing is
the defence against small; the health checks only stop us folding in bytes we
can prove are worthless.

### Verification

- **Known-answer test**: with both sources fixed, the seed is pinned to a constant. This fails the moment any other byte source reaches the key path - the exact regression Coinkite shipped, and the test that would have failed their CI in March 2021.
- Code-path assertions: every registered source is provably consumed; changing one source changes the key.
- Nine fail-closed tests covering each refusal above.
- Collision canary: 2,000 real keys, all distinct.
- 15 new tests; suite 184 -> 199, typecheck clean, demo unaffected.

### Still open

The wallet's React Native entropy source does not exist yet, because the native
keystore does not (backlog 2.4). What has changed is the failure mode: a wallet
build that forgets to register a real source now throws instead of silently
accepting a polyfilled `Math.random`.

---

## Audit findings — status

| # | Finding | Severity | Status |
|---|---|---|---|
| 2 | `verifyPresentation` passes with no trust registry | Critical | ✅ Fixed (Fix 1) |
| 4 | Trust registry accepts entries from anyone | Critical | ✅ Fixed (Fix 2) |
| 6 | Revocation fails open when list omitted | High | ✅ Fixed (Fix 1) |
| 1 | Credentials are bearer tokens (no holder binding) | Critical | ⛔ Open — needs a design decision on link secrets (BBS+). `scripts/audit-poc.ts` still demonstrates it. |
| 3 | Issuer service mints credentials without auth | Critical | ✅ Fixed (Fix 5) — `/credential-offer` and `/admin/revoke` gated; `/credential` intentionally left open, see Fix 5 for why |
| 5 | `verifyInclusion` validates against the proof's own root | High | ✅ Fixed (Fix 6) — caller must supply a trusted `expectedRoot`; see Fix 6 for the adjacent consistency-proof limitation this surfaced |
| — | `age_gte` comparator inputs unconstrained → forgeable age proof | Critical | ✅ Fixed (Fix 8) — found by zkFuzz in CI run #17, not by the source audit |
| — | Key generation depended on a single entropy source (Coldcard class) | Hardening | ✅ Fixed (Fix 9) — mixed sources, fail-closed, known-answer pinned |
| — | Ephemeral issuer key (new DID every restart) | Medium | ✅ Fixed (Fix 4) |
| — | `did:web` issuer identity (domain-proof of name) | — | ✅ Fixed (Fix 3) |

### The impersonation-chain fixes (prioritised track)

A separate numbering used in discussion, focused specifically on stopping a
scammer from registering a fake institution name:

| | Fix | Effort | Status |
|---|---|---|---|
| 1 | Fail-closed verifier defaults | ~2h | ✅ Done |
| 2 | Authenticate registry writes | ~1h | ✅ Done |
| 3 | `did:web` issuer + resolver (domain proves the name) | ~1 day | ✅ Done — hybrid `liveWithFallback` policy, mismatch fails closed, registry membership always mandatory |
| 4 | Stable issuer key (prerequisite for #3) | ~1h | ✅ Done |

All four impersonation-chain fixes are complete. Honest limit that remains true
regardless: `did:web` proves *control of a domain*, not that the domain is the
real institution (`kjsomaiya.ac.in` vs `kjsomaiya-verify.com`). Cryptography
proves domain control; the registry curates which domains are genuine — two
halves, both required, both now in place.
