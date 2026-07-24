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

- `npm run typecheck` — clean across the monorepo.
- `npm test` — **62/62 pass**, including 10 new regression tests (2 fail-closed,
  2 registry-auth, 6 stable-key).
- Live registry returns 503 / 401 / 200 as tabled above.
- Demo happy path verifies and discloses only `degree`; all six attacks are still
  rejected with the expected reason strings.

---

## Audit findings — status

| # | Finding | Severity | Status |
|---|---|---|---|
| 2 | `verifyPresentation` passes with no trust registry | Critical | ✅ Fixed (Fix 1) |
| 4 | Trust registry accepts entries from anyone | Critical | ✅ Fixed (Fix 2) |
| 6 | Revocation fails open when list omitted | High | ✅ Fixed (Fix 1) |
| 1 | Credentials are bearer tokens (no holder binding) | Critical | ⛔ Open — needs a design decision on link secrets (BBS+). `scripts/audit-poc.ts` still demonstrates it. |
| 3 | Issuer service mints credentials without auth | Critical | ⛔ Open — planned |
| 5 | `verifyInclusion` validates against the proof's own root | High | ⛔ Open — planned |
| — | Ephemeral issuer key (new DID every restart) | Medium | ✅ Fixed (Fix 4) |
| — | `did:web` issuer identity (domain-proof of name) | — | ⛔ Open — "Fix 3", the anti-impersonation fix |

### The impersonation-chain fixes (prioritised track)

A separate numbering used in discussion, focused specifically on stopping a
scammer from registering a fake institution name:

| | Fix | Effort | Status |
|---|---|---|---|
| 1 | Fail-closed verifier defaults | ~2h | ✅ Done |
| 2 | Authenticate registry writes | ~1h | ✅ Done |
| 3 | `did:web` issuer + resolver (domain proves the name) | ~1 day | ⛔ Next (needs a decision: registry-pinned key vs live domain fetch) |
| 4 | Stable issuer key (prerequisite for #3) | ~1h | ✅ Done |

> Honest limit to keep in mind for #3: `did:web` proves *control of a domain*,
> not that the domain is the real institution (`kjsomaiya.ac.in` vs
> `kjsomaiya-verify.com`). The end state is cryptography proving domain control
> **plus** the registry curating which domains are genuine — two halves, both
> required.
