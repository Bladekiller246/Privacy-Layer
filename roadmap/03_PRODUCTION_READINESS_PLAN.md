# 03 — Production Readiness Plan

> **The question this answers:** *"It works as a demo. What does it take before a
> real person can depend on it?"*
>
> Not a wish list. A **gate list** — things that must be true, with a way to tell
> whether each one is.

**Assumed reading:** [`../MEMORY.md`](../MEMORY.md) (what exists),
[`02_IMPLEMENTATION_AND_FUTURE_SCOPE.md`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md)
(how to build the missing parts).

---

## Contents

1. [The honest gap: demo vs production](#1-the-honest-gap-demo-vs-production)
2. [What "production" means here](#2-what-production-means-here)
3. [The six phases](#3-the-six-phases)
4. [Phase 1 — Stop the bleeding](#phase-1--stop-the-bleeding-weeks-13)
5. [Phase 2 — Make state real](#phase-2--make-state-real-weeks-48)
6. [Phase 3 — Make keys real](#phase-3--make-keys-real-weeks-916)
7. [Phase 4 — Build the actual products](#phase-4--build-the-actual-products-months-59)
8. [Phase 5 — Earn trust](#phase-5--earn-trust-months-812)
9. [Phase 6 — Operate](#phase-6--operate-ongoing)
10. [The mobile product in detail](#10-the-mobile-product-in-detail)
11. [The web product in detail](#11-the-web-product-in-detail)
12. [Everything else: other surfaces](#12-everything-else-other-surfaces)
13. [The production gate checklist](#13-the-production-gate-checklist)
14. [Team, time, and cost](#14-team-time-and-cost)

---

## 1. The honest gap: demo vs production

Start by being precise about the distance. This table is the whole document in
miniature.

| Dimension | Today | Production needs | Gap |
|---|---|---|---|
| **Correctness** | 184 tests pass, 6 attacks rejected, verified | Same, plus external audit | **Small** ✅ |
| **Data durability** | All in memory; restart = total loss | Durable, backed up, recoverable | **Large** 🔴 |
| **Key custody** | Raw seeds in env vars | HSM/KMS, ceremony, rotation | **Large** 🔴 |
| **Wallet keys** | Software, interface only | Secure Enclave / StrongBox + attestation | **Large** 🔴 |
| **Trusted setup** | One dev contribution | Public multi-party ceremony | **Large** 🔴 |
| **Unlinkability** | Claimed in design, not delivered | BBS+ | **Large** 🟡 |
| **Availability** | One process, no restart policy | HA, health checks, autoscaling | **Medium** 🟡 |
| **Observability** | `console.log` | Metrics, tracing, alerting, SLOs | **Medium** 🟡 |
| **Interop** | Self-contained | OpenID4VCI/VP, SD-JWT VC | **Medium** 🟡 |
| **Mobile app** | Logic tested; UI is a scaffold | Shipped on both stores | **Large** 🔴 |
| **Legal** | Design aligns with DPDP | Reviewed, DPIA, terms, policy | **Large** 🔴 |
| **Support** | None | Docs, status page, incident process | **Medium** 🟡 |

**The good news, and it's genuinely good:** the *hard* column — correctness — is
already strong. Most projects at this stage have impressive infrastructure around
broken cryptography. This one has the opposite problem, which is much easier to
fix. The verified attack rejections in [`../MEMORY.md`](../MEMORY.md) §6 are real.

**The blunt version:** roughly **9–12 months with a small team** to a credible
production launch. Anyone telling you 3 months has not read the key-management
section.

---

## 2. What "production" means here

For an identity system specifically, production means five things. Each is a hard
requirement, not a nice-to-have.

**1. It doesn't forget.**
A revoked credential stays revoked across restarts, deploys, and crashes. An
anchored Merkle root remains provable forever. *Revocation that forgets is a
security failure, not a bug.*

**2. Keys are protected proportionally to what they control.**
The issuer key can mint any credential from that institution. It belongs in an
HSM with an audit trail — not in `process.env`.

**3. Failure is graceful and honest.**
When the status list can't be fetched, verification **fails closed** and says
why. (The codebase already does this well — preserve it under load and outage,
which is where most systems quietly start failing open.)

**4. The claims match reality.**
If the README says unlinkable, presentations must be unlinkable. `docs/09` §3.6
records that claims have drifted three times already. In a demo that's
embarrassing; in production it's a misrepresentation.

**5. Someone is on call.**
An identity system that's down means people can't prove who they are. That's a
different severity class from a normal outage.

---

## 3. The six phases

```
Phase 1  Stop the bleeding      wk 1–3    Known-broken things
Phase 2  Make state real        wk 4–8    Persistence, backup, HA
Phase 3  Make keys real         wk 9–16   KMS, hardware, ceremony
Phase 4  Build the products     mo 5–9    Mobile app, web SDK, consoles
Phase 5  Earn trust             mo 8–12   Audit, compliance, transparency
Phase 6  Operate                ongoing   SLOs, on-call, incidents
```

Phases 4 and 5 overlap deliberately — audits take calendar time you should spend
building.

---

## Phase 1 — Stop the bleeding (weeks 1–3)

Everything in [`02_...`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md) §3. Summarised as
gates:

| Gate | Test |
|---|---|
| Folder renamed, `npm run` works | `npm run typecheck && npm test && npm run demo` all pass verbatim |
| Node 22 | `npm test` (not the workaround) reports 184 tests |
| Registry key persists | Two starts with the same `REGISTRY_SEED` → identical DID |
| demo-web hardened | `GET /nope` → JSON 404 with security headers |
| CORS vars documented | Every `process.env.*` in services appears in `.env.example` |
| `_sd` padded | 2-claim and 9-claim credentials have identical `_sd` length |
| Housekeeping done | Dead code removed, test scripts added, PoCs relocated |

**Exit criterion:** the repository has no known-broken items, and a new
contributor can clone and run everything from `README.md` without workarounds.

---

## Phase 2 — Make state real (weeks 4–8)

### 2.1 Persistence

Per [`02_...`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md) §3.4. **This is the
phase's centre of gravity — everything else waits on it.**

**Gate:** the kill-and-restart test. Append a leaf, record the root, `SIGKILL`
the process, restart, and prove the original inclusion proof still verifies
against the recorded root.

**Storage choice:**

| Option | When | Notes |
|---|---|---|
| **SQLite** | Start here | One file, zero ops, fast, easy backup. Fine to millions of rows. |
| **Postgres** | When you need HA | Multiple app instances, managed backups, replication |
| **Trillian** | If the log is the product | Consistency proofs and sharding already solved (#140) |

**Recommendation: SQLite → Postgres.** Design behind the `Store` interface so the
swap is one implementation file. Don't start with Postgres; you'll spend a week
on infrastructure you don't need yet.

### 2.2 Consistency proofs

Per [`02_...`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md) §3.5.
**Gate:** an inclusion proof taken at log size 10 reconciles with the root at
size 1,000. Without this, on-chain anchoring is decorative.

### 2.3 Backup and restore

- **Automated daily backups**, encrypted at rest.
- **A restore drill, actually performed.** ← *An untested backup is not a backup.
  Schedule this; most teams discover their backups are broken during the
  incident.*
- **Point-in-time recovery** for the consent log specifically — it is
  append-only, so a bad restore is detectable via consistency proofs.

**Gate:** restore from backup into a clean environment and pass the full test
suite against the restored data.

### 2.4 High availability

- Two or more instances of each service behind a load balancer.
- **Careful:** the in-memory rate limiter is per-process
  ([`service-hardening/src/index.ts`](../packages/service-hardening/src/index.ts)),
  so N replicas means N× the limit. The code is honest about this. Move to a
  shared store (Redis) or accept it explicitly and document the effective limit.
- Health/readiness endpoints (`/health` exists; add `/ready` that checks the
  database).
- **Graceful shutdown**: drain connections, finish in-flight requests.

**Gate:** kill one instance under load; zero failed requests.

### 2.5 Observability

Replace `console.log` with something you can operate:

- **Metrics** (Prometheus): request rate, latency percentiles, error rate,
  verification pass/fail counts, log size, rate-limit hits.
- **Tracing** (OpenTelemetry): follow one issuance across services.
- **Structured logs** (JSON). **Keep the existing pseudonymised-IP discipline** —
  [`auditLog`](../packages/service-hardening/src/index.ts) hashes IPs with a
  per-process salt, and its comment explains exactly why. Do not let an APM
  vendor's default agent quietly undo that.
- **Alerting**: error rate, latency, disk, certificate expiry, anchor failures.

**⚠️ Privacy constraint that will bite you:** most observability tooling captures
request bodies and IPs by default. For this product that is a **PII leak in the
one place you promised there wouldn't be one.** Configure redaction explicitly
and verify it before going live.

**Gate:** a dashboard showing the golden signals, and one alert that has actually
fired in a drill.

---

## Phase 3 — Make keys real (weeks 9–16)

### 3.1 KMS-backed service keys

Per [`02_...`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md) §4.4.
**Gate:** production config contains no private key material — only KMS
identifiers. Verified by grepping the deployed environment.

### 3.2 Key ceremony for the issuer root

A documented, witnessed generation of the issuer's root key:
- Air-gapped machine, freshly imaged
- Multiple witnesses, video recorded
- Key generated **inside** the HSM, never exported
- Split custody of any recovery material
- Signed attestation from each participant
- Published public key + fingerprint

**Gate:** the runbook exists, the ceremony happened, the transcript is published.

### 3.3 Public trusted-setup ceremony

Per [`02_...`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md) §4.3.
**This is non-negotiable.** With one dev contribution, whoever ran it can forge
every age proof forever, undetectably. The security argument depends entirely on
this being done properly.

**Gate:** ≥10 independent external participants, published transcript,
independently verified, vkey hash pinned on-chain matching `ageGteVkeyHash()`.

### 3.4 Wallet hardware keys + attestation

Per [`02_...`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md) §4.1 and §4.2.
**Note the architectural decision required there** (Secure Enclaves do ECDSA, not
Ed25519) — resolve it before writing the native modules, not after.

**Gate:** keys on a real device are non-exportable and biometric-gated; the
issuer refuses an emulator.

### 3.5 Key rotation

- Documented rotation schedule per key type.
- did:webvh (#90) so verifiers can follow issuer key history.
- A tested rotation procedure — **rehearsed, not just written.**

**Gate:** rotate the issuer key in staging; credentials issued before and after
both verify.

---

## Phase 4 — Build the actual products (months 5–9)

See §10 and §11 for detail. Summary of gates:

| Product | Gate |
|---|---|
| **Mobile wallet** | Shipped on Play Store + App Store, passes OWASP MASVS |
| **Verifier SDK** | Ten-line integration works on web, iOS, Android; hosted endpoint live |
| **Issuer console** | An institution can bulk-issue 5,000 credentials and revoke one |
| **Interop** | A third-party OpenID4VP wallet completes a presentation against us |

---

## Phase 5 — Earn trust (months 8–12)

### 5.1 External security audit

**Non-negotiable for an identity product.** Scope:
- The cryptographic core
- The ZK circuits (specialist firm — this is a distinct skill)
- The mobile app
- The infrastructure

Budget: a meaningful five-figure sum in USD for a credible firm. **Publish the
report, including findings.** A published audit with fixed findings builds far
more trust than a private clean bill of health.

### 5.2 Legal and compliance

| Item | Why |
|---|---|
| **DPDP Act 2023 compliance review** (#187) | Primary market; architecture aligns unusually well — get it certified |
| **GDPR DPIA** (#188) | If EU users |
| **Terms of service + privacy policy** | And the privacy policy can be remarkably short — *there is very little to disclose*, which is itself the marketing |
| **Governance framework** (#198) | Who may be an issuer? Who audits them? Technology answers none of this |
| **Insurance** | Cyber liability, professional indemnity |

**Gate:** a lawyer has signed off; the compliance mapping is published.

### 5.3 Transparency

- **Reproducible builds** (#175) — for a wallet holding identity keys, this is
  close to essential. "Here's the source" means nothing if nobody can confirm the
  binary matches.
- **Signed releases** via Sigstore (#147).
- **Public status page.**
- **Published incident history**, including the embarrassing ones.
- **A `security.txt`** and a real disclosure process (`SECURITY.md` already sets
  the tone well).

### 5.4 Claims discipline

Per `docs/09` §3.6 and [`../MEMORY.md`](../MEMORY.md) §7.20: a
**claim → code → test → CI evidence** matrix, updated in the same PR as the code.
Drift has happened three times. A checklist beats good intentions.

**Gate:** `docs/11_STATUS_MATRIX.md` exists, and a CI check fails if a claimed
feature has no linked test.

---

## Phase 6 — Operate (ongoing)

**SLOs** (start conservative, tighten with data):

| Service | Availability | Latency (p99) |
|---|---|---|
| Verification API | 99.9% | < 200ms |
| Issuance API | 99.5% | < 1s |
| Status list (CDN) | 99.99% | < 50ms |

**On-call:** a rotation, a runbook per alert, defined severity levels.
**Sev-1 for an identity system:** users cannot prove who they are. Treat it as
you would a payment outage.

**Incident process:** detect → mitigate → communicate → post-mortem → publish.
**Blameless, and public where it affected users.**

**Capacity planning:** the status list grows with credentials issued; the consent
log grows forever (append-only). Model both.

---

## 10. The mobile product in detail

### 10.1 Current state

- ✅ [`walletCore.ts`](../apps/wallet/src/walletCore.ts) — protocol logic, tested
- ⚠️ `app/` — RN scaffold: App.tsx, HomeScreen, ConsentScreen
- ❌ No Expo project scaffolded, no native modules, nothing shipped

### 10.2 Technology decision

**Recommendation: React Native + Expo**, and the reason is specific — the crypto
logic is already TypeScript and shared with the backend and the demo. A native
rewrite duplicates it, and duplicated crypto drifts. That is the actual risk, not
performance.

**Where you *must* go native:**
- Secure Enclave / StrongBox key generation and signing
- ZK proof generation (mopro/rapidsnark, #66)
- Camera QR scanning (Expo Camera is fine)
- Biometric prompts (Expo LocalAuthentication is fine)

**Bridge design:** keep native modules narrow. Native does key operations and
proving; everything else stays in `walletCore.ts`. That keeps one implementation
of the protocol, which is the whole point.

### 10.3 Build order

| Step | What | Effort |
|---|---|---|
| 1 | Scaffold Expo, wire existing screens, use software keys | M |
| 2 | Real credential storage (encrypted SQLite via `aead.ts`) | M |
| 3 | QR scanning + deep links (`openid-credential-offer://`) | M |
| 4 | Native secure keystore | L |
| 5 | Native ZK proving | L |
| 6 | Recovery flows (add device, guardians, recovery key) | L |
| 7 | Polish: onboarding, empty states, errors, accessibility | L |
| 8 | Store submission | M |

### 10.4 Mobile-specific requirements

- **Offline-first.** Presentation must work with no network — status lists cached,
  proofs generated locally. *This is a genuine differentiator over every
  server-side identity check.*
- **Background refresh** for status lists — but see the timing-correlation caveat
  in survey #130.
- **Push notifications** for recovery events (needed by the veto window).
- **`FLAG_SECURE`** on Android to block screenshots of credential screens (#177).
- **Biometric re-auth** before any presentation.
- **App lock** after inactivity.
- **Accessibility**: screen reader support, dynamic type, contrast. An identity
  app that excludes people with disabilities from proving who they are is a
  serious failure, not a polish item.
- **Localisation**: Hindi and major regional languages for the Indian market.

### 10.5 Store submission realities

Budget calendar time for these; they surprise teams:

- **Apple** will ask what the app does with identity data. The answer — "it never
  leaves the device" — is good, but prepare the documentation.
- **Google Play** data-safety declarations are extensive.
- **Both** will scrutinise a biometric-using identity app more than a typical app.
- **Export/crypto declarations** are required in both stores.
- Expect **2–4 weeks** for first approval including rejections.

---

## 11. The web product in detail

### 11.1 Three distinct web surfaces

| Surface | Who | What |
|---|---|---|
| **Verifier integration** | Businesses | "Verify with PrivacyLayer" on their site |
| **Issuer console** | Institutions | Issue and revoke credentials |
| **Web wallet** ⚠️ | Individuals | Browser-based wallet — *see the warning* |

### 11.2 Verifier integration

**Two mechanisms, and the second is the future:**

**A. QR / deep link (works today, everywhere)**
Website shows a QR; the wallet scans it; presentation returns via the backend.
Works now, works on desktop, works cross-device.

**B. Digital Credentials API (#119) — the strategic bet**
```js
const result = await navigator.credentials.get({
  digital: { providers: [{ protocol: "openid4vp", request: presentationRequest }] }
});
```
The browser mediates and shows a wallet picker — exactly the passkeys UX. **This
is how web credential verification goes mainstream.** Build the adapter now with
QR fallback; the API is arriving.

**Deliverables:**
- A JS SDK (thin wrapper over
  [`verifier-sdk`](../packages/verifier-sdk/) that runs in a browser)
- A hosted verification endpoint (so customers run no infrastructure)
- Drop-in button components (React, Vue, plain JS)
- A dashboard: check volume, pass rates, cost — **and conspicuously no personal
  data**

### 11.3 Issuer console

A normal web app, with these specifics:
- Credential type designer (define schema and claims)
- Single and bulk issuance (CSV → 5,000 QR codes / emails)
- Revocation with confirmation and audit trail
- **Admin auth must be strong** — this console can mint credentials. OAuth 2.1 +
  DPoP (#115), hardware 2FA required, and **dual control for bulk operations.**
- Branding customisation

### 11.4 Web wallet — ⚠️ read before building

A browser-based wallet is the most-requested feature and **the most dangerous.**

**The problem:** browser key storage cannot match a phone's Secure Enclave.
IndexedDB keys are extractable by any XSS. The security model is fundamentally
weaker, and the user cannot tell the difference from the UI.

**If you build it anyway:**
- Use **WebAuthn/passkeys** (#155) as the key substrate — hardware-backed, and
  the browser already handles it properly. Do not roll your own key storage.
- Restrict it to **low-assurance credentials**; refuse high-value ones by policy,
  enforced issuer-side via assurance levels.
- **Label the assurance level in the UI**, visibly.

**Recommendation: don't build it in v1.** Ship the browser *verification*
experience (Digital Credentials API) instead — that's where the web leverage is.
The wallet belongs on the phone, where the hardware is.

---

## 12. Everything else: other surfaces

| Surface | Value | Effort | Verdict |
|---|---|---|---|
| **Browser extension** | Bridges desktop web to phone wallet before the Digital Credentials API lands | M | **Worth it** — a good stopgap |
| **Desktop wallet** (Electron/Tauri) | Same key-storage weakness as web wallet | L | Skip |
| **Point-of-sale / kiosk SDK** | Offline age verification at a shop counter — NFC tap, no network | L | **Strong use case** for age verification |
| **Smart card** | Government ID form factor | XL | Only for a government contract |
| **Wearables** | Novelty | L | Skip |
| **Voice assistants** | Terrible fit for consent | — | No |
| **API-only integration** | Server-to-server credential exchange | M | **Yes** — enterprise wants this |
| **Embedded SDK for super-apps** | Wallet inside another app (a bank app, say) | L | **High leverage** — solves distribution |
| **WhatsApp / chat bot issuance** | Enormous reach in India | M | **Worth exploring** for issuance UX |

**The two worth serious attention:** the **embedded SDK** (distribution is the
hardest problem — riding inside an app users already have solves it) and the
**offline POS/kiosk** flow (offline presentation is a genuine technical
differentiator that server-side identity checks structurally cannot match).

---

## 13. The production gate checklist

Copy this. Nothing ships until every box is checked.

### Security
- [ ] External security audit complete, findings fixed, report published
- [ ] ZK circuits audited by a specialist firm
- [ ] Public trusted-setup ceremony, ≥10 independent participants, transcript published
- [ ] All service keys in HSM/KMS; no key material in any config or env
- [ ] Wallet keys hardware-backed and biometric-gated on both platforms
- [ ] Issuer-side attestation rejects software-only keystores
- [ ] Penetration test of the deployed services
- [ ] `security.txt` published and disclosure process tested with a real report
- [ ] Rate limiting effective across replicas (not per-process)
- [ ] Every admin endpoint uses DPoP or equivalent, not bare bearer tokens

### Correctness and durability
- [ ] Kill-and-restart test passes for all three services
- [ ] Backup restore drill performed successfully in a clean environment
- [ ] Merkle consistency proofs implemented and tested
- [ ] Anchored roots verifiable against the current log state
- [ ] Test coverage measured with a floor enforced in CI
- [ ] W3C VC test suite passing
- [ ] Interop verified against ≥1 third-party wallet and ≥1 third-party verifier

### Operations
- [ ] SLOs defined and instrumented
- [ ] Alerting configured; every alert has a runbook
- [ ] On-call rotation staffed
- [ ] Incident process documented and rehearsed
- [ ] Status page live
- [ ] Observability configured to redact PII — **verified, not assumed**
- [ ] Capacity model for status-list and consent-log growth

### Product
- [ ] Mobile app on both stores
- [ ] Consent screen user-tested for comprehension (#178)
- [ ] Accessibility audit passed
- [ ] Localised for target markets
- [ ] Recovery flows tested with real users losing real devices
- [ ] Offline presentation works with no network

### Legal
- [ ] DPDP compliance review complete
- [ ] DPIA complete (if EU)
- [ ] Terms and privacy policy published
- [ ] Governance framework defined (who may issue, who audits)
- [ ] Insurance in place

### Honesty
- [ ] Status matrix exists; every public claim maps to a test
- [ ] README accurately states what is and isn't implemented
- [ ] Known limitations documented publicly (the current docs do this well — keep it)

---

## 14. Team, time, and cost

### Minimum viable team

| Role | Why |
|---|---|
| **Backend / cryptography engineer** | Services, core, BBS+ |
| **Mobile engineer** (RN + some native) | The wallet is the product |
| **DevOps / SRE** | Deployment, observability, on-call |
| **Product / design** | The consent screen decides whether this works |
| **Part-time: security consultant** | Reviews, audit liaison |
| **Part-time: legal** | DPDP, governance, terms |

**Four full-time people minimum.** Two can do it, slower, with more risk.

### Timeline

| Phase | Duration | Cumulative |
|---|---|---|
| 1 — Stop the bleeding | 3 weeks | 3 wk |
| 2 — Make state real | 5 weeks | 2 mo |
| 3 — Make keys real | 8 weeks | 4 mo |
| 4 — Build the products | 5 months | 9 mo |
| 5 — Earn trust | overlaps | 12 mo |
| 6 — Operate | ongoing | — |

**~12 months to a credible production launch.** Compressible to ~9 with a larger
team; not compressible below that, because audits and store review are calendar
time you cannot buy your way out of.

### Cost drivers

| Item | Notes |
|---|---|
| **Salaries** | Dominant cost by a wide margin |
| **Security audit** | Meaningful five figures USD for a credible firm; ZK circuits audited separately |
| **Infrastructure** | Genuinely small — these are stateless services and a CDN-served static file. See [`04_DEPLOYMENT_GUIDE.md`](04_DEPLOYMENT_GUIDE.md) |
| **Chain costs** | Small: one anchor transaction per batch, not per event. That's the design paying off |
| **Legal** | DPDP review, governance framework, terms |
| **App store fees** | Nominal annual developer accounts |
| **Insurance** | Varies with coverage |

**Get real quotes before using any of these numbers externally.** Audit pricing
in particular varies enormously by firm and scope.

**The cheap part is the infrastructure**, and that is not an accident — it is a
direct consequence of storing no personal data. That fact belongs in the business
case ([`05_SCALING_AND_BUSINESS_MODEL.md`](05_SCALING_AND_BUSINESS_MODEL.md)),
not just the engineering plan.

---

## Where to go next

→ **[`04_DEPLOYMENT_GUIDE.md`](04_DEPLOYMENT_GUIDE.md)** — how to actually put
this somewhere, assuming no prior deployment experience.
→ **[`05_SCALING_AND_BUSINESS_MODEL.md`](05_SCALING_AND_BUSINESS_MODEL.md)** — who
pays for all this.
