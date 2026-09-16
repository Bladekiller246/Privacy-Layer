# 13 — Integration Architecture: Plugging Into Systems That Already Exist

**Written:** 2026-09-13 · **Applies to commit:** `27e4a48`
**Status:** design only. **No code was changed to produce this document.**
**Prerequisite:** [`12_FUTURE_UPGRADE_PLAN.md`](12_FUTURE_UPGRADE_PLAN.md) §2 (the strategic reframe).

---

## The question this document answers

> "This project is no longer just a separate personal thing. It can't stay an
> island. **How does it integrate with the systems that already exist?**"

That is the correct question, and it is the one the existing documentation never
asks. Every design document in [`docs/`](.) describes the system from the inside.
This one describes its **edges** — the places where it has to touch software
written by people who have never heard of it and have no reason to care.

### Contents

1. [The core insight: nobody will rewrite their auth for you](#1-the-core-insight-nobody-will-rewrite-their-auth-for-you)
2. [The five integration surfaces, ranked by adoption cost](#2-the-five-integration-surfaces-ranked-by-adoption-cost)
3. [The OIDC bridge — the main event](#3-the-oidc-bridge--the-main-event)
4. [The India rail: Aadhaar, DigiLocker, and age](#4-the-india-rail-aadhaar-digilocker-and-age)
5. [The email problem: what happens when Google deletes you](#5-the-email-problem-what-happens-when-google-deletes-you)
6. [The cloud problem: data on someone else's servers](#6-the-cloud-problem-data-on-someone-elses-servers)
7. [The enterprise profile: BEL, and any company like it](#7-the-enterprise-profile-bel-and-any-company-like-it)
8. [Where blockchain actually belongs](#8-where-blockchain-actually-belongs)
9. [Integration decision table](#9-integration-decision-table)

---

## 1. The core insight: nobody will rewrite their auth for you

### 1.1 Count the changes

Here is what a website must do today to accept a verifiable credential, using
the current state of the art:

1. **Choose a wallet ecosystem** — and bet on the right one.
2. **Learn OpenID4VP** — a new protocol, with a new mental model.
3. **Handle new credential formats** — SD-JWT VC, mdoc, W3C VC, each with its own
   parsing and its own signature suites.
4. **Change their user model** — from `users.email` as the primary key to
   something DID-shaped, which touches their database, their support tooling,
   their analytics, and their billing.

**Four changes, one of which is a schema migration.** This is why SSI adoption
outside government mandates is close to zero. It is not that the technology is
bad. It is that the *ask* is enormous and the benefit accrues mostly to the user,
not to the party doing the work.

### 1.2 The adapter thesis

> **Meet systems where they are. The wallet may be novel; the integration must be
> boring.**

Every organisation that has authentication already has a way to add an
**identity provider**. Keycloak has it. Okta has it. Microsoft Entra has it.
Auth0, Authentik, Zitadel, Django, Rails, Laravel, Spring Security, Next.js —
all of them. It is a configuration screen with three fields: issuer URL, client
ID, client secret.

So the integration is not "adopt SSI". The integration is **"add an identity
provider"** — a task their team has done before, that takes an afternoon, and
that requires them to learn nothing about decentralized identity at all.

**Everything novel happens behind that boring interface.**

### 1.3 The price of the thesis, stated honestly

A bridge is a translation layer, and translation layers leak. Putting an OIDC
front end on a zero-PII system creates a component that, if built carelessly,
**becomes exactly the centralized observer the project exists to eliminate**. §3.3
is entirely about not doing that, and it is the most important subsection in this
document.

---

## 2. The five integration surfaces, ranked by adoption cost

| # | Surface | What the RP does | RP effort | Reach today | Status here |
|---|---|---|---|---|---|
| **1** | **OIDC bridge** | Adds an identity provider | **~1 hour** | Everything with SSO | ❌ Not built — **Tier B1** |
| **2** | **Browser Digital Credentials API** | ~20 lines of JS: `navigator.credentials.get()` | **~1 day** | Chrome 141+, Safari 26+ | ❌ Not built — **Tier B4** |
| **3** | **SAML bridge** | Adds a SAML IdP | ~1 day | Legacy enterprise, universities, government | ❌ Not built |
| **4** | **SCIM provisioning** | Points their IdP at our SCIM endpoint | ~1 day | Enterprise user lifecycle | ❌ Not built — **Tier D4** |
| **5** | **Direct SDK** | Learns OpenID4VP, handles formats, changes user model | **weeks** | Anyone willing | ✅ **Built** — [`packages/verifier-sdk`](../packages/verifier-sdk) |

The project has built **surface 5 — the one with the highest adoption cost — and
none of the other four.** The existing `verifier-sdk` is genuinely good; its
"10-line integration" example is real. But those ten lines still assume the RP has
already solved items 1–4 of §1.1.

**Surfaces 1 and 2 are where the next six months should go.**

### 2.1 A note on surface 2 (the browser API)

This is newer and less known than it should be. The W3C **Digital Credentials
API** shipped stable in **Chrome 141 and Safari 26 (September 2025)**, with
Firefox implementation work landing in 149. It gives a website a native browser
call to request a credential — the browser mediates, shows a native picker, and
the site never touches a wallet SDK.

Two protocol notes that decide implementation work:

- **Chrome** supports **OpenID4VP 1.0** (which can carry SD-JWT VC, mdoc, or
  W3C VC) **and** the direct ISO 18013-7 Annex C mdoc binding.
- **Safari** supports **`org-iso-mdoc` only.**

Which is why [12 §3.2](12_FUTURE_UPGRADE_PLAN.md#32-the-decision-that-matters-most-credential-format)
concludes that **without an mdoc adapter, PrivacyLayer is unreachable from Safari**,
and why the W3C FedID WG's decision at TPAC 2025 to hardcode exactly three
protocols (OpenID4VP, OpenID4VCI, ISO 18013-7 Annex C) is the interop target to
build against.

---

## 3. The OIDC bridge — the main event

### 3.1 What it is

A service that **speaks OpenID Connect to the relying party** and **speaks
OpenID4VP / PrivacyLayer to the wallet**. To the RP it is an ordinary identity
provider. To the wallet it is an ordinary verifier.

```
 ┌──────────┐   1. standard OIDC redirect   ┌─────────────────────┐
 │ Existing │ ────────────────────────────▶ │   OIDC BRIDGE       │
 │   App    │                               │ (packages/          │
 │ (Django, │ ◀──────────────────────────── │   oidc-bridge)      │
 │  Rails,  │   6. id_token (JWT)           │                     │
 │  Next.js,│                               │  /.well-known/      │
 │  Keycloak│                               │    openid-config    │
 │  client) │                               │  /authorize         │
 └──────────┘                               │  /token             │
      ▲                                     │  /jwks.json         │
      │ The app changes NOTHING.            │  /userinfo          │
      │ It already knows how to be          └───────┬─────────────┘
      │ an OIDC client.                             │
      │                              2. presentation request (signed)
      │                              5. verify via verifier-sdk
      │                                             │
      │                                             ▼
      │                                    ┌─────────────────┐
      └────────────────────────────────────│  User's Wallet  │
             4. user approves disclosure   │  (phone / DC    │
             3. wallet authenticates the   │   API / card)   │
                request BEFORE disclosing  └─────────────────┘
```

**The critical property:** the app on the left is unmodified. It does not know
verifiable credentials exist. It receives an `id_token` with claims, exactly as
it would from Google.

### 3.2 The flow, step by step

| Step | What happens | Which existing code does it |
|---|---|---|
| 1 | RP redirects to `/authorize?client_id=…&scope=openid age_over_18&nonce=…` | new |
| 2 | Bridge builds a **signed** presentation request — one claim per requested scope, each with a stated purpose | [`verifier-sdk` `buildPresentationRequest`](../packages/verifier-sdk/src/index.ts) — **already throws if any claim lacks a purpose** |
| 3 | Request reaches the wallet: QR, deep link, or `navigator.credentials.get()` | new transport; [`walletCore.respondToRequest`](../apps/wallet/src/walletCore.ts) already authenticates the request *before* disclosing |
| 4 | User approves. Wallet returns a VP — or a Groth16 proof for a predicate like `age ≥ 18` | existing |
| 5 | Bridge runs the **full 5-stage verification pipeline** | [`verifier-sdk.verifyPresentation`](../packages/verifier-sdk/src/index.ts) — binding → issuer signature → trust registry → revocation → disclosure reconstruction |
| 6 | Bridge mints an `id_token` and completes the OIDC dance | new |

Note how much of this already exists. The bridge is mostly **protocol plumbing
around a verification core that is finished and tested.** That is why it is
achievable in Tier B rather than being a rewrite.

### 3.3 The PII boundary — the part that must not be got wrong

**A careless bridge destroys the project's central property.** It sits between
every user and every RP; if it stores anything, it becomes a database of who
logged in where — the exact artefact PrivacyLayer exists to prevent.

Five rules, all non-negotiable:

#### Rule 1 — The `sub` claim must be pairwise, never global

OIDC requires a stable subject identifier. The obvious implementation is to put
the user's DID in `sub`. **That would be a correlation disaster**: every RP would
receive the same identifier, and two RPs comparing logs could trivially link
accounts — reintroducing the global identifier that Aadhaar-as-login already
demonstrates the harm of.

Instead, derive a **pairwise pseudonymous identifier (PPID)**:

```
sub = base64url( HMAC-SHA256( key = bridge_secret,
                              msg = holder_did ‖ client_id ) )
```

Same user + same RP → same `sub` forever (so the RP's account model works).
Same user + different RP → **unlinkable** values.

This composes with what the wallet already does: [`walletCore.relationshipFor`](../apps/wallet/src/walletCore.ts)
issues a **pairwise DID per counterparty**, so in the common case the bridge
never even sees one identifier across two RPs. The HMAC is defence in depth for
the cases where it does.

> **Consequence to design around:** `bridge_secret` must be stable (rotating it
> logs everyone out of everything) and must be per-deployment. Two deployments
> must never share it, or their PPIDs correlate.

#### Rule 2 — Stateless by construction

The bridge holds: a signing key, the trust registry snapshot, and short-lived
in-flight authorization state (nonce → pending request, TTL measured in minutes).

It holds **no user table**. No `users`, no `logins`, no `sessions` beyond the
OIDC code exchange window. If a `SELECT` could ever answer "which RPs has this
person used", the bridge is built wrong.

#### Rule 3 — Attributes pass through; they are never stored

Claims go from the presentation into the `id_token` and are then gone. The
bridge is a **pipe, not a profile store**. `/userinfo` re-derives from the
current token or returns nothing — it must never read from a persisted profile,
because there isn't one.

#### Rule 4 — Logs record that verification happened, never what was disclosed

[`service-hardening`'s `auditLog`](../packages/service-hardening) already
implements the correct discipline: a **per-process salted IP pseudonym**, so logs
answer *"were we attacked?"* and never *"who connected?"* The bridge inherits
this unchanged. Log the outcome and the reason code; never the claim values,
never the DID, never the PPID.

#### Rule 5 — Fail closed, like the rest of the codebase

Registry unreachable → refuse, don't assume trusted. Status list unavailable →
refuse, don't assume valid. Unknown `client_id` → refuse. This is already the
house style throughout the repository; the bridge must not be the exception.

### 3.4 Deployment topology, and why it decides the privacy properties

**This is the decision that determines whether the bridge helps or hurts.**

| Topology | Who runs it | What they can see | Verdict |
|---|---|---|---|
| **RP-hosted** — a container the RP deploys next to their app | The relying party | Only their own users' logins — **which they can see anyway**, because they're the RP | ✅ **The only acceptable default** |
| **Shared SaaS** — we host one bridge for many RPs | Us | **Every login by every user at every RP** | ❌ **A super-IdP. This is Google.** Never build it |
| **User-hosted** | The user | Nothing leaks | 🔬 Ideologically ideal, practically unusable |

Ship the bridge as **a Docker image the RP runs**, with a documented "this
container stores nothing" property and a test that proves it (start it, run 100
logins, assert the data directory is empty).

> **The trap worth naming out loud:** the shared-SaaS version is the one with the
> obvious business model. It is also the one that recreates the surveillance
> intermediary the entire project is a reaction against. Note it in the business
> plan ([`roadmap/05`](../roadmap/05_SCALING_AND_BUSINESS_MODEL.md)) as an
> explicit anti-goal, before someone proposes it as a revenue idea.

### 3.5 Integrating with specific stacks

**Keycloak / Okta / Entra / Auth0 — as an upstream IdP.** All support
"identity brokering": adding an external OIDC provider that federates in. The
organisation keeps its existing IdP as the front door; PrivacyLayer becomes one
more login button. No app changes at all, and it degrades gracefully — if the
bridge is down, password login still works.

Keycloak deserves particular attention: it has been shipping **OpenID4VCI
support behind the `oid4vc-vci` feature flag**, with configuration moved into the
admin UI and HAIP conformance work as of the 26.7.0 release. It is still marked
experimental, but it means **Keycloak can act as a credential issuer**. For an
enterprise that already runs Keycloak, the integration story becomes remarkably
short: Keycloak issues employee credentials; PrivacyLayer verifies them.

**Legacy SAML.** Do **not** hand-roll SAML. It is an XML signature format with a
long history of subtle, catastrophic parsing vulnerabilities (XML signature
wrapping, canonicalization confusion, entity expansion). Put Keycloak in front of
the OIDC bridge and let it do the SAML translation. Keycloak's SAML
implementation is battle-tested; a new one would not be.

**Plain apps with no IdP.** The `verifier-sdk` path already covers this
(surface 5), and remains the right answer for teams who want direct control.

---

## 4. The India rail: Aadhaar, DigiLocker, and age

### 4.1 Why this is the highest-value credential to build

Two reasons, one technical and one regulatory.

**Technical:** age is the ideal first credential. It is a single bit, universally
needed, and the naive implementations are all terrible — uploading an ID to a
liquor delivery app, or letting a third-party verifier build a database of who
proved their age where. The gap between "what exists" and "what should exist" is
enormous and legible to a non-technical person in one sentence.

**Regulatory, and this is the important one:** the **DPDP Rules 2025** (notified
November 2025) require, for any user under 18, that a platform obtain
**verifiable parental consent** — and Rule 10 describes the mechanism as a
**virtual token mapped to the identity and age details of the parent**, held via
a **digital locker service provider**.

Read that mechanism description again. *A virtual token, mapped to verified
identity and age attributes, held in a user-controlled locker, presented to a
platform.* **That is a verifiable credential.** The regulation has described this
project's architecture without naming it.

And it has a deadline: **substantive compliance lands 14 May 2027.** Every EdTech
company, gaming platform, and social app operating in India needs an answer
before then. That is a demand-side forcing function of a kind SSI projects almost
never get.

> This is the strongest strategic argument in the entire plan: **there is a legal
> deadline creating buyers for exactly the thing this codebase already does.**

### 4.2 The architecture (the part that makes it privacy-preserving)

The naive version — app asks for Aadhaar, user uploads, app stores it — is what
exists today and it is a data-breach generator. Here is the version worth
building:

```
 ┌──────────────┐
 │    UIDAI     │  Signs the offline eKYC XML / Aadhaar-app QR.
 │              │  ★ Is never contacted again after this step.
 └──────┬───────┘
        │ user downloads their OWN signed document
        ▼
 ┌──────────────┐
 │    USER      │  Supplies it, once, to an issuer they choose
 └──────┬───────┘
        ▼
 ┌───────────────────────────────────────────────────────┐
 │  PRIVACYLAYER ISSUER  (packages/issuer-service)        │
 │  1. Verify UIDAI's digital signature on the document   │
 │  2. Extract ONLY the date of birth                     │
 │  3. Issue a credential: { ageOver18: true }            │
 │  4. ★ DISCARD the XML. Never write it to disk.         │
 │     Not the name. Not the address. Not the number.     │
 └──────┬────────────────────────────────────────────────┘
        │ credential → user's phone
        ▼
 ┌──────────────┐      Groth16 proof: "DOB ≤ cutoff"     ┌──────────┐
 │    WALLET    │ ────────────────────────────────────▶  │ WEBSITE  │
 │              │      Reveals: one bit.                  │          │
 └──────────────┘      Not the DOB. Not the Aadhaar.      └──────────┘
                       Not the name.

 ★★ UIDAI never learns which website asked.
    The website never learns the Aadhaar number.
    The issuer never learns where the credential was used.
```

The two starred properties are the whole point, and **both already hold in this
codebase**: the "issuer never observes verification" property is architectural
(there is no phone-home path in the verification pipeline), and the `age_gte`
circuit with its 99 constraints already proves `dobDays ≤ cutoffDays` while
revealing neither.

**What is new is only step 1–4: an adapter that parses and signature-checks a
UIDAI document.** That is a contained piece of work in `packages/issuer-service`.

### 4.3 Three tiers of integration, and which one you can actually build

This is where most projects in this space go wrong, because the legal constraints
are not obvious from the technical documentation.

| Tier | Mechanism | What you need | Can you build it? |
|---|---|---|---|
| **T0 — Offline verification** | User supplies their own UIDAI-signed **Offline eKYC XML/ZIP** or the **Aadhaar app's signed QR**. You verify UIDAI's signature offline | **Nothing.** No licence, no UIDAI relationship, no network call to UIDAI | ✅ **Yes — build this** |
| **T1 — DigiLocker-mediated** | User consents in DigiLocker; you pull the issued document via API | DigiLocker partner onboarding (requester registration) | ⚠️ Feasible, needs a formal application |
| **T2 — Aadhaar authentication** | Live OTP/biometric/face auth against UIDAI | **AUA/KUA licensing**, ASA connectivity, audits, and a permitted purpose | ❌ A compliance regime, not a feature |

**T0 is the whole product.** It requires no relationship with anybody, works
offline, and produces exactly the same end-user result. The newer Aadhaar app
(launched April 2025, replacing mAadhaar) makes it materially better: it
generates a **digitally signed QR where the user selects which fields to share** —
which is itself a small step toward selective disclosure, and a natural input to
our issuer.

**The legal ground rules** (and these are the ones to get a lawyer to confirm
before writing code — this is engineering guidance, not legal advice):

- Aadhaar Act §57, which private parties once relied on, was **struck down in
  *Puttaswamy* (2018)**; the 2019 amendments restored only narrow, voluntary
  routes. The general position is that **private entities cannot perform Aadhaar
  authentication** without specific permission.
- **Offline verification is the deliberately open path** — it is what the
  offline eKYC XML exists for.
- **Never store the Aadhaar number.** Not hashed, either — see §8.5 on why
  hashing a low-entropy identifier does not anonymise it.
- Under DPDP, the derived `ageOver18` credential contains far less personal data
  than the source document, which is the compliance argument in one line.

### 4.4 Implementation notes

| Item | Where | Note |
|---|---|---|
| XML/QR signature verification | new `packages/aadhaar-adapter` | UIDAI signs with an X.509 cert; verify the chain, check validity, pin the root |
| Issuance | [`issuer-service/src/issuer.ts`](../packages/issuer-service/src/issuer.ts) | Reuse `resolveIssuerSeed` and the existing offer/redeem flow. The transport-agnostic domain logic is already separated — that separation pays off here |
| Discard discipline | the adapter | Parse in memory, extract DOB, **never** touch the filesystem. Add a test asserting no write occurs |
| Credential shape | new schema | `ageOver18: boolean` + `credentialStatus`. Consider also `ageOver21`, `ageOver65` as separate booleans rather than exposing DOB |
| Revocation | existing | [`BitstringStatusList`](../packages/core/src/status/statusList.ts) — 131,072 entries of herd privacy, already built and tested |
| Refresh | design decision | An `ageOver18` credential is true forever once true. An `ageUnder18` one expires continuously. Prefer positive thresholds |

---

## 5. The email problem: what happens when Google deletes you

### 5.1 The failure chain, traced properly

The concern raised is exact and worth spelling out completely, because most
people underestimate how far it propagates.

Suppose Google terminates an account — for a Terms violation, an automated
fraud-detection false positive, an inactivity policy, or no stated reason at all,
with an appeal process that is a form and a wait.

```
  Gmail account terminated
        │
        ├──▶ ❌ Cannot receive magic links     → locked out of every
        │                                        passwordless service
        ├──▶ ❌ Cannot do password reset       → locked out of every
        │                                        password service too
        ├──▶ ❌ "Sign in with Google" dies     → every federated account,
        │                                        instantly, everywhere
        ├──▶ ❌ Recovery email on OTHER        → those accounts are now
        │        accounts points at a dead        unrecoverable as well
        │        address
        └──▶ ❌ 2FA backup codes were emailed  → the fallback is gone too
        │
        ▼
  Total, cascading, unappealable identity loss.
```

The concrete example raised — **an AI service that authorizes via email** — is
representative, not special. Anthropic's Claude, like most SaaS, treats the email
address as the account identifier and the email inbox as the recovery channel.
If the inbox dies, the subscription is not "cancelled" so much as **orphaned**:
the account still exists, still bills, and can no longer be reached or proven.

### 5.2 The root cause: one string doing three jobs

An email address is simultaneously:

| Job | What it means | Who should control it |
|---|---|---|
| **Identifier** | "This account is me" | **You** |
| **Authentication channel** | "Prove it by receiving this code" | **You** |
| **Communication channel** | "We'll send you receipts here" | Whoever you like |

All three are welded to one string, and **that string is owned by a third party
who can revoke it unilaterally.** You are a tenant of your own identity.

This is the same structural flaw as a centralized IAM system — the thing
[`SIH_26125_ANALYSIS.md`](SIH_26125_ANALYSIS.md) §1 identifies as the "single
point of failure" — just distributed across the consumer internet instead of
inside one company.

### 5.3 The fix: separate the three jobs

| Job | Replacement | Property gained | Status in this codebase |
|---|---|---|---|
| **Identifier** | A **DID** — a public key you control | Nobody can revoke a key they don't hold | ✅ [`did/didKey.ts`](../packages/core/src/did/didKey.ts) |
| **Authentication** | A **signature** over a fresh challenge | No inbox required, no shared secret, no phishable code | ✅ [`packages/login-sdk`](../packages/login-sdk) |
| **Communication** | A **declared, swappable endpoint** — email, push, whatever | Changing it does not touch the account | ⚠️ Conceptually present; needs a profile |
| **Recovery** | **Guardians + policy delay**, not an inbox | No single third party can lock you out | ✅ [`recovery/policy.ts`](../packages/core/src/recovery/policy.ts), [`recovery/rotation.ts`](../packages/core/src/recovery/rotation.ts) |

Note how much of this is **already built**. `packages/login-sdk` implements "sign
in with your own key" as a `PresentationRequest` with `requested: []` and a VP
with zero credentials — reusing the same audited binding primitive as credential
presentation rather than inventing a second one. And critically,
`verifyDidAuthForAccount` keys the account on **`policy.subject`, never on the
signing DID** — which is precisely what stops the account from dying with the
phone.

**The login half of this problem is solved in code today.** What is missing is
the bridge (§3) that would let an existing service consume it.

### 5.4 The realistic migration path for an existing service

Telling a company "replace email with DIDs" gets a no. Here is the version that
gets a yes, because every step is independently valuable and backward compatible:

| Step | Change | Risk | User-visible benefit |
|---|---|---|---|
| **1** | Add DID login as an **optional extra factor** via the OIDC bridge | None — additive | "Sign in without a password" |
| **2** | Let users **link** a DID to their existing account | None | An extra recovery route |
| **3** | Allow the account to **survive an email change** — email becomes an attribute, not the key | Low — an internal schema change: `users.did` becomes primary, `users.email` becomes a nullable contact field | "Change your email without losing anything" |
| **4** | Allow email to be **removed entirely**; recovery moves to guardians | Medium — needs new recovery UX | "No company can lock you out" |

Steps 1–2 need no schema change at all. **Step 3 is the one that actually fixes
the problem**, and it is a single-column migration plus a foreign-key change —
small, well-understood work that most teams could do in a sprint.

### 5.5 Honest limits

A responsible version of this argument has to state what it does *not* fix:

- **You still need a communication channel.** A DID does not receive your
  receipts. It makes the channel *swappable*, not unnecessary.
- **An RP can still ban you.** Self-sovereign identity means nobody can take your
  *identity*; it does not mean nobody can refuse you *service*. Those are
  different, and conflating them oversells the technology.
- **`did:web` reintroduces a dependency.** If your identifier is
  `did:web:yourdomain.com`, you depend on a registrar and a DNS provider — a
  smaller, more accountable dependency than Google, but real. `did:key` avoids it
  entirely but cannot rotate; **`did:webvh`** (formerly `did:tdw`, now at DIF) is
  the middle path: `did:web` plus a verifiable history and self-certifying
  identifiers, so control is provable across key rotations without a ledger.
  It is what the Swiss government profile selected for issuer and verifier
  identification, which is a meaningful signal for a method this young.
- **Passkeys solve half of this, and it's worth being precise about which half.**
  A passkey replaces the *authentication* step beautifully — it is phishing-
  resistant, hardware-backed, and already deployed everywhere. But a passkey is
  still **scoped to an account the provider owns**. Delete the account and the
  passkey is worthless. **Passkeys fix authentication; they do not fix
  identifier ownership.** That distinction is the entire argument for DIDs, and
  it should be made carefully rather than by dismissing passkeys — they are a
  complement, and the correct near-term UX for most users.

---

## 6. The cloud problem: data on someone else's servers

### 6.1 Start with what cannot be fixed

Google has your existing Gmail. That data is on their servers, indexed, backed
up, and subject to lawful-access requests. **No architecture anyone builds now
changes that.** Any document claiming otherwise is selling something.

What *can* be changed is whether **the next ten years of data** repeats the
pattern. There are three tools, and they are not equally powerful.

### 6.2 The three tools, in order of actual leverage

#### Tool 1 — Minimize. (By far the strongest, and already implemented.)

The most private data is the data that was never created. If a bar needs to know
you are over 18 and learns exactly one bit, there is no database to breach, no
retention policy to audit, and nothing to subpoena.

**This is what PrivacyLayer already does**, and it is the project's actual
answer to the cloud problem. Guarantee #6 — *no server-side PII, by construction*
— is not a storage strategy, it is the absence of a need for one.

> The insight worth internalising: **the answer to "Google has our data" is not
> "re-encrypt it." It is "stop generating it."** Encryption is the fallback for
> data that must exist.

#### Tool 2 — Encrypt client-side. (Strong, for data that must exist.)

For things that genuinely need storing — documents, credential backups, history —
encrypt on the device before upload. The provider holds ciphertext and holds no
key.

The relevant standards work is the **DIF / W3C CCG Encrypted Data Vault (EDV)**
and **Confidential Storage** specs: a storage provider that can hold, index and
serve data it *cannot view, analyse, aggregate, or resell*. The ecosystem is
moving — **Solid pods shipped a zero-knowledge encrypted "Vault" layer in 2026**,
with files encrypted in the browser before they leave the device — so this is now
a pattern with implementations, not just specs.

For this codebase, the natural shape is a `packages/vault` whose encryption key
is derived from the device key that already lives in the secure keystore. The
AEAD primitive already exists: [`crypto/aead.ts`](../packages/core/src/crypto/aead.ts)
(AES-256-GCM), explicitly documented as modelling "the layer above Secure Enclave
key wrapping."

**What encryption does not protect: metadata.** You can encrypt every message
body and still leak who talks to whom, how often, at what times, and how much.
For many threat models the metadata *is* the sensitive part. Say so plainly.

#### Tool 3 — Decentralize placement. (Weakest, and frequently counterproductive.)

Moving data from Google to a self-hosted server, IPFS, or a Solid pod changes
*who* holds it. That is worth something — jurisdiction, exit rights, no ad-tech
incentive — but on its own it is not privacy.

**Decentralization without encryption is usually worse, not better**, because you
have traded one professionally-secured operator for many amateur ones. Do tool 2
first, then tool 3.

### 6.3 What actually helps, by threat

| Threat | Minimize | Encrypt | Decentralize |
|---|---|---|---|
| Provider reads your content | ✅ nothing to read | ✅ ciphertext only | ⚠️ new provider can read it |
| Provider's breach leaks your data | ✅ | ✅ | ⚠️ depends entirely on the new host |
| Lawful access / subpoena | ✅ | ✅ content, ❌ metadata | ⚠️ shifts jurisdiction, doesn't remove the risk |
| Provider terminates your account | ✅ | ❌ | ✅ **this is where decentralization genuinely wins** |
| Provider profiles/ad-targets you | ✅ | ✅ | ✅ |
| Traffic analysis / metadata | ✅ | ❌ | ❌ |
| **You lose your own key** | ✅ | ❌ **catastrophic** | ❌ |

That last row is why this cannot be recommended casually. Client-side encryption
moves the failure mode from "Google saw my data" to "I lost everything forever."
Which is better — but only if recovery is solved first, which is
[document 14](14_CREDENTIAL_CARRIER_AND_RECOVERY.md)'s subject.

---

## 7. The enterprise profile: BEL, and any company like it

### 7.1 Should the SIH PS 26125 direction be implemented?

[`SIH_26125_ANALYSIS.md`](SIH_26125_ANALYSIS.md) is a strong document and its
conclusions hold. Its §10 recommends entering with a *privacy-preserving
superset* and keeping the codebases separate. Three refinements, given the
strategic framing in [doc 12 §2](12_FUTURE_UPGRADE_PLAN.md#2-the-strategic-reframe):

**1. Yes — but for a reason the analysis understates.** The analysis treats the
enterprise direction as a competition entry with reusable overlap. The stronger
argument is strategic: **an enterprise deployment is the only configuration where
the three-sided market has one participant.** Inside one company, HR is the
issuer, the door and the file server are the verifiers, and employees are the
holders. There is no cold start. It is the only way to get real users in 2026.

**2. "Separate codebases" should be "separate deployment, shared core."**
The analysis's §9.3 concern is exactly right — enterprise requirements will pull
per-user data toward the chain and erode the zero-PII invariant. But a hard fork
means every `core` security fix has to be applied twice, and one copy will rot.
The better control is a **dependency rule enforced in CI**:

> `packages/core` may never import from any enterprise package.
> Enterprise packages may import `core` freely.

Same guarantee, no duplicated maintenance.

**3. The differentiator is the audit trail, and it's already built.** Every other
team will build an `AuditLog` contract or log per-user events on-chain. Both are
privacy disasters and one is also expensive. This project already has the better
answer: **blinded commitments in a Merkle transparency log, roots anchored
on-chain.** An auditor gets an inclusion proof; the ledger reveals nothing. That
is a genuinely stronger design, it is already implemented and tested, and it is
an argument no competing team is positioned to make.

### 7.2 "No external systems required" — what that actually demands

The stated requirement is that it must work for any company **without requiring
anything external**. For a defence PSU that means literally air-gapped. This is a
real architectural constraint, and it rules things out:

| Requirement | Implication | What it rules out |
|---|---|---|
| No internet | Everything in one Compose file | ❌ Public chains, ❌ hosted IPFS/Pinata, ❌ cloud KMS, ❌ CDN-loaded anything |
| No external identity provider | Self-contained issuance | ❌ "Sign in with Google" of any kind |
| No external chain | Local validators | ✅ Besu QBFT, 4 nodes, zero gas, instant finality |
| No external storage | Local content store | ✅ Content-addressed local blobs; keep CID-compatible hashing so IPFS remains a later option |
| No external KMS | Local key storage | ⚠️ SoftHSM via PKCS#11 — same interface, so a real HSM drops in later without code changes |
| Auditable offline | Self-contained verification | ✅ Already true — the verifier never phones home |

```
  ┌──────────────────────────────────────────────────────────┐
  │  ONE docker-compose.yml — no internet required            │
  │                                                           │
  │  ┌────────────┐ ┌────────────┐ ┌────────────┐            │
  │  │ Issuer     │ │ Consent    │ │ Trust      │            │
  │  │ :4001      │ │ Manager    │ │ Registry   │            │
  │  └─────┬──────┘ │ :4002      │ │ :4003      │            │
  │        │        └─────┬──────┘ └─────┬──────┘            │
  │  ┌─────┴──────────────┴──────────────┴──────┐            │
  │  │ Postgres  ·  SoftHSM (PKCS#11)            │            │
  │  └───────────────────┬───────────────────────┘            │
  │  ┌───────────────────┴───────────────────────┐            │
  │  │ Besu QBFT · 4 validators · zero gas        │            │
  │  │   Anchor · RoleManager · AssetNFT          │            │
  │  └───────────────────┬───────────────────────┘            │
  │  ┌───────────────────┴───────────────────────┐            │
  │  │ Indexer → Postgres → Audit Explorer        │            │
  │  │   + /verify (re-derives from chain events) │            │
  │  └───────────────────────────────────────────┘            │
  └──────────────────────────────────────────────────────────┘
         ▲                                    ▲
         │ LDAP/AD sync (read-only)           │ OIDC bridge
         │ — their existing IAM stays         │ — their existing
         │   the HR source of truth           │   apps stay unchanged
```

### 7.3 Integrating with the IAM they already have

This is the part most blockchain-identity proposals get wrong: they arrive
proposing to **replace** Active Directory. No enterprise will do that, and the
proposal dies in the first meeting.

**Sit beside it instead:**

| Their system | Stays responsible for | PrivacyLayer adds |
|---|---|---|
| **Active Directory / LDAP** | Who works here; org chart; group membership | Reads it (read-only) as the issuance source of truth |
| **Their HR system** | Joiners, movers, leavers | Triggers credential issuance and revocation |
| **Their existing apps** | Everything they do today | Accept the OIDC bridge as one more IdP |
| **Their SIEM** | Security monitoring | Consumes the indexer's event stream |

So the integration is: **AD stays authoritative for identity; PrivacyLayer makes
authorization cryptographic and the audit trail tamper-evident.** Nothing is
taken away. That is a proposal an enterprise architect can actually approve.

Mechanically: an **LDAP read adapter** plus **SCIM 2.0** for lifecycle events.
When HR marks a leaver, SCIM deprovisions, which revokes the credential via the
existing status list. The revocation path already exists and is tested — only the
trigger is new.

### 7.4 Where the enterprise and consumer designs genuinely differ

Worth being explicit, so the boundary is defensible:

| Dimension | Consumer PrivacyLayer | Enterprise profile |
|---|---|---|
| Who controls the identity | The user, absolutely | The user holds keys; **the org governs roles** |
| Correlation | Actively prevented (pairwise DIDs) | **Acceptable** — an employer is *entitled* to know it's you |
| On-chain | Roots only | Roots + roles + asset tokens |
| Assets (NFTs) | **None. Ever.** | Core feature — see [14 §5.4](14_CREDENTIAL_CARRIER_AND_RECOVERY.md#54-where-nfts-are-genuinely-right) |
| Recovery | Guardians, user-driven | Admin-initiated, logged, org-driven |
| Trust registry | Federated | Single org, internally governed |

These are **different trust models**, and the reason the dependency rule in §7.1
matters: without it, "correlation is acceptable" leaks from the right column into
the left, and the consumer product quietly stops being what it claims.

---

## 8. Where blockchain actually belongs

### 8.1 The decision rule

Most confusion about integrating blockchain dissolves with one test. Put data on
a chain **only if all three are true**:

1. **Multiple mutually distrusting parties must agree it is true**, and no single
   one of them can be trusted to hold the record.
2. **It is small and contains no personal data.**
3. **Being unable to delete it is a *feature*, not a problem.**

Three yeses → chain. **Any no → use a database.** A database is faster, cheaper,
queryable, deletable, and does not need a consensus protocol.

### 8.2 Applying the rule to this project

| Candidate | (1) Distrust? | (2) Small & non-personal? | (3) Undeletable is good? | Verdict |
|---|---|---|---|---|
| Consent log **root** (32 bytes/epoch) | ✅ user vs service | ✅ | ✅ | ✅ **On-chain** |
| Trust registry **hash** + version | ✅ issuers vs verifiers | ✅ | ✅ | ✅ **On-chain** |
| Circuit **vkey hash** | ✅ prover vs verifier | ✅ | ✅ | ✅ **On-chain** |
| Individual consent receipts | ✅ | ❌ personal | ❌ DPDP erasure | ❌ Off-chain, blinded |
| Credentials | ❌ issuer is authoritative | ❌ | ❌ | ❌ On the user's device |
| DIDs | ❌ | ❌ **correlation oracle** | ❌ | ❌ `did:key` / `did:web` |
| Revocation lists | ⚠️ arguable | ✅ | ⚠️ | ⚠️ Off-chain, root anchored |
| Per-user audit events | ✅ | ❌ **catastrophic** | ❌ | ❌ **Never** |
| Enterprise asset tokens | ✅ within consortium | ✅ | ✅ | ✅ Enterprise profile only |
| Enterprise role grants | ✅ | ✅ if DID-hashed | ✅ | ✅ Enterprise profile only |

### 8.3 The finding

Run the table and exactly **three** items pass for the consumer product. Those
three are precisely what [`PrivacyLayerAnchor.sol`](../packages/contracts) already
stores: `consentRootOf[epoch]`, `trustRegistryHash` + version, and
`circuitVkeyHash[circuitId]`.

> **So the answer to "how do I integrate blockchain properly?" is: you already
> have. The correct next step is to add nothing.**

This is worth stating clearly because the instinct — "we should put more on the
chain, that's the point of using one" — is exactly backwards. **The ledger is a
notary of last resort, not a database.** Every item moved onto it is a permanent
public record that cannot be deleted when the law or the user requires it.

### 8.4 The anti-pattern table

| Anti-pattern | Why it fails |
|---|---|
| **DIDs on-chain** | A permanent public registry of who exists. Correlation oracle |
| **Credentials on-chain** | Personal data, permanently, publicly. Unfixable under DPDP/GDPR |
| **"Immutable audit log" of user actions** | Sounds like a feature, is a permanent public record of everyone's behaviour. The single most common mistake in this space |
| **NFT as identity** | Identity that can be sold or stolen as an asset. [14 §5](14_CREDENTIAL_CARRIER_AND_RECOVERY.md#5-nft-vs-verifiable-credential--the-decisive-comparison) |
| **Hash of PII on-chain** | See §8.5 — often not anonymous at all |
| **On-chain RBAC for consumers** | Every permission change costs a transaction and is publicly enumerable |
| **Chain availability gating verification** | If the RPC is down, nobody can log in. Verification must never require a live chain |

### 8.5 The subtlety worth understanding: hashing is not anonymising

A frequent claim is *"we only put hashes on-chain, so there is no personal data."*
**That is false whenever the input has low entropy.**

An Aadhaar number is 12 digits — 10¹² possibilities. A modern GPU computes
billions of SHA-256 hashes per second. **The entire Aadhaar space can be
exhaustively hashed in minutes.** Publishing `sha256(aadhaar_number)` on a public
chain publishes the Aadhaar number, permanently, to anyone willing to spend an
afternoon on it. The same applies to phone numbers, email addresses, dates of
birth, and PIN codes.

**The fix is a high-entropy random salt held off-chain** — and this codebase
already does it correctly: [`consent/receipt.ts`](../packages/core/src/consent/receipt.ts)
gives every receipt a random `salt`, explicitly so the logged hash is
unguessable. That is the pattern. Anything new that hashes personal data must
follow it, and reviewers should treat an unsalted hash of an identifier as a
finding, not a detail.

### 8.6 Practical anchoring mechanics

| Concern | Answer |
|---|---|
| **Cost** | One 32-byte write per epoch. Daily epochs = 365 transactions/year. On Polygon that is a rounding error; on Besu it is free |
| **Chain unavailable** | **Anchoring must be asynchronous and non-blocking.** Queue the root, retry, alert. Verification must never depend on a live RPC — the chain proves the *past* wasn't altered, it does not gate the present |
| **Key management** | `MEMORY.md` §7.15 flags that the anchor key comes from a raw env var. Put a **signer interface** in front of it so PKCS#11/KMS drops in without touching call sites |
| **Which chain** | Consumer: Polygon PoS (Amoy for test — **Mumbai is dead, shut down April 2024**). Enterprise: Besu QBFT. The `anchor-client` already abstracts this via ethers v6 |
| **Epoch design** | Already correct: monotonic, never overwritten, and the contract **reverts `StaleVersion` on rollback** |

---

## 9. Integration decision table

The one-screen summary.

| If you want to… | Build | Effort | Doc ref |
|---|---|---|---|
| Let any existing app accept PrivacyLayer logins | **OIDC bridge**, RP-hosted | L | §3 |
| Work in Chrome without an app install | **Digital Credentials API + OpenID4VP** | M | §2.1 |
| Work in **Safari** | **ISO mdoc adapter** — no alternative exists | L | §2.1, [12 §3.2](12_FUTURE_UPGRADE_PLAN.md#32-the-decision-that-matters-most-credential-format) |
| Work with legacy enterprise SSO | **Keycloak in front of the bridge** — never hand-roll SAML | M | §3.5 |
| Prove age in India, legally, today | **Offline Aadhaar eKYC XML → derived age VC (T0)** | M | §4.3 |
| Meet the **14 May 2027** DPDP children's-data deadline | Same, plus the Rule 10 virtual-token framing | M | §4.1 |
| Stop email being a single point of failure | **DID login via the bridge**, then the 4-step migration | M | §5.4 |
| Reduce cloud exposure | **Minimize first**; encrypt only what must exist | S→L | §6.2 |
| Deploy inside a company with no internet | **Air-gapped Compose + Besu QBFT + LDAP/SCIM adapter** | L | §7.2 |
| Integrate blockchain "properly" | **Nothing. It is already correct.** Resist additions | — | §8.3 |

---

## Where to go next

- **Cards, NFTs, key custody, recovery, loss** → [14_CREDENTIAL_CARRIER_AND_RECOVERY.md](14_CREDENTIAL_CARRIER_AND_RECOVERY.md)
- **The plan and the stack** → [12_FUTURE_UPGRADE_PLAN.md](12_FUTURE_UPGRADE_PLAN.md)
- **The enterprise problem statement in depth** → [SIH_26125_ANALYSIS.md](SIH_26125_ANALYSIS.md)
- **Age verification cryptography in depth** → [08_AGE_AND_LOGIN_IDENTITY.md](08_AGE_AND_LOGIN_IDENTITY.md)

---

*Design document. No code in this repository was modified to produce it.*
*Regulatory statements are engineering guidance, not legal advice — confirm with*
*counsel before anything touches a real Aadhaar number.*
