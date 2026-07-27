# 08 — Age Verification & Decentralized Login: An SSI Deep-Dive

> A production-grade, teach-from-scratch report covering two identity use cases
> built on the same Self-Sovereign Identity (SSI) machinery as the degree flow
> (see `06_DEGREE_TRUST_PERSPECTIVE.md`): **Age Verification (18+)** and
> **Decentralized Login** (an alternative to "Sign in with Google").
>
> **How to read this.** Every major concept appears twice: first as a plain
> analogy ("**In plain terms**"), then as the technical mechanism ("**Technically**").
> If you are new to SSI, read the analogies straight through and skim the
> technical blocks; if you are implementing, the technical blocks and the
> `Implementation` sections at the end are grounded in *this* codebase — real
> files, real classes, real functions.

---

## Table of contents

- [Part 0 — Foundations you need first](#part-0--foundations-you-need-first)
- [Part 1 — Age Verification (18+)](#part-1--age-verification-18)
  - [1.1 Why age verification is broken today](#11-why-age-verification-is-broken-today)
  - [1.2 What the website actually needs](#12-what-the-website-actually-needs-and-what-it-asks-for)
  - [1.3 The privacy toolbox](#13-the-privacy-toolbox-five-techniques)
  - [1.4 The actors and the vocabulary](#14-the-actors-and-the-vocabulary)
  - [1.5 The complete message flow](#15-the-complete-message-flow)
  - [1.6 Every cryptographic step, located exactly](#16-every-cryptographic-step-located-exactly)
  - [1.7 Stopping replay: challenge, nonce, timestamps, expiry](#17-stopping-replay-challenge-nonce-timestamps-expiry)
  - [1.8 Revocation without surveillance](#18-revocation-without-surveillance)
  - [1.9 Why the verifier never phones the government](#19-why-the-verifier-never-phones-the-government)
  - [1.10 Comparison: Aadhaar upload vs VC vs ZKP-VC](#110-comparison-aadhaar-upload-vs-vc-vs-zkp-vc)
  - [1.11 Attack analysis](#111-attack-analysis)
  - [1.12 How age verification fits THIS codebase](#112-how-age-verification-fits-this-codebase)
- [Part 2 — Decentralized Login](#part-2--decentralized-login) *(below, later section)*
- [Implementation plan for both](#implementation-plan-for-both) *(below, later section)*
- [Standards appendix](#standards-appendix) *(below, later section)*

---

# Part 0 — Foundations you need first

Before either use case, four ideas do all the heavy lifting. If you already read
the degree report, skim this; the age and login flows are the *same three actors*
and the *same three cryptographic tools* pointed at different claims.

## 0.1 The trust triangle

**In plain terms.** Every credential in the physical world has three roles.
A passport office **issues** your passport; **you hold** it in your pocket; an
airport **verifies** it. The airport never phones the passport office — it trusts
the document's security features. SSI is that exact triangle, made digital and
unforgeable.

```mermaid
flowchart LR
    I[Issuer<br/>vouches for a fact<br/>e.g. Government] -->|1. issues a signed credential| H[Holder<br/>owns & stores it<br/>e.g. You + your wallet]
    H -->|3. presents a proof| V[Verifier<br/>checks the proof<br/>e.g. a website]
    I -. "2. publishes its public key<br/>(via trust registry / did:web)" .-> V
    V -. "never contacts issuer per-check" .-x I
```

**Technically.** The **Issuer** signs a **Verifiable Credential (VC)** with its
private key. The **Holder** stores the VC in a **wallet**. The **Verifier**
checks the issuer's signature using the issuer's *public* key, which it obtains
once (from a trust registry or by resolving the issuer's DID) and caches. The
dotted line is the key insight repeated throughout this report: **trust flows
from the issuer's signature, not from a live call to the issuer.**

## 0.2 DIDs — identifiers nobody can take away

**In plain terms.** A DID (Decentralized Identifier) is like an email address
that *you* create and *only you* control — no company issues it, no company can
revoke it. It looks like `did:key:z6Mk…` or `did:web:kjsomaiya.ac.in`.

**Technically.** A DID resolves to a **DID Document** containing public keys. Two
methods appear in this codebase:

| Method | Looks like | Resolves by | Who can create it | Used for |
|---|---|---|---|---|
| `did:key` | `did:key:z6Mk…` | decoding the key *from the string itself* | anyone, instantly, offline | holders (pairwise), dev issuers |
| `did:web` | `did:web:kjsomaiya.ac.in` | fetching `https://…/.well-known/did.json` | whoever controls the domain | production issuers (the anti-impersonation property) |

In this repo, `packages/core/src/did/didKey.ts` implements `did:key`; `did:web`
is the planned "Fix 3" that binds an issuer's name to a domain it must prove it
controls.

## 0.3 The wallet — where keys and credentials live

**In plain terms.** The wallet is an app on your phone. It holds your private
keys (never leaving the phone's secure hardware) and your credentials, and it is
the *only* thing that can prove things on your behalf.

**Technically.** In this codebase the wallet's protocol logic is
`apps/wallet/src/walletCore.ts` — deliberately UI-agnostic so it is unit-testable
in Node and reusable by the React-Native app. It mints **pairwise DIDs** (a fresh
DID per relationship, so two verifiers cannot correlate you), stores credentials,
and builds presentations. Private keys in production live in the **Secure Enclave
/ StrongBox** and are non-exportable and biometric-gated.

## 0.4 The three cryptographic tools

Everything below is built from exactly three primitives. Learn these once.

| Tool | Plain analogy | What it guarantees | In this repo |
|---|---|---|---|
| **Digital signature** | a wax seal only the issuer's ring can make | *authenticity + integrity* — this came from the issuer and wasn't altered | Ed25519 (`crypto/ed25519.ts`), `eddsa-jcs-2022` data-integrity proofs (`vc/dataIntegrity.ts`) |
| **Cryptographic hash** | a fingerprint of data; changing one byte changes the fingerprint completely | *commitment* — you can prove a value later without revealing it now | SHA-256 (`crypto/hash.ts`), salted per-claim digests (`vc/selectiveDisclosure.ts`) |
| **Zero-knowledge proof (ZKP)** | proving you know a password without saying it | *predicate* — prove a statement (`age ≥ 18`) is true while revealing nothing else | Groth16 circuits (`packages/circuits/circuits/age_gte.circom`) |

The rest of this report is, in a sense, just these three tools arranged into
flows. Age verification leans hardest on the **ZKP**; login leans hardest on the
**signature**; both use **hashes** for commitments and revocation.

---

# Part 1 — Age Verification (18+)

## 1.1 Why age verification is broken today

**In plain terms.** Imagine a bar that, to check you're 18, photocopies your
entire passport — name, photo, passport number, nationality, exact birth date,
signature — and keeps the copy in a shoebox behind the counter. You'd never
accept that. Yet that is precisely what happens online today: to prove one bit of
information (`over 18: yes`), you hand over a document containing *dozens* of
sensitive facts, to a website you have no reason to trust, which stores it
somewhere you'll never see.

**Technically.** Current online age checks fall into three broken buckets:

1. **Self-declaration** ("I am over 18 ☑"). Zero assurance; a child clicks the box.
2. **Document upload** (Aadhaar, passport, driving licence photo). Strong
   assurance, catastrophic privacy: the verifier receives a full identity
   document and becomes a permanent custodian of it.
3. **Third-party age-estimation** (face scan, credit-card check). Introduces a
   new company that now tracks you, and is either inaccurate (face) or excludes
   people (credit card).

### The specific harms of document upload

| Harm | What actually happens |
|---|---|
| **Over-collection** | To learn `age ≥ 18` (one bit) the site receives DOB, name, photo, document number, address, gender — thousands of bits. |
| **Honeypot creation** | Every site now stores identity documents → becomes a breach target. Aadhaar/passport dumps are sold after breaches. |
| **Permanent linkability** | The document number (Aadhaar #, passport #) is a *stable identifier* across every site that saw it — perfect cross-site tracking key. |
| **Irreversibility** | You can rotate a password; you cannot rotate your date of birth or your face. A leaked DOB is leaked forever. |
| **Function creep** | Data collected "just for age" gets reused for marketing, profiling, or handed to data brokers. |
| **Exclusion** | People without the "right" document are locked out. |

### Why Aadhaar/passport/licence upload is *especially* bad

- **Aadhaar** is a national identity number linked to biometrics and a central
  database; uploading it to a random website exposes a government-grade
  identifier and often the full eKYC record.
- **Passport / driving licence** images contain machine-readable zones, document
  numbers, and often address — everything needed for identity theft.
- All three reveal your **exact date of birth**, when the website only needed a
  yes/no threshold.

> **The core disease:** the *proof mechanism* (show the whole document) is
> coupled to the *fact needed* (are you 18?). SSI's cure is to **decouple** them.

## 1.2 What the website actually needs — and what it asks for

**In plain terms.** A liquor-delivery site does not need to know you are *Asha
Verma, born 20 May 2004, living at 12 MG Road*. It needs to know one thing:
**"is this person at least 18?"** — a single true/false bit. Everything beyond
that bit is the site's *want*, not its *need*, and SSI refuses to serve wants.

**Technically — data minimization.** This is a legal and cryptographic principle
(GDPR Art. 5(1)(c); India's DPDP Act 2023 purpose limitation): collect the
minimum necessary for the stated purpose. This codebase *enforces* it at the API
boundary — the verifier SDK's request builder throws if a requested claim has no
stated `purpose`:

```
buildPresentationRequest → each claim MUST carry a purpose string, or it throws
```

There is a spectrum of "how little" you can reveal:

```mermaid
flowchart TB
    A["Level 0: Upload full document<br/>(DOB, name, photo, doc#)"] --> B
    B["Level 1: Reveal only the DOB claim<br/>(selective disclosure)"] --> C
    C["Level 2: Reveal a derived boolean<br/>age ≥ 18 = TRUE (predicate / ZKP)"] --> D
    D["Level 3: Unlinkable predicate<br/>ZKP + fresh proof per verifier"]
    style A fill:#fdecec,stroke:#e03131
    style B fill:#fff6e5,stroke:#f59e0b
    style C fill:#eafbf0,stroke:#2f9e44
    style D fill:#e7f5ff,stroke:#1c7ed6
```

- **Level 1 (selective disclosure)** still leaks the exact DOB — better than a
  full document, but a DOB is itself a strong identifier and reveals more than
  needed.
- **Level 2 (predicate proof)** reveals only `age ≥ 18 = true`. The DOB never
  leaves the wallet. **This is the target for age verification.**
- **Level 3** adds *unlinkability* so two sites can't tell it's the same person
  even by comparing notes. (Requires BBS+ derived proofs; see §1.3.)

## 1.3 The privacy toolbox — five techniques

These are the tools that make Level 2/3 possible. Each gets an analogy, then the
technical version, then where it lives in this repo.

### (a) Selective disclosure

**In plain terms.** A credential is like a form with many fields. Selective
disclosure lets you cover every field with your thumb except the one you choose
to show — while the issuer's seal still proves the whole form is genuine.

**Technically.** The issuer signs not the plaintext claims but a set of **salted
hashes** of each claim (`_sd` array). The holder later reveals only the
`[salt, name, value]` triples they choose; the verifier hashes them and checks
each digest is in the signed set. Anything not revealed is invisible — the
verifier only sees hashes it can't invert (salt makes brute-force infeasible).

In this repo: `packages/core/src/vc/selectiveDisclosure.ts`
(`packSubject`, `makeDisclosure`, `verifyDisclosures`). This is the **SD-JWT VC**
flavour.

### (b) Zero-knowledge proofs (ZKPs)

**In plain terms.** Imagine proving you're old enough to enter a club without
showing your ID — you step through a magic doorway that glows green only if you're
over 18, and the bouncer sees only the glow, never your birthday. A ZKP is that
doorway in maths form.

**Technically.** A ZKP proves a *statement about hidden data* is true, revealing
nothing but the statement's truth. For age: the statement is `dobDays ≤ cutoffDays`
where `dobDays` is private (your birth date) and `cutoffDays` is the public
"latest birth date that still counts as 18 today." The proof reveals only
`true`/`false`.

In this repo: `packages/circuits/circuits/age_gte.circom` — a **Groth16** circuit.
The JS reference that computes `cutoffDays` (calendar math, leap-year-correct) is
`packages/circuits/src/ageReference.ts`.

### (c) BBS+ signatures & anonymous credentials

**In plain terms.** An ordinary signature is the *same bytes* every time you show
it — like a tattoo that lets two shops recognise you as the same customer. A BBS+
signature lets your wallet generate a *fresh, different-looking* proof from the
same credential every single time, so no two showings can be linked.

**Technically.** BBS+ is a **multi-message signature** supporting *selective
disclosure* **and** *unlinkable derived proofs*: from one issuer signature the
holder derives a fresh proof per presentation that reveals a chosen subset (or a
predicate) and shares **zero correlatable bytes** with any other presentation.
This solves the linkability weakness of plain SD-JWT (where the issuer signature
is constant and acts like a tracking cookie).

In this repo: BBS+ (`bbs-2023` cryptosuite) is the **documented production
default** but is **not yet implemented** — `vc/dataIntegrity.ts` currently
implements only `eddsa-jcs-2022`. This is an important honesty point for the age
use case: today's rails are *linkable*; full unlinkability awaits the BBS+ rail.

### (d) SD-JWT VC

**In plain terms.** A widely-adopted, interoperable "envelope" format for a
selectively-disclosable credential — the format European digital-identity wallets
(EUDI) and many others speak.

**Technically.** SD-JWT VC = a JWT-based VC where claims are replaced by salted
digests (as in (a)), presented with the chosen disclosures. It is the **interop /
export rail** here — great for compatibility, but *linkable* (constant issuer
signature). Kept precisely for interop; BBS+ is preferred where unlinkability
matters.

### (e) W3C Verifiable Credentials Data Model 2.0

**In plain terms.** The agreed "grammar" for what a digital credential *is* — so
an issuer in India and a verifier in Germany mean the same thing by "credential,"
"issuer," "proof," "status."

**Technically.** The VC 2.0 data model defines `@context`, `type`, `issuer`,
`credentialSubject`, `validFrom/validUntil`, `credentialStatus`, and `proof`.
This repo's `packages/core/src/vc/types.ts` and `issue.ts` produce VC-2.0-shaped
credentials with a **Data Integrity** proof.

### How the five relate

```mermaid
flowchart TB
    VC["W3C VC 2.0<br/>(the data model)"]
    VC --> SD["Selective Disclosure<br/>(hash-based, per-claim)"]
    SD --> SDJWT["SD-JWT VC<br/>(interop format, LINKABLE)"]
    SD --> BBS["BBS+ derived proofs<br/>(UNLINKABLE, production default)"]
    VC --> ZK["ZKP predicates<br/>(age ≥ 18 without DOB)"]
    style BBS fill:#e7f5ff,stroke:#1c7ed6
    style ZK fill:#eafbf0,stroke:#2f9e44
```

For **age**, the ideal is `ZKP predicate` (reveal only the boolean) layered on an
`unlinkable` credential. This repo has the ZKP circuit today and the BBS+ rail
planned.

## 1.4 The actors and the vocabulary

One table, because every later section refers back to these precise words.

| Term | Plain meaning | Technical meaning | In this repo |
|---|---|---|---|
| **Issuer** | who vouches for your age | signs the age VC with its private key | `IssuerService` (`packages/issuer-service`) — would be a government / DigiLocker-style authority |
| **Holder** | you | controls the wallet keys and the credential | `Wallet` (`apps/wallet/src/walletCore.ts`) |
| **Verifier** | the website | builds a request, checks the proof | `verifier-sdk` (`verifyPresentation`) |
| **Trust Registry** | the list of real issuers | signed allow-list mapping issuer DID → name/role | `TrustRegistryClient` + `packages/trust-registry` |
| **Wallet** | your identity app | stores keys/credentials, derives proofs | `apps/wallet` |
| **Credential (VC)** | the signed "age card" | VC 2.0 with `_sd` digests + issuer proof | output of `issueCredential` |
| **Presentation (VP)** | what you show the site | holder-signed envelope bound to the request | `buildPresentation` (`presentation/openid4vp.ts`) |
| **Challenge / nonce** | a random one-time word the site says | random value the holder must sign, so old proofs can't be replayed | `request.nonce` (`createPresentationRequest`) |
| **Verification** | the site's checks | signature + trust + status + disclosure/predicate | `verifyPresentation` pipeline |

## 1.5 The complete message flow

Here is the whole journey, first as the storyline you asked for, then as a
sequence diagram, then broken into phases.

```
Government
   │  issues an Age/Identity VC (signs DOB + other claims)
   ▼
Wallet  (stores the VC + disclosures on-device)
   │
Website requests proof  ("prove age ≥ 18", sends a nonce)
   │
Wallet derives proof  (ZKP over the private DOB, bound to the nonce)
   │
Verifier checks proof  (valid ZKP + trusted issuer + not revoked)  → GRANT
```

### 1.5.1 Full sequence diagram

```mermaid
sequenceDiagram
    autonumber
    participant G as Issuer (Government)
    participant W as Wallet (Holder)
    participant S as Website (Verifier)
    participant R as Trust Registry
    participant SL as Status List (CDN)

    Note over G,W: PHASE A — Issuance (once, e.g. at DigiLocker onboarding)
    W->>G: request Age credential (authenticated, e.g. OpenID4VCI)
    G->>G: sign VC over salted digests of {dob, name, ...}<br/>allocate a status-list index
    G-->>W: signed VC + plaintext disclosures (over encrypted channel)
    W->>W: store VC + disclosures in secure storage

    Note over S,W: PHASE B — Presentation (every time, e.g. buying alcohol online)
    S->>W: PresentationRequest {predicate: age≥18, nonce, audience, purpose, expiry}<br/>(signed by the verifier)
    W->>W: verify request signature (is this really the site?)
    W->>W: compute cutoffDays (age math), build witness {dobDays(private), cutoffDays, nonce, audienceHash}
    W->>W: generate Groth16 proof  → proves dobDays ≤ cutoffDays
    W-->>S: VP { zk-proof, public inputs } bound to nonce+audience

    Note over S,R,SL: PHASE C — Verification (offline, no call to Government)
    S->>R: (cached) is issuer DID trusted for AgeCredential?
    S->>SL: (cached/herd) fetch status list, check revocation bit
    S->>S: verify Groth16 proof + nonce match + audience match + expiry
    S-->>W: LOGIN / PURCHASE GRANTED (learned only: age≥18 = true)
```

### 1.5.2 The three phases in words

**Phase A — Issuance (rare).** Happens once, out of band, when you enrol (e.g.
via a DigiLocker-style flow). The government issuer signs a credential containing
your date of birth (as a salted digest) and hands it to your wallet over an
encrypted channel (OpenID4VCI). After this, **the government is never contacted
again.**

**Phase B — Presentation (frequent).** Every time a site needs your age, it sends
a signed **PresentationRequest** carrying a fresh **nonce**. Your wallet verifies
the request is genuine, then generates a **zero-knowledge proof** that your hidden
DOB satisfies `age ≥ 18`, bound to that nonce and to that specific site.

**Phase C — Verification (instant, offline).** The site checks the ZK proof, that
the issuer is trusted (cached registry), and that the credential isn't revoked
(cached status list). All local maths — **milliseconds, no network round-trip to
the issuer.**

### 1.5.3 What crosses the network vs what stays home

```mermaid
flowchart LR
    subgraph Wallet["📱 Wallet (stays on device)"]
        DOB["date of birth (private)"]
        SEED["holder private key"]
        DISC["all other disclosures<br/>name, address, doc#"]
        VC["the full signed VC"]
    end
    subgraph Wire["🌐 Sent over the network"]
        PROOF["ZK proof bytes"]
        PUB["public inputs:<br/>cutoffDays, nonce, audienceHash"]
        BOOL["result: age ≥ 18 = TRUE"]
    end
    DOB -. "never leaves" .-> Wallet
    SEED -. "never leaves" .-> Wallet
    DISC -. "never leaves" .-> Wallet
    Wallet ==> Wire
    style DOB fill:#fdecec,stroke:#e03131
    style SEED fill:#fdecec,stroke:#e03131
    style Wire fill:#eafbf0,stroke:#2f9e44
```

**The punchline:** the only thing the website receives is a proof and a boolean.
Your birth date, name, document number, and keys **never leave the phone**.

## 1.6 Every cryptographic step, located exactly

You asked precisely where signatures happen, where hashes happen, where
selective disclosure happens. Here is the complete map, step by step, tied to the
functions in this repo.

### 1.6.1 At issuance — signatures and hashes

```mermaid
flowchart TB
    C["plaintext claims<br/>{dob, name, address}"] -->|"for each claim: makeDisclosure()"| D["salted disclosures<br/>[salt, 'dob', '2004-05-20']"]
    D -->|"SHA-256 each"| H["digests _sd = [h1, h2, h3] (sorted)"]
    H -->|"assemble VC 2.0 subject { _sd, _sd_alg }"| U["unsigned VC"]
    U -->|"canonicalize (JCS) → SHA-256 → Ed25519 SIGN"| P["issuer proof (proofValue)"]
    P --> VC["signed VC"]
    style H fill:#fff6e5,stroke:#f59e0b
    style P fill:#e7f5ff,stroke:#1c7ed6
```

- **HASH happens** in `makeDisclosure` / `packSubject`
  (`selectiveDisclosure.ts`): each claim → `SHA-256(base64url([salt, name, value]))`.
  The random salt (from `randomSalt`) makes the digest non-guessable.
- **SIGNATURE happens** in `addProof` (`vc/dataIntegrity.ts`): the *unsigned VC*
  (whose subject is only the `_sd` digest array, **never the plaintext**) is
  JCS-canonicalized, hashed, and **Ed25519-signed** with the issuer's key. Note
  the ordering: the issuer signs the *hashes*, which is exactly why revealing a
  subset later does not break the signature.

### 1.6.2 At presentation — the ZK proof (age path)

For age we do **not** disclose the DOB digest at all — we prove a predicate over
the hidden DOB. This is the ZKP path.

```mermaid
flowchart TB
    REQ["verifier request<br/>{nonce, audience}"] -->|"fieldFromString()"| FE["field elements<br/>nonce, audienceHash"]
    DOB["private DOB → toEpochDays()"] --> WIT
    TODAY["today + threshold → computeCutoffDays()"] --> WIT
    FE --> WIT["witness {dobDays*, cutoffDays, nonce, audienceHash}<br/>* = private"]
    WIT -->|"Groth16 prover (mopro/rapidsnark)"| PRF["ZK proof: dobDays ≤ cutoffDays"]
    style DOB fill:#fdecec,stroke:#e03131
    style PRF fill:#eafbf0,stroke:#2f9e44
```

- The wallet's `ageProofWitness` (`walletCore.ts`) calls `buildAgeGteWitness`
  (`ageReference.ts`): it converts the private DOB to `dobDays`, computes the
  public `cutoffDays` (leap-year-correct calendar math), and folds the request's
  `nonce`/`audience` into field elements.
- The circuit `age_gte.circom` proves `LessEqThan(dobDays, cutoffDays)` and binds
  `nonce`, `audienceHash` as **public inputs** (squared inside the circuit so the
  optimiser can't strip them). **`dobDays` is a private witness — it is never in
  the output and never on the wire.**

### 1.6.3 At presentation — the holder signature (binding)

Whether age is proved by ZKP or (for the selective-disclosure rail) by revealing
claims, the **presentation envelope** is holder-signed and bound to the request:

- `buildPresentation` (`presentation/openid4vp.ts`) attaches a proof with
  `challenge = request.nonce` and `domain = request.audience`, **Ed25519-signed by
  the holder's pairwise key**. This proves "the entity presenting this controls
  the holder DID, and this presentation was made *for this request*."

### 1.6.4 Summary table — where each primitive fires

| Step | Primitive | Function | Secret used | On the wire? |
|---|---|---|---|---|
| Claim commitment | SHA-256 hash + salt | `makeDisclosure` | — | only digests |
| Issuer vouches | Ed25519 signature | `addProof` (issuer key) | issuer private key | signature yes; DOB no |
| Age predicate | Groth16 ZKP | `age_gte.circom` | DOB (`dobDays`) | proof + booleans only |
| Presentation binding | Ed25519 signature | `buildPresentation` (holder key) | holder private key | VP proof yes |
| Request authenticity | Ed25519 signature | `createPresentationRequest` (verifier key) | verifier private key | request proof yes |

### 1.6.5 What stays inside the wallet — the complete list

- Date of birth (and every other unrevealed claim)
- The holder's private keys (Secure Enclave / StrongBox, non-exportable)
- The full signed VC and all disclosures
- The witness inputs to the ZK proof

**What leaves:** the ZK proof bytes, the public inputs (`cutoffDays`, `nonce`,
`audienceHash`), the holder-signed VP envelope, and the boolean result. Nothing
that identifies you beyond the pairwise DID you chose for this one site.

## 1.7 Stopping replay: challenge, nonce, timestamps, expiry

**The threat.** A valid proof is just bytes. If a website (or an eavesdropper)
could **replay** a proof you made earlier — or reuse one you made for site A at
site B — the whole thing collapses.

**In plain terms.** The website shouts a fresh random word ("banana-4718") and
says *"prove your age, and include this word."* Your wallet bakes that exact word
into the proof. A proof made yesterday (or for a different site) contains the
*wrong* word, so it's rejected. Every login uses a new word.

**Technically — four overlapping defenses**, all present in this codebase:

```mermaid
sequenceDiagram
    participant S as Verifier
    participant W as Wallet
    S->>W: request { nonce: "z9f3…", audience: "shop.example", expiresAt: T+120s, signed }
    W->>W: bind nonce + audience into the proof
    W-->>S: proof (challenge = nonce, domain = audience)
    S->>S: nonce matches? audience matches? not expired? request signature valid?
    Note over S: any mismatch → REJECT ("possible replay")
```

| Defense | Mechanism | Where in repo | Stops |
|---|---|---|---|
| **Nonce (challenge)** | verifier generates a random one-time value; holder must sign/bind it | `createPresentationRequest` (`randomSalt(24)`), checked in `verifyPresentationBinding` | replaying an *old* proof |
| **Audience binding** | proof is bound to the verifier's `client_id`/origin | `domain = request.audience` in `buildPresentation`; checked in binding | replaying A's proof at B |
| **Expiry** | request carries `issuedAt` + `expiresAt` (TTL, default 120s) | `expiresAt` in request; `verifyPresentationBinding` rejects if past | reusing a captured request later |
| **Request signature** | the request itself is signed by the verifier | `verifyPresentationRequest`; wallet refuses unsigned/tampered requests | a MITM rewriting the audience/nonce |

For the **ZKP path** specifically, the nonce and audience are **public inputs
bound inside the circuit** (`age_gte.circom`), so a proof is cryptographically
single-use and single-audience — you cannot detach the proof from its context.

> **One honest caveat carried from the audit:** the wallet currently derives the
> circuit's `nonce`/`audienceHash` field elements with a *non-cryptographic* fold
> (`fieldFromString` in `walletCore.ts`). Collisions there could weaken the ZK
> binding; production must use Poseidon or SHA-256-mod-field. Flagged as an open
> hardening item.

## 1.8 Revocation without surveillance

**The problem.** What if a credential must be cancelled — issued in error, or the
holder's key was compromised? The verifier needs to know "is this still valid?"
*without* the issuer learning who is being checked (which would recreate the
surveillance SSI is meant to kill).

**In plain terms.** Imagine a giant public bulletin board with a million numbered
light bulbs. Each credential owns one bulb. "Revoked" = bulb off. To check a
credential, you download the *entire* board and look at one bulb — the board's
owner has no idea *which* bulb you cared about. That's **herd privacy**.

**Technically — Bitstring Status List.** `packages/core/src/status/statusList.ts`
implements a `BitstringStatusList` of 131,072 bits (16 KiB, gzip+base64url),
served as a static file from a CDN. Each credential's `credentialStatus` points to
`{ statusListCredential (URL), statusListIndex }`. The verifier fetches the whole
list (revealing nothing about which index it wants) and reads one bit.

```mermaid
flowchart LR
    C["credential.credentialStatus<br/>{ list URL, index 8472 }"] --> V
    V["Verifier"] -->|"GET whole list (herd)"| CDN[("Status List CDN<br/>131,072 bits")]
    CDN -->|"16 KiB gzip"| V
    V -->|"read bit[8472]"| R{"0 = valid<br/>1 = revoked"}
    style R fill:#eafbf0,stroke:#2f9e44
```

### Where do Merkle trees come in?

Not for revocation — for the **consent log**. A separate concern: every
presentation mints a holder-signed **consent receipt**, and only a *blinded hash*
of it is appended to an append-only **Merkle transparency log**
(`packages/core/src/merkle/merkleTree.ts`). Only the Merkle **root** is anchored
on-chain — never per-user events. This gives the holder non-repudiable proof of
what they consented to, without a public per-user trail. (Revocation = status
list; consent audit = Merkle log. Two different trees for two different jobs.)

## 1.9 Why the verifier never phones the government

This is the property people find most surprising, so it deserves its own section.

**In plain terms.** When the airport scans your passport, it does **not** call the
passport office. It trusts the passport's tamper-proof features. Likewise, when
the liquor site checks your age proof, it does **not** call the government — it
checks the government's *signature*, which the government made *in advance*.

**Technically — three reasons, all decisive:**

1. **The signature is self-contained proof.** The issuer's Ed25519 signature over
   the credential is verifiable with the issuer's *public* key alone. The verifier
   obtains that key once (from the trust registry / `did:web`) and caches it. A
   live call would add nothing the signature doesn't already prove.
2. **Privacy.** If the verifier called the issuer per check, the **government would
   learn every site you visit** — precisely the Aadhaar-central-log harm SSI
   exists to eliminate.
3. **Availability & scale.** Offline verification works in airplane mode; it
   scales to millions of checks without the issuer being a bottleneck or a single
   point of failure.

```mermaid
flowchart LR
    subgraph Bad["❌ Federated / call-home model"]
        V1["Verifier"] -->|"who is this? is age ok?"| G1["Government DB"]
        G1 -->|"learns: user X visited site Y"| G1
    end
    subgraph Good["✅ SSI model"]
        V2["Verifier"] -->|"check signature with cached public key"| V2
        V2 -.->|"never contacted per-check" .-x| G2["Government"]
    end
    style Bad fill:#fdecec,stroke:#e03131
    style Good fill:#eafbf0,stroke:#2f9e44
```

The trade-off: trust shifts from "can I reach the issuer?" to "is this signing key
really the issuer's?" — answered by the **trust registry** and `did:web` domain
proof (the degree report's central point, and this repo's most load-bearing
component).

## 1.10 Comparison: Aadhaar upload vs VC vs ZKP-VC

| Property | Aadhaar/Doc Upload | Basic VC (selective disclosure) | **ZKP-VC (predicate)** |
|---|---|---|---|
| What the site learns | DOB, name, photo, doc#, address | exact DOB only | **`age ≥ 18` = true only** |
| DOB revealed? | ✅ yes | ✅ yes | ❌ **no** |
| Stable identifier leaked | ✅ doc# (cross-site key) | pairwise DID only | pairwise DID only |
| Issuer learns where you go | often (eKYC call) | ❌ no | ❌ no |
| Works offline | ❌ | ✅ | ✅ |
| Honeypot at the verifier | ✅ full documents | minimal | **essentially none** |
| Linkable across sites | ✅ strongly | signature-linkable (SD-JWT) | signature-linkable unless BBS+ |
| Forgery resistance | low (image editing) | high (issuer signature) | high (issuer signature + circuit) |
| Revocation | manual/none | status list | status list |
| Compute cost on phone | none | tiny | moderate (Groth16 prove) |
| Standards | none | SD-JWT VC / W3C VC | W3C VC + Groth16 (+ BBS+ for unlinkable) |

**Reading it:** each column strictly dominates the one to its left on privacy.
The only cost the ZKP-VC adds is on-device proving time (seconds on a low-end
phone — which is exactly why `age_gte.circom` is kept tiny: a single integer
inequality, so it stays fast and fully auditable).

## 1.11 Attack analysis

For each attack: the scenario, then the mitigation in this architecture.

| # | Attack | What the attacker tries | Mitigation in this design |
|---|---|---|---|
| 1 | **Fake Aadhaar / fake document** | forge a source document | Irrelevant — the verifier never sees a document; it checks the **issuer's signature**. A forged doc has no valid government signature. |
| 2 | **Modified DOB** | edit the birth date to appear older | The DOB is inside the signed `_sd` digests / the ZK witness. Changing it invalidates the **issuer signature** (`verifyDisclosures` rejects a digest not in `_sd`; the circuit proves the *signed* DOB). |
| 3 | **Screenshot attack** | screenshot a valid proof and reuse it | **Nonce + audience binding + expiry.** A screenshot is a stale proof for a different nonce/audience → rejected as replay. |
| 4 | **Credential theft** (copy the VC file) | steal the VC and present it | The VP must be **holder-signed** with the private key, which never leaves the Secure Enclave. A stolen VC file can't be presented without the key. *(Note: the audit's open finding #1 — holder binding at the verify layer — must be closed for this to be airtight; see caveat below.)* |
| 5 | **Wallet theft** (steal the phone) | present from the victim's device | Keys are **biometric-gated** per signature (Face/fingerprint) and hardware-bound; a thief without the biometric can't sign. Plus remote **revoke + re-issue** recovery. |
| 6 | **Replay attack** | resend a captured proof | Nonce (single-use) + audience + expiry + request signature (§1.7). ZK path binds nonce/audience *inside* the proof. |
| 7 | **Government compromise** | issuer key stolen → mass-forge | Issuer key in **HSM/KMS**, non-exportable, dual-control; **trust-registry key-compromise flag** + **mass revocation** via status list; `did:web` history / rotation. |
| 8 | **Private-key leakage** (holder) | holder key exfiltrated | Non-exportable hardware keys (nothing to exfiltrate); if a device is lost → revoke that credential + re-issue to a new device key (recovery = re-issuance, not key resurrection). |
| 9 | **Verifier spoofing** | fake site phishes a proof | The request is **verifier-signed**; the wallet verifies it (`verifyPresentationRequest`) and shows *who* is asking + *why* (purpose). Audience binding means a proof phished by a fake site can't be replayed to the real one. |
| 10 | **Issuer spoofing** | attacker registers a fake "Government" issuer | **Trust registry** (only accredited issuer DIDs) + **`did:web`** (issuer must prove domain control). This is exactly Fixes 2 + 3 in this repo's security work. |

> **Honest caveat (audit finding #1).** Today the verify pipeline checks the
> holder's VP signature but does not yet bind `credentialSubject.id` to the
> presenting holder via a **link secret**. Until that lands (BBS+ link secret or
> an equivalent), attack #4 is only partially mitigated. This is the single most
> important open item for a production age deployment.

### Attack-surface diagram

```mermaid
flowchart TB
    subgraph Issuer side
        A7["#7 issuer key theft"] -->|HSM + revocation| M7["mitigated"]
        A10["#10 issuer spoof"] -->|registry + did:web| M10["mitigated"]
    end
    subgraph Holder side
        A4["#4 credential theft"] -->|holder key + link secret*| M4["*needs finding #1"]
        A5["#5 wallet theft"] -->|biometric + hardware| M5["mitigated"]
        A8["#8 key leak"] -->|non-exportable HW| M8["mitigated"]
    end
    subgraph Wire
        A3["#3 screenshot"] --> M3
        A6["#6 replay"] --> M3["nonce + audience + expiry"]
        A9["#9 verifier spoof"] -->|signed request + audience| M9["mitigated"]
    end
    style M4 fill:#fff6e5,stroke:#f59e0b
```

## 1.12 How age verification fits THIS codebase

Now the implementation-oriented part: exactly which modules change, what is
reused, what is new. **No code — architecture only**, mapped to real files.

### 1.12.1 What already exists (reuse as-is)

| Capability | File | Reuse for age? |
|---|---|---|
| Age predicate circuit | `packages/circuits/circuits/age_gte.circom` | ✅ core of the feature |
| Age witness / calendar math | `packages/circuits/src/ageReference.ts` | ✅ `buildAgeGteWitness`, `computeCutoffDays` |
| Wallet witness builder | `apps/wallet/src/walletCore.ts` → `ageProofWitness` | ✅ already produces the witness |
| Request builder + binding | `packages/core/src/presentation/openid4vp.ts` | ✅ nonce/audience/expiry |
| Selective disclosure | `packages/core/src/vc/selectiveDisclosure.ts` | ✅ for the SD (Level-1) fallback |
| Issuer signing | `packages/issuer-service/src/issuer.ts` | ✅ issues the Age VC |
| Trust registry | `packages/verifier-sdk/src/trustRegistry.ts` | ✅ lists the government issuer |
| Revocation | `packages/core/src/status/statusList.ts` | ✅ status list |

**The remarkable part:** the age circuit, the witness builder, and the wallet hook
already exist. Age verification is ~80% built at the primitive level; what's
missing is the *glue* — a verifier that consumes a ZK proof, and a credential type.

### 1.12.2 What must change, per actor

```mermaid
flowchart TB
    subgraph Issuer
        I1["+ AgeCredential schema/type"]
        I2["issue VC with dateOfBirth claim (already supported)"]
    end
    subgraph Wallet
        W1["ageProofWitness exists ✅"]
        W2["+ wire to a real Groth16 prover (mopro/rapidsnark)"]
        W3["+ respondToPredicateRequest() alongside respondToRequest()"]
    end
    subgraph Verifier
        V1["+ verifyAgePredicate(): consume proof + public inputs"]
        V2["+ snarkjs/rapidsnark verify with pinned vkey"]
        V3["reuse trust registry + status checks"]
    end
    subgraph Registry
        R1["+ AgeCredential in issuer entry's schemas[]"]
    end
```

**Issuer changes** (`packages/issuer-service`):
- Add an `AgeCredential` / `IdentityCredential` **type** and a claims schema
  (`{ dateOfBirth, ... }`). The existing `issueCredential` already packs arbitrary
  claims into `_sd` digests — no signing change needed.
- Nothing else: issuance is already generic.

**Wallet changes** (`apps/wallet`):
- `ageProofWitness` already builds the witness. **New work:** call an actual
  Groth16 prover (native `mopro`/`rapidsnark`) to turn the witness into a proof —
  today the demo stops at the witness. Add a `respondToPredicateRequest()` sibling
  to `respondToRequest()` that returns `{ proof, publicSignals }` instead of
  disclosures.
- Replace the placeholder `fieldFromString` with a field-safe hash (Poseidon).

**Verifier changes** (`packages/verifier-sdk`):
- **New API** `verifyAgePredicate(presentation, request)` (or a `predicate` branch
  inside `verifyPresentation`): verify the Groth16 proof against a **pinned
  verification key** (the vkey hash is anchored on-chain — `pinCircuitVkey` in
  `PrivacyLayerAnchor.sol`), then check `publicSignals` include the request's
  `nonce`/`audienceHash` and that `valid == 1`. Reuse the existing issuer-trust and
  status checks unchanged.
- Note: the current `verifyPresentation` handles the *disclosure* rail; the
  predicate rail is a parallel path (the request already supports `predicate: true`
  claims — see `ClaimRequest.predicate`).

**Trust-registry changes** (`packages/trust-registry`, `verifier-sdk/trustRegistry.ts`):
- `TrustRegistryEntry.schemas?: string[]` **already exists** but is unenforced.
  Add `"AgeCredential"` to the government issuer's `schemas`, and make the verifier
  **enforce** that the issuer is authorised for the credential type it's presenting
  (closes the audit gap where a degree issuer could issue medical records).

**How `selectiveDisclosure.ts` integrates:** for verifiers that only need
Level-1 (reveal DOB) rather than Level-2 (predicate) — e.g. a pharmacy that must
log an exact age — the *same* Age VC is presented via the existing selective
disclosure path, revealing only the `dateOfBirth` claim. One credential, two
rails: `selectiveDisclosure.ts` for reveal, `age_gte.circom` for predicate.

**How `TrustRegistryEntry` changes:** conceptually unchanged in shape; the
`schemas` field gains real meaning (enforced authorization scope per credential
type). The government issuer entry becomes e.g.
`{ did: "did:web:uidai.gov.in", name: "UIDAI", role: "issuer", schemas: ["AgeCredential", "IdentityCredential"] }`.

**How issuer verification changes:** with `did:web` (Fix 3), the government
issuer's DID resolves to `https://uidai.gov.in/.well-known/did.json`, so the name
"UIDAI" is domain-anchored, not just a registry label — an attacker cannot register
a fake UIDAI without controlling the domain.

### 1.12.3 New APIs summary (age)

| API | Actor | Purpose |
|---|---|---|
| `POST /credential-offer` (type `AgeCredential`) | issuer | offer an age credential (exists, add type) |
| `respondToPredicateRequest(request)` | wallet | return `{ proof, publicSignals }` |
| `verifyAgePredicate(vp, request)` | verifier | verify Groth16 proof + bindings |
| registry `schemas` enforcement | verifier | reject issuers outside their authorised types |

# Part 2 — Decentralized Login

> An alternative to "Sign in with Google" where **you** own the identity, no
> corporation sits in the middle, and login keeps working even if your Google
> account vanishes.

## 2.1 Today's identity: how "Sign in with Google" actually works

**In plain terms.** When a website offers "Sign in with Google," Google is
acting as a **doorman who vouches for you**. The website doesn't know you; it asks
Google "is this really them?"; Google checks and hands the website a signed note
saying "yes, this is user #12345, email asha@gmail.com." The website trusts
Google's note. The catch: **Google is now in the middle of your relationship with
every website** — and can end it.

**Technically.** "Social login" is built on **OAuth 2.0** + **OpenID Connect
(OIDC)**. Here is the vocabulary, each with an analogy:

| Term | Analogy | Technical meaning |
|---|---|---|
| **Identity Provider (IdP)** | the doorman | the service that authenticates you (Google, Apple, Microsoft, GitHub, Facebook) |
| **Relying Party (RP)** | the shop trusting the doorman | the website you're logging into |
| **Authorization Server** | the ticket booth | the IdP endpoint that issues tokens |
| **OAuth 2.0** | "valet key" protocol | a framework for **authorization** — granting an app limited access to resources |
| **OIDC** | an ID card layered on the valet key | an **authentication** layer on top of OAuth 2.0 that adds the ID token |
| **SAML** | the older, enterprise XML version | XML-based SSO, common in corporate/enterprise |
| **Access Token** | a valet key (opens some doors, expires) | short-lived credential to call APIs on your behalf |
| **Refresh Token** | a spare key to get new valet keys | long-lived token to mint new access tokens |
| **ID Token** | the actual ID card | a signed **JWT** asserting *who you are* (`sub`, `email`, `name`), the heart of OIDC |

### The Google login flow

```mermaid
sequenceDiagram
    autonumber
    participant U as User (browser)
    participant W as Website (RP)
    participant G as Google (IdP / Auth Server)
    U->>W: "Sign in with Google"
    W->>U: redirect to Google (client_id, scope, redirect_uri)
    U->>G: authenticate (password + 2FA) — Google verifies YOU
    G->>U: consent screen ("Website wants your email")
    U->>G: approve
    G->>W: redirect back with authorization code
    W->>G: exchange code (+ client_secret) for tokens
    G-->>W: ID Token (JWT: sub, email, signed by Google) + Access Token
    W->>W: verify Google's signature on the ID token → logged in
    Note over G: Google now KNOWS you logged into this website, and WHEN
```

Read step 9 carefully: **Google learns every site you log into, and when.** That
telemetry is the business model.

## 2.2 Why this is centralized — and what breaks

**In plain terms.** Your ability to log in *anywhere* depends on one company's
permission. If Google locks your account, you don't just lose Gmail — you lose the
front door to **every site you used "Sign in with Google" for.**

```mermaid
flowchart TB
    G["🔑 Google account"] --> S1["Spotify"]
    G --> S2["Airbnb"]
    G --> S3["Your bank's portal"]
    G --> S4["... 100 other sites"]
    X["❌ account suspended /<br/>outage / policy change"] -.->|"kills all of them at once"| G
    style X fill:#fdecec,stroke:#e03131
    style G fill:#fff6e5,stroke:#f59e0b
```

**Technically — the concrete failure modes:**

| Failure | What happens |
|---|---|
| **Account suspension** | Automated policy flag disables your Google account → you are locked out of *every* RP that used it. Appeals are slow and often unanswered. |
| **OAuth outage** | If Google's auth servers are down, you cannot log into any dependent site — a single point of failure for a huge slice of the web. |
| **Vendor lock-in** | RPs key their user records to Google's `sub` identifier; migrating identity providers is painful, so everyone stays. |
| **Privacy leakage** | The IdP sees your entire login graph (which sites, when, how often). RPs receive whatever scopes they request (often more than needed). |
| **Cross-site tracking** | Even without the same email, correlation via the IdP is trivial; "login with X" buttons are also tracking beacons. |
| **Revocation is theirs, not yours** | Google (or the RP) controls session/identity revocation. You cannot unilaterally sever an RP's ability to recognise you. |
| **Identity = the account** | Your identity is *defined by* the Google account. Delete the account and, to those RPs, **you cease to exist.** |

> **The core problem:** your identity is **rented**, not **owned**. The landlord
> can evict you, and every door you opened with that lease slams shut.

## 2.3 The SSI alternative — you own the identity

**In plain terms.** Instead of a doorman vouching for you, *you* carry an
unforgeable key. The website throws you a random puzzle; only your key can solve
it; solving it proves you're the same person who registered — **no Google, no
middleman, nobody who can revoke you.**

**Technically — DID Authentication (DID Auth).** Login becomes a
**challenge-response signature** over a DID you control. There is no ID token from
a third party; the "ID token" is a signature *you* make on the spot.

### The DID Auth login flow

```mermaid
sequenceDiagram
    autonumber
    participant U as User + Wallet
    participant W as Website (Verifier)
    Note over U,W: Registration (once): user presents a DID; site stores did:key:z6Mk… as the account key
    U->>W: "Log in" (here is my DID)
    W->>U: challenge { nonce: "r7Qm…", audience: "app.example", expiresAt, signed by site }
    U->>U: wallet verifies the request is really from app.example
    U->>U: sign { nonce, audience } with the holder private key (biometric-gated)
    U-->>W: signed assertion (DID Auth presentation)
    W->>W: resolve the DID → public key; verify signature; check nonce + audience + expiry
    W-->>U: ✅ logged in — no third party involved
    Note over W: The site never contacted anyone. It verified a signature against a key it already had.
```

**Mapping to this codebase — it already exists in miniature.** DID Auth is a
*presentation with zero credentials* — just the holder-signed envelope bound to a
nonce and audience. This repo's `buildPresentation` +
`verifyPresentationBinding` (`presentation/openid4vp.ts`) is *exactly* a DID Auth
handshake:

- the site's `createPresentationRequest` = the challenge (nonce + audience + expiry + signed);
- the wallet's holder signature with `challenge = nonce`, `domain = audience` = the response;
- `verifyPresentationBinding` = the site verifying the signature and bindings.

For login you simply carry **no `verifiableCredential`** (or an optional
"account" credential). The primitive is done; login is a *thin profile* over it.

### What "logging in" cryptographically is

```mermaid
flowchart LR
    N["site's random nonce"] --> SIG
    AUD["site's audience"] --> SIG
    SK["your private key<br/>(Secure Enclave)"] --> SIG["Ed25519 SIGN"]
    SIG --> A["signed assertion"]
    A --> V["site verifies with<br/>your public key (from your DID)"]
    V --> OK{"valid + fresh + right audience?"}
    style SK fill:#fdecec,stroke:#e03131
    style OK fill:#eafbf0,stroke:#2f9e44
```

## 2.4 Authentication vs authorization — the distinction OAuth blurs

**In plain terms.**
- **Authentication (authN)** = *"who are you?"* (proving identity).
- **Authorization (authZ)** = *"what are you allowed to do?"* (granting access).

OAuth was designed for **authorization** (let an app read your calendar); OIDC
bolted **authentication** on top. Conflating them is why "Sign in with Google"
often over-asks for permissions.

**Technically:**

| | Authentication | Authorization |
|---|---|---|
| Question | who is this DID/user? | may this DID do X? |
| SSI mechanism | **DID Auth** (challenge-response signature) | **Verifiable Credential** presentation (prove an attribute/role) |
| This repo | `verifyPresentationBinding` (holder proof) | `verifyPresentation` (credential + trust + status) |
| Example | "log me in" | "prove you're an admin / over 18 / a student" |

SSI cleanly separates them: **login = DID Auth**; **permissions = present a
credential**. The age proof in Part 1 is authorization; the login in Part 2 is
authentication. Same handshake, different payload.

## 2.5 Email address vs identity — decoupling the two

**In plain terms.** Today your Gmail address is doing **two jobs at once**: it's
your *mailbox* (where messages arrive) **and** your *identity* (how sites know
you). Bundling them means losing the mailbox = losing the identity. These should
be separate: an email is just a *delivery address*, like a PO box; your identity
is the *key in your pocket*.

**Technically.** In SSI:
- **Identity** = a DID + keys you control. Stable, portable, not owned by any
  provider.
- **Email** = at most a *verified communication endpoint* — a credential claim
  (`{ email: "asha@example.com", verified: true }`) issued by whoever controls
  the mailbox, presented only when a site actually needs to *contact* you.

```mermaid
flowchart TB
    subgraph Today["❌ Today: bundled"]
        GM["gmail account"] --> ID["identity"]
        GM --> MB["mailbox"]
    end
    subgraph SSI["✅ SSI: decoupled"]
        DID["your DID (identity)"] 
        EC["Email VC (endpoint claim)"]
        DID -. "optionally presents" .-> EC
    end
    style Today fill:#fdecec,stroke:#e03131
    style SSI fill:#eafbf0,stroke:#2f9e44
```

**Why identity should not depend on Gmail:** because a *communication channel*
should never be a *single point of identity failure*. If your email provider bans
you, you should lose only the *mailbox*, and be able to point a new endpoint at the
*same* identity — not be erased from every service you use.

## 2.6 Decentralized messaging — communication without Gmail

If identity leaves email, what carries the *messages*? Several
wallet-to-wallet and decentralized-messaging technologies:

| Tech | Plain description | Technical role | Relation to SSI |
|---|---|---|---|
| **DIDComm** | encrypted messages addressed to DIDs | DID-to-DID secure messaging (Aries) using the DIDs' keys | native SSI channel; carries credential offers/requests too |
| **Matrix** | federated chat (like email but real-time, e2e-encrypted) | open protocol, homeservers, Olm/Megolm e2e | can transport DIDComm; decentralized rooms |
| **XMTP** | wallet-to-wallet messaging keyed to blockchain identities | messages addressed to wallet keys | aligns with DID/key-based identity |
| **MLS** (RFC 9420) | scalable group e2e encryption | the IETF standard for efficient large-group e2e key agreement | the crypto layer future messaging (incl. Matrix) is adopting |
| **SMTP/email** | the incumbent | store-and-forward text, no native e2e, no identity binding | the thing being augmented, not necessarily replaced |

### DIDComm in one diagram

```mermaid
sequenceDiagram
    participant A as Alice's Wallet (did:key:zAlice)
    participant B as Bob's Wallet (did:key:zBob)
    A->>A: encrypt message to Bob's public key (from his DID)
    A->>B: DIDComm envelope (encrypted, addressed to did:zBob)
    B->>B: decrypt with Bob's private key
    Note over A,B: No Gmail, no central server owning the identity.<br/>Delivery can hop via any router; only Bob can read it.
```

### Should decentralized email replace SMTP or coexist?

**Recommendation: coexist, don't replace — at first.**

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| **Replace SMTP** | clean e2e, identity-bound | SMTP is universal; a hard cutover strands billions of addresses | ❌ unrealistic near-term |
| **Coexist (bridge)** | keep SMTP reach; add DIDComm/Matrix where both parties support it; email becomes one *endpoint claim* among many | two systems to run | ✅ **recommended** |

The pragmatic path: **identity via DID Auth now**; **email as a verifiable
endpoint claim**; **DIDComm/Matrix/MLS for wallet-native, encrypted messaging**
where supported; **SMTP as the fallback endpoint** indefinitely. This repo already
has the DID + presentation machinery DIDComm would build on.

## 2.7 Login methods compared

The full landscape, from passwords to wallets, on the axes you asked for.

| Method | How it works | Security | UX | Deployment complexity | Adoption |
|---|---|---|---|---|---|
| **Password** | shared secret stored (hashed) server-side | ❌ phishable, reused, breached en masse | familiar but painful | low | universal (declining) |
| **Google/Social login** | OIDC ID token from IdP | ✅ strong authN, ❌ centralized, tracked | one click | low (SDK) | very high |
| **Magic link** | one-time link emailed to you | 🟡 as strong as your email; phishable | no password, but email round-trip | low | moderate |
| **Passkeys** | FIDO2 credential synced across devices (platform) | ✅ phishing-resistant, no shared secret | very smooth | medium | rising fast |
| **WebAuthn / FIDO2** | public-key auth to a specific origin, hardware-backed | ✅✅ origin-bound, phishing-resistant | smooth (biometric) | medium | growing |
| **SSI / DID Auth** | challenge-response signature over your DID | ✅✅ no IdP, no shared secret, self-owned | needs a wallet | higher (new ecosystem) | early |
| **Wallet login** (SSI + credentials) | DID Auth **+** present credentials for attributes | ✅✅ authN + selective authZ, unlinkable (BBS+) | needs a wallet | higher | early |

**Key relationships:**
- **WebAuthn/FIDO2 and SSI are cousins, not rivals.** Both are public-key,
  challenge-response, hardware-backed. WebAuthn binds a key **per website origin**
  (great phishing resistance, but a *separate* siloed key per site with no
  portable identity). SSI gives a **portable identity** (your DID) plus
  **verifiable attributes** (credentials). A strong production design uses
  **WebAuthn/passkeys as the device-key ceremony** *under* an SSI identity.
- **Passkeys solve login; SSI solves login *and* claims.** Passkeys can't prove
  you're over 18 or a student; credentials can.

### Security vs UX vs decentralization

```mermaid
quadrantChart
    title Login methods
    x-axis "Centralized" --> "Self-owned"
    y-axis "Weaker" --> "Stronger security"
    quadrant-1 "Ideal"
    quadrant-2 "Strong but rented"
    quadrant-3 "Legacy"
    quadrant-4 "Emerging"
    "Password": [0.2, 0.2]
    "Magic link": [0.3, 0.4]
    "Google login": [0.15, 0.7]
    "Passkeys": [0.5, 0.8]
    "WebAuthn": [0.55, 0.85]
    "SSI DID Auth": [0.9, 0.85]
    "Wallet login": [0.92, 0.9]
```

## 2.8 Attack vectors, key management & recovery

The hard part of self-owned identity isn't login — it's **what happens when keys
are lost, stolen, or must change.** With Google, recovery is Google's problem;
with SSI, it's a design responsibility.

### 2.8.1 Attacks

| Attack | Scenario | Mitigation |
|---|---|---|
| **Credential phishing** | fake site tricks you into presenting | request is **verifier-signed** + **audience-bound**; wallet shows who/why; a phished proof can't be replayed to the real site |
| **Wallet compromise** (malware) | malware on the phone | keys in **Secure Enclave/StrongBox**, non-exportable; per-use **biometric** gate; OS attestation (Play Integrity/DeviceCheck) |
| **Key loss** | phone wiped, no backup | **recovery = re-issuance** to a new device key (see below), not key resurrection |
| **Device loss / theft** | attacker has the phone | biometric-gated signing; **revoke** the lost device's key + re-issue |
| **Replay** | resend a login assertion | nonce + audience + expiry (same as Part 1) |

### 2.8.2 Recovery & key lifecycle — the options

**In plain terms.** If you lose the only key to your house, you need a locksmith
you trust. SSI recovery is choosing *who or what* plays locksmith — without
recreating a single point of failure.

```mermaid
flowchart TB
    LOST["🔑 device key lost / rotated"] --> R{Recovery method}
    R --> SR["Social / guardian recovery<br/>(M-of-N trusted contacts approve)"]
    R --> HW["Hardware backup key<br/>(YubiKey in a drawer)"]
    R --> RE["Revoke + re-issue<br/>(issuer re-issues to new device key)"]
    SR --> NEW["new device key authorised"]
    HW --> NEW
    RE --> NEW
    style LOST fill:#fdecec,stroke:#e03131
    style NEW fill:#eafbf0,stroke:#2f9e44
```

| Mechanism | Plain analogy | Technical | Trade-off |
|---|---|---|---|
| **Social recovery** | 3 of your 5 friends vouch to re-key | M-of-N guardian approval triggers re-issuance / re-authorisation | no single point, but depends on guardian availability |
| **Threshold cryptography** | the key is split into shards; any 3 of 5 reconstruct | Shamir / threshold signatures | ⚠️ reconstruction can recreate a single point of failure at recovery time — this repo prefers **re-issuance over reconstruction** |
| **Key rotation** | change the locks, keep the house | issue a new device key, update DID doc / re-issue, revoke old | routine hygiene; `did:web` supports rotation history |
| **Revocation** | cancel the lost key | status list bit flip + registry flag | immediate, herd-private |
| **Multi-device sync** | same key on phone + laptop | passkey-style sync **or** per-device keys under one identity | per-device keys are safer (blast radius contained) |
| **Guardian recovery** | see social recovery | guardians approve a new device DID | governance needed |

### 2.8.3 Where keys physically live

| Store | Platform | Property |
|---|---|---|
| **Secure Enclave** | Apple (iOS/macOS) | dedicated security chip; keys non-exportable; biometric-gated |
| **Android Keystore / StrongBox** | Android | hardware-backed keys; StrongBox = dedicated secure element |
| **TPM** | Windows/Linux desktops | hardware key storage for platform authenticators |
| **YubiKey / FIDO2 security key** | cross-platform | external hardware root; great for recovery/backup |
| **Software keystore** (Askar/libsodium) | fallback | encrypted at rest; weaker than hardware — dev/degraded mode only |

**This repo's stance** (from the architecture docs): device keys are **P-256 in
Secure Enclave (iOS) / StrongBox-backed Keystore (Android), non-exportable,
biometric-gated per signature**; holder-binding keys are wrapped by an enclave
key; **recovery = revoke + re-issue** with **3-of-5 guardian** approval, never
master-key reconstruction. The placeholder is `apps/wallet/app/native/SecureKeystore.ts`.

# Implementation plan for both

> Architecture and planning only — **no code**. Everything maps to the real
> monorepo layout so it can be built incrementally without disturbing the degree
> flow. Both features are *profiles* over machinery that already exists.

## I.1 Where each feature sits in the existing monorepo

```
privacy-layer/
├── packages/
│   ├── core/                      ← unchanged primitives (sign, hash, SD, DID, status, merkle)
│   │   └── src/vc/                ← + AgeCredential / IdentityCredential / EmailCredential TYPES (schemas)
│   ├── circuits/                  ← age_gte.circom ALREADY here (reused for age)
│   ├── issuer-service/            ← + issue Age/Identity/Email credentials (generic issuance already works)
│   ├── verifier-sdk/              ← + verifyAgePredicate() ; + verifyDidAuth() (login)
│   └── trust-registry/            ← enforce schemas[] per issuer (age issuer authorised only for AgeCredential)
├── apps/
│   └── wallet/                    ← + respondToPredicateRequest() ; + didAuthRespond() ; wire native prover
└── (new, optional)
    └── packages/login-sdk/        ← thin DID-Auth profile over presentation binding (Part 2)
```

**Design principle:** *no new cryptography, only new profiles.* Age = a predicate
profile over the existing circuit; Login = a zero-credential presentation profile
over the existing binding. This keeps the audited crypto surface unchanged.

## I.2 New credential types & schemas

| Credential | Claims (packed into `_sd`) | Issuer | Used by |
|---|---|---|---|
| **AgeCredential** | `{ dateOfBirth }` (minimal) | Government / DigiLocker-style | age predicate + reveal |
| **IdentityCredential** | `{ dateOfBirth, name, nationality, docRef }` | Government | broad identity; age is one predicate over it |
| **EmailCredential** | `{ email, verifiedAt }` | email-control verifier (or the mail provider) | present a verified contact endpoint |
| **AuthnAssertion** (not a stored VC) | none — a signed nonce/audience | the holder themselves | DID Auth login |

**Schema mechanics:** all reuse `issueCredential` (`packages/issuer-service`),
which already packs arbitrary claims into salted `_sd` digests. The *only* new
artefact is a registered **type string** + a JSON schema per credential, plus
adding those type strings to the issuer's `TrustRegistryEntry.schemas[]`.

## I.3 New services & endpoints

```mermaid
flowchart TB
    subgraph Issuer service
        E1["POST /credential-offer (type: AgeCredential | EmailCredential)"]
        E2["POST /credential (redeem offer → signed VC)"]
        E3["GET /.well-known/did.json (did:web, Fix 3)"]
    end
    subgraph Verifier / RP
        E4["POST /auth/challenge → { nonce, audience, expiresAt, signed }"]
        E5["POST /auth/verify → verifyDidAuth() → session"]
        E6["POST /age/request → predicate request"]
        E7["POST /age/verify → verifyAgePredicate()"]
    end
    subgraph Registry
        E8["POST /admin/entry (authenticated, Fix 2) with schemas[]"]
        E9["GET /registry (signed snapshot)"]
    end
```

| Endpoint | New? | Reuses |
|---|---|---|
| `POST /credential-offer` (Age/Email) | extend | existing offer flow |
| `POST /auth/challenge` | **new** (login-sdk) | `createPresentationRequest` |
| `POST /auth/verify` | **new** | `verifyPresentationBinding` |
| `POST /age/request` | **new** | `buildPresentationRequest` with `predicate:true` |
| `POST /age/verify` | **new** | Groth16 verify + trust + status |

## I.4 Changes per actor (both features)

```mermaid
flowchart LR
    subgraph Wallet
        WA["+ respondToPredicateRequest() (age)"]
        WB["+ didAuthRespond() (login)"]
        WC["+ native Groth16 prover binding"]
        WD["+ Poseidon field hashing (replace fieldFromString)"]
    end
    subgraph Verifier
        VA["+ verifyAgePredicate()"]
        VB["+ verifyDidAuth()"]
        VC["enforce registry schemas[]"]
        VD["pin circuit vkey (on-chain hash)"]
    end
    subgraph Issuer
        IA["+ Age/Identity/Email types"]
        IB["did:web identity (Fix 3)"]
        IC["stable key (Fix 4 ✅ done)"]
    end
    subgraph Registry
        RA["schemas[] per issuer, enforced"]
    end
```

## I.5 Configuration & storage changes

| Concern | Change | Notes |
|---|---|---|
| **Issuer seed** | `ISSUER_SEED` (per issuer) | already added (Fix 4); each issuer type needs its own stable identity |
| **Registry admin** | `REGISTRY_ADMIN_TOKEN` | already added (Fix 2) |
| **Circuit vkey** | pin `age_gte` vkey hash on-chain | `pinCircuitVkey` in `PrivacyLayerAnchor.sol` (contract exists) |
| **Sessions (login)** | RP needs a session store (DID → session) | ordinary web session store; the *only* DB most sites add |
| **Wallet storage** | AES-256-GCM at rest (`crypto/aead.ts`) | exists; store Age/Email VCs alongside degree VC |

**Database?** The core SSI model is **database-light by design** — no server-side
PII. The issuer keeps issuance bookkeeping (status-list index → holder DID,
already in `IssuerService`); the verifier keeps only a **session** table for
login (DID ↔ session), no identity data. This is a feature: *zero-PII verifiers
can't be breached for data they never hold.*

## I.6 End-to-end: both features on one timeline

```mermaid
sequenceDiagram
    autonumber
    participant Gov as Gov Issuer (did:web)
    participant W as Wallet
    participant Site as Website
    Note over Gov,W: setup (once)
    W->>Gov: obtain AgeCredential + EmailCredential
    Note over W,Site: LOGIN (DID Auth — Part 2)
    Site->>W: /auth/challenge (nonce, audience)
    W-->>Site: signed assertion → /auth/verify → session
    Note over W,Site: AUTHORIZE (age — Part 1)
    Site->>W: /age/request (predicate age≥18, nonce)
    W->>W: Groth16 prove over private DOB
    W-->>Site: proof → /age/verify → access granted
    Note over Site: Site learned: a stable pseudonymous DID + age≥18. No name, no DOB, no Google.
```

## I.7 Rollout order (recommended)

| Phase | Deliverable | Depends on |
|---|---|---|
| 1 | **Login-sdk** (DID Auth profile) | nothing new — pure profile over existing binding |
| 2 | **AgeCredential type** + issuer support | issuer type registration |
| 3 | **verifyAgePredicate** + native prover in wallet | circuits (exist), prover integration |
| 4 | **Enforce registry `schemas[]`** | closes the authorization-scope gap |
| 5 | **did:web issuers** (Fix 3) | the anti-impersonation anchor |
| 6 | **BBS+ rail** | unlinkable age proofs (the big crypto add) |
| 7 | **EmailCredential + DIDComm** | decentralized messaging |

Login (Phase 1) is the fastest win — it's almost entirely *reuse*.

## I.8 Production considerations (both)

- **Prover performance:** Groth16 proving on low-end phones must stay <1–2s;
  `age_gte` is deliberately a single inequality to keep it fast and auditable.
- **Circuit trust:** Groth16 needs a trusted setup → **public MPC ceremony** +
  **Circomspect/Picus/zkFuzz** gate (CI job exists, currently disabled) +
  external audit before production keys.
- **vkey pinning:** anchor the verification-key hash on-chain so a swapped key
  fails closed.
- **Unlinkability:** ship the **BBS+ rail** for age; until then, document that the
  SD/Groth16 rails are signature-linkable.
- **Field hashing:** replace `fieldFromString` with **Poseidon** before the ZK
  binding is relied upon.
- **Holder binding (finding #1):** add link secrets before treating credentials as
  non-transferable.
- **Login sessions:** bind the session to the DID + device attestation; rotate
  session tokens; support DID Auth **step-up** (re-challenge for sensitive actions).
- **Recovery UX:** ship guardian/social recovery from day one — self-owned identity
  with no recovery story loses users permanently on device loss.

---

# Standards appendix

The specifications this architecture implements or aligns with, with what each
governs and where it shows up above.

| Standard | Governs | Relevance here |
|---|---|---|
| **W3C VC Data Model 2.0** | credential structure (`issuer`, `credentialSubject`, `proof`, `status`) | every credential (`vc/types.ts`, `issue.ts`) |
| **W3C DID Core** | DID syntax + DID Documents | `did:key`, `did:web` identifiers |
| **DID Resolution** | turning a DID into a DID Document/keys | `did:key` decode; `did:web` fetch (Fix 3) |
| **DIDComm v2** | DID-to-DID encrypted messaging | Part 2 decentralized messaging |
| **OpenID4VCI** | credential **issuance** over HTTP | issuer `/credential-offer` + `/credential` |
| **OpenID4VP** | credential **presentation** | request/response binding (`openid4vp.ts`) |
| **SD-JWT VC** (IETF) | selectively-disclosable JWT credentials | the interop/reveal rail (`selectiveDisclosure.ts`) |
| **BBS+ Signatures** (IETF CFRG, BLS12-381) | multi-message signatures + unlinkable derived proofs | the planned unlinkable rail (`bbs-2023`) |
| **ISO/IEC 18013-5 (mDL)** | mobile driving licence / ISO mdoc | interop target for age/identity (mDL is a natural age credential) |
| **eIDAS 2.0 / EUDI** | EU digital identity wallet framework | policy alignment; EUDI verifiers speak SD-JWT VC |
| **Hyperledger Aries** | SSI agent protocols (incl. DIDComm) | messaging + protocol patterns |
| **Hyperledger AnonCreds** | anonymous credentials (CL/link secrets) | reference for holder-binding link secrets (finding #1) |
| **FIDO2 / WebAuthn** | origin-bound, hardware-backed public-key auth | passkeys as the device-key ceremony under SSI login |
| **RFC 9420 (MLS)** | scalable group end-to-end encryption | future messaging crypto layer |
| **RFC 8785 (JCS)** | JSON canonicalization | deterministic signing (`crypto/canonicalize.ts`) |
| **RFC 6962** | Merkle transparency logs | consent log domain separation (`merkle/merkleTree.ts`) |

---

## Closing note

Both use cases are, at their core, the **same trust triangle and same three
primitives** as the degree flow — pointed at different claims:

- **Age** = a *predicate proof* (ZKP) over a hidden birth date → the verifier
  learns one bit.
- **Login** = a *zero-credential presentation* (DID Auth) → the verifier learns a
  self-owned identifier, with no Google in the middle.

The single most important thing this report should leave you with: **SSI does not
add trust by adding a middleman — it removes the middleman and replaces "trust
because a company vouches live" with "trust because a signature proves it."**
Everything else — selective disclosure, ZKPs, BBS+, status lists, recovery — is
in service of that one inversion.

> Cross-references: `06_DEGREE_TRUST_PERSPECTIVE.md` (the trust argument),
> `07_SECURITY_FIXES.md` (fail-closed verification, registry auth, stable issuer
> key), `02_ARCHITECTURE.md` (dual-rail crypto), `04_SECURITY_HARDENING.md`
> (threat model V1–V18).



