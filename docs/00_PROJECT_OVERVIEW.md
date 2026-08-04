# 00 — What This Project Is, and the Problem It Solves

> Start here. This document explains the problem in plain terms, states it
> precisely, describes what PrivacyLayer does about it, and then walks the
> mechanics: what an identifier is here (§4), which key lives where (§5), both
> flows end to end — registration (§6) and verification (§7) — and what happens
> when the phone is lost (§8). Everything
> after this is detail: [architecture](02_ARCHITECTURE.md), [research
> grounding](03_RESEARCH_SURVEY.md), [threat model](04_SECURITY_HARDENING.md),
> and an honest [backlog of what is not built yet](09_IMPROVEMENT_BACKLOG.md).

---

## 1. The short version

Every time you prove something about yourself online — that you're over 18, that
you hold a degree, that you are who you say you are — you hand over far more
than the fact being checked, to a party that then has to store it forever.

**PrivacyLayer is an implementation of self-sovereign identity (SSI): your
credentials live on your device, and you prove *facts* about them without
revealing the underlying data.** A bar learns "over 18" — not your birthday, not
your name, not your document number. A recruiter learns "holds a B.Tech from
KJ Somaiya" — not your GPA, address, or date of birth. Nobody accumulates a
database of who checked what about whom.

It is a working Node/TypeScript monorepo — real cryptography, real zero-knowledge
circuits, a Solidity anchoring contract, three backend services, a verifier SDK
and a mobile wallet core — not a prototype that mocks the hard parts.

---

## 2. The problem

### 2.1 Three everyday situations

**Buying age-restricted goods online.** The site asks for a government ID
upload. To learn one bit — *is this person 18?* — it receives your full name,
photograph, address, document number and exact date of birth, and stores them.

**A campus placement.** A company must confirm your degree is genuine. Today it
either trusts a PDF (trivially forged) or phones the university (slow, and the
university learns exactly which companies you applied to).

**Logging into anything.** "Sign in with Google" is convenient because the
alternative is another password. The cost is that one company observes every
service you use, and that losing that account locks you out of your digital life.

### 2.2 What these share

| Failure | What it means |
|---|---|
| **Over-collection** | A yes/no question is answered by transmitting an entire identity document. Once revealed, no technology can un-reveal it. |
| **Honeypots** | Every verifier becomes a custodian of identity data it never wanted. Aggregated, these are the breaches that make headlines. |
| **Correlation** | The same document, identifier, or login provider across services makes separate activities linkable into one profile. |
| **Forgery** | Documents that are just files — a PDF, a photo of a marksheet — carry no cryptographic proof of origin. |
| **No revocation** | A credential that was true when issued (enrolled, employed, licensed) stays "true" forever once copied. |
| **Dependence** | The subject cannot present a credential without the issuer's servers being online and watching. |

The last one matters more than it looks: **verification that phones home turns
every check into a surveillance event.** Solving privacy for the data while
leaking the *metadata* of who verified what, when, solves nothing.

### 2.3 Why the obvious fixes fail

These are the approaches a reasonable person tries first. Each fails for a
specific, non-obvious reason — which is why this project exists at all.

| Attempt | Why it fails |
|---|---|
| **"Put identity on a blockchain."** | A public ledger is the worst possible place for per-user events: it is a permanent, public correlation oracle, and it collides head-on with the right to erasure under GDPR/DPDP. |
| **"Just hash the data."** | Hashes of low-entropy values (a date of birth, an Aadhaar number) are brute-forced instantly. A hash is not anonymisation. |
| **"Sign the credential as a JWT."** | Correct for authenticity, useless for privacy: the issuer's signature is a **unique constant**. Presenting it twice links those two presentations. It becomes a tracking cookie you cannot delete. This is the flaw cryptographers flagged in the EU's own EUDI wallet design. |
| **"Use federated login (OAuth/SSO)."** | Moves the problem to the identity provider, which now sees every login. Convenience purchased with total observability. |
| **"Use a ZK-SNARK for everything."** | Zero-knowledge proves a statement without revealing inputs, but a SNARK alone does not give unlinkability, needs a **trusted setup** whose compromise silently allows forged proofs, and is slow on low-end phones. |

### 2.4 The problem, stated precisely

> Design and build a credential system in which a **holder** can convince a
> **verifier** of a specific claim issued by an **issuer**, such that:
>
> 1. the verifier learns **only** the claim (a predicate such as `age ≥ 18`), never the underlying attribute;
> 2. the issuer **cannot observe** verification — no phone-home, no callback;
> 3. two presentations of the same credential **cannot be linked** to each other;
> 4. a captured presentation **cannot be replayed** to a different verifier or reused later;
> 5. a credential can be **revoked**, and revocation checked, without revealing which credential is being checked;
> 6. there is **no server-side store of personal data** to breach — by construction, not by policy;
> 7. every disclosure produces a **consent artifact** the user holds, publicly auditable for integrity but revealing nothing about its contents;
> 8. losing a device does not lose the identity, and recovery does not create a key that someone else can reconstruct.

Constraints 1–3 are cryptographic. 4–5 are protocol design. 6–7 are
architectural, and are what the Indian **DPDP Act 2023** and GDPR actually
demand — data minimisation, purpose limitation, and erasure. 8 is key
management, where most identity systems quietly fail.

---

## 3. What PrivacyLayer does

### 3.1 The trust triangle

Three roles, exactly as in the physical world:

- **Issuer** — a university, bank, or government body that signs a credential.
- **Holder** — you, storing it on your device.
- **Verifier** — whoever needs to check a fact.

The airport does not phone the passport office; it checks the document's
security features. SSI makes that digital: **the verifier checks mathematics,
not an API.**

### 3.2 The dual-rail design

Different questions need different cryptography. Using one tool for both is the
mistake in §2.3.

| Rail | Used for | Why |
|---|---|---|
| **Selective disclosure** (Ed25519 + hashed claims today; **BBS+** is the intended production default) | "Show only my degree, none of the other fields" | Reveals a chosen subset of attributes. BBS+ additionally makes each presentation *unlinkable* — no trusted setup required. |
| **Zero-knowledge predicates** (Groth16 circuits) | "age ≥ 18", "member of this set" | Proves a *computed fact* while revealing no attribute at all. Kept deliberately small and auditable. |

### 3.3 Consent without a surveillance ledger

Every disclosure produces a **consent receipt** signed by the holder. Receipts
stay on the device; only a **blinded hash** enters an append-only Merkle
transparency log, and only the tree's **root** is anchored on-chain.

That inversion is the point: the chain proves the log has not been rewritten,
while containing nothing about any user. It gives tamper-evidence *and*
erasability at the same time — the property an on-chain consent log can never
have.

### 3.4 End to end

`npm run demo` runs this with no mocked cryptography:

1. A university issues a degree credential to a **pairwise** holder identifier (a different identifier per relationship, so verifiers cannot correlate you).
2. A company sends a **data-minimised** request — every requested claim must carry a stated purpose.
3. The wallet discloses **only `degree`** — not date of birth, name, GPA, or any other identifier — and signs a consent receipt.
4. The receipt's blinded hash is appended to the transparency log; the root is anchored on-chain.
5. The verifier checks nonce + audience binding, the issuer's signature, the **trust registry**, and **revocation status**.
6. The university revokes the credential — the same presentation is now **rejected**.
7. An **age ≥ 18** zero-knowledge proof is generated and verified: the verifier learns one bit.

Step 5 is where most designs are broken. A signature proves a credential is
*authentic*; it does not prove the issuer is *legitimate*. Anyone can spin up a
"university" and sign flawless credentials. Authenticity is cryptography;
legitimacy is a curated, signed, versioned **trust registry** — both are
required, and both are implemented here.

Sections 4–7 below open each of those seven lines up: what an identifier is
here, which key does what, and the exact sequence of both flows.

---

## 4. Identity without accounts: what a DID is

**DID = Decentralised Identifier** — an identifier that resolves to a public key
*without anyone operating a registry*. No username, no account, nobody to ask
permission from or be locked out by.

An email address identifies you only because a company runs a server that says
so; revoke the account and the identifier is gone. A DID inverts that: the
identifier is derived from **cryptography you control**, and you prove it is
yours by signing.

### 4.1 `did:key` — the identifier *is* the key

```
did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK
        │└──────────────── base58btc( 0xed 0x01 ‖ 32-byte Ed25519 public key )
        └ multibase prefix 'z'
```

[`decodeDidKey()`](../packages/core/src/did/didKey.ts) reverses that string back
into raw key bytes — pure arithmetic, no network, no database. The property is
called **self-certifying**: hand someone your DID and they can already verify
your signatures. It is why a verifier can check a presentation entirely offline.

**Pairwise use.** Because `did:key`s are free and instant, the wallet mints **a
new one per counterparty**. The university sees one identifier, each employer
sees a different one; compared side by side they look like unrelated people.
A single durable "user ID" can never have that property.

### 4.2 `did:web` — for parties whose *name* must mean something

`did:key` has one weakness: anyone can mint one, so nothing stops an attacker
generating a key and calling themselves KJ Somaiya. Issuers therefore use:

```
did:web:kjsomaiya.ac.in   →   https://kjsomaiya.ac.in/.well-known/did.json
```

Resolution is an HTTPS fetch from the named domain, so impersonation requires
**controlling that domain**, not typing a name into a form. Less decentralised,
deliberately — it buys a real-world trust anchor.

| | `did:key` | `did:web` |
|---|---|---|
| Used by | Holders (pairwise) | Issuers, trust registry |
| Resolution | Decode the string | Fetch from the domain |
| Cost to mint | Zero | Must own a domain |
| Proves | Key control | Key control **+ domain control** |

Even `did:web` only proves control of *a* domain, not that it is the real
institution (`kjsomaiya.ac.in` vs `kjsomaiya-verify.com`). That residue is
exactly why the trust registry exists.

**Neither method touches a blockchain**, despite the marketing around the term:
`did:key` is arithmetic, `did:web` is DNS + HTTPS. The only on-chain data in
this project is Merkle roots and key hashes — never a DID.

---

## 5. Where every key lives

Two mechanisms are easy to conflate, so state them apart:

- **Signatures** — a private key signs, its public key verifies. This is what the wallet's hardware-held key does.
- **Zero-knowledge proofs** — a *proving key* (large, **public**, shipped inside every wallet) plus a **secret input** produce a proof, checked against a *verification key* (also public). The secret in a ZK proof is your **date of birth**, not a key. ZK proving needs no secure hardware at all.

| # | Key | Held by | Secret? | Purpose |
|---|---|---|---|---|
| 1 | **Issuer signing key** | Issuer service — `ISSUER_SEED` today, KMS/HSM in design | 🔒 | Signs credentials. Compromise = forge any degree |
| 2 | **Issuer public key** | *Nowhere* — it **is** the DID, or is served at `/.well-known/did.json` | 🌍 | What every verifier checks signatures against |
| 3 | **Holder key**, one per relationship | Wallet — process memory today, [Secure Enclave / StrongBox](../apps/wallet/app/native/SecureKeystore.ts) in design | 🔒 | Signs presentations over `nonce + audience` |
| 4 | **Holder public key** | It **is** the pairwise DID | 🌍 | — |
| 5 | **Verifier key** | Verifier | 🔒 | Signs the *request*, so a wallet knows who is asking before disclosing |
| 6 | **Trust registry key** | Registry service | 🔒 | Signs the "which issuers are real" snapshot |
| 7 | **Groth16 proving key** (`.zkey`) | **Every wallet**, as a shipped asset | 🌍 | Generates ZK proofs — *not* secret, *not* in secure hardware |
| 8 | **Groth16 verification key** | Every verifier; its **hash pinned on-chain** | 🌍 | Checks ZK proofs; the pin prevents key-swapping |
| 9 | **Anchor key** | `ANCHOR_DEPLOYER_PRIVATE_KEY` | 🔒 | Writes Merkle roots on-chain |
| 10 | **Per-claim salts** | Wallet, inside the credential | 🔒 | Stop brute-forcing undisclosed fields from their digests |

Four of the things needed to verify (#2, #4, #7, #8) are **public**. That is why
verification needs no key server and no call to the issuer.

---

## 6. The registration flow

### 6.1 One-time system setup

| # | Who | Action |
|---|---|---|
| 0.1 | Issuer | Derives its signing key from `ISSUER_SEED`; identity is `did:key` or, preferably, `did:web` bound to its own domain |
| 0.2 | Registry operator | Adds the issuer via `POST /admin/entry` (bearer-token gated) → version bumped, snapshot re-signed |
| 0.3 | Registry | Anchors the snapshot's `versionHash` on-chain |
| 0.4 | Circuits team | Runs the phase-2 ceremony → `.zkey` + verification key; pins `sha256(vkey)` on-chain |

### 6.2 Device setup

The wallet generates an Ed25519 keypair. **Design:** inside StrongBox / Secure
Enclave, non-exportable, biometric-gated at the key level. **Today:**
`createHolderKey()` in process memory (see §9.2).

### 6.3 Relationship registration — the actual "sign-up"

```
wallet.didFor(issuer.did)  →  fresh keypair  →  did:key:z6Mk…
```

A new keypair **per counterparty**, not per device. No server call, no account,
nothing to enrol: the DID *is* the public key. This is the step that replaces
"create an account".

### 6.4 The offer

```
POST /credential-offer          (requires ISSUER_ADMIN_TOKEN)
  { types: ["UniversityDegreeCredential"], claims: { degree, gpa, dob, … } }
→ { offerId, credentialIssuer, grants: { "pre-authorized_code": offerId } }
```

The university decides *what* to attest, after its own registrar-level identity
checks — which happen outside this system, as they must. The `offerId` is
delivered out-of-band (a QR code on a student portal).

### 6.5 Redemption and issuance

```
POST /credential   { holderDid, offerId }   →   { credential, disclosures }
```

Inside `issue()`:

1. Allocate a `statusListIndex` — the credential's future revocation slot.
2. Build the VC with `credentialSubject` and a `credentialStatus` pointing at the public status list.
3. **Salt and hash every claim** for selective disclosure: the credential carries `_sd` digests, while the plaintext+salt pairs go to the holder alone.
4. Sign with the issuer key.
5. Mark the offer claimed (one-time use).

### 6.6 Who holds what afterwards

| Party | Holds | Does **not** hold |
|---|---|---|
| **Holder** | Credential, salts, pairwise keys | — |
| **Issuer** | Revocation bitstring, its own key, issuance bookkeeping | Any record of presentations or verifications |
| **Registry** | Public list of legitimate issuers | Anything about holders |
| **Chain** | Registry version hash, vkey hash, consent roots | Anything per-user |

---

## 7. The verification flow

### 7.1 The verifier asks

`buildPresentationRequest({ verifier, nonce, audience, purpose, requested, expiresAt })`
— every requested claim **must carry a purpose**; data minimisation is enforced
in code, not policy. The request is signed with the verifier's key.

### 7.2 The wallet checks the asker *before* disclosing anything

`verifyPresentationRequest(request)` must pass, or the wallet throws. A tampered
request — swapped audience, extra claims — never reaches the disclosure logic,
so no claim leaks and no consent receipt is signed off a forgery.

### 7.3 The wallet answers

1. Select the pairwise relationship for *this* verifier.
2. Choose a credential satisfying the requested claims.
3. Disclose **only** those claims; every other field stays an opaque salted digest.
4. Sign the presentation with the **holder key**, binding `challenge = nonce` and `domain = audience`.
5. Mint a **consent receipt**, and derive a **blinded** leaf hash for the transparency log.

### 7.4 The verifier's checks, in the order the code runs them

| # | Check | Rejects |
|---|---|---|
| 0 | **Trust registry supplied?** | Absent → reject. Fail-closed: a verifier that skips issuer trust would accept a self-issued credential as readily as a real one |
| 1 | **Binding** | Expired request, nonce mismatch (replay), audience mismatch (proof captured elsewhere), bad holder signature |
| 2 | **Issuer signature** | Forged or altered credential |
| 3 | **`verificationMethod` controlled by `credential.issuer`** | A self-vouching proof — a forger signing their own claims while naming a trusted issuer |
| 4 | **Issuer present in the trust registry** | An authentic credential from a fake "university" |
| 5 | **Disclosure digests match `_sd`** | Claim values tampered with |
| 6 | **Revocation status** | A credential revoked since issuance |
| 7 | **Every requested claim actually disclosed** | A holder silently withholding one |

Checks 2 and 4 are the pair that most designs collapse into one: **2 proves the
credential is authentic, 4 proves the issuer is legitimate.**

### 7.5 The consent trail

The blinded leaf is appended to the Merkle log and the root anchored on-chain.
Only a hash ever leaves the device.

### 7.6 The zero-knowledge variant

Rather than disclosing `dob`:

1. Trusted JS does the calendar arithmetic, producing `cutoffDays`.
2. `proveAgeGte(witness)` builds a Groth16 proof with the public proving key — `dobDays` never leaves the device.
3. The verifier runs `groth16.verify(vkey, publicSignals, proof)` where `publicSignals = [valid, cutoffDays, nonce, audienceHash]`, confirms the nonce and audience are its own, and confirms `sha256(vkey)` matches the on-chain pin.

The verifier learns **one bit**.

### 7.7 Revocation

Flipping one bit in the status list makes the same presentation fail check 6.
Because the list is a bitstring covering thousands of credentials, fetching it
reveals nothing about which one is being checked — revocation without
surveillance.

### 7.8 Login, with no credential at all

`didAuthRespond()` signs the relying party's challenge and discloses nothing.
Authentication ("I control this key") is deliberately separate from
authorisation ("I hold attribute X").

---

## 8. What happens when the phone is lost

The most common question this design gets, and the one where the honest answer
surprises people: **the key is never transferred, because it cannot be.** It was
generated inside the phone's secure hardware and is non-exportable — that is the
security property, not a gap. A key that can be moved to a new phone can be moved
by malware.

So recovery restores the *identity*, not the key. The physical analogy: lose your
passport and nobody transfers it to you — the passport office **re-issues** one
and **invalidates** the old.

### 8.1 Two problems, not one

| | **Credentials** (degree, licence) | **Accounts at relying parties** (login) |
|---|---|---|
| Who can re-establish it? | The **issuer** — it still knows you graduated | **Nobody.** There is no issuer |
| Recovery | Revoke + re-issue | Needs an authority that replaces the key |

The second is the hard one: in DID Auth **your key is your account**, so there is
no password to reset and nothing to re-issue.

### 8.2 Why no database is involved

The issuer never needed a credential database. The university already knows you
graduated — that lives in its registrar's system, which existed long before any
of this and is not part of PrivacyLayer. Re-issuance reads from *that*. The only
state PrivacyLayer touches is **one bit** in a public revocation list.

Identity here is not a stored secret to be moved; it is a **relationship that can
be re-established**. Pairwise DIDs are free to mint precisely because they are
meant to be disposable.

### 8.3 The rule every solution obeys

> Recovery requires at least one secret that was **not** on the lost device.

Which leaves exactly four anchors: **a second device**, **offline material** (a
written mnemonic), **guardians** (m-of-n social recovery), and **issuer
authority** (credentials only). They fail independently, so a serious design uses
several — and the cheapest by far is enrolling a second device *before* anything
goes wrong, which turns loss into a non-event.

The full design — recovery policies, rotation statements, the attacks it must
survive, and two traps specific to this codebase (consent receipts cannot be
reconstructed; BBS+ link secrets change the model) — is in
[10_DEVICE_LOSS_AND_RECOVERY.md](10_DEVICE_LOSS_AND_RECOVERY.md).

**Phase 1 is implemented**
([`core/src/recovery/`](../packages/core/src/recovery/)): multi-device accounts,
policy updates that a thief cannot accelerate, and rotation by a surviving
device, an offline key, or m-of-n guardians. What is **not** built is the state
machine that enforces the 48-hour veto window — today `effectiveAt` is computed
and returned, and a relying party would have to hold the pending rotation and
notify the user itself.

---

## 9. What is actually built

| Package | What it is |
|---|---|
| [`packages/core`](../packages/core) | DIDs, W3C VC 2.0 issue/verify, selective disclosure, Merkle transparency log, status lists, consent receipts, OpenID4VP binding — **zero runtime dependencies**, Node built-ins only |
| [`packages/circuits`](../packages/circuits) | Groth16 circuits `age_gte` (99 constraints) and `set_membership` (4863), build + ceremony pipeline, JS reference implementation |
| [`packages/contracts`](../packages/contracts) | `PrivacyLayerAnchor.sol` — stores Merkle roots and verification-key hashes, nothing else |
| [`packages/verifier-sdk`](../packages/verifier-sdk) | ~10 lines for a verifier to integrate, failing **closed** by default |
| [`packages/issuer-service`](../packages/issuer-service), [`consent-manager`](../packages/consent-manager), [`trust-registry`](../packages/trust-registry) | The three backend services |
| [`packages/service-hardening`](../packages/service-hardening) | Security headers, bounded rate limiting, deny-by-default CORS, pseudonymized audit logging — zero runtime dependencies |
| [`apps/wallet`](../apps/wallet) | React Native wallet; UI-agnostic logic in `walletCore.ts` |

**141 unit tests**, a typechecked monorepo, Foundry tests for the contract, and a
CI gate that compiles the circuits, runs a real phase-2 ceremony, and performs a
live Groth16 prove/verify round trip on every push.

### 9.1 Evidence that the security work is real, not decorative

The circuit CI gate runs Circomspect (static lint) and zkFuzz (mutation
fuzzing). On its first complete run it found a genuine vulnerability in this
project's own code: `age_gte` compared two day counts without constraining them
to 32 bits, so a prover could supply a field element near the curve modulus,
wrap the comparator's internal arithmetic, and **forge a valid "over 18" proof
that verified against the real verification key**. It is fixed, tested, and
documented in [07_SECURITY_FIXES.md](07_SECURITY_FIXES.md) Fix 8 — including the
uncomfortable second finding, that the gate initially failed to fail on it.

That is what a security gate is for, and it is the reason this document does not
claim the system is finished.

### 9.2 What is not built

Stated plainly, because a design document that hides its gaps is marketing:

- **BBS+ is not implemented.** Selective disclosure works; full *unlinkability* awaits it. Until then, an issuer signature is still a correlation handle.
- **Services keep state in memory.** Restart a service and the transparency log and revocation state are gone.
- **The wallet's hardware key storage is an interface**, not yet a native module.
- **Recovery is designed, not coded.**

The complete list, prioritised, with file references, is in
[09_IMPROVEMENT_BACKLOG.md](09_IMPROVEMENT_BACKLOG.md).

---

## 10. Where to read next

| If you want | Read |
|---|---|
| The system design and every change from the original pitch deck | [02_ARCHITECTURE.md](02_ARCHITECTURE.md) |
| The academic grounding — 60 sources, gaps G1–G12 | [03_RESEARCH_SURVEY.md](03_RESEARCH_SURVEY.md) |
| Threat model, exploit classes, ceremony design, residual risks | [04_SECURITY_HARDENING.md](04_SECURITY_HARDENING.md) |
| A teach-from-scratch walkthrough of age verification and decentralised login | [08_AGE_AND_LOGIN_IDENTITY.md](08_AGE_AND_LOGIN_IDENTITY.md) |
| Whether the degree-credential model actually holds up (a candid critique) | [06_DEGREE_TRUST_PERSPECTIVE.md](06_DEGREE_TRUST_PERSPECTIVE.md) |
| To run it | [RUN.md](../RUN.md) |

---

## 11. Glossary

| Term | Meaning |
|---|---|
| **SSI** | Self-sovereign identity — credentials held by the subject, not by a central provider. |
| **VC** | Verifiable Credential — a signed, machine-checkable claim (W3C standard). |
| **DID** | Decentralised Identifier — an identifier that resolves to a public key without a registry operator. **Pairwise** means a fresh one per relationship. |
| **Selective disclosure** | Revealing a chosen subset of a credential's fields. |
| **Zero-knowledge proof** | A proof that a statement is true which reveals nothing beyond its truth. |
| **Predicate proof** | A ZK proof of a *computed* fact, e.g. `age ≥ 18`, rather than of an attribute. |
| **Unlinkability** | Two presentations of the same credential cannot be recognised as the same credential. |
| **Trusted setup** | One-time secret parameters some SNARKs need; if retained, they allow undetectable forged proofs — hence the public multi-party ceremony. |
| **Merkle tree / root** | A hash tree whose single root commits to every entry, allowing proof of inclusion without revealing the rest. |
| **Anchoring** | Publishing only that root on-chain, so the log is tamper-evident while holding no personal data. |
| **Nonce / audience binding** | Tying a presentation to one challenge and one recipient, so a captured proof cannot be replayed elsewhere. |
| **Revocation / status list** | A compressed bitstring letting a verifier check validity without revealing which credential is being checked. |
| **Trust registry** | The signed, versioned list of which issuers are legitimate — authenticity is cryptography, legitimacy is curation. |
