# 14 — Credential Carrier & Recovery: NFT, Blockchain, or a Card in Your Pocket

**Written:** 2026-09-13 · **Applies to commit:** `27e4a48`
**Status:** research and design. **No code was changed to produce this document.**
**Related:** [`10_DEVICE_LOSS_AND_RECOVERY.md`](10_DEVICE_LOSS_AND_RECOVERY.md) designs the *protocol* for recovery.
This document decides **what physically holds the key**, and completes the scenario matrix.

---

## The question this document answers

> "Which technology should carry the identity — an NFT, a blockchain record, or a
> physical card like the Tangem cold wallets? And what happens when it is lost,
> stolen, or has to be transferred?"

### Contents

1. [Untangling three questions that get conflated](#1-untangling-three-questions-that-get-conflated)
2. [How Tangem actually works](#2-how-tangem-actually-works)
3. [What transfers to credentials, and what does not](#3-what-transfers-to-credentials-and-what-does-not)
4. [The carrier option space](#4-the-carrier-option-space)
5. [NFT vs Verifiable Credential — the decisive comparison](#5-nft-vs-verifiable-credential--the-decisive-comparison)
6. [The recommendation: phone-primary, card-as-recovery-root](#6-the-recommendation-phone-primary-card-as-recovery-root)
7. [Loss, theft, transfer, death — the complete matrix](#7-loss-theft-transfer-death--the-complete-matrix)
8. [What the card must never hold](#8-what-the-card-must-never-hold)
9. [Implementation plan and cost reality](#9-implementation-plan-and-cost-reality)

---

## 1. Untangling three questions that get conflated

Almost every confused discussion of "should identity be an NFT / on a card / on a
blockchain" is actually **three separate questions** wearing one coat. Separate
them and the answers fall out almost mechanically.

| # | Question | Candidate answers |
|---|---|---|
| **Q1** | Where does the **signing key** live? | Phone secure enclave · NFC card · smart card · FIDO key · server HSM · split across several |
| **Q2** | Where do the **credentials** live? | Phone storage · encrypted cloud backup · the card itself · re-fetched from the issuer |
| **Q3** | Where does the **authority to recover** live? | Guardians · an offline key · the issuer · a custodian · a card in a drawer |

These do **not** have to share an answer, and the best design deliberately gives
them different ones.

Notice also what is **not** on any of those lists: *the blockchain*. A ledger is
not a carrier. It is a public notice board. Nothing private can live there, which
means it can answer none of Q1, Q2 or Q3 for a consumer identity system. It has
one legitimate supporting job — proving that a public record wasn't altered after
the fact — covered in [13 §8](13_INTEGRATION_ARCHITECTURE.md#8-where-blockchain-actually-belongs).

---

## 2. How Tangem actually works

Worth studying carefully, because the design is genuinely good and several of its
choices are directly applicable — while others are actively wrong for credentials.

### 2.1 The mechanism

| Aspect | How it works |
|---|---|
| **Form factor** | A bank-card-shaped NFC device. No screen, no buttons, no battery, no port |
| **Chip** | An **EAL6+ certified secure element** — the same class of part used in payment cards |
| **Key generation** | The chip's **hardware TRNG** generates a 256-bit private key *inside* the secure element, at first use |
| **Key extraction** | **Impossible by design.** The key never leaves the chip — not at setup, not at signing, not ever. The part is built to destroy itself under physical extraction attempts |
| **Signing** | Compose the transaction in the phone app → tap the card → NFC passes the payload to the chip → chip verifies the access code → chip signs → signature returns to the app |
| **Seed phrase** | **None by default.** There is no 12/24-word backup, because there is nothing to write down. Import of an existing seed is supported for migration, and a seed can be generated on request |
| **Backup** | Cards are sold in **sets of 2 or 3**. During setup the cards exchange the key over an encrypted channel; **each card holds a copy of the same key**. They are interchangeable |
| **Loss of one card** | The others still work. Recommended practice: one carried, one at home, one with a trusted party or in a bank locker |
| **Loss of all cards** | **Funds are permanently unrecoverable.** Tangem cannot help. Nobody can |

### 2.2 What is genuinely excellent about this design

- **Eliminating the seed phrase eliminates the dominant failure mode.** Written-down seed phrases get photographed, cloud-synced, phished, and found by burglars. A key that has no human-readable form cannot be socially engineered out of you.
- **Backup is physical and pre-distributed**, not procedural. The user does not have to *do* anything correctly at setup beyond putting cards in different places.
- **No battery, no firmware update path, no screen.** Enormously smaller attack surface than a USB hardware wallet. It cannot brick, and it cannot be bricked remotely.
- **Cheap and durable.** A set costs roughly ₹4,000–7,000, survives a wallet or a washing machine, and needs no charging.

### 2.3 The weaknesses, stated fairly

- **No screen means blind signing.** The card cannot show you what you are
  authorising. You are trusting the phone's display — so a compromised phone can
  present one thing and have you sign another. Hardware wallets with screens
  exist specifically to close this gap.
- **Lose-all-cards is total, permanent loss.** For self-custodied money that is a
  defensible trade. For a legal identity — see §3.2 — it is not.
- **NFC proximity attacks** (relay/replay) are a live research area; the access
  code mitigates but does not eliminate them.
- **Supply chain.** You trust that the card arrived un-personalised and that the
  attestation certificate is genuine. This is a real trust assumption, not a
  theoretical one.

---

## 3. What transfers to credentials, and what does not

### 3.1 The transferable ideas

| Tangem idea | Applies to credentials? | Why |
|---|---|---|
| Key generated in, and never leaving, a secure element | ✅ **Directly** | Exactly what [`SecureKeystore`](../apps/wallet/app/native/SecureKeystore.ts) already specifies: non-exportable keys, sign-on-request |
| No seed phrase | ✅ **Directly** | [`10_DEVICE_LOSS_AND_RECOVERY.md`](10_DEVICE_LOSS_AND_RECOVERY.md) §1.1 already argues the key must never move. Same conclusion, arrived at independently |
| Pre-distributed physical redundancy | ✅ **Strongly** | This is the best idea in the design and it maps cleanly onto the existing `devices[]` and `recoveryKey` model |
| Tap-to-authorise via NFC | ✅ | Good UX, works with any modern phone |
| Attestation of genuine hardware | ✅ | `SecureKeystore.attest()` already exists as an interface method |

### 3.2 The ideas that do **not** transfer

**This is the crucial section, and it is where a naive "let's just do Tangem for
identity" goes wrong.**

| Difference | Crypto wallet | Identity wallet | Consequence |
|---|---|---|---|
| **What the device must do** | Sign a 32-byte hash | Sign, **store credentials**, **run selective disclosure**, **compute Groth16 proofs**, **run protocol state machines** | A secure element can sign. It **cannot** compute a ZK proof. Our `age_gte` circuit is 99 constraints and `set_membership` is 4,863 — that is phone-CPU work, not smartcard work |
| **Data volume** | One key | Many credentials, kilobytes each, plus status lists and disclosure salts | An SE applet has tens of KB of EEPROM. It holds keys comfortably and a credential *library* not at all |
| **Consequence of total loss** | You lose money. Painful, bounded, and it was your choice | You lose **your legal identity** — your degree, your age proof, your professional licence, your ability to log in anywhere | **"Nobody can help you" is acceptable for self-custodied money and unacceptable for identity** |
| **Recovery philosophy** | There must be no back door, because a back door is a theft vector | There **must** be a recovery path, because identity loss is not an acceptable outcome for an ordinary person | Opposite requirements, from the same starting principle |
| **Who else is involved** | Nobody — that's the point | Issuers exist, and **can re-issue** | Identity has a recovery route crypto genuinely lacks: ask the university for another copy |

> **The sentence that resolves the whole question:**
> A crypto wallet is designed so that *nobody* can recover your key, because
> recovery is theft. An identity wallet must be designed so that *you* can
> recover your identity, because permanent loss is a harm in itself — and that is
> possible precisely because **an issuer can re-issue what a ledger cannot
> reprint.**

---

## 4. The carrier option space

| # | Option | Key non-exportable | Attestable | ZK-capable | Stores credentials | Works w/o phone | Cost | Recovery story |
|---|---|---|---|---|---|---|---|---|
| **1** | **Phone secure enclave** (StrongBox / Secure Enclave) | ✅ | ✅ | ✅ *(phone CPU)* | ✅ | ❌ | ₹0 | Needs a second anchor |
| **2** | **NFC card, Tangem-class** | ✅ | ✅ | ❌ | ⚠️ tiny | ⚠️ needs a reader | ~₹2–3k | Multi-card |
| **3** | **Custom JavaCard applet** (GlobalPlatform) | ✅ | ✅ | ❌ | ⚠️ tiny | ⚠️ | ~₹1–2k + dev | Whatever you design |
| **4** | **FIDO2 key** (YubiKey) | ✅ | ✅ | ❌ | ❌ | ❌ | ~₹4–5k | Second key |
| **5** | **Government smartcard** | ✅ | ✅ | ❌ | ❌ | ✅ | n/a | Issuer reissues |
| **6** | **Server HSM (custodial)** | ⚠️ *from the user* | ✅ | ✅ | ✅ | ✅ | ₹₹ | Trivial — **and that's the problem** |
| **7** | **MPC split phone+server** | ✅ | ⚠️ | ⚠️ | ✅ | ❌ | ₹₹ | Good, complex |

### 4.1 The constraint that decides the whole thing: curve support

Secure elements overwhelmingly implement **ECDSA over P-256 (secp256r1)** in
hardware. **Ed25519 support is inconsistent and often absent.** Android
StrongBox's guaranteed algorithm set is P-256; Ed25519 varies by OEM and chip.

This codebase is **Ed25519 throughout** — `did:key` with multicodec `0xed01`,
`eddsa-jcs-2022` Data Integrity proofs, Ed25519 signatures on policies and
rotation statements.

**So any hardware-carrier path requires adding P-256.** Which is the same
conclusion [12 §3.3](12_FUTURE_UPGRADE_PLAN.md#33-the-decision-that-is-forced-add-ecdsa-p-256)
reaches from a completely different direction — ISO mdoc and the HAIP profile
also require P-256, and Safari's Digital Credentials API speaks only mdoc.

> **Three independent requirements — hardware cards, Safari support, and
> government/ISO interoperability — all point at the same missing primitive.**
> That convergence is the strongest argument in this document set for prioritising
> P-256 support. It is one contained change that unblocks three roadmap branches.

### 4.2 Why option 6 (custodial HSM) is rejected despite being easiest

It genuinely is the easiest: recovery becomes a support ticket, there is nothing
to lose, and the UX is what people already expect.

It also **reintroduces exactly what the project exists to eliminate.** A server
that can sign on your behalf is a server that can impersonate you, be compelled
to impersonate you, or be breached into impersonating everyone. It recreates the
single point of failure, with better marketing.

Worth stating because it will be proposed — by an investor, a customer, or a
tired engineer at 2am — and the refusal needs to be principled and pre-written.

---

## 5. NFT vs Verifiable Credential — the decisive comparison

### 5.1 What an NFT actually is

Stripped of the culture: a smart contract holding `tokenId → owner address`, plus
a `tokenURI` pointing at metadata, plus transfer functions and events. It gives
you **public, transferable, globally-unique ownership records with a verifiable
transfer history.**

Every one of those adjectives is a problem for identity.

### 5.2 The comparison

| Property | NFT (ERC-721) | Soulbound (ERC-5192) | **Verifiable Credential** |
|---|---|---|---|
| **Transferable** | ✅ — **identity can be sold or stolen** | ❌ | ❌ — correct |
| **Public** | ✅ — everything, forever | ✅ | ❌ — holder-controlled |
| **Correlatable** | ✅ — one address links every holding | ✅ | ❌ — pairwise DIDs |
| **Selective disclosure** | ❌ — all or nothing | ❌ | ✅ — field-by-field |
| **Predicate proofs ("over 18")** | ❌ | ❌ | ✅ — Groth16 |
| **Deletable (DPDP/GDPR)** | ❌ — **legally unfixable** | ❌ | ✅ |
| **Works offline** | ❌ — needs chain access | ❌ | ✅ — verify a signature |
| **Cost per issuance** | A transaction | A transaction | Zero |
| **Cost per revocation** | A transaction | A transaction | One bit in a status list |
| **Verifier needs** | An RPC node + indexer | Same | A public key |
| **Standardised for identity** | ❌ | ⚠️ marginal | ✅ W3C / ISO / IETF |

### 5.3 The five reasons NFT-as-identity fails

1. **Transferability is fatal.** Identity that can be transferred is not identity;
   it is a bearer instrument. An account can be sold, a clearance can be stolen
   with a private key. Soulbound tokens patch this — but a non-transferable,
   non-disclosing, chain-dependent token is simply **a worse verifiable
   credential with a transaction fee**.
2. **The ledger is a permanent correlation oracle.** One address holding your
   degree, your age proof, and your employment token links all three publicly and
   forever, to anyone. Rotating addresses breaks the very continuity that made
   the ledger appealing.
3. **Undeletable collides with the law.** DPDP Act 2023 and GDPR both grant
   erasure rights. An on-chain personal record cannot be erased. This is not a
   compliance detail to be papered over; it is architecturally unfixable.
4. **It is *less* available than a credential, not more.** Verifying an NFT needs
   a live RPC endpoint. Verifying a VC needs a public key you already cached. At
   a bar with no signal, the "decentralized" option fails and the signature check
   works.
5. **No selective disclosure, and no predicates.** The metadata is either public
   (privacy gone) or a hash pointing to private data — and at that point the
   chain contributes nothing that a signature did not already provide.

### 5.4 Where NFTs are genuinely right

The mirror image is also true, and it explains the split in
[13 §7.4](13_INTEGRATION_ARCHITECTURE.md#74-where-the-enterprise-and-consumer-designs-genuinely-differ).

NFTs are the right primitive when **the thing is a transferable asset whose
chain of custody is the product**:

- A radar subassembly moving between BEL departments, where "who held this
  component when" is the actual requirement.
- Equipment issuance, where custody transfer is a deliberate, authorised,
  logged organisational act.
- Licences tied to *equipment* rather than *people*.

> **The rule, in one line:**
> **NFTs for *things*. Verifiable credentials for *people*.**
> The moment a token represents a person, the properties that make NFTs good —
> public, transferable, permanent — become the properties that make them harmful.

This is precisely why [`SIH_26125_ANALYSIS.md`](SIH_26125_ANALYSIS.md) §4.1 is
right to insist that even asset NFTs be bound to a **`didHash`** rather than a raw
address, and be **soulbound with manager-gated reassignment**. That design keeps
the identity layer credential-based while the asset layer stays token-based —
each primitive doing the job it is actually good at.

---

## 6. The recommendation: phone-primary, card-as-recovery-root

### 6.1 The design

```
 ┌────────────────────────────────────────────────────────────┐
 │  PHONE — the working wallet                     [PRIMARY]  │
 │  · Device key in StrongBox / Secure Enclave, non-exportable│
 │  · Holds all credentials (AES-256-GCM at rest)             │
 │  · Computes Groth16 proofs (needs a real CPU)              │
 │  · Biometric gate enforced by the OS at the KEY level      │
 │  · Pairwise DID per counterparty                           │
 └─────────────────────────┬──────────────────────────────────┘
                           │ enrolled in
                           ▼
 ┌────────────────────────────────────────────────────────────┐
 │  RecoveryPolicy  (packages/core/src/recovery/policy.ts)    │
 │    subject      ← the ACCOUNT (not any device)             │
 │    devices[]    ← phone, tablet, second phone              │
 │    recoveryKey  ← ★ THE CARD ★                             │
 │    guardians[] + threshold                                 │
 │    delayHours   ← veto window                              │
 └─────────────────────────┬──────────────────────────────────┘
                           │
      ┌────────────────────┼────────────────────┐
      ▼                    ▼                    ▼
 ┌──────────┐      ┌──────────────┐      ┌──────────────┐
 │ CARD  #1 │      │ CARD #2      │      │ GUARDIANS    │
 │ carried  │      │ home / locker│      │ m-of-n people│
 │          │      │              │      │              │
 │ P-256 key in a secure element  │      │ Independent  │
 │ Signs ROTATION STATEMENTS only │      │ of hardware  │
 └──────────┘      └──────────────┘      └──────────────┘
```

### 6.2 Why this is the right shape — and why it is nearly free

**The card is not a second wallet. The card is the physical form of an anchor the
design already has.**

Look at [`recovery/policy.ts:35`](../packages/core/src/recovery/policy.ts#L35):

```ts
/** offline recovery public key, as a did:key */
recoveryKey?: string;
```

That field already exists. It is already verified. `verifyPolicyUpdate` and
`applyRotation` already treat a recovery-key-signed rotation as **delayed rather
than immediate** — correctly, because an offline key surfacing is a weaker signal
than a known device signing.

So adding a card does **not** require new protocol design, new trust assumptions,
or new cryptography. It requires:

1. P-256 support (needed anyway — §4.1),
2. an NFC enrolment flow that writes the card's public key into `recoveryKey`,
3. an NFC signing flow for rotation statements.

**The protocol work is done.** This is the lowest-risk way to add hardware to
this project, and it is a strong argument for choosing this shape over a
card-primary design that would need everything rebuilt.

### 6.3 Why each of the alternatives loses

| Alternative | Why not |
|---|---|
| **Phone only** | One device is one point of failure. Guardians help, but a purely social recovery path is slow, awkward, and fails for people without a trusted circle |
| **Card only** (Tangem-style) | Cannot compute ZK proofs. Cannot store a credential library. Lose-all = permanent identity loss (§3.2). And it needs a phone to do anything anyway |
| **Card as a second *signing* device** | Doubles the attack surface for no gain — a stolen card becomes immediately usable rather than merely being a delayed recovery path |
| **Custodial** | §4.2 |

### 6.4 The optional extension: a card that also works standalone

The appeal of "just carry a card" is real, and it can be honestly partially
delivered.

A secure element cannot compute a Groth16 proof — but it **can** hold a small
ISO **mdoc age attestation** (roughly 1–2 KB) and produce an ECDSA device
signature over a verifier's challenge. That is enough for:

- Tapping a card at a bar, a shop, or a venue.
- Working with no phone, no battery, and no network.
- Being read by any standard mDL reader, because it is a standard format.

What it gives up: no ZK unlinkability (the mdoc's issuer signature is a stable
correlation handle across verifiers), and only the one or two attributes that fit.

**Ship this as a deliberate second tier**, with the trade-off documented rather
than hidden:

| Mode | Privacy | Needs | Use case |
|---|---|---|---|
| **Phone + ZK proof** | Best — one bit, unlinkable once BBS+ lands | Phone, battery | Default |
| **Card tap (mdoc)** | Good — minimal attributes, but correlatable | Nothing | Phone dead, or no phone |
| **Card as recovery** | n/a | Nothing | Phone lost |

---

## 7. Loss, theft, transfer, death — the complete matrix

[`10_DEVICE_LOSS_AND_RECOVERY.md`](10_DEVICE_LOSS_AND_RECOVERY.md) designs the
protocol. This is the **operational matrix**, with the card included and the
gaps named.

| # | Scenario | What happens | Exists today? |
|---|---|---|---|
| **1** | **Planned upgrade** — new phone, old one in hand | Enrol new device; old device signs the rotation → **immediate** | ✅ [`rotation.ts`](../packages/core/src/recovery/rotation.ts) |
| **2** | **Phone lost, card safe** | Tap card on a new phone → signs a rotation → **delayed by `delayHours`** → authority moves | ✅ protocol · ❌ NFC flow |
| **3** | **Phone lost, card lost, guardians set** | m-of-n guardians sign → delayed rotation | ✅ protocol · ❌ UX |
| **4** | **Everything lost, no guardians** | **Re-KYC with each issuer.** Identity is not recovered; it is **rebuilt**. The `subject` is new | ⚠️ Designed ([`10`](10_DEVICE_LOSS_AND_RECOVERY.md) §3.5), not built |
| **5** | **Phone stolen, thief has biometrics/coercion** | Thief tries to weaken the policy → the **veto delay of the *currently stored* policy applies**, so they cannot shorten their own window. Victim vetoes from any other device | ✅ **Already implemented, and it's the subtle right answer** |
| **6** | **Card stolen** | It is only a *recovery* key, so it is not immediately usable. But it must be **revoked from the policy** and a replacement enrolled | ⚠️ **GAP — see §7.1** |
| **7** | **Both cards stolen together** | Same as 6, but the thief can start a delayed recovery. The `delayHours` veto is the only defence | ⚠️ Same gap |
| **8** | **Death / incapacity** | Estate needs a path. Not the same as theft — it is a *legitimate* transfer of the right to close accounts | ❌ **GAP — see §7.2** |
| **9** | **Employee offboarding** | **Revoke the credentials, not the identity.** The person keeps their DID; the employer's claims about them are revoked via the status list | ✅ Mechanism exists · ❌ Not wired to HR |
| **10** | **"Selling" or transferring the identity** | **Must be impossible.** There is no transfer function, by design | ✅ Correct by construction |
| **11** | **Issuer disappears** | Credentials stay verifiable (the signature still checks) but cannot be revoked or re-issued. Registry must record historical keys | ⚠️ Partially — registry is versioned and anchored |
| **12** | **Consent receipt history lost** | **Unrecoverable by design** — receipts are salted and blinded, so there is nothing to restore from | ✅ Known, documented ([`10`](10_DEVICE_LOSS_AND_RECOVERY.md) §5.1) |

### 7.1 Gap: revoking a lost recovery key

Scenario 6 has no clean answer today, and [`10`](10_DEVICE_LOSS_AND_RECOVERY.md)
§5.3 already flags the adjacent weakness ("revocation of the old DID is weaker
than it looks").

The problem: a policy update that *removes* `recoveryKey` is a policy **weakening**,
so it is subject to `delayHours`. During that window the thief holding the card can
attempt their own recovery. Both parties are in a delayed race.

**Proposed resolution — the "strengthening is immediate" asymmetry:**

| Change | Delayed? | Reasoning |
|---|---|---|
| Add a device (signed by an existing device) | ❌ immediate | Strengthens; the signer already holds authority |
| **Remove** a recovery key or guardian, **signed by an authorised device** | ❌ **immediate** | You are *reducing* the set of things that can recover you. A thief with the card cannot do this — they have no device key |
| Recover **using** the recovery key or guardians | ✅ delayed | Weaker signal; the veto window is the defence |
| Reduce `delayHours` | ✅ delayed, **at the old value** | Already implemented correctly |

The insight: **removing a recovery anchor while holding a device key cannot be
done by the thief**, because the thief has the *card*, not the *phone*. So it is
safe to make it immediate — and that closes scenario 6 cleanly. This needs review
against [`verifyPolicyUpdate`](../packages/core/src/recovery/policy.ts) before
implementation, but the asymmetry looks sound.

### 7.2 Gap: death and inheritance

Nothing in the design addresses this, and for a system positioning itself as
*legal* identity infrastructure it eventually must.

The requirement is genuinely awkward: the estate needs enough authority to close
accounts and claim entitlements, without creating a mechanism that a living
person's attacker can abuse.

Sketch of a workable shape:

- A **separate `inheritors[]` set with its own, much longer delay** (30–90 days),
  distinct from `guardians[]`.
- Any authorised device signing **resets the clock** — a living user vetoes
  simply by using their phone, with no special action and no awareness needed.
- Inheritance grants **the right to close and to claim, not the right to
  impersonate**. Ideally it produces a distinguishable `subject` state that
  verifiers can see, so a credential presented post-inheritance is not silently
  accepted as the deceased person.

Flagging this as designed-but-unbuilt is better than leaving it unexamined.

### 7.3 The property that must never be lost

> **Identity is not transferable. Assets are.**

An NFT's core feature is transfer. An identity's core requirement is that
transfer is impossible — otherwise credentials become bearer instruments and can
be bought. This codebase gets this right by construction: there is no transfer
function anywhere, and rotation moves *authority over an account* rather than
handing the account to someone else. `applyRotation` **removes the old DID**
rather than leaving both valid.

That is the cleanest possible refutation of "identity should be an NFT",
and it is already in the code.

---

## 8. What the card must never hold

| Never | Why |
|---|---|
| An Aadhaar number, or any government identifier | A lost card becomes an identity-theft kit. And see [13 §8.5](13_INTEGRATION_ARCHITECTURE.md#85-the-subtlety-worth-understanding-hashing-is-not-anonymising) — hashing 12 digits does not help |
| Name, address, date of birth, photo | The card is a *key* carrier, not a document |
| Biometric templates | Irrevocable. If leaked, unfixable for life |
| The full credential library | It doesn't fit, and it turns a lost card into a data breach |
| Anything unencrypted and readable over NFC without the access code | Skimming becomes trivial |
| The *only* copy of anything | §3.2 — total loss must never be reachable from one object |

**What it may hold:** a P-256 key pair that never leaves the element; the
attestation certificate proving the element is genuine; optionally one small mdoc
attestation (§6.4); and a counter/access-code state.

---

## 9. Implementation plan and cost reality

### 9.1 Phases

| Phase | Work | Effort | Depends on |
|---|---|---|---|
| **0** | **Decide** ([12 §5](12_FUTURE_UPGRADE_PLAN.md#5-open-decisions-that-need-a-human) D3 + D4): dual-curve, phone-primary + card-recovery | — | A human |
| **1** | **P-256 support** in `core` — sibling to [`ed25519.ts`](../packages/core/src/crypto/ed25519.ts), `did:key` multicodec `0x1200` | M | D3 |
| **2** | **Native keystore modules** (Kotlin StrongBox / Swift Secure Enclave) — closes P0 §7.5 | L | Phase 1 |
| **3** | **NFC card enrolment** — write card pubkey into `recoveryKey` | M | Phases 1–2 |
| **4** | **NFC recovery flow** — card signs a rotation statement | M | Phase 3 |
| **5** | **Policy asymmetry fix** (§7.1) — immediate removal when device-signed | S | Phase 4 |
| **6** | *(optional)* **mdoc-on-card** standalone tap (§6.4) | L | mdoc adapter (Tier B5) |
| **7** | *(design)* **Inheritance** (§7.2) | M | Review first |

### 9.2 What to prototype first

**A tap-to-recover demo.** Concretely: lose a phone, tap a card on a new one,
watch the delay window run, see authority move. It is the single most convincing
artefact this project could produce, because *"what if I lose my phone?"* is the
first question every reviewer, judge, investor and user asks — and almost nobody
has a good answer.

It also exercises the full stack: hardware key, NFC, the recovery policy, the
rotation statement, and the veto window. If that demo works, the design is real.

### 9.3 Cost reality

| Item | Cost | Note |
|---|---|---|
| Off-the-shelf NFC cards w/ SE (dev qty) | ₹300–1,500 each | JavaCard-capable cards are widely available |
| JavaCard applet development | Weeks of work | Or use an existing PIV/FIDO applet and avoid writing one |
| GlobalPlatform keys for production personalisation | ₹₹ + a vendor relationship | The real barrier to shipping at scale |
| Tangem-style commercial sets, for comparison | ~₹4,000–7,000 / set | Useful as a UX benchmark; not usable as our carrier — closed firmware, crypto-specific |
| **Alternative: skip custom hardware entirely** | ₹0 | **Use a second phone as the recovery device.** Same protocol, no hardware programme, ships years earlier |

> **The pragmatic recommendation:** build the *protocol* for a hardware recovery
> anchor (phases 1–5), and let the first shipped implementation of that anchor be
> **a second phone or a FIDO2 key**. The card becomes a product decision made
> later, from a position where the protocol is already proven — instead of a
> hardware programme blocking software that could ship now.

---

## Summary — the answers, in one place

| Question | Answer |
|---|---|
| **NFT for identity?** | **No.** Transferable, public, undeletable, offline-hostile, no selective disclosure. §5.3 |
| **NFT for anything?** | **Yes — for *assets*** in the enterprise profile, soulbound and DID-bound. §5.4 |
| **Blockchain as the carrier?** | **No.** A ledger is a public notice board, not a carrier. Its only correct job here is anchoring roots. [13 §8](13_INTEGRATION_ARCHITECTURE.md#8-where-blockchain-actually-belongs) |
| **A Tangem-style card?** | **Yes — as the recovery root, not the wallet.** It fills the `recoveryKey` slot that already exists in the code. §6 |
| **Where does the key live?** | Phone secure enclave for daily use; card/second device as the offline recovery anchor. §6.1 |
| **Lost phone?** | Tap the card, delayed rotation, authority moves. Protocol exists; flow doesn't. §7 #2 |
| **Lost card?** | Revoke it immediately using a device key — needs the §7.1 asymmetry fix |
| **Lost everything?** | Re-KYC with issuers. Identity is **rebuilt, not recovered.** §7 #4 |
| **Transfer an identity?** | **Impossible by design — and that is the feature.** §7.3 |
| **Biggest blocker?** | **P-256 support.** It unblocks hardware, Safari, and ISO interop simultaneously. §4.1 |

---

*Research and design document. No code in this repository was modified to produce it.*

**Sources for the Tangem analysis in §2:**
[Tangem — security features](https://tangem.com/en/blog/post/tangem-security-features/) ·
[Tangem — how backups work](https://tangem.com/en/blog/post/how-tangem-wallet-backs-up-private-keys/) ·
[Tangem — seed phrase FAQ](https://tangem.com/en/blog/post/seed-phrase-faq/) ·
[Tangem help centre — seed phrases](https://tangem.com/en/help-center/security/all-about-seed-phrases/) ·
[CEX.IO — Tangem review 2026](https://university.cex.io/tangem-wallet-review/)
