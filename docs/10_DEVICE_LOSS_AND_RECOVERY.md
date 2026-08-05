# 10 — Device Loss and Recovery

> **Status: Phase 1 is implemented and tested. Phases 2–4 are not started.**
>
> Built ([`core/src/recovery/`](../packages/core/src/recovery/),
> [`login-sdk`](../packages/login-sdk/src/index.ts)): recovery policies,
> policy-update rules with the delay defence, rotation statements with
> device / recovery-key / guardian authorities, and multi-device accounts —
> 28 tests, most of them written as attacks.
>
> Not built: the offline mnemonic (Phase 2), the pending-recovery state machine
> that actually *enforces* the delay and sends notifications (Phase 3), and
> encrypted backup (Phase 4). Phase 1 computes and returns `effectiveAt`; no
> component yet waits for it. See §8.
>
> Phases 2-4 are sequenced in [11_ROADMAP](11_ROADMAP.md) Phase C.
>
> It extends [02_ARCHITECTURE §7](02_ARCHITECTURE.md) ("Key management &
> recovery"), which covers credential recovery but not the harder half — see §1.

---

## 1. The problem splits in two, and only one half has an answer today

"I got a new phone" is really two unrelated problems that happen to occur at the
same moment:

| | **Credentials** (degree, licence, membership) | **Accounts at relying parties** (DID-Auth login) |
|---|---|---|
| Who can re-establish it? | The **issuer** — it still knows you graduated | **Nobody.** There is no issuer |
| What the other side stored | A revocation bit | Your DID, used directly as the session key ([login-sdk](../packages/login-sdk/src/index.ts)) |
| Recovery path | Revoke + re-issue ([02 §7](02_ARCHITECTURE.md)) | **Undefined** |

The second column is the real problem. In DID Auth **your key is your account**.
There is no password to reset and no authority to appeal to; if the key is gone,
so is every account that used it. Re-issuance is irrelevant — there is nothing to
re-issue.

### 1.1 Why the key cannot simply be moved

The device key is generated inside StrongBox / Secure Enclave and is
**non-exportable**: the app can ask the chip to sign, but can never read the
private bytes. That is the security property, not a limitation to engineer
around — a key that can be copied to a new phone can be copied by malware, or
compelled, or leaked from whatever store it passed through.

So the question is never "how do we transfer the key". It is **"what authority
replaces it"**.

---

## 2. The invariant that constrains every possible solution

> **Recovery requires at least one secret that was not on the lost device.**

No cryptography avoids this. That yields exactly four candidate anchors:

| Anchor | Trust assumption | Failure mode | User cost |
|---|---|---|---|
| **A. A second device you own** | You keep two devices | Both lost together (fire, theft of a bag) | Enrol once, then free |
| **B. Offline material** (24-word mnemonic, hardware token) | You can store words safely | Lost paper = lost identity; found paper = stolen identity | Write it down once |
| **C. Guardians, m-of-n** | m contacts do not collude | Collusion; or guardians unreachable when needed | Choose 5 people |
| **D. Issuer authority** | Issuer still exists and will re-issue | Defunct institution; **useless for logins** | Slow, repeated per issuer |

**Design conclusion: never depend on one anchor.** A, B and C fail
independently, so they cover each other; each is optional per user, and the
wallet should nag until at least two are configured.

---

## 3. The design

Four layers, cheapest and most effective first.

### 3.1 Layer 0 — prevent rather than recover (multi-device)

At registration the wallet registers **a set of authorised DIDs**, not one.
Losing a phone then becomes a non-event: the tablet still logs in, and revokes
the lost device.

This is the highest-value, lowest-cost change in this document. Relying parties
and issuers store `Set<did>` instead of `did`; a new device is added by a
statement signed by an **already-authorised** device.

### 3.2 Layer 1 — the recovery policy

Registered at first contact with each counterparty, signed by the device key:

```ts
interface RecoveryPolicy {
  subject: string;              // current primary holder DID
  devices: string[];            // all authorised device DIDs   (anchor A)
  recoveryKey?: string;         // offline public key, multibase (anchor B)
  guardians?: string[];         // guardian DIDs                 (anchor C)
  threshold?: number;           // m of n
  delayHours: number;           // default 48
  policyVersion: number;        // monotonic; pinned by rotation statements
}
```

### 3.3 Layer 2 — the rotation statement

Recovery presents a signed statement rather than a key:

```ts
interface RotationStatement {
  type: "DidRotation";
  oldDid: string;
  newDid: string;
  policyVersion: number;        // must match the stored policy
  nonce: string;                // counterparty-issued, single use
  issuedAt: string;
  proofs: DataIntegrityProof[]; // recoveryKey, or >= threshold guardian sigs
}
```

The counterparty accepts it only if **all** hold:

1. the proofs satisfy the **stored** policy (not one carried in the request);
2. `policyVersion` matches exactly — a statement built against an old policy is stale, not merely suspicious;
3. the nonce is fresh and single-use;
4. the change takes effect at `issuedAt + delayHours`, during which every registered device and channel is notified and **any existing authorised device can veto instantly**;
5. on effect, `oldDid` is marked revoked, so a thief still holding the phone loses access at the same moment.

No new cryptography: a `RotationStatement` is a Data Integrity-signed document
verified with the same primitives already used for presentations.

### 3.4 Layer 3 — encrypted backup of what re-issuance cannot restore

Keys are never backed up. **Data can be**, encrypted with a key derived from a
user passphrase (Argon2id) or split among guardians, and stored anywhere — the
storage provider learns nothing:

- credential documents **and their salts** (without the salts, selective disclosure is dead — the credential becomes an opaque set of digests);
- the **pairwise DID ↔ counterparty map**, without which you cannot even enumerate which services you had accounts with;
- **consent receipts** — see §5.1.

### 3.5 Layer 4 — issuer re-issue

Exactly [02 §7](02_ARCHITECTURE.md) as written, retained as the last resort and
for credentials only: guardians approve, old credentials are revoked by status
flip, issuers re-issue to the new device key. High-assurance credentials may
require issuer-side re-verification rather than guardian approval alone.

---

## 4. Attacks this must survive

| Attack | Defence |
|---|---|
| Thief holds the unlocked phone | Keys are biometric-gated per signature; the owner rotates and the old DID is revoked on effect |
| Thief initiates recovery to their own key | Requires anchor B or C, neither of which is on the phone; plus delay + notification, so the owner vetoes |
| **Thief quietly rewrites the policy first** (swaps in their own guardians) | **Policy changes must satisfy the same threshold, delay and notification as recovery itself.** Miss this one and every other control here is bypassable |
| Guardian collusion | m-of-n, delay, notification to all channels, issuer re-verification for high-assurance credentials |
| Owner and thief race | Whoever holds an existing authorised device wins immediately; recovery is deliberately the slower path |
| Replay of an old rotation statement | Single-use nonce + `policyVersion` pinning |

The delay is the crux of the trade-off: it is what lets a genuine owner
interrupt a fraudulent recovery, and it is also what makes genuine recovery
slow. 48 hours is the design's answer; anchor A (a second device) is how a user
avoids paying it.

---

## 5. Two sharp edges specific to this codebase

### 5.1 Consent receipts are unreconstructable

The transparency log stores only **blinded** leaf hashes. Without the receipt
and its blinding factor, a user can never demonstrate which leaf was theirs —
so device loss silently destroys the DPDP evidence trail that
[02 §4](02_ARCHITECTURE.md) exists to provide. Nothing in §7 mentions this.

**Consequence:** consent receipts are not optional backup content. Either they
are in the encrypted backup, or the transparency log's value to the user (not
to the operator) is lost with the phone.

### 5.2 BBS+ will change the model — decide before implementing it

A BBS+ **link secret** is a portable secret the holder must retain across
devices. Unlike a hardware key it cannot be regenerated, and unlike a credential
it cannot be re-issued without also re-issuing every credential bound to it.

So when [BBS+ lands](09_IMPROVEMENT_BACKLOG.md), either:

- the link secret lives in the encrypted backup (§3.4), inheriting that backup's threat model; or
- recovery re-issues **every** credential against a fresh link secret, making anchor D mandatory again for every issuer.

This choice belongs in the BBS+ design, not after it.

### 5.3 Revocation of the old DID is weaker than it looks today

Marking `oldDid` revoked assumes credentials are bound to the holder's key. They
are not yet — audit finding #1 (credentials behave as bearer tokens) is open, so
a stolen credential file is usable regardless of DID revocation. Recovery and
holder binding are therefore linked: this design reaches full strength only once
that finding is closed.

---

## 6. What this does *not* solve

- **All anchors lost at once** (single device, no mnemonic, no guardians): identity is gone. That is the honest cost of no key escrow, and the reason the wallet should refuse to finish onboarding with zero anchors configured.
- **A defunct issuer.** If the university no longer exists, no one can re-issue. Anchor A is the mitigation; there is no cryptographic one.
- **Coerced recovery.** Guardians can be pressured. Delay and notification narrow the window; they do not close it.

---

## 7. Open questions for review

1. **Where does pending-recovery state live?** The delay window needs somewhere to hold a pending rotation. The natural home is each counterparty (RP/issuer), which keeps the architecture serverless — at the cost of every RP implementing it. A shared "recovery coordinator" service would be easier but reintroduces a central party.
2. **Is 48h right for logins?** It is defensible for a degree credential and painful for a login. Per-counterparty `delayHours` in the policy is the escape hatch, but a user-chosen delay is also an attacker-chosen delay if the policy can be rewritten.
3. **Should guardians be DIDs in this system, or arbitrary contacts?** Requiring guardians to run a wallet keeps verification uniform but excludes most real-world contacts.
4. **FROST or plain m-of-n?** Plain m independent Ed25519 signatures need no new cryptography and are trivially auditable; FROST yields one aggregate signature and hides the guardian set size. Recommendation: ship plain m-of-n, treat FROST as an optimisation.

---

## 8. Phased implementation

| Phase | Work | Status |
|---|---|---|
| **1** | `RecoveryPolicy`, `verifyPolicyUpdate`, `createRotationStatement` / `signRotationStatement` / `verifyRotationStatement` / `applyRotation` in core; `verifyDidAuthForAccount` in login-sdk; 28 adversarial tests | ✅ **Done** |
| **2** | Offline recovery key: BIP39-style mnemonic, only the public half registered | Not started (~1 day) |
| **3** | Pending-recovery state machine: hold the request, enforce `effectiveAt`, notify every device, accept a veto | Not started (~3 days) |
| **4** | Encrypted backup: credentials, salts, DID map, consent receipts | Not started (~3 days) |

### 8.1 What Phase 1 actually gives you

- An account is keyed on `policy.subject`, not on whichever device signed in, so **a second device makes device loss a non-event** — the cheapest anchor in §2, now real.
- Recovery by offline key or m-of-n guardians verifies, with the correct authority classification and `effectiveAt`.
- The policy-rewrite attack is closed: a sensitive update is delayed by the **stored** policy's `delayHours`, never the one proposed, so a thief with an unlocked phone cannot set `delayHours: 0` and walk off with the account.
- `applyRotation` removes the lost device, so whoever holds it loses access the instant recovery completes.

### 8.2 The gap to be honest about

Phase 1 **computes** `effectiveAt`; nothing yet **enforces** it. A relying party
integrating today must hold the pending rotation itself, wait, notify, and offer
the veto. Until Phase 3 lands, the 48-hour window is a value in a return type,
not a control — and a design that reports a delay it does not enforce is worse
than one that admits it has none.

`verifier-sdk` was deliberately left alone: credential presentations key on the
credential, not on an account, so the equivalent change there depends on holder
binding (audit finding #1) landing first — see §5.3.
