# 01 — Research Survey: 200 Sources, and What They Mean For This Project

> **What this document is.** A guided tour of the research and standards that
> this project sits on top of — and, more importantly, the research that tells
> us **where it can go next**. 200 entries, each explained in plain language,
> each connected back to a file in this repository.
>
> **Read the confidence-marker note in [`README.md`](README.md) before citing
> anything here formally.** Markers: `[core]` foundational and reliable ·
> `[spec]` a standard, check the current version · `[verify]` confirm exact
> citation details yourself.

**Companion document:** [`02_IMPLEMENTATION_AND_FUTURE_SCOPE.md`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md)
turns the ideas here into build instructions.

---

## Table of contents

- [Part 0 — Read this first: every term, explained](#part-0--read-this-first-every-term-explained)
- [Part 1 — Anonymous credentials: the 40-year foundation (1–22)](#part-1--anonymous-credentials-the-40-year-foundation-122)
- [Part 2 — BBS+ and unlinkable signatures (23–40)](#part-2--bbs-and-unlinkable-signatures-2340)
- [Part 3 — Zero-knowledge proof systems (41–72)](#part-3--zero-knowledge-proof-systems-4172)
- [Part 4 — Circuit security: how ZK code goes wrong (73–86)](#part-4--circuit-security-how-zk-code-goes-wrong-7386)
- [Part 5 — Decentralised identifiers (87–102)](#part-5--decentralised-identifiers-87102)
- [Part 6 — Credential formats and protocols (103–124)](#part-6--credential-formats-and-protocols-103124)
- [Part 7 — Revocation without surveillance (125–138)](#part-7--revocation-without-surveillance-125138)
- [Part 8 — Transparency logs and accountability (139–148)](#part-8--transparency-logs-and-accountability-139148)
- [Part 9 — Keys: hardware, threshold, recovery (149–168)](#part-9--keys-hardware-threshold-recovery-149168)
- [Part 10 — Wallet security and attestation (169–178)](#part-10--wallet-security-and-attestation-169178)
- [Part 11 — Post-quantum: the deadline nobody set (179–186)](#part-11--post-quantum-the-deadline-nobody-set-179186)
- [Part 12 — Law, regulation, policy (187–194)](#part-12--law-regulation-policy-187194)
- [Part 13 — Adoption, economics, human factors (195–200)](#part-13--adoption-economics-human-factors-195200)
- [Part 14 — The future scope, assembled](#part-14--the-future-scope-assembled)

---

## Part 0 — Read this first: every term, explained

If you read nothing else, read this. Everything after it assumes these words.

### 0.1 The cast of characters

Imagine a **university degree certificate**. Three parties:

| Term | Plain meaning | In the degree example |
|---|---|---|
| **Issuer** | Whoever vouches for a fact | The university |
| **Holder** | Whoever the fact is about, and who carries the proof | You |
| **Verifier** | Whoever wants to check the fact | An employer |

This is called the **trust triangle**. The critical property: **the verifier
checks the certificate itself, not by phoning the university.** That is how
physical passports work at an airport, and it is what this project makes digital.

### 0.2 The core vocabulary

**Credential** — a signed statement of facts. Digitally: a JSON document plus a
cryptographic signature. *Example:* `{name: "Asha", degree: "B.Tech", gpa: 8.7}`
signed by the university.

**Verifiable Credential (VC)** — the W3C's standard format for exactly that.
"Verifiable" because anyone can check the signature without asking the issuer.

**Presentation** — what you actually hand to a verifier. Not the whole
credential; a *derived* thing that reveals only what was asked for.
*Example:* you hold a credential with 4 fields, but present only `degree`.

**Selective disclosure** — revealing some fields and hiding others, **while the
signature still verifies**. This is harder than it sounds: normally, deleting
part of a signed document breaks the signature. *The trick used in this repo:*
the issuer signs **hashes** of each field, not the fields themselves. You reveal
the field values you choose; the verifier hashes them and checks those hashes
are among the signed set. The hidden fields are just hashes the verifier can't
reverse.

**Salt** — random data mixed in before hashing, so that hashing the same value
twice gives different results. *Why it matters:* `sha256("gpa: 8.7")` is the
same for everyone with a 8.7 GPA — a verifier could just try all 100 possible
GPAs and match the hash. Adding a random salt (`sha256(salt + "gpa: 8.7")`)
makes that impossible. See [`selectiveDisclosure.ts`](../packages/core/src/vc/selectiveDisclosure.ts).

**Predicate** — a *computed yes/no fact* rather than a raw value. `age ≥ 18` is
a predicate over `dateOfBirth`. Proving a predicate reveals strictly less than
revealing the value.

**Zero-knowledge proof (ZKP)** — a proof that a statement is true which reveals
*nothing else*. *Analogy:* proving you know the password to a door by walking
through it while someone watches the door — they learn you know it, not what it
is. *In this repo:* [`age_gte.circom`](../packages/circuits/circuits/age_gte.circom)
proves `age ≥ 18` while the birthdate stays on your phone.

**Unlinkability** — two presentations of the same credential cannot be
recognised as coming from the same person or the same credential.

> **⚠️ This is the single most important concept in this document, and the
> single biggest gap in this project.**
>
> Here is the problem in one paragraph. When the university signs your degree,
> that signature is a specific number — say `z4f9a...`. Every time you show
> your degree, you show that same number. Employer A sees `z4f9a...`. Employer
> B sees `z4f9a...`. If A and B ever compare notes, they know it's the same
> person. **The signature has become a tracking cookie that you cannot delete
> and cannot refuse to present.** Hiding your name doesn't help; the signature
> identifies you just as well.
>
> This is not hypothetical — it is the exact flaw that cryptographers publicly
> flagged in the European Union's own digital identity wallet design (entry
> #190). It is also the flaw this repository currently has (see
> [`../MEMORY.md`](../MEMORY.md) §7.3). **BBS+ (Part 2) is the fix.**

**Correlation** — linking separate activities into one profile. Unlinkability is
the defence against it.

**Pairwise identifier** — using a *different* identifier with every party, so
they can't cross-reference you. *Example:* your bank knows you as `did:key:zAAA`
and your gym knows you as `did:key:zBBB`, and neither can tell it's one person.
Implemented in [`walletCore.ts`](../apps/wallet/src/walletCore.ts) `relationshipFor()`.

**DID (Decentralised Identifier)** — an identifier you create yourself, with no
registration authority, that resolves to a public key. Looks like
`did:key:z6Mkf...`. Contrast with an email address (Google can revoke it) or a
phone number (your carrier owns it).

**DID Document** — the JSON describing what keys a DID uses.

**Revocation** — cancelling a credential after issuing it. *Example:* a degree
issued in error, or a driving licence suspended.

**Herd privacy** — hiding in a crowd. *Example:* instead of the verifier asking
"is credential #12345 revoked?" (which tells the issuer someone is checking
#12345 right now), the issuer publishes one file with 131,072 bits — one per
credential — and the verifier downloads the whole thing and looks up the bit
locally. The issuer learns *someone downloaded the file*, nothing more.
Implemented in [`statusList.ts`](../packages/core/src/status/statusList.ts).

**Nonce** — "number used once." A random value the verifier generates fresh for
each request, which the holder must sign. *Why:* it proves the response was made
*now*, for *this* request, not captured from an earlier session and replayed.

**Audience binding** — the holder signs *who the response is for*. So a proof
made for Employer A is mathematically rejected by Employer B. Nonce + audience
together are the **replay defence** —
[`openid4vp.ts`](../packages/core/src/presentation/openid4vp.ts).

**Merkle tree** — a way to commit to a large list with one small hash. Hash each
item; hash pairs of hashes; keep going until one hash remains — the **root**.
To prove item #7 is in the list, you don't reveal the list, just the ~20 sibling
hashes along the path from #7 to the root. *Why this project uses one:* consent
records go in a Merkle tree, and only the 32-byte root goes on the blockchain.
The blockchain therefore holds **no personal data at all**, but nobody can
secretly delete a consent record afterwards.

**Trusted setup** — some ZK systems need a one-time secret generated and then
**destroyed**. If anyone kept a copy, they can forge proofs forever, undetectably.
*Analogy:* the mould used to stamp a currency — destroy it after minting, or the
holder can print money. Mitigated by **MPC ceremonies** (below).

**MPC ceremony** — many people each contribute randomness to that setup, and the
setup is safe if **at least one** of them was honest and destroyed their part.
Run with hundreds of participants, that is a strong assumption.
See [`ceremony.sh`](../packages/circuits/scripts/ceremony.sh).

**Accumulator** — a cryptographic "set in one number." You can prove membership
or non-membership without revealing the set. Used for privacy-preserving
revocation (Part 7).

**Secure Enclave / StrongBox / TEE** — a separate chip (or isolated CPU mode)
that generates keys which **physically cannot be exported**. Your app asks it to
sign; it signs; the app never sees the private key. Even malware with full app
access cannot steal it.

**Attestation** — hardware proving to a remote party that a key really lives in
such a chip. Lets an issuer refuse to issue a high-value credential to a phone
that would store it in ordinary software.

**Post-quantum (PQC)** — cryptography that survives a large quantum computer.
Today's signatures (Ed25519, RSA) do not.

**Harvest-now-decrypt-later** — an attacker records encrypted traffic today and
decrypts it in 15 years when quantum computers arrive. **Relevant to identity
because identity data has a long shelf life** — your date of birth in 2041 is
the same as your date of birth today.

### 0.3 How to read an entry

```
#### 42. Title (Author, Venue Year) [marker] ⭐
**One sentence:** the shortest possible summary.
**Plain English:** the idea, explained with an example or analogy.
**Why it matters here:** the connection to this codebase.
**How to implement:** concrete steps, with file paths.
**Effort:** S (≤1 day) · M (2–5 days) · L (1–3 weeks) · XL (>1 month)
```

⭐ = **read this one**. There are about 40 of them. If you have limited time,
read only the ⭐ entries — they carry most of the value.

---

## Part 1 — Anonymous credentials: the 40-year foundation (1–22)

The surprise for most newcomers: **this is not a new field.** The core ideas
were published in the 1980s. What is new is that phones are now fast enough and
standards finally exist.

#### 1. Security Without Identification: Transaction Systems to Make Big Brother Obsolete (Chaum, CACM 1985) `[core]` ⭐
**One sentence:** The paper that invented this entire field.
**Plain English:** Chaum asked a question nobody was asking in 1985: must
computerised transactions require identifying yourself? He showed no — you can
have credentials that prove what you're entitled to without revealing who you
are, using *blind signatures*. A **blind signature** is like putting a document
in a carbon-lined envelope: the signer signs the outside, the ink transfers to
the document inside, and they never saw what they signed.
**Why it matters here:** Every design decision in this repo descends from this
paper. When [`docs/00_PROJECT_OVERVIEW.md`](../docs/00_PROJECT_OVERVIEW.md) says
"your identity should work like cash," that is Chaum's thesis.
**How to implement:** Nothing directly — it is the philosophy. Read it to
understand *why* unlinkability is treated as non-negotiable rather than a
nice-to-have.
**Effort:** — (reading, 1 hour)

#### 2. Blind Signatures for Untraceable Payments (Chaum, CRYPTO 1982) `[core]`
**One sentence:** The blind signature construction itself.
**Plain English:** The mathematical envelope trick. You multiply your message by
a random "blinding factor" before sending it; the signer signs the blinded
version; you divide the blinding factor out and are left with a valid signature
on your original message, which the signer has never seen.
**Why it matters here:** A path to **blind issuance** — an issuer signing a
credential without learning the holder's identifier. Currently our issuer sees
`holderDid` in [`issuer.ts`](../packages/issuer-service/src/issuer.ts).
**How to implement:** Blind the holder DID commitment during
`POST /credential`; the issuer signs a commitment rather than the DID itself.
**Effort:** L

#### 3. Showing Credentials Without Identification (Chaum & Evertse, CRYPTO 1986) `[core]`
**One sentence:** Transferring credentials between pseudonyms without linking them.
**Plain English:** You have a pseudonym at the university and a different one at
the employer. This shows how a credential earned under one can be shown under
the other, without anyone connecting the two.
**Why it matters here:** This is the theory behind our pairwise DIDs. We do it
with separate keys; this shows how to do it while keeping *one* credential.
**How to implement:** Requires BBS+ or CL signatures first (Part 2).
**Effort:** L

#### 4. Rethinking Public Key Infrastructures and Digital Certificates (Brands, MIT Press 2000) `[core]` ⭐
**One sentence:** The first complete, practical anonymous credential system.
**Plain English:** Brands built an entire PKI where certificates support
selective disclosure and predicate proofs natively. Crucially, he showed you can
prove things like "my age is over 18" or "I live in one of these three states"
*directly from the certificate*, with no separate ZK circuit.
**Why it matters here:** Became **U-Prove** (#12). Brands credentials are
*single-use* for unlinkability — you get a batch and spend them one at a time.
That is a genuinely different trade-off from BBS+ (multi-use, unlimited
unlinkable presentations), and worth understanding before committing.
**How to implement:** Realistically, choose BBS+ instead — better standardisation
momentum. But read this to understand the design space.
**Effort:** XL if implemented

#### 5. An Efficient System for Non-transferable Anonymous Credentials with Optional Anonymity Revocation (Camenisch & Lysyanskaya, EUROCRYPT 2001) `[core]` ⭐
**One sentence:** The "CL signature" — the other great branch of anonymous credentials.
**Plain English:** A signature scheme where the *holder* can, at will, produce a
fresh proof of possession that looks completely different every time, yet still
proves the issuer signed it. Unlike Brands, one credential gives unlimited
unlinkable showings.
**Why it matters here:** CL signatures power **Idemix** and **AnonCreds**
(#11, #120) — the credential format used by Hyperledger Indy and much of the
existing SSI deployment base. If PrivacyLayer ever needs to interoperate with an
Indy/Aries network, this is the format on the other side.
**How to implement:** Don't implement CL from scratch. If interop is needed, use
the `anoncreds-rs` library via a Node binding.
**Effort:** L (as interop)

#### 6. Dynamic Accumulators and Application to Efficient Revocation of Anonymous Credentials (Camenisch & Lysyanskaya, CRYPTO 2002) `[core]` ⭐
**One sentence:** How to revoke a credential without breaking anonymity.
**Plain English:** An accumulator squeezes a whole set into one short value. The
issuer publishes "the accumulator of all valid credentials." You prove *"my
credential is in that set"* in zero knowledge — the verifier learns you're valid,
not which credential you hold. When someone is revoked, the issuer republishes
the accumulator without them.
**Why it matters here:** This is **strictly more private than our bitstring
status list**. Our list gives *herd privacy* (the verifier downloads all
131,072 bits so the issuer can't tell who's being checked) — good, but the
verifier still learns *your index*, which is a stable per-credential number and
therefore a correlation handle. An accumulator leaks nothing at all.
**How to implement:** Add a `packages/core/src/status/accumulator.ts`; issuer
publishes accumulator value + witness updates; holder proves membership via a
new circuit. Big job — the witness-update bandwidth problem (#131) is the real
difficulty.
**Effort:** XL

#### 7. Signature Schemes and Anonymous Credentials from Bilinear Maps (Camenisch & Lysyanskaya, CRYPTO 2004) `[core]`
**One sentence:** CL signatures made much faster using pairing-friendly curves.
**Plain English:** A **bilinear pairing** is a mathematical operation `e(A,B)`
on elliptic curve points with a magic property: `e(aP, bQ) = e(P,Q)^(ab)`. That
lets you verify relationships between hidden values. Pairings are the engine
under BBS+, and this paper is where credentials started using them.
**Why it matters here:** BBS+ needs a pairing-friendly curve (BLS12-381). Node
has no built-in pairing support — this is precisely why implementing BBS+ forces
this project's first real cryptographic dependency.
**How to implement:** Use `@noble/curves` (audited, pure JS, includes BLS12-381).
**Effort:** — (background)

#### 8. Short Group Signatures (Boneh, Boyen, Shacham, CRYPTO 2004) `[core]` ⭐
**One sentence:** The "BBS" in BBS+ — the origin of the whole scheme.
**Plain English:** A **group signature** lets any member of a group sign on the
group's behalf; a verifier learns "some member signed" but not which. BBS made
these short and fast. The credential world later adapted it into a
multi-message signature scheme.
**Why it matters here:** Direct ancestor of the signature scheme that fixes this
project's unlinkability gap. The naming confusion (BBS → BBS+ → "BBS" again in
the new IETF draft) trips everyone up — see #23.
**How to implement:** — (background for Part 2)
**Effort:** —

#### 9. Constant-Size Dynamic k-TAA (Au, Susilo, Mu, SCN 2006) `[core]` ⭐
**One sentence:** **This is the paper that actually introduced BBS+.**
**Plain English:** Extends BBS group signatures into a signature over a *vector*
of messages — sign `(name, dob, degree, gpa)` as one signature, then later prove
you hold a valid signature while revealing only `degree`. That combination —
multi-message + selective disclosure + unlinkable — is exactly what a credential
needs.
**Why it matters here:** **The single most important paper for this project's
biggest gap.** Everything in [`../MEMORY.md`](../MEMORY.md) §7.3 traces here.
**How to implement:** Don't implement from this paper — implement from the IETF
draft (#23), which is the modern, reviewed, test-vectored specification.
**Effort:** — (background)

#### 10. Anonymous Attestation Using the Strong Diffie Hellman Assumption Revisited (Camenisch, Drijvers, Lehmann, TRUST 2016) `[core]` ⭐
**One sentence:** The rigorous security proof for BBS+.
**Plain English:** The original BBS+ proposal came without a complete modern
security proof. This paper supplied one, and cleaned the scheme up. It is why
BBS+ is considered safe to standardise.
**Why it matters here:** If anyone asks "is BBS+ actually proven secure?", this
is the citation. Important for a thesis or a security review.
**How to implement:** — (citation)
**Effort:** —

#### 11. Identity Mixer / Idemix (IBM Research, 2002–present) `[verify]`
**One sentence:** IBM's production implementation of CL-based anonymous credentials.
**Plain English:** The first anonymous credential system that shipped for real,
in Hyperledger Fabric among others. Proved the concepts work outside a paper.
**Why it matters here:** Prior art and a source of practical lessons — especially
that **key management and revocation, not the signature scheme, are what make
these systems hard to operate.**
**How to implement:** — (study)
**Effort:** —

#### 12. U-Prove Cryptographic Specification (Paquin & Zaverucha, Microsoft 2013) `[spec]`
**One sentence:** Microsoft's productised Brands credentials.
**Plain English:** Full spec for issuing and presenting Brands-style tokens.
Single-use per unlinkable showing: the issuer gives you a batch of N tokens, you
spend one per verifier.
**Why it matters here:** The batch-issuance model is genuinely attractive for
*high-frequency, low-value* checks (an age gate you pass 50 times a year). Worth
knowing as a possible second rail.
**How to implement:** Only if a specific use case demands it.
**Effort:** L

#### 13. Anonymous Credentials on a Standard Java Card (Bichsel, Camenisch, et al., CCS 2009) `[verify]` ⭐
**One sentence:** Anonymous credentials running on a smartcard in 2009.
**Plain English:** They squeezed CL-signature proofs onto a resource-starved
smartcard. Slow (seconds), but it worked.
**Why it matters here:** **Directly relevant to our performance planning.** If it
ran on a 2009 smartcard, BBS+ on a 2026 mid-range Android is comfortable. It
also sets the benchmark methodology we should copy for
[`../MEMORY.md`](../MEMORY.md) §7.18's "benchmarks nobody has measured."
**How to implement:** Copy their measurement approach: issuance time,
presentation time, proof size, at several security levels.
**Effort:** S (to replicate methodology)

#### 14. Randomizable Proofs and Delegatable Anonymous Credentials (Belenkiy, Camenisch, Chase, et al., CRYPTO 2009) `[core]`
**One sentence:** Credentials that can be **delegated** down a chain, anonymously.
**Plain English:** A ministry credentials a university, which credentials a
department, which credentials a professor. The professor proves "I'm authorised
by a chain rooted at the ministry" without revealing the intermediate steps.
**Why it matters here:** **A major future feature.** Our trust registry is a
*flat allow-list* — every issuer must be individually registered. Real
institutions are hierarchical. Delegation would let us register only the
accreditation body.
**How to implement:** Long-term. Would replace/augment
[`trustRegistry.ts`](../packages/verifier-sdk/src/trustRegistry.ts).
**Effort:** XL

#### 15. Structure-Preserving Signatures on Equivalence Classes and Constant-Size Anonymous Credentials (Fuchsbauer, Hanser, Slamanig, J. Cryptology 2019) `[core]`
**One sentence:** Credentials whose proof size doesn't grow with attribute count.
**Plain English:** In many schemes, a credential with 20 attributes gives a bigger
proof than one with 5. SPS-EQ keeps it constant.
**Why it matters here:** Matters when credentials get large (a full academic
transcript, a medical record). Not urgent at 4 attributes.
**How to implement:** Research-grade; revisit if credential size becomes a problem.
**Effort:** XL

#### 16. Short Randomizable Signatures (Pointcheval & Sanders, CT-RSA 2016) `[core]` ⭐
**One sentence:** "PS signatures" — BBS+'s main competitor, often smaller.
**Plain English:** Another multi-message, re-randomisable signature. Often
produces shorter signatures than BBS+ and is elegant, but has less
standardisation momentum.
**Why it matters here:** **The main alternative to consider before committing to
BBS+.** Decision factors: BBS+ has an IETF draft, W3C cryptosuite, and multiple
interoperable implementations; PS does not. **Recommendation: choose BBS+ for
ecosystem reasons**, not cryptographic ones.
**How to implement:** — (decision input)
**Effort:** —

#### 17. Efficient Redactable Signature and Application to Anonymous Credentials (Sanders, PKC 2020) `[verify]`
**One sentence:** Signatures where parts can be blacked out and still verify.
**Plain English:** A **redactable signature** lets the *holder* remove content
from a signed document and produce a still-valid signature over what's left —
like a legal redaction that keeps its notarisation.
**Why it matters here:** A different mental model for selective disclosure than
our hash-digest approach. Worth understanding; unlikely to replace BBS+.
**How to implement:** —
**Effort:** L

#### 18. Revisiting BBS Signatures (Tessaro & Zhu, EUROCRYPT 2023) `[core]` ⭐
**One sentence:** Modern security analysis that shaped the IETF BBS draft.
**Plain English:** Re-examines BBS/BBS+ with current proof techniques, gives
tighter security bounds, and justifies a simplified scheme. The IETF draft
(#23) follows this.
**Why it matters here:** Explains why the modern spec is called "BBS" rather
than "BBS+" — it is a cleaner variant, not the 2006 construction verbatim. Get
this right in any writeup or a reviewer will flag it.
**How to implement:** — (background)
**Effort:** —

#### 19. ABC4Trust: Concepts and Languages for Privacy-Preserving Attribute-Based Authentication (Camenisch, et al., EU project 2010–2015) `[verify]`
**One sentence:** An EU project that unified Idemix and U-Prove behind one policy language.
**Plain English:** Built a common way to *express* what a verifier wants
("prove you're a student over 18") independent of the crypto underneath, and
piloted it in real schools and universities.
**Why it matters here:** **Our presentation request format is doing the same job**
— see [`ClaimRequest`](../packages/core/src/presentation/openid4vp.ts). Their
policy language is more expressive (AND/OR, ranges). A natural evolution of our
`requested[]` array.
**How to implement:** Extend `ClaimRequest` to support predicate expressions and
boolean combinations. Also see DCQL (#118), the modern equivalent.
**Effort:** M

#### 20. Anonymous Credentials Light (Baldimtsi & Lysyanskaya, CCS 2013) `[core]`
**One sentence:** Anonymous credentials cheap enough for constrained devices.
**Plain English:** Strips features to get a scheme that runs fast on weak
hardware, using blind signatures over standard elliptic curves — no pairings.
**Why it matters here:** Relevant if PrivacyLayer ever targets smart cards, IoT,
or feature phones. In India specifically, **feature-phone reach is a real
market question** — see [`05_SCALING_AND_BUSINESS_MODEL.md`](05_SCALING_AND_BUSINESS_MODEL.md).
**How to implement:** A separate lightweight rail, only if that market is targeted.
**Effort:** L

#### 21. Coconut: Threshold Issuance Selective Disclosure Credentials (Sonnino, Al-Bassam, Bano, Danezis, NDSS 2019) `[verify]` ⭐
**One sentence:** Credentials issued jointly by *several* authorities, none of
which alone can issue.
**Plain English:** Instead of one university signing your degree, 5 authorities
each hold a share, and any 3 can jointly produce a valid credential. No single
compromised issuer can mint fake credentials.
**Why it matters here:** **Directly addresses a real weakness.** Our issuer's
signing key is a single point of failure — steal it and you can issue any degree
from that university. Threshold issuance removes that.
**How to implement:** A `packages/issuer-service` variant with threshold signing
across N nodes. Pairs naturally with the KMS work in
[`../MEMORY.md`](../MEMORY.md) §7.15.
**Effort:** XL

#### 22. SoK: Anonymous Credentials (Bobolz, Eidens, et al., or similar systematisations, 2020s) `[verify]` ⭐
**One sentence:** A map of the entire anonymous-credential design space.
**Plain English:** Systematisation-of-Knowledge papers compare all the schemes on
common axes: unlinkability, revocation support, proof size, issuance cost,
predicate support. The fastest way to understand trade-offs.
**Why it matters here:** **Read one of these before committing to BBS+.** A
2-hour read that could save a month of building the wrong thing.
**How to implement:** — (decision support)
**Effort:** —

---

## Part 2 — BBS+ and unlinkable signatures (23–40)

**This part is the project's #1 gap.** If you only implement one thing from this
entire survey, implement BBS+.

#### 23. The BBS Signature Scheme (IETF CFRG draft, Looker/Kalos/Whitehead/Lodder) `[spec]` ⭐⭐
**One sentence:** **The specification you should actually implement.**
**Plain English:** The IETF draft that turns the 2006 academic BBS+ into an
engineering document: exact byte encodings, hash-to-curve procedures, test
vectors, and the three operations you need — `Sign`, `ProofGen`, `ProofVerify`.
**`ProofGen` is the magic:** the holder takes the issuer's signature plus a
choice of which messages to reveal, and outputs a *fresh, randomised proof*. Run
it twice on the same credential and you get two completely different proofs,
unlinkable to each other, both verifying.
**Why it matters here:** This is the fix for the tracking-cookie problem in §0.2.
**How to implement:**
1. Add `@noble/curves` for BLS12-381 (audited, pure JS, no native build — which
   matters given the `&`-in-path problem in [`../MEMORY.md`](../MEMORY.md) §5.0).
2. Create `packages/core/src/vc/bbs2023.ts` exporting `bbsSign`, `bbsProofGen`,
   `bbsProofVerify`.
3. **Validate against the draft's test vectors before anything else.** Test
   vectors are how you catch a subtly wrong implementation that "works."
4. Change [`dataIntegrity.ts:84`](../packages/core/src/vc/dataIntegrity.ts#L84)
   from hard-rejecting non-`eddsa-jcs-2022` to *dispatching on* `cryptosuite`.
5. Add a `suite` option to `issueCredential` and `buildPresentation`.
**Effort:** L (1–3 weeks) — and worth every day.

#### 24. BBS Cryptosuite v2023 for Data Integrity (W3C) `[spec]` ⭐
**One sentence:** How BBS plugs into W3C Verifiable Credentials specifically.
**Plain English:** Defines `bbs-2023` as a cryptosuite: what gets canonicalised,
what gets signed, how a derived proof is represented in the VC JSON.
**Why it matters here:** **Our architecture was explicitly built for this.**
[`dataIntegrity.ts`](../packages/core/src/vc/dataIntegrity.ts) is already
suite-agnostic — the file header says so. This is the spec that fills the hole.
**How to implement:** Follow it exactly for the JSON shape after #23 gives you
the primitives. Getting the shape right is what buys interoperability.
**Effort:** M (on top of #23)

#### 25. Blind BBS Signatures (IETF draft) `[spec]` ⭐
**One sentence:** The issuer signs without seeing some of the messages.
**Plain English:** Lets the *holder* contribute a hidden value (typically a
secret binding key) that gets signed into the credential without the issuer ever
learning it.
**Why it matters here:** Enables **holder binding without holder identification** —
the credential is cryptographically tied to your device key, but the issuer
never learns that key, so the issuer can't recognise your presentations either.
Currently our issuer sees `holderDid` directly.
**How to implement:** After #23. Modify `POST /credential` to accept a blinded
commitment instead of a plaintext DID.
**Effort:** M (after #23)

#### 26. BBS Pseudonyms / Per-Verifier Linkability (IETF draft) `[spec]` ⭐
**One sentence:** Unlinkable *across* verifiers, consistently linkable *within* one.
**Plain English:** Full unlinkability creates a problem: how does a website
recognise you as a returning user? This gives each verifier a stable pseudonym
derived from (your secret, their identifier) — Verifier A always sees `pseudo_A`,
Verifier B always sees `pseudo_B`, and A and B cannot connect them.
**Why it matters here:** **This is what makes unlinkable credentials usable for
login.** Without it, "sign in with your own key" can't maintain an account. It
also blocks Sybil attacks (one person creating 1,000 accounts).
**How to implement:** After #23. Wire into
[`login-sdk`](../packages/login-sdk/src/index.ts) — the natural replacement for
today's `did` field in `DidAuthResult`.
**Effort:** M (after #23)

#### 27. `pairing_crypto` / `blsful` / `@mattrglobal/bbs-signatures` (implementations) `[verify]`
**One sentence:** Existing BBS implementations you can test against.
**Plain English:** Several groups (MATTR, Trinsic, Hyperledger) have shipped BBS
libraries in Rust/JS.
**Why it matters here:** **Cross-implementation testing is how you know you got
it right.** Generate a signature with theirs, verify with yours, and vice versa.
**How to implement:** Add a cross-verification test file in
`packages/core/test/bbsInterop.test.ts`.
**Effort:** S (once #23 exists)

#### 28. `@noble/curves` (Paul Miller) `[verify]` ⭐
**One sentence:** The library to build BBS+ on.
**Plain English:** Audited, dependency-free, pure-TypeScript elliptic curve
library including BLS12-381 and hash-to-curve. No native compilation.
**Why it matters here:** This project's core has **zero runtime dependencies**,
deliberately. `@noble/curves` is the least-bad way to break that: audited,
single-author-reviewed, no transitive dependencies, no build step. **The
no-native-build property is not a small thing here** — see the `&`-in-path
failure in [`../MEMORY.md`](../MEMORY.md) §5.0.
**How to implement:** `npm i @noble/curves -w @privacylayer/core`, and update the
package description which currently promises zero deps.
**Effort:** S

#### 29. Hash-to-Curve (RFC 9380) `[spec]`
**One sentence:** Turning arbitrary bytes into an elliptic curve point, safely.
**Plain English:** BBS needs to map each message to a curve point. Doing this
naively (try-and-increment) leaks timing information. RFC 9380 standardises a
constant-time method.
**Why it matters here:** A required subroutine of #23. `@noble/curves` implements
it — do not write your own.
**How to implement:** Use the library's `hashToCurve`.
**Effort:** —

#### 30. Pairing-Friendly Curves (IETF draft / RFC) `[spec]`
**One sentence:** Why BLS12-381 specifically.
**Plain English:** Not every elliptic curve supports pairings. BLS12-381 is the
consensus choice (~128-bit security, used by Ethereum and Zcash, widely reviewed).
**Why it matters here:** Locks in the curve choice. Also note BLS12-381 is
**already in our stack** via the ZK circuits' BN254 cousin — the team is not
starting from zero on pairing concepts.
**How to implement:** — (decision)
**Effort:** —

#### 31. JSON-LD / RDF Dataset Canonicalization (RDFC-1.0, W3C) `[spec]` ⭐
**One sentence:** Turning a JSON-LD document into a canonical set of statements
so each can be signed individually.
**Plain English:** BBS signs a *list of messages*. To selectively disclose
individual credential fields, each field must be its own message. RDFC-1.0 turns
a JSON-LD credential into a deterministic list of RDF triples — one per fact —
which BBS then signs individually.
**Why it matters here:** **A hidden dependency people miss.** Our current suite
uses JCS (RFC 8785), which canonicalises the *whole document* into one string —
fine for a single signature, useless for per-field BBS messages.
**⚠️ Warning:** RDFC-1.0 has known complexity and past canonicalisation
"poisoning" concerns. Budget real time here.
**How to implement:** Either add a JSON-LD processor (heavy), or define a simpler
deterministic per-claim serialisation of our own and accept reduced JSON-LD
interop. **For a first version, do the latter** — our `_sd` disclosure model
already has a natural per-claim structure to reuse.
**Effort:** M–L

#### 32. JSON Canonicalization Scheme (RFC 8785) `[spec]`
**One sentence:** What this project already uses.
**Plain English:** Sort object keys, no extra whitespace, deterministic number
formatting — so the same document always produces the same bytes.
**Why it matters here:** Implemented in
[`canonicalize.ts`](../packages/core/src/crypto/canonicalize.ts). Correct for
our current suite; see #31 for why BBS needs more.
**How to implement:** Already done.
**Effort:** —

#### 33. ECDSA-SD (ecdsa-sd-2023, W3C) `[spec]` ⭐
**One sentence:** Selective disclosure using ordinary ECDSA — **no pairings, no
new curve.**
**Plain English:** A clever construction: the issuer signs each claim with a
separate ephemeral key, then signs the set of ephemeral public keys with its
main key. The holder reveals only the claims they want plus the matching
ephemeral signatures.
**Why it matters here:** **A very attractive middle step.** It gives selective
disclosure with *no new cryptographic primitives* and works with hardware
keystores that only support ECDSA (which is most of them). It does **not** give
unlinkability. **Recommended sequencing: ship ECDSA-SD first as a quick win,
then BBS+ for unlinkability.**
**How to implement:** A `ecdsa-sd-2023.ts` suite; reuses our existing disclosure
plumbing almost entirely.
**Effort:** M

#### 34. Anonymous Credentials from ECDSA (Frigo, Goldberg, et al., 2024-ish) `[verify]` ⭐
**One sentence:** Getting anonymous credentials while keeping keys in ECDSA-only
secure hardware.
**Plain English:** Every phone's Secure Enclave does ECDSA. Almost none do BBS.
So a BBS credential can't be hardware-bound the way an ECDSA one can. This line
of work bridges that: prove in zero knowledge that you hold a valid ECDSA
signature from the hardware, and combine it with anonymous credential machinery.
**Why it matters here:** **A genuine architectural tension in this project.**
[`SecureKeystore.ts`](../apps/wallet/app/native/SecureKeystore.ts) promises
hardware-bound keys; BBS+ promises unlinkability; today you largely have to
choose. This research is how you get both.
**How to implement:** Research-grade. Track it; don't build it yet.
**Effort:** XL

#### 35. Everlasting Privacy / Information-Theoretic Hiding `[verify]`
**One sentence:** Privacy that survives the cryptography being broken later.
**Plain English:** Most ZK proofs are *computationally* hiding — a future
attacker with enough power could extract the secrets. Information-theoretically
hiding proofs reveal nothing even to an infinitely powerful adversary.
**Why it matters here:** Identity data has a **decades-long** shelf life. A proof
about your birthdate recorded today and broken in 2050 still reveals your
birthdate. Worth stating explicitly in the threat model.
**How to implement:** Choose commitment schemes with statistical hiding (Pedersen
commitments already have this property).
**Effort:** M (design review)

#### 36. Linkable Ring Signatures `[core]`
**One sentence:** Sign as "one of these N people," detectably twice.
**Plain English:** Anonymous within a group, but if you sign twice, that fact is
detectable — good for one-person-one-vote.
**Why it matters here:** An alternative primitive for anonymous voting or
one-time-use scenarios. Not core to credentials.
**How to implement:** — (awareness)
**Effort:** —

#### 37. Direct Anonymous Attestation (DAA) (Brickell, Camenisch, Chen, CCS 2004) `[core]`
**One sentence:** How TPM chips prove they're genuine without being trackable.
**Plain English:** Your laptop's TPM can prove "I'm a real TPM from a legitimate
manufacturer" without revealing *which* TPM — otherwise the chip ID becomes a
universal tracking number.
**Why it matters here:** **A direct model for our attestation problem.** We want
the issuer to verify the holder's key is in real hardware without that
attestation becoming a correlation handle. DAA solved exactly this in 2004.
**How to implement:** Study when building the issuer-side attestation check
([`../MEMORY.md`](../MEMORY.md) §7.5). Naive Android Key Attestation *does* leak
a device identifier.
**Effort:** L

#### 38. Enhanced Privacy ID (EPID) (Intel) `[verify]`
**One sentence:** Intel's production DAA variant.
**Plain English:** Deployed at scale in Intel SGX attestation. Proof that
anonymous attestation works in production at hundreds of millions of devices.
**Why it matters here:** Existence proof for #37 being practical.
**How to implement:** — (reference)
**Effort:** —

#### 39. Selective Disclosure Trade-off Analyses `[verify]`
**One sentence:** Comparative studies of hash-based vs signature-based selective
disclosure.
**Plain English:** Compares approaches like ours (salted hashes, SD-JWT) against
BBS+ on proof size, verification cost, and *what leaks*.
**Why it matters here:** A key finding worth internalising: **hash-based
selective disclosure leaks the *number* of hidden claims**, because `_sd` is an
array whose length is visible. Our
[`packSubject`](../packages/core/src/vc/selectiveDisclosure.ts) has exactly this
property. A credential with 12 hidden fields is distinguishable from one with 3.
**How to implement:** Mitigate now by **padding `_sd` to a fixed length with
decoy digests.** Cheap, and closes a real leak.
**Effort:** S ← *good first contribution*

#### 40. Unlinkability Metrics and Formal Definitions `[verify]`
**One sentence:** How to *measure* whether a system is actually unlinkable.
**Plain English:** Formal games (adversary sees two presentations, must guess if
same holder) and quantitative anonymity-set metrics.
**Why it matters here:** Needed to make a defensible claim. "We use BBS+ so we're
unlinkable" is not an argument; a stated adversary model with a proof sketch is.
**How to implement:** Write a formal unlinkability section into
[`docs/04_SECURITY_HARDENING.md`](../docs/04_SECURITY_HARDENING.md) when BBS+ lands.
**Effort:** M

---

## Part 3 — Zero-knowledge proof systems (41–72)

We use Groth16 for `age_gte`. This part covers what else exists and when it's worth switching.

#### 41. On the Size of Pairing-Based Non-interactive Arguments (Groth, EUROCRYPT 2016) `[core]` ⭐
**One sentence:** Groth16 — the proof system this project uses.
**Plain English:** The smallest, fastest-to-verify general-purpose ZK proof
known: **3 group elements (~200 bytes), verified in milliseconds**, regardless of
how complex the statement. The catch: a **circuit-specific trusted setup** —
change the circuit even slightly and you must redo the ceremony.
**Why it matters here:** Used by
[`age_gte.circom`](../packages/circuits/circuits/age_gte.circom). The tiny proof
size is why it works over a QR code or NFC tap.
**How to implement:** Already done. Note the constraint: **every circuit change
requires a new ceremony.**
**Effort:** —

#### 42. Powers of Tau / Scalable MPC Ceremonies (Bowe, Gabizon, Miers, 2017) `[core]` ⭐
**One sentence:** How to do a trusted setup that thousands of people can join.
**Plain English:** Splits the setup into a universal phase 1 (reusable across all
circuits) and a circuit-specific phase 2. Each participant adds randomness and
publishes a transcript proving they did. **Safe if even one participant was
honest.**
**Why it matters here:** Exactly what
[`ptau.sh`](../packages/circuits/scripts/ptau.sh) +
[`ceremony.sh`](../packages/circuits/scripts/ceremony.sh) implement. Note the
good practice already in place: we **reuse a public phase 1** and verify its
published hash rather than running our own.
**How to implement:** For production, run a **real public phase 2** with named
external participants and a published transcript. **This is a non-negotiable
production gate** — see [`03_PRODUCTION_READINESS_PLAN.md`](03_PRODUCTION_READINESS_PLAN.md).
**Effort:** M (mostly coordination, not code)

#### 43. Perpetual Powers of Tau (community ceremony) `[verify]`
**One sentence:** An ongoing public phase-1 ceremony with 70+ contributors.
**Plain English:** A continuously running ceremony anyone can contribute to,
producing parameters the whole ecosystem reuses.
**Why it matters here:** **This is the file we should use for production** rather
than the hez file currently pinned in `ptau.sh` — more contributors, stronger
assumption.
**How to implement:** Swap the URL + hash in
[`ptau.sh`](../packages/circuits/scripts/ptau.sh). Verify against the published
transcript.
**Effort:** S

#### 44. PLONK: Permutations over Lagrange-bases (Gabizon, Williamson, Ciobotaru, 2019) `[core]` ⭐
**One sentence:** **Universal** trusted setup — one ceremony for all circuits.
**Plain English:** Groth16 needs a new ceremony per circuit. PLONK needs one
ceremony, ever, reusable for any circuit up to a size bound. Proofs are somewhat
bigger (~500 bytes vs ~200) and verification slightly slower.
**Why it matters here:** ⭐ **Strategically important.** Right now, adding
`set_membership` or an income-range circuit means a **new ceremony each time** —
weeks of coordination. With PLONK, you run one ceremony and add circuits freely.
**Recommendation: if PrivacyLayer plans more than 2–3 circuits, migrate to
PLONK.** That is the correct long-run choice for a credential platform.
**How to implement:** snarkjs supports PLONK. Migration is mostly re-running
setup and changing the prove/verify calls in
[`ageProver.ts`](../packages/circuits/src/ageProver.ts).
**Effort:** M

#### 45. Marlin (Chiesa, Hu, Maller, et al., EUROCRYPT 2020) `[core]`
**One sentence:** Another universal-setup SNARK, preprocessing-based.
**Plain English:** Similar goals to PLONK with different trade-offs in prover time.
**Why it matters here:** Alternative to #44; PLONK has more tooling.
**How to implement:** — (alternative)
**Effort:** —

#### 46. Sonic (Maller, Bowe, Kohlweiss, Meiklejohn, CCS 2019) `[core]`
**One sentence:** The first practical universal-setup SNARK.
**Plain English:** Introduced updatable universal setup; PLONK improved on it.
**Why it matters here:** Historical context for #44.
**How to implement:** —
**Effort:** —

#### 47. Halo / Halo2 (Bowe, Grigg, Hopwood, 2019; ECC) `[core]` ⭐
**One sentence:** **No trusted setup at all**, via recursive proof composition.
**Plain English:** Eliminates the ceremony entirely using a polynomial commitment
scheme (IPA) that needs no secret. Proofs are larger and verification slower, but
**the entire trusted-setup attack surface disappears**.
**Why it matters here:** For a project whose documentation makes a point of the
trusted-setup backdoor being a real risk (`docs/04` V2), **"no trusted setup" is
a genuinely strong marketing and security story.** Cost: bigger proofs, which
matters over NFC/QR.
**How to implement:** Would mean rewriting circuits in Halo2's Rust DSL — a
serious pivot. Evaluate before scaling the circuit count.
**Effort:** XL

#### 48. Bulletproofs (Bünz, Bootle, Boneh, et al., IEEE S&P 2018) `[core]` ⭐
**One sentence:** No trusted setup, excellent for **range proofs** specifically.
**Plain English:** Proves "this hidden number lies in [a, b]" in a few hundred
bytes with no setup. Verification is slower than Groth16 and scales with the
range size.
**Why it matters here:** ⭐ **`age_gte` is literally a range proof.** Bulletproofs
could replace our Groth16 circuit *and* delete the entire ceremony pipeline for
that use case. Worth seriously evaluating: it would remove `build.sh`,
`ceremony.sh`, `ptau.sh`, and the whole 14-skipped-test problem.
**How to implement:** Prototype an `ageProverBulletproof.ts` and benchmark
against the Groth16 path: proof size, prove time, verify time on a mid-range phone.
**Effort:** L — **but high value; this could simplify the project a lot.**

#### 49. STARKs: Scalable Transparent Arguments of Knowledge (Ben-Sasson, et al., 2018) `[core]`
**One sentence:** No trusted setup, post-quantum secure, but large proofs.
**Plain English:** Uses only hash functions — so no pairings, no setup, and
**quantum-resistant**. Proofs are tens to hundreds of kilobytes.
**Why it matters here:** The **post-quantum** angle matters for identity's long
shelf life (#179–186). Proof size probably rules it out for QR/NFC presentation,
but could work for server-to-server verification.
**How to implement:** Long-term; revisit when PQ becomes urgent.
**Effort:** XL

#### 50. Nova / SuperNova: Recursive Proofs from Folding (Kothapalli, Setty, Tzialla, CRYPTO 2022) `[core]`
**One sentence:** Cheaply combining many proofs into one.
**Plain English:** "Folding" merges two proof instances into one at very low
cost, so proving a long repeated computation becomes practical.
**Why it matters here:** Relevant if we ever prove statements over *many*
credentials at once ("I hold a degree AND a licence AND residency").
**How to implement:** Future.
**Effort:** XL

#### 51. Spartan (Setty, CRYPTO 2020) `[core]`
**One sentence:** Transparent (no-setup) SNARK with sublinear verification.
**Plain English:** Another no-setup option, good prover performance.
**Why it matters here:** Alternative in the transparent family.
**How to implement:** —
**Effort:** —

#### 52. Ligero (Ames, Hazay, Ishai, Venkitasubramaniam, CCS 2017) `[core]`
**One sentence:** Lightweight transparent ZK from error-correcting codes.
**Plain English:** Small prover memory footprint — relevant for phones.
**Why it matters here:** Mobile proving memory is a real constraint (#70).
**How to implement:** —
**Effort:** —

#### 53. Aurora (Ben-Sasson, et al., EUROCRYPT 2019) `[core]`
**One sentence:** Transparent SNARK for R1CS with polylogarithmic proofs.
**Plain English:** Works with the same R1CS constraint format circom already
outputs — meaning our existing circuits could in principle be reused.
**Why it matters here:** **The R1CS compatibility matters** — a lower-friction
migration path than rewriting circuits.
**How to implement:** Evaluate alongside #48.
**Effort:** L

#### 54. Circom (iden3) `[spec]` ⭐
**One sentence:** The circuit language this project is written in.
**Plain English:** A DSL where you declare signals and constraints. `<==` means
"assign and constrain"; `<--` means "assign *without* constraining" — and that
distinction is the source of most ZK security bugs (Part 4).
**Why it matters here:** [`age_gte.circom`](../packages/circuits/circuits/age_gte.circom)
and [`set_membership.circom`](../packages/circuits/circuits/set_membership.circom).
**How to implement:** Already in use. **Rule to enforce in review: every `<--`
must be justified in a comment.**
**Effort:** —

#### 55. snarkjs (iden3) `[spec]`
**One sentence:** The JS toolchain for compiling, ceremony, proving, verifying.
**Plain English:** Does everything from `.circom` to a verified proof.
**Why it matters here:** [`ageProver.ts`](../packages/circuits/src/ageProver.ts).
Also the source of the 3 dev-only `npm audit` highs documented in
[`../SECURITY.md`](../SECURITY.md).
**How to implement:** In use.
**Effort:** —

#### 56. circomlib (iden3) `[spec]`
**One sentence:** Standard circuit components — comparators, hashes, bit ops.
**Plain English:** `LessEqThan`, `Num2Bits`, `Poseidon`, etc. Reusing audited
components beats writing your own.
**Why it matters here:** Both our circuits include it. **Note the sharp edge
found by Fix 8:** `LessEqThan(32)` is *only sound if both inputs are already
known to be < 2^32* — the component doesn't check that for you.
**How to implement:** In use. Read the source of every component you include.
**Effort:** —

#### 57. Poseidon Hash (Grassi, Khovratovich, Rechberger, et al., USENIX 2021) `[core]` ⭐
**One sentence:** A hash function designed to be cheap *inside* ZK circuits.
**Plain English:** SHA-256 costs ~25,000 constraints in a circuit; Poseidon costs
~200. It achieves this with algebraic operations that map naturally onto the
field arithmetic circuits use.
**Why it matters here:** Used in
[`set_membership.circom`](../packages/circuits/circuits/set_membership.circom)
and in [`fieldFromString`](../packages/circuits/src/ageReference.ts) (Fix 7).
**How to implement:** In use. Watch for Poseidon2 (#58).
**Effort:** —

#### 58. Poseidon2 (Grassi, Khovratovich, Schofnegger, 2023) `[verify]`
**One sentence:** Faster successor to Poseidon.
**Plain English:** Same design philosophy, roughly 2× faster.
**Why it matters here:** A drop-in speedup for `set_membership` if it ever gets a
caller (§7.4 of MEMORY.md).
**How to implement:** Swap the circomlib component once available and re-run the
ceremony.
**Effort:** S

#### 59. Rescue / Rescue-Prime `[verify]`
**One sentence:** Another ZK-friendly hash family.
**Plain English:** Alternative to Poseidon with different security margins.
**Why it matters here:** Diversity option if a Poseidon weakness emerges.
**How to implement:** —
**Effort:** —

#### 60. MiMC `[core]`
**One sentence:** An early ZK-friendly hash.
**Plain English:** Simpler than Poseidon but generally slower in practice.
**Why it matters here:** Historical.
**How to implement:** —
**Effort:** —

#### 61. Noir (Aztec) `[verify]` ⭐
**One sentence:** A modern, readable ZK language — Rust-like, not circom-like.
**Plain English:** You write what looks like normal code; the compiler handles
constraints. **Dramatically less error-prone than circom**, because the
`<==` / `<--` footgun doesn't exist.
**Why it matters here:** **Worth seriously evaluating for any new circuit.** Our
Fix 8 bug (a missing range check) is exactly the class Noir's design prevents.
**How to implement:** Prototype `age_gte` in Noir, compare constraint count and
proving time.
**Effort:** M (evaluation)

#### 62. Cairo (StarkWare) `[verify]`
**One sentence:** A ZK-native programming language, STARK-based.
**Plain English:** General computation with proofs; ecosystem centred on Starknet.
**Why it matters here:** Alternative if moving to STARKs.
**How to implement:** —
**Effort:** —

#### 63. Leo (Aleo) `[verify]`
**One sentence:** Another high-level ZK language.
**Plain English:** Rust-like syntax targeting Aleo's chain.
**Why it matters here:** Ecosystem-coupled; less portable.
**How to implement:** —
**Effort:** —

#### 64. halo2 / plonkish arithmetisation `[verify]`
**One sentence:** The circuit-writing model behind Halo2.
**Plain English:** Custom gates and lookup tables make some operations far
cheaper than plain R1CS.
**Why it matters here:** Lookup tables would massively speed up range checks —
exactly what `age_gte` does.
**How to implement:** With #47.
**Effort:** XL

#### 65. Lookup Arguments (Plookup, and successors) `[core]`
**One sentence:** Proving a value is in a precomputed table, cheaply.
**Plain English:** Instead of proving `x < 2^32` bit by bit (32 constraints),
prove `x` appears in a table of valid values (≈1 constraint).
**Why it matters here:** Our `Num2Bits(32)` range checks from Fix 8 are exactly
what lookups optimise.
**How to implement:** Requires a plonkish backend.
**Effort:** L

#### 66. mopro (Mobile Prover, PSE) `[verify]` ⭐
**One sentence:** Running ZK provers natively on iOS and Android.
**Plain English:** Wraps Rust proving libraries in mobile-native bindings, so a
phone generates proofs in native code rather than slow WASM.
**Why it matters here:** ⭐ **Explicitly named in our docs as the production
prover and not yet wired.** Currently `proveAgeGte` uses snarkjs WASM — fine in
Node, too slow on a phone.
**How to implement:** Add a mopro module to the RN app; keep
[`ageProver.ts`](../packages/circuits/src/ageProver.ts) as the reference the
native path must agree with (that contract is already documented in the file).
**Effort:** L

#### 67. rapidsnark (iden3) `[verify]`
**One sentence:** A fast C++ Groth16 prover.
**Plain English:** Orders of magnitude faster than the WASM prover.
**Why it matters here:** Also named in our docs. Often used *via* mopro.
**How to implement:** With #66.
**Effort:** L

#### 68. WASM vs Native Proving Benchmarks `[verify]` ⭐
**One sentence:** Numbers showing how much native proving matters.
**Plain English:** Typical findings: WASM proving on mobile is 5–20× slower than
native, and memory-constrained.
**Why it matters here:** **We have zero measured numbers.** `docs/09` §4 flags
this: the design justifies its shape ("keeps proving fast on low-end phones")
with numbers nobody has measured.
**How to implement:** Benchmark `age_gte` (99 constraints) and `set_membership`
(4,863) on: a flagship Android, a ₹10,000 Android, and an iPhone. Publish the
table. **This is a cheap, high-credibility win.**
**Effort:** M

#### 69. Client-Side Proving Constraints on Mobile `[verify]`
**One sentence:** Memory, battery, and thermal limits of phone proving.
**Plain English:** Large circuits can exceed a phone's per-app memory limit or
trigger thermal throttling.
**Why it matters here:** Justifies our deliberate design choice of keeping
`age_gte` at **99 constraints** by doing calendar math in trusted JS. That
decision is well-founded and should be highlighted, not hidden.
**How to implement:** Set a constraint budget policy: any new circuit must stay
under a measured threshold on the target device.
**Effort:** S (policy)

#### 70. Delegated / Server-Aided Proving `[verify]`
**One sentence:** Letting a server help prove without learning your secrets.
**Plain English:** The phone offloads heavy computation to a server in a way that
keeps the witness private.
**Why it matters here:** A fallback for very weak devices — important for the
Indian market's device mix.
**How to implement:** Research-grade; note as an option for feature-phone reach.
**Effort:** XL

#### 71. Groth16 Malleability and Proof Re-randomisation `[verify]` ⭐
**One sentence:** Groth16 proofs can be *modified* into different valid proofs
for the same statement.
**Plain English:** Given a valid proof, anyone can produce a *different-looking*
valid proof of the same statement without knowing the witness. This breaks any
system that treats "the proof bytes" as a unique identifier.
**Why it matters here:** ⭐ **Check this against our design.** If any code
de-duplicates or caches by proof bytes, it's exploitable. Our nonce binding
mitigates replay, but this is worth an explicit review of
[`agePredicate.ts`](../packages/verifier-sdk/src/agePredicate.ts).
**How to implement:** Add a test asserting a re-randomised proof for the same
public signals does **not** grant a second use. **Do this soon — it's cheap.**
**Effort:** S ← *good first contribution*

#### 72. Fiat–Shamir Transformation and Its Pitfalls (incl. "Frozen Heart" class) `[core]` ⭐
**One sentence:** Turning interactive proofs non-interactive — and the bugs that
follow when done wrong.
**Plain English:** Interactive proofs need the verifier to send a random
challenge. Fiat–Shamir replaces that with a hash of the transcript. **If you
forget to hash in some public input, an attacker can forge proofs.** This class
of bug ("Frozen Heart") was found in multiple production libraries.
**Why it matters here:** Directly analogous to our Fix 8 finding: **binding
inputs must actually be constrained into the statement.** Our
`nonceSq <== nonce * nonce` trick exists precisely to stop the optimiser
stripping the binding — that instinct is correct and should be applied to every
new circuit.
**How to implement:** Review checklist item: *does every public input actually
appear in a constraint?* Circomspect's CS0017 warns about this (we suppress it
deliberately, with justification, in `circuits.yml`).
**Effort:** S (policy)

---

## Part 4 — Circuit security: how ZK code goes wrong (73–86)

**Why this part deserves its own section:** a ZK circuit bug does not crash. It
silently accepts forged proofs. Our own Fix 8 was exactly this — a forgeable age
proof that passed every test and every static lint.

#### 73. SoK: What Don't We Know? Understanding Security Vulnerabilities in SNARKs (Chaliasos, et al., USENIX Security 2024) `[verify]` ⭐⭐
**One sentence:** A study of real ZK vulnerabilities found in production systems.
**Plain English:** Catalogues actual bugs across deployed ZK projects and finds
the overwhelming majority are **under-constrained circuits** — not broken maths.
The cryptography is fine; the *programs* are wrong.
**Why it matters here:** ⭐ **Read this before writing another circuit.** It is
the empirical justification for our entire CI gate. Our Fix 8 bug is textbook:
`LessEqThan(32)` was sound only if inputs were range-checked, and they weren't.
**How to implement:** Turn its taxonomy into a **circuit review checklist** in
`packages/circuits/README.md`. Every new circuit gets reviewed against it.
**Effort:** S (huge value per hour spent)

#### 74. Automated Detection of Under-Constrained Circuits (Picus / Pailoor, et al., PLDI 2023) `[verify]` ⭐
**One sentence:** Formally *proving* a circuit has exactly one valid output per input.
**Plain English:** "Under-constrained" means multiple different witnesses satisfy
the same constraints — so a prover can choose a false one. Picus formally verifies
**determinism**: for given public inputs, the private witness is uniquely
determined.
**Why it matters here:** ⭐ **Picus is documented as part of our CI gate and is
not running** ([`../MEMORY.md`](../MEMORY.md) §7.14). It's the only one of our
three tools that *proves* anything; Circomspect lints and zkFuzz searches.
**How to implement:** Add a `docker run veridise/picus` step to
[`circuits.yml`](../.github/workflows/circuits.yml). Needs a Docker-capable
runner. Nothing else in the job depends on it.
**Effort:** M

#### 75. Circomspect (Trail of Bits) `[verify]` ⭐
**One sentence:** A static linter for circom.
**Plain English:** Flags suspicious patterns — unconstrained signals, unused
inputs, `<--` without a matching constraint.
**Why it matters here:** Already in our gate. Note we suppress `CS0017` with a
documented justification (the deliberate `nonceSq` binding) — that suppression is
correct and *narrow*, which is the right way to do it.
**How to implement:** In use.
**Effort:** —

#### 76. zkFuzz: Mutation Fuzzing for ZK Circuits `[verify]` ⭐
**One sentence:** The tool that found our real bug.
**Plain English:** Mutates the circuit and searches for inputs where the mutated
and original versions disagree — revealing that the constraints don't pin the
behaviour down.
**Why it matters here:** ⭐ **Found the Fix 8 forgeable age proof in generation 0.**
Also taught us a hard lesson recorded in `circuits.yml`: **zkFuzz reports
counterexamples on stdout and still exits 0** — our gate was passing the finding
through until that was fixed. *Never trust an exit code you haven't verified.*
**How to implement:** In use, deliberately bounded (`zkfuzz.ci.json`). **Owed
work:** an out-of-band deep campaign on `set_membership`, which has never been
fuzzed to completion (`docs/09` §3.1).
**Effort:** M

#### 77. Ecne (0xPARC) `[verify]`
**One sentence:** Another under-constrained circuit detector.
**Plain English:** Checks R1CS systems for uniquely-determined outputs.
**Why it matters here:** Second opinion alongside Picus. Different tools catch
different bugs.
**How to implement:** Optional extra CI step.
**Effort:** S

#### 78. Circomspect / CODA / Coda-style Formal Verification `[verify]`
**One sentence:** Proving circuits correct against a functional specification.
**Plain English:** Beyond "is it deterministic" — "does it compute the *intended*
function?" You write a spec in a proof assistant and prove the circuit matches.
**Why it matters here:** The gold standard for `age_gte` before production keys.
Would have caught Fix 8 by construction.
**How to implement:** Heavy. Justified only for circuits guarding high-value
credentials.
**Effort:** XL

#### 79. Trusted Setup Ceremony Failures and Attacks `[verify]` ⭐
**One sentence:** Documented cases of ceremonies going wrong.
**Plain English:** Failure modes seen in the wild: too few participants,
participants who can't prove they destroyed their randomness, unverifiable
transcripts, and **using a phase-1 file whose provenance nobody checked**.
**Why it matters here:** ⭐ Our
[`ptau.sh`](../packages/circuits/scripts/ptau.sh) handles the last one well —
it verifies against iden3's *published* blake2b hash and the comment explicitly
notes that a self-computed hash "would be trust-on-first-use and would prove
nothing." **That is exactly right reasoning and rare to see.**
**How to implement:** For production: public phase-2 with named participants,
published transcripts, and independent verification. See
[`03_PRODUCTION_READINESS_PLAN.md`](03_PRODUCTION_READINESS_PLAN.md).
**Effort:** M

#### 80. Circuit Aliasing / Field Overflow Bugs `[verify]` ⭐
**One sentence:** The bug class of Fix 8, named.
**Plain English:** Circuit arithmetic happens **modulo a large prime p**. If you
compute `a - b` expecting a small number but `a < b`, you get a huge number near
`p` instead of a negative one. Comparators built on bit-decomposition break
silently on such values.
**Why it matters here:** ⭐ **Exactly our Fix 8.** A prover supplying
`dobDays = p-1` wrapped the subtraction inside `LessEqThan(32)` and got
`valid = 1` for a "date of birth" that isn't a day count.
**How to implement:** **Policy: every circuit input that enters a comparator must
have an explicit `Num2Bits(n)` range check.** Add this to the review checklist
from #73.
**Effort:** S (policy) ← *cheapest security win in the repo*

#### 81. Nullifier Design and Double-Spend Prevention `[verify]`
**One sentence:** Making a proof usable exactly once without identifying its user.
**Plain English:** A **nullifier** is a deterministic value derived from a secret,
published on use. Reuse produces the same nullifier, which the verifier detects —
but the nullifier reveals nothing about the secret.
**Why it matters here:** Needed for one-time credentials: a single-use voucher,
one-person-one-vote, or a "you already used your free trial" check. Our nonce
binding prevents *replay of the same proof*, but not *making a new proof*.
**How to implement:** A `nullifier` public output in a new circuit, plus a
verifier-side seen-set.
**Effort:** M

#### 82. Semaphore (PSE) `[verify]` ⭐
**One sentence:** A production ZK library for anonymous group membership + signalling.
**Plain English:** Prove you belong to a group and broadcast a message, with
built-in nullifiers preventing double-signalling. Widely deployed.
**Why it matters here:** ⭐ **Almost exactly what
[`set_membership.circom`](../packages/circuits/circuits/set_membership.circom)
is trying to be** — and Semaphore is audited, maintained and has a caller.
Given `set_membership` currently has **no TypeScript caller at all**
([`../MEMORY.md`](../MEMORY.md) §7.4), **adopting Semaphore may be strictly
better than finishing our own.**
**How to implement:** Evaluate Semaphore against building our own caller. Serious
recommendation, not a throwaway.
**Effort:** M (adopt) vs M (build our own)

#### 83. Merkle Tree Circuits and Depth Trade-offs `[verify]`
**One sentence:** How tree depth drives circuit cost.
**Plain English:** Depth 20 supports ~1M members and costs ~20 Poseidon hashes
per proof. Depth 32 supports 4B and costs proportionally more.
**Why it matters here:** Our `set_membership` is depth 20 (4,863 constraints).
Sizing decision worth documenting explicitly.
**How to implement:** Make depth a build parameter.
**Effort:** S

#### 84. Incremental Merkle Trees `[verify]`
**One sentence:** Appending without recomputing the whole tree.
**Plain English:** Maintain a stack of "perfect subtree" roots; each append is
O(log n) instead of O(n).
**Why it matters here:** ⭐ **Fixes a real performance bug.**
[`MerkleLog`](../packages/core/src/merkle/merkleTree.ts) recomputes the entire
tree on every `root()` and `proof()` call — O(n) per request, O(n²) over n
appends ([`../MEMORY.md`](../MEMORY.md) §7.16).
**How to implement:** Rewrite `MerkleLog` incrementally. Pairs with persistence
work.
**Effort:** M

#### 85. Sparse Merkle Trees `[verify]`
**One sentence:** Merkle trees supporting **non-membership** proofs.
**Plain English:** Index the tree by key, with empty leaves for absent keys.
Proving a leaf is empty proves the key is absent.
**Why it matters here:** Enables proving "my credential is **not** in the
revocation set" — a privacy-preserving revocation route (Part 7).
**How to implement:** New module alongside `MerkleLog`.
**Effort:** M

#### 86. Verifiable Random Functions (VRFs) (RFC 9381) `[spec]`
**One sentence:** A pseudorandom function whose output you can prove is correct.
**Plain English:** Produces a random-looking value plus a proof it was computed
correctly from a key — nobody can bias it.
**Why it matters here:** Useful for deterministic pseudonym derivation (#26) and
for selecting ceremony participants verifiably.
**How to implement:** Only if pseudonyms are built without BBS.
**Effort:** M

---

## Part 5 — Decentralised identifiers (87–102)

#### 87. Decentralized Identifiers (DIDs) v1.0 (W3C Recommendation, 2022) `[spec]` ⭐
**One sentence:** The standard defining what a DID is.
**Plain English:** A DID is a URI like `did:method:identifier` that resolves to a
DID Document listing public keys and service endpoints. The **method** determines
how resolution works.
**Why it matters here:** [`didKey.ts`](../packages/core/src/did/didKey.ts) and
[`didWeb.ts`](../packages/core/src/did/didWeb.ts) implement two methods.
**How to implement:** Already done for our two methods.
**Effort:** —

#### 88. did:key Method `[spec]` ⭐
**One sentence:** The DID *is* the public key.
**Plain English:** Encode the public key with a multicodec prefix and base58 —
that string is the DID. No registry, no network, no cost. Resolution is pure
decoding.
**Why it matters here:** Our **holder** method, used pairwise per relationship.
Perfect for holders precisely because it's free and disposable.
**How to implement:** Done. **Limitation to know:** the key can never rotate —
the DID *is* the key. That's why the recovery system (`rotation.ts`) moves
*authority* to a new DID rather than rotating the key.
**Effort:** —

#### 89. did:web Method `[spec]` ⭐
**One sentence:** The DID is backed by a domain you control.
**Plain English:** `did:web:university.edu` resolves to
`https://university.edu/.well-known/did.json`. Impersonating it requires
controlling the domain.
**Why it matters here:** Our **issuer** method (Fix 3). The security argument is
clean: *anyone can mint a did:key, but only KJ Somaiya can serve
kjsomaiya.ac.in*.
**How to implement:** Done in [`didWeb.ts`](../packages/core/src/did/didWeb.ts)
+ the resolver.
**Limitation:** security reduces to DNS + TLS. Domain expiry or hijack breaks it,
and there's no history — a changed key looks identical to a hijack. That's what
#90 fixes.
**Effort:** —

#### 90. did:webvh (formerly did:tdw) — Trust DID Web with Verifiable History `[spec]` ⭐
**One sentence:** did:web plus a tamper-evident log of every key change.
**Plain English:** Each DID Document update is entry in a hash-chained log signed
by the previous key. A verifier can replay the history and confirm no
unauthorised change occurred. Fixes did:web's "silent key swap" weakness.
**Why it matters here:** ⭐ **Our docs already say the registry should be served
from a did:webvh domain — and it isn't.** This is the natural upgrade path from
did:web for both the issuer and the trust registry.
**How to implement:** Extend
[`didWebResolver.ts`](../packages/verifier-sdk/src/didWebResolver.ts) to fetch
and verify the history log. Complements the mismatch-fails-closed logic already
there.
**Effort:** L

#### 91. did:peer Method `[spec]`
**One sentence:** DIDs that exist only between two parties and never touch a network.
**Plain English:** Created and exchanged directly in a connection; no resolution
infrastructure at all.
**Why it matters here:** Conceptually what our pairwise did:key relationships do.
did:peer formalises it with richer key sets.
**How to implement:** Optional; did:key already covers our need.
**Effort:** M

#### 92. Sidetree Protocol / did:ion `[verify]`
**One sentence:** Scaling DIDs by batching operations onto a blockchain.
**Plain English:** Thousands of DID operations are batched into one on-chain
transaction anchoring a batch file.
**Why it matters here:** **Architecturally the same trick as our consent log** —
anchor a batch commitment, keep data off-chain. Good precedent to cite.
**How to implement:** — (reference)
**Effort:** —

#### 93. KERI: Key Event Receipt Infrastructure (Smith) `[verify]` ⭐
**One sentence:** Identifiers with verifiable key history and **no blockchain at all**.
**Plain English:** Every key rotation is a signed "key event" in a hash chain.
Witnesses attest to events. Verifiers replay the chain. Ledger-independent by
design.
**Why it matters here:** ⭐ **A genuine strategic alternative.** Our on-chain
anchor is deliberately minimal (32-byte commitments), but it still creates a
blockchain dependency — gas costs, chain availability, an ops burden. KERI shows
you may not need one. **Worth an explicit architectural evaluation** before
committing to Polygon in production.
**How to implement:** Study before finalising the deployment architecture in
[`04_DEPLOYMENT_GUIDE.md`](04_DEPLOYMENT_GUIDE.md).
**Effort:** L (evaluation)

#### 94. did:indy / Hyperledger Indy `[verify]`
**One sentence:** The ledger-based DID method of the largest existing SSI deployments.
**Plain English:** A purpose-built permissioned ledger for identity.
**Why it matters here:** If interop with existing government/enterprise SSI
networks is needed, this is often what's on the other side.
**How to implement:** Interop only.
**Effort:** L

#### 95. did:ethr / Ethereum DIDs `[verify]`
**One sentence:** DIDs from Ethereum addresses.
**Plain English:** Uses an on-chain registry contract for key management.
**Why it matters here:** Familiar to Web3 audiences; costs gas per update.
**How to implement:** —
**Effort:** —

#### 96. DID Resolution Specification (W3C/DIF) `[spec]`
**One sentence:** How resolvers should behave, uniformly.
**Plain English:** Standardises inputs, outputs, metadata and error codes across
DID methods.
**Why it matters here:** Our resolver is method-specific. Following this makes
adding methods cleaner.
**How to implement:** Refactor `didWebResolver.ts` toward the standard interface.
**Effort:** M

#### 97. Universal Resolver (DIF) `[verify]`
**One sentence:** One service that resolves any DID method.
**Plain English:** A container per method behind one API.
**Why it matters here:** ⚠️ **Consider carefully.** Using a hosted universal
resolver means a third party learns which DIDs you resolve — a metadata leak
directly contrary to this project's thesis. If used, self-host.
**How to implement:** Self-host only, or avoid.
**Effort:** M

#### 98. DID Rotation and Key Compromise Recovery `[verify]` ⭐
**One sentence:** Changing keys without losing the identity.
**Plain English:** The account must survive a key change, and an attacker who
steals the current key must not be able to lock the owner out.
**Why it matters here:** ⭐ **We implement this well.**
[`rotation.ts`](../packages/core/src/recovery/rotation.ts) is genuinely
thoughtful: policy-version pinning, nonce+audience binding, one-signer-one-vote,
and the delay always taken from the **stored** policy so an attacker cannot
shorten their own veto window.
**How to implement:** Built. Missing: the **enforcement state machine** for the
delay/notification window (`docs/10` Phases 2–4).
**Effort:** M (to enforce)

#### 99. Pairwise Pseudonymous Identifiers `[core]`
**One sentence:** A different identifier per relying party.
**Plain English:** Prevents cross-service correlation by construction.
**Why it matters here:** Implemented in `relationshipFor()`. Also the model
behind #26 (BBS pseudonyms).
**How to implement:** Done.
**Effort:** —

#### 100. DID Linked Resources / Service Endpoints `[spec]`
**One sentence:** Attaching discoverable resources to a DID.
**Plain English:** A DID Document can point to schemas, status lists, endpoints.
**Why it matters here:** Cleaner discovery for status lists than hardcoded URLs.
**How to implement:** Extend `buildDidWebDocument`.
**Effort:** S

#### 101. Multiformats / Multibase / Multicodec `[spec]`
**One sentence:** Self-describing encodings.
**Plain English:** A prefix declaring "this is base58btc" or "this is an Ed25519
key," so parsers never guess.
**Why it matters here:** Implemented in
[`multikey.ts`](../packages/core/src/did/multikey.ts) — the `0xed01` prefix.
**How to implement:** Done.
**Effort:** —

#### 102. did:jwk `[spec]`
**One sentence:** A DID that wraps a JSON Web Key.
**Plain English:** Bridges DID-land and the JOSE/JWT ecosystem.
**Why it matters here:** Useful for integrating with existing OAuth/OIDC stacks
that already speak JWK.
**How to implement:** S — a small addition to the `did/` folder.
**Effort:** S

---

## Part 6 — Credential formats and protocols (103–124)

#### 103. Verifiable Credentials Data Model 2.0 (W3C) `[spec]` ⭐
**One sentence:** The credential format this project implements.
**Plain English:** Defines the JSON structure: `issuer`, `credentialSubject`,
`validFrom`, `credentialStatus`, `proof`.
**Why it matters here:** [`types.ts`](../packages/core/src/vc/types.ts) and
[`issue.ts`](../packages/core/src/vc/issue.ts).
**How to implement:** Done. **Owed:** run the official W3C test suite (`docs/09`
§4) — a conformance badge is disproportionately valuable for credibility.
**Effort:** M (test suite)

#### 104. Verifiable Credential Data Integrity 1.0 (W3C) `[spec]` ⭐
**One sentence:** How proofs attach to credentials, suite-independently.
**Plain English:** Defines the `proof` object and the hash-then-sign procedure,
abstracted from any specific algorithm.
**Why it matters here:** [`dataIntegrity.ts`](../packages/core/src/vc/dataIntegrity.ts).
**The suite-agnostic design is what makes BBS+ additive rather than a rewrite** —
a genuinely good architectural call made early.
**How to implement:** Done.
**Effort:** —

#### 105. eddsa-jcs-2022 Cryptosuite (W3C) `[spec]`
**One sentence:** Our current signature suite.
**Plain English:** Ed25519 signatures over JCS-canonicalised JSON.
**Why it matters here:** In use. Fast, simple, well-understood — and linkable.
**How to implement:** Done.
**Effort:** —

#### 106. SD-JWT: Selective Disclosure for JWTs (IETF) `[spec]` ⭐
**One sentence:** The IETF's selective disclosure format — **the one our design
follows.**
**Plain English:** Each claim becomes a salted `[salt, name, value]` triple; only
SHA-256 digests go in the signed JWT. The holder presents the disclosures they
choose.
**Why it matters here:** ⭐ [`selectiveDisclosure.ts`](../packages/core/src/vc/selectiveDisclosure.ts)
is an SD-JWT-flavoured implementation. **Making it fully SD-JWT wire-compatible
would unlock interoperability** with a rapidly growing ecosystem — this is
arguably higher near-term ROI than BBS+.
**How to implement:** Add an SD-JWT serialiser/parser alongside our JSON form.
Reuses the existing digest logic almost entirely.
**Effort:** M ← **high interop value**

#### 107. SD-JWT VC (IETF) `[spec]` ⭐
**One sentence:** SD-JWT specialised for credentials.
**Plain English:** Adds credential-specific claims: type, issuer, status,
key binding.
**Why it matters here:** The format the EU wallet ecosystem is converging on.
**How to implement:** With #106.
**Effort:** M

#### 108. SD-JWT Key Binding (KB-JWT) `[spec]`
**One sentence:** Proving the presenter holds the credential's private key.
**Plain English:** A second JWT, signed by the holder, containing the verifier's
nonce and audience.
**Why it matters here:** **Exactly what our presentation binding does** —
[`verifyPresentationBinding`](../packages/core/src/presentation/openid4vp.ts).
Same idea, different wire format.
**How to implement:** With #106.
**Effort:** S (once #106 exists)

#### 109. ISO/IEC 18013-5: Mobile Driving Licence (mDL) `[spec]` ⭐
**One sentence:** The ISO standard for digital driving licences — **the most
widely deployed digital credential format in the world.**
**Plain English:** CBOR-based, defines in-person presentation over BLE/NFC and a
selective disclosure mechanism using salted hashes (conceptually like SD-JWT).
**Why it matters here:** ⭐ **If PrivacyLayer ever targets government ID, this is
the format on the other side.** Multiple US states and several countries have
deployed it. Note: **mDL has known linkability properties** (#190) — the issuer
signature is again a constant.
**How to implement:** A CBOR encoder + mdoc profile. Large but potentially
market-opening.
**Effort:** XL

#### 110. ISO/IEC 18013-7: mDL Online Presentation `[spec]`
**One sentence:** mDL over the internet, not just in person.
**Plain English:** Extends mDL to remote/web flows.
**Why it matters here:** With #109 for web verifier integration.
**How to implement:** With #109.
**Effort:** L

#### 111. OpenID for Verifiable Credential Issuance (OpenID4VCI) `[spec]` ⭐
**One sentence:** The standard issuance protocol.
**Plain English:** Extends OAuth 2.0 to credential issuance. Our
`POST /credential-offer` → `POST /credential` flow is the **pre-authorised code
grant** from this spec.
**Why it matters here:** ⭐ Our
[`issuer-service`](../packages/issuer-service/src/server.ts) is
"OpenID4VCI-style" — modelled on it but not fully conformant. **Closing that gap
means any conformant wallet can receive our credentials.**
**How to implement:** Add credential offer URIs/QR encoding, token endpoint,
`credential_configurations_supported` metadata, and proof-of-possession.
**Effort:** L ← **high ecosystem value**

#### 112. OpenID for Verifiable Presentations (OpenID4VP) `[spec]` ⭐
**One sentence:** The standard presentation protocol.
**Plain English:** How a verifier requests credentials and receives a
presentation, with nonce and audience binding.
**Why it matters here:** ⭐ [`openid4vp.ts`](../packages/core/src/presentation/openid4vp.ts)
is named after it and implements the *concepts* (nonce, audience, signed request)
but not the wire format.
**How to implement:** Add `request_uri`, `presentation_definition` / DCQL,
`vp_token` response, `client_id_scheme`. Then run an interop test against a
reference wallet.
**Effort:** L ← **high ecosystem value**

#### 113. Self-Issued OpenID Provider v2 (SIOPv2) `[spec]`
**One sentence:** Being your own login provider.
**Plain English:** You act as the OpenID Provider for yourself; the RP verifies
your self-issued token.
**Why it matters here:** **Standards-track equivalent of our
[`login-sdk`](../packages/login-sdk/src/index.ts).** Adopting the wire format
would let our wallet log into any SIOPv2 relying party.
**How to implement:** Profile our DID-Auth as SIOPv2.
**Effort:** M ← **high value for the login use case**

#### 114. OAuth 2.0 (RFC 6749) and OAuth 2.1 `[spec]`
**One sentence:** The authorisation framework everything above builds on.
**Plain English:** Access tokens, scopes, grant types.
**Why it matters here:** Our docs say production admin endpoints should use
OAuth 2.1 + DPoP instead of bearer tokens.
**How to implement:** See [`03_PRODUCTION_READINESS_PLAN.md`](03_PRODUCTION_READINESS_PLAN.md).
**Effort:** M

#### 115. DPoP: Demonstrating Proof of Possession (RFC 9449) `[spec]` ⭐
**One sentence:** Making stolen tokens useless.
**Plain English:** A bearer token works for anyone who steals it. DPoP binds the
token to a key the client holds — the client proves possession on every request.
**Why it matters here:** ⭐ **A direct upgrade for our admin tokens.**
`ISSUER_ADMIN_TOKEN` and `REGISTRY_ADMIN_TOKEN` are bearer secrets today; leak
one from a log or an env dump and it's game over. DPoP removes that.
**How to implement:** Replace `requireIssuerAdmin` / `requireAdmin` with DPoP
verification.
**Effort:** M

#### 116. PKCE (RFC 7636) `[spec]`
**One sentence:** Protecting OAuth flows on public clients.
**Plain English:** A one-time code challenge preventing interception.
**Why it matters here:** Required for the mobile wallet's OAuth flows.
**How to implement:** With #111.
**Effort:** S

#### 117. Presentation Exchange (DIF) `[spec]`
**One sentence:** A language for "what credentials do I want?"
**Plain English:** JSON describing required credential types, fields and
constraints.
**Why it matters here:** More expressive than our
[`ClaimRequest[]`](../packages/core/src/presentation/openid4vp.ts).
**How to implement:** Superseded by DCQL (#118) in newer OpenID4VP — go straight
to DCQL.
**Effort:** M

#### 118. DCQL: Digital Credentials Query Language `[spec]` ⭐
**One sentence:** The modern replacement for Presentation Exchange.
**Plain English:** A simpler, more precise query language for requesting
credentials.
**Why it matters here:** ⭐ **The right target for extending our request format.**
Would let a verifier express "a degree from any accredited university, OR a
professional licence" — impossible today.
**How to implement:** Extend `ClaimRequest` toward DCQL semantics. **Keep the
purpose-per-claim requirement** — that's our data-minimisation enforcement and
it's a genuine differentiator.
**Effort:** M

#### 119. W3C Digital Credentials API (browser) `[spec]` ⭐
**One sentence:** Browsers getting a native credential-request API.
**Plain English:** `navigator.credentials.get({digital: ...})` — the browser
mediates between websites and wallet apps, like it does for passkeys.
**Why it matters here:** ⭐⭐ **This is how web verification becomes mainstream.**
Instead of QR codes, a website calls an API and the OS shows a wallet picker.
**Any web-facing product plan must account for this** — see
[`03_PRODUCTION_READINESS_PLAN.md`](03_PRODUCTION_READINESS_PLAN.md).
**How to implement:** Add a browser-side adapter in
[`verifier-sdk`](../packages/verifier-sdk/) that speaks the API when available
and falls back to QR.
**Effort:** M ← **strategically important**

#### 120. AnonCreds Specification (Hyperledger) `[spec]`
**One sentence:** The CL-signature credential format of the Indy ecosystem.
**Plain English:** Supports predicates and revocation accumulators natively.
**Why it matters here:** The incumbent in deployed SSI. Interop target.
**How to implement:** Via `anoncreds-rs` bindings if needed.
**Effort:** L

#### 121. DIDComm v2 (DIF) `[spec]`
**One sentence:** Encrypted, DID-based messaging.
**Plain English:** A transport for wallet↔issuer↔verifier messages that is
itself private and authenticated.
**Why it matters here:** Our services use plain HTTPS. DIDComm would hide
metadata from network observers.
**How to implement:** A transport layer alongside HTTP.
**Effort:** L

#### 122. Aries RFCs / Credo-TS `[verify]`
**One sentence:** The open-source SSI agent framework ecosystem.
**Plain English:** Credo-TS (formerly Aries Framework JavaScript) implements
much of this stack already, under the OpenWallet Foundation.
**Why it matters here:** ⭐ **Worth an honest build-vs-adopt review.** Our docs
note Aries was archived and Credo-TS is the successor. Building everything
ourselves has been *educationally* excellent and produced a cleaner, better
documented codebase — but for a production wallet, Credo-TS gives interop for free.
**How to implement:** Consider a hybrid: our core for the crypto/privacy
innovations, Credo-TS for protocol interop.
**Effort:** L (evaluation)

#### 123. OpenWallet Foundation `[verify]`
**One sentence:** The Linux Foundation body coordinating open wallet engines.
**Plain English:** Neutral home for wallet infrastructure projects.
**Why it matters here:** Relevant for credibility, contribution, and finding
partners. Also a distribution channel.
**How to implement:** — (ecosystem)
**Effort:** —

#### 124. Token Status List (IETF) `[spec]`
**One sentence:** The IETF's version of our bitstring status list.
**Plain English:** Compressed bit array of credential statuses, referenced by
index — CBOR/JWT-native.
**Why it matters here:** Our
[`statusList.ts`](../packages/core/src/status/statusList.ts) follows the W3C
version. The IETF one is what SD-JWT-VC uses.
**How to implement:** With #106/#107.
**Effort:** S

---

## Part 7 — Revocation without surveillance (125–138)

**The core tension:** the verifier must learn whether *this* credential is
revoked, without the issuer learning which credential is being checked, and
without the verifier learning a stable identifier.

#### 125. Bitstring Status List v1.1 (W3C) `[spec]` ⭐
**One sentence:** What we implement.
**Plain English:** One bit per credential in a 131,072-bit array, gzipped and
published as a static file. Verifiers download the whole file.
**Why it matters here:** [`statusList.ts`](../packages/core/src/status/statusList.ts).
**Honest limitation:** gives *herd privacy* against the issuer, but the
**`statusListIndex` is a stable per-credential number visible to every verifier**
— a correlation handle. Accumulators (#127) fix this.
**How to implement:** Done.
**Effort:** —

#### 126. Certificate Revocation Lists and OCSP (PKI history) `[core]` ⭐
**One sentence:** How the web solved this, and why it failed.
**Plain English:** CRLs got too big; OCSP asked the CA in real time — which meant
the CA learned every site you visited, and OCSP responders became an availability
and privacy disaster. The industry has been retreating from OCSP ever since.
**Why it matters here:** ⭐ **The single most valuable historical lesson here.**
An identity system that phones home for revocation recreates OCSP's privacy
failure with far more sensitive data. Our status-list choice is the *right*
lesson learned — worth stating explicitly in the docs as prior-art justification.
**How to implement:** — (justification)
**Effort:** —

#### 127. Accumulator-Based Revocation (see also #6) `[core]` ⭐
**One sentence:** Prove non-revocation in zero knowledge.
**Plain English:** The verifier learns "valid," not "credential #4172 is valid."
**Why it matters here:** ⭐ Strictly better privacy than our status list.
**The blocker is operational, not cryptographic:** every revocation changes the
accumulator, and every holder must update their witness. At millions of
credentials that's a serious bandwidth and liveness problem (#131).
**How to implement:** Only after BBS+ and only if the correlation handle is
judged unacceptable.
**Effort:** XL

#### 128. CRLite (Larisch, et al., IEEE S&P 2017) `[verify]` ⭐
**One sentence:** Compressing *all* web revocations into a few megabytes using
Bloom filter cascades.
**Plain English:** A cascade of Bloom filters gives zero false positives for the
known set, compressing hundreds of millions of revocations into something a
browser can ship daily.
**Why it matters here:** ⭐ **Directly applicable and under-appreciated.** At
scale our status lists become many megabytes per issuer. A CRLite-style cascade
would compress *all issuers'* revocations into one small daily artifact —
excellent privacy (no per-check query at all) and excellent bandwidth.
**How to implement:** A `packages/core/src/status/cascade.ts` builder plus a
distribution job. **Genuinely novel for the SSI space.**
**Effort:** L ← **high-value research contribution**

#### 129. Bloom Filters and Cuckoo Filters `[core]`
**One sentence:** Probabilistic set membership in tiny space.
**Plain English:** Fast "definitely not in the set" / "probably in the set" with
a controllable false-positive rate.
**Why it matters here:** Building block for #128.
**How to implement:** With #128.
**Effort:** S

#### 130. Short-Lived Credentials as Revocation `[verify]` ⭐
**One sentence:** Don't revoke — expire fast and re-issue.
**Plain English:** A credential valid for 24 hours needs no revocation
infrastructure; it dies on its own. The cost is that the holder must refresh,
which means contacting the issuer — reintroducing the phone-home problem, but on
a schedule uncorrelated with usage.
**Why it matters here:** ⭐ **An elegant option we haven't considered.** For some
credentials (employment status, current enrolment) short-lived is arguably the
*right* model. Our `validUntil` field already supports it.
**How to implement:** Add an issuer refresh endpoint + a wallet background
refresh. **Note the privacy nuance:** refresh timing must not correlate with
presentation timing.
**Effort:** M

#### 131. Witness Update Problem in Accumulators `[verify]`
**One sentence:** Why accumulator revocation is operationally hard.
**Plain English:** Each holder's membership witness becomes stale on every
revocation and must be updated — either by the holder fetching updates
(bandwidth, and a liveness requirement) or by a helper service (which learns who
is asking).
**Why it matters here:** The honest reason #127 is not an easy win.
**How to implement:** — (constraint to understand before committing)
**Effort:** —

#### 132. Revocation Transparency `[verify]`
**One sentence:** Making revocations publicly auditable.
**Plain English:** A log so an issuer cannot secretly revoke or un-revoke.
**Why it matters here:** **Our Merkle log architecture already supports this
shape.** Applying it to revocations would prevent an issuer from quietly
un-revoking a credential to cover something up.
**How to implement:** Log status-list version hashes to the same anchor contract.
**Effort:** M

#### 133. Status List Privacy Analyses `[verify]`
**One sentence:** How much herd privacy a status list really provides.
**Plain English:** Studies of list size vs anonymity set, and what caching/CDN
patterns leak.
**Why it matters here:** Justifies our 131,072 default and would inform whether
that number should be higher.
**How to implement:** Document the reasoning in `docs/04`.
**Effort:** S

#### 134. Private Information Retrieval (PIR) `[core]` ⭐
**One sentence:** Fetching item *i* from a database without the server learning *i*.
**Plain English:** Cryptographic magic that lets you query a database blindly.
**Why it matters here:** The ultimate revocation-check privacy: query the status
of one credential without downloading the whole list *and* without revealing
which. Modern single-server PIR has become practical.
**How to implement:** Long-term; would replace the "download everything" model
with something that scales.
**Effort:** XL

#### 135. Oblivious HTTP (RFC 9458) `[spec]` ⭐
**One sentence:** Making HTTP requests without the server learning your IP.
**Plain English:** A relay separates *who is asking* from *what is asked*.
Deployed in production by Apple and Cloudflare.
**Why it matters here:** ⭐ **Practical and underused here.** Even with perfect
credential privacy, fetching a status list reveals your IP to the issuer's CDN.
OHTTP closes that. **Much cheaper than PIR and available today.**
**How to implement:** Route status-list fetches through an OHTTP relay in the
wallet.
**Effort:** M ← **good privacy-per-effort ratio**

#### 136. Privacy Pass / Private Access Tokens (IETF) `[spec]`
**One sentence:** Anonymous tokens proving you passed a check.
**Plain English:** Get blind-signed tokens after proving something once; spend
them anonymously later.
**Why it matters here:** A model for high-frequency low-value checks (age gates).
**How to implement:** A possible third rail.
**Effort:** L

#### 137. Credential Refresh and Rotation Policies `[verify]`
**One sentence:** How often credentials should be reissued.
**Plain English:** Trade-off between revocation latency and issuer contact
frequency.
**Why it matters here:** Needs an explicit policy per credential type.
**How to implement:** Document in the production plan.
**Effort:** S

#### 138. Suspension vs Revocation Semantics `[spec]`
**One sentence:** Temporary vs permanent invalidation.
**Plain English:** A suspended licence may be reinstated; a revoked one is gone.
**Why it matters here:** Our `CredentialStatusRef` already has
`statusPurpose: "revocation" | "suspension"` — but only revocation is used.
**How to implement:** Add a second status list per purpose.
**Effort:** S

---

## Part 8 — Transparency logs and accountability (139–148)

#### 139. Certificate Transparency (RFC 6962, updated RFC 9162) `[spec]` ⭐
**One sentence:** The append-only log design our consent log copies.
**Plain English:** Every issued certificate goes into a public append-only Merkle
log. Anyone can audit. Misissuance becomes detectable rather than invisible.
**Why it matters here:** ⭐ Our
[`merkleTree.ts`](../packages/core/src/merkle/merkleTree.ts) uses RFC 6962's
domain separation (`0x00` for leaves, `0x01` for nodes) — and the comment
explains *why*: it prevents second-preimage attacks that plague naive Merkle
trees. **That is exactly right.**
**How to implement:** ⭐ **Owed work: consistency proofs.** RFC 6962 defines
`proof_v1(m,n)` proving an old root is a prefix of a new one. Without it, an
anchored root becomes useless once the log grows — which is precisely the
staleness problem our own code comments admit to
([`../MEMORY.md`](../MEMORY.md) §7.16).
**Effort:** M

#### 140. Trillian (Google) `[verify]`
**One sentence:** Production-grade transparency log infrastructure.
**Plain English:** The open-source engine behind Certificate Transparency logs.
**Why it matters here:** **Rather than hand-rolling a persistent, scalable
Merkle log ([`../MEMORY.md`](../MEMORY.md) §7.2), consider Trillian.** It solves
persistence, consistency proofs, sharding and monitoring already.
**How to implement:** Evaluate Trillian vs building on SQLite.
**Effort:** L (adopt) — but may be *less* than building it right ourselves

#### 141. CONIKS (Melara, et al., USENIX Security 2015) `[core]` ⭐
**One sentence:** Key transparency — auditing that a service gave you the right key.
**Plain English:** Lets users verify that the key directory isn't secretly
handing out attacker keys, with privacy for other users' entries.
**Why it matters here:** ⭐ **Directly applicable to our trust registry.** Today
a verifier trusts a signed snapshot. With key transparency they could *audit*
that the registry never showed a different snapshot to someone else — an
equivocation attack our current design cannot detect.
**How to implement:** Publish registry snapshots to a transparency log; verifiers
check inclusion + consistency. Complements the on-chain version anchor.
**Effort:** L

#### 142. SEEMless (Chase, Deshpande, Ghosh, Malvai, CCS 2019) `[verify]`
**One sentence:** A more efficient key transparency construction.
**Plain English:** Improves CONIKS's audit costs.
**Why it matters here:** With #141.
**How to implement:** —
**Effort:** —

#### 143. Parakeet / Production Key Transparency `[verify]`
**One sentence:** Key transparency deployed at scale (WhatsApp, Apple iMessage).
**Plain English:** Proof this works for billions of users.
**Why it matters here:** Existence proof for #141's practicality.
**How to implement:** — (reference)
**Effort:** —

#### 144. Merkle Consistency Proofs `[core]` ⭐
**One sentence:** Proving a log only ever grew, never rewrote history.
**Plain English:** Given roots at sizes m and n (m<n), prove every entry in the
first m is unchanged in the larger tree.
**Why it matters here:** ⭐ **The specific missing feature.** Without it, an
on-chain anchored root cannot be reconciled with a later log state — anchoring is
theatre.
**How to implement:** Add `consistencyProof(m, n)` to `MerkleLog` and
`verifyConsistency()`. **Pair with the incremental tree rewrite (#84).**
**Effort:** M ← **important, and clearly scoped**

#### 145. Gossip Protocols for Log Auditing `[verify]`
**One sentence:** Clients cross-checking that they all see the same log.
**Plain English:** Defends against a log showing different views to different
people (equivocation).
**Why it matters here:** The on-chain anchor partly solves this — everyone sees
the same chain. Worth stating as the argument for why the anchor exists at all.
**How to implement:** — (design justification)
**Effort:** —

#### 146. Binary Transparency `[verify]`
**One sentence:** Transparency logs for software builds.
**Plain English:** Proves the binary you downloaded is the one everyone else got.
**Why it matters here:** Relevant to wallet app distribution — a targeted
malicious build is a serious threat to a key-holding app.
**How to implement:** With reproducible builds (#175).
**Effort:** L

#### 147. Sigstore / Rekor `[verify]`
**One sentence:** Transparency log for software signatures.
**Plain English:** Keyless signing with a public log of every signature.
**Why it matters here:** ⭐ **Directly usable in our CI today.** Would let anyone
verify a PrivacyLayer release artifact was built by our pipeline. Complements the
SBOM work already in `ci.yml`.
**How to implement:** Add `cosign` signing to the release workflow.
**Effort:** S ← *good, visible supply-chain win*

#### 148. Append-Only Databases and Verifiable Data Structures `[verify]`
**One sentence:** General theory of tamper-evident storage.
**Plain English:** Covers Merkle trees, authenticated dictionaries, verifiable logs.
**Why it matters here:** Background for the persistence work.
**How to implement:** — (background)
**Effort:** —

---

## Part 9 — Keys: hardware, threshold, recovery (149–168)

**The unglamorous part that decides whether a product survives contact with real
users.** Cryptography rarely fails; key management fails constantly.

#### 149. How to Share a Secret (Shamir, CACM 1979) `[core]` ⭐
**One sentence:** Splitting a secret into n pieces where any k reconstruct it.
**Plain English:** Uses polynomial interpolation: a degree-(k−1) polynomial is
determined by k points, so hand out n points and any k recover the constant term.
**Why it matters here:** ⭐ **Notable as the thing this project deliberately
rejected.** The original pitch deck proposed Shamir 3-of-5 key reconstruction;
`docs/04` correctly identifies the flaw: **reconstruction means the key exists
in one place again**, recreating the single point of failure the design was
avoiding. Our recovery instead moves *authority* (`rotation.ts`), never the key.
**That reasoning is sound and worth defending.**
**How to implement:** Don't. Understand why not.
**Effort:** —

#### 150. Threshold Signatures / FROST (RFC 9591) `[spec]` ⭐
**One sentence:** Signing with k of n keys — **without ever reconstructing** a
single key.
**Plain English:** The difference from Shamir is the whole point: the key is
*never assembled*. Each party computes a partial signature; the parts combine
into one valid signature. No moment exists where the full key is in memory.
**Why it matters here:** ⭐ **The correct primitive for several needs at once:**
threshold issuance (#21), a multi-party trust registry, and multi-device
accounts where 2 of your 3 devices must agree.
**How to implement:** FROST for Ed25519 is standardised and has implementations.
Highest-value application: **the issuer signing key**, removing our single point
of failure.
**Effort:** L

#### 151. Threshold ECDSA (GG18/GG20, Lindell, and successors) `[core]`
**One sentence:** Threshold signing for ECDSA specifically.
**Plain English:** Harder than for Ed25519 because ECDSA's structure resists
splitting; multiple protocols exist with varying round counts.
**Why it matters here:** Needed only if hardware constraints force ECDSA.
**How to implement:** —
**Effort:** XL

#### 152. Secure Enclave / StrongBox / Trusted Execution Environments `[verify]` ⭐
**One sentence:** Hardware that holds keys the software can never read.
**Plain English:** A separate secure processor generates a key that physically
cannot leave. Your app sends data to be signed and receives a signature. Malware
with full app privileges still cannot steal the key.
**Why it matters here:** ⭐ [`SecureKeystore.ts`](../apps/wallet/app/native/SecureKeystore.ts)
is **an interface with no implementation** — threat model items V12/V15 rest
entirely on it ([`../MEMORY.md`](../MEMORY.md) §7.5).
**How to implement:**
- **Android:** `KeyGenParameterSpec` with `setIsStrongBoxBacked(true)` and
  `setUserAuthenticationRequired(true)` — the OS enforces biometrics at the *key*
  level, not the UI level. That distinction is the security.
- **iOS:** `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave` and
  `.biometryCurrentSet` (which invalidates the key if biometrics change — i.e. if
  an attacker enrols their own fingerprint).
**⚠️ Constraint:** Secure Enclaves support **ECDSA P-256, not Ed25519 or BBS**.
This forces a real architectural decision — see #34 and
[`02_IMPLEMENTATION_AND_FUTURE_SCOPE.md`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md).
**Effort:** L

#### 153. Android Key Attestation `[spec]` ⭐
**One sentence:** Hardware proving to a server that a key lives in real hardware.
**Plain English:** The device produces a certificate chain rooted in a Google
attestation root, stating the key's properties: hardware-backed, biometric-gated,
non-exportable.
**Why it matters here:** ⭐ **The issuer-side half of §7.5, which doesn't exist.**
Without it, an issuer cannot refuse to issue a high-value credential to a phone
that would store it in plain software.
**⚠️ Privacy warning:** naive attestation **leaks a device identifier** — turning
your anti-fraud control into a tracking mechanism. See #37 (DAA) for how to do it
without that.
**How to implement:** Verify the chain in `issuer.ts` before signing. Handle the
privacy issue explicitly, don't ignore it.
**Effort:** L

#### 154. iOS App Attest / DeviceCheck `[spec]`
**One sentence:** Apple's equivalent.
**Plain English:** Proves the app is genuine and running on a real device.
**Why it matters here:** With #153 for iOS parity.
**How to implement:** With #153.
**Effort:** M

#### 155. WebAuthn / FIDO2 (W3C / FIDO Alliance) `[spec]` ⭐
**One sentence:** The passwordless standard — **already deployed on billions of
devices.**
**Plain English:** Hardware-backed key pairs per website, with biometric unlock,
built into every browser and OS.
**Why it matters here:** ⭐⭐ **Strategically the most important entry in this
part.** Our login-sdk reinvents challenge-response authentication that WebAuthn
already does, with hardware backing we don't have, in browsers we'd otherwise
need a plugin for.
**Serious strategic question worth answering explicitly:** should
[`login-sdk`](../packages/login-sdk/src/index.ts) be *built on* WebAuthn rather
than parallel to it? A WebAuthn credential *is* a hardware-backed key pair —
exactly what a DID needs. **`did:key` derived from a passkey** would give
hardware security, cross-device sync, and instant familiarity for users.
**How to implement:** Prototype a `did:key` whose key is a WebAuthn credential.
This could be the single highest-leverage change to the login story.
**Effort:** M ← **evaluate this early**

#### 156. Passkeys and Multi-Device Credentials `[verify]` ⭐
**One sentence:** WebAuthn credentials that sync across your devices.
**Plain English:** Cloud-synced (via iCloud Keychain / Google Password Manager) so
losing a phone doesn't lose the credential.
**Why it matters here:** ⭐ **Solves our hardest UX problem for free.**
`docs/10_DEVICE_LOSS_AND_RECOVERY.md` exists because losing a device is
catastrophic for a DID-Auth account. Passkeys handle this at the platform level.
Trade-off: the sync provider becomes trusted — a real concession for a
zero-trust project, but the UX difference is enormous.
**How to implement:** Offer as an option, clearly labelled, alongside
hardware-bound non-syncing keys.
**Effort:** M

#### 157. CTAP2 / Security Keys `[spec]`
**One sentence:** Hardware security keys (YubiKey etc.).
**Plain English:** Physical tokens holding keys.
**Why it matters here:** An excellent **offline recovery key** — exactly the role
`RecoveryPolicy.recoveryKey` describes.
**How to implement:** Support a CTAP2 device as the recovery key type.
**Effort:** M

#### 158. Social Recovery Wallets (Buterin, and Argent's implementation) `[verify]` ⭐
**One sentence:** Guardians who can collectively help you recover.
**Plain English:** Nominate n friends/devices; k of them can approve recovery,
with a time delay during which you can veto.
**Why it matters here:** ⭐ **Exactly what
[`policy.ts`](../packages/core/src/recovery/policy.ts) implements**, including
the delay and the crucial detail that the delay comes from the *stored* policy so
an attacker cannot shorten it.
**How to implement:** Built. **Owed:** the enforcement state machine and
notifications (`docs/10` Phases 2–4).
**Effort:** M (to enforce)

#### 159. BIP-39 Mnemonic Seed Phrases `[spec]`
**One sentence:** Encoding a key as 12/24 memorable words.
**Plain English:** Maps entropy to a wordlist with a checksum.
**Why it matters here:** `docs/10` Phase 2 calls for an offline mnemonic.
**⚠️ Known UX disaster:** users photograph them, store them in cloud notes, and
lose them. If implemented, pair with strong guidance — and consider whether
passkeys (#156) are simply better for consumers.
**How to implement:** Standard libraries exist. Guard the UX carefully.
**Effort:** M

#### 160. Hierarchical Deterministic Keys (BIP-32) `[spec]`
**One sentence:** Deriving many keys from one seed.
**Plain English:** One master seed generates unlimited child keys deterministically.
**Why it matters here:** ⭐ **Would simplify our pairwise DIDs considerably.**
Today [`walletCore.ts`](../apps/wallet/src/walletCore.ts) calls
`createHolderKey()` per relationship and must **store every key**. With HD
derivation you'd store one seed and derive `key_i` for relationship `i` on demand.
**⚠️ Caution:** naive HD derivation can create *linkable* keys if the derivation
path leaks. Use hardened derivation.
**How to implement:** Replace per-relationship key storage with derivation from a
master seed.
**Effort:** M ← **good simplification**

#### 161. Key Wrapping and Envelope Encryption `[verify]`
**One sentence:** Encrypting data keys with a master key held in hardware.
**Plain English:** The hardware key never leaves; it just wraps/unwraps a data key.
**Why it matters here:** Exactly what
[`aead.ts`](../packages/core/src/crypto/aead.ts) models — its header says so.
**How to implement:** Done conceptually; needs the real hardware key (#152).
**Effort:** —

#### 162. Cloud KMS (AWS KMS, GCP KMS, Azure Key Vault) `[verify]` ⭐
**One sentence:** Managed key storage where keys never leave the service.
**Plain English:** You call an API to sign; the private key never exists in your
process. Backed by HSMs.
**Why it matters here:** ⭐ **The production answer for issuer and anchor keys.**
Currently `ISSUER_SEED` is a raw hex string in an env var, and
`ANCHOR_DEPLOYER_PRIVATE_KEY` likewise — both leak via any env dump, crash log,
or process listing.
**How to implement:** Make signing pluggable: an interface with a local
implementation for dev and a KMS implementation for production. See
[`04_DEPLOYMENT_GUIDE.md`](04_DEPLOYMENT_GUIDE.md).
**Effort:** M ← **required for production**

#### 163. HSM Standards (FIPS 140-2/140-3, PKCS#11) `[spec]`
**One sentence:** Certification levels for key-holding hardware.
**Plain English:** FIPS 140-3 Level 3 means tamper-evident and tamper-responsive.
**Why it matters here:** Government or banking customers will *require* a
certification level. A procurement blocker, not a technical one.
**How to implement:** Choose a KMS tier that meets the target certification.
**Effort:** — (procurement)

#### 164. Key Ceremony Best Practices `[verify]`
**One sentence:** How to generate a root key with witnesses and an audit trail.
**Plain English:** Multiple people, recorded, air-gapped, documented, with
split custody.
**Why it matters here:** Needed for a real issuer root key.
**How to implement:** Write a runbook. See
[`03_PRODUCTION_READINESS_PLAN.md`](03_PRODUCTION_READINESS_PLAN.md).
**Effort:** M

#### 165. Forward Secrecy and Key Rotation Schedules `[core]`
**One sentence:** Limiting the damage window of a compromised key.
**Plain English:** Rotate regularly so a stolen key is useful only briefly.
**Why it matters here:** Our issuer key is currently permanent. A rotation
schedule needs did:webvh (#90) so verifiers can follow the history.
**How to implement:** With #90.
**Effort:** M

#### 166. Cold Storage and Air-Gapped Signing `[verify]`
**One sentence:** Keys on machines that never touch a network.
**Plain English:** Sign offline, transfer the signature by QR or USB.
**Why it matters here:** Appropriate for the trust registry's root key — it signs
rarely and is maximally sensitive.
**How to implement:** In the key ceremony runbook.
**Effort:** M

#### 167. Secure Element vs TEE: Attack Surface Comparison `[verify]`
**One sentence:** Not all "hardware security" is equal.
**Plain English:** A **Secure Element** is a separate chip; a **TEE** is an
isolated mode of the main CPU. TEEs have suffered many side-channel and
privilege-escalation attacks; SEs far fewer.
**Why it matters here:** StrongBox is a Secure Element; plain Android Keystore
may only be TEE-backed. `isHardwareBacked()` in our interface is **too coarse** —
it should distinguish the two.
**How to implement:** Extend the `SecureKeystore` interface to report the
security level, and let issuers set a minimum.
**Effort:** S ← *small, meaningful improvement to an existing interface*

#### 168. Side-Channel Attacks on Mobile Cryptography `[verify]`
**One sentence:** Extracting keys via timing, power, or electromagnetic leakage.
**Plain English:** Even without reading memory, an attacker may infer a key from
how long operations take.
**Why it matters here:** Justifies constant-time implementations. Our
[`constantTime.ts`](../packages/core/src/crypto/constantTime.ts) shows the right
instinct — and its comment about hashing both sides first so `timingSafeEqual`'s
own length check can't leak is a genuinely subtle point handled correctly.
**How to implement:** Keep using Node's constant-time primitives; never
hand-roll comparisons.
**Effort:** —

---

## Part 10 — Wallet security and attestation (169–178)

#### 169. EUDI Wallet Architecture and Reference Framework (ARF) `[spec]` ⭐
**One sentence:** The EU's blueprint for a digital identity wallet for 450M people.
**Plain English:** Specifies wallet requirements, the trust framework, relying
party registration, and the credential formats (SD-JWT VC and mdoc).
**Why it matters here:** ⭐ **The most detailed real-world wallet requirements
document in existence.** Even if you never target the EU, it is a free,
exhaustive checklist of what a production wallet must handle — far more complete
than anything you'd derive yourself.
**How to implement:** Use as the requirements source for
[`03_PRODUCTION_READINESS_PLAN.md`](03_PRODUCTION_READINESS_PLAN.md).
**Effort:** — (reading, high value)

#### 170. eIDAS 2.0 Regulation (EU) `[spec]`
**One sentence:** The law making EU digital identity wallets mandatory.
**Plain English:** Requires member states to offer wallets and requires large
platforms to accept them.
**Why it matters here:** Creates a *legally mandated* market. Relevant to
[`05_SCALING_AND_BUSINESS_MODEL.md`](05_SCALING_AND_BUSINESS_MODEL.md).
**How to implement:** — (market context)
**Effort:** —

#### 171. Wallet Attestation / WSCD Requirements `[spec]`
**One sentence:** Proving the wallet software and hardware are trustworthy.
**Plain English:** WSCD = Wallet Secure Cryptographic Device. The framework
defines assurance levels for where keys live.
**Why it matters here:** Formalises what #152/#153 provide.
**How to implement:** With #153.
**Effort:** L

#### 172. Relying Party Registration and Accountability `[spec]` ⭐
**One sentence:** Verifiers must be registered and can only ask for what they're
entitled to.
**Plain English:** In the EU framework, a verifier registers, declares what data
it needs and why, and the wallet **enforces** that — refusing over-asking.
**Why it matters here:** ⭐ **We have half of this and it's a real differentiator.**
[`buildPresentationRequest`](../packages/verifier-sdk/src/index.ts) *requires a
purpose per claim* and throws without it. What's missing is the wallet checking
the request against a *registered entitlement*.
**How to implement:** Extend the trust registry with per-verifier allowed-claims,
and have `respondToRequest` enforce it. **Strong, demoable feature.**
**Effort:** M ← **high product value**

#### 173. Mobile App Security: OWASP MASVS `[spec]`
**One sentence:** The standard checklist for mobile app security.
**Plain English:** Requirements across storage, crypto, network, platform
interaction, code quality, and resilience.
**Why it matters here:** The wallet must pass this before shipping.
**How to implement:** Checklist item in the production plan.
**Effort:** M

#### 174. Root/Jailbreak Detection and Its Limits `[verify]`
**One sentence:** Detecting compromised devices — imperfectly.
**Plain English:** Detection is an arms race and always defeatable. Hardware
attestation is the real answer; detection is defence in depth.
**Why it matters here:** Sets expectations honestly. Don't over-promise.
**How to implement:** Use attestation as primary, detection as secondary signal.
**Effort:** M

#### 175. Reproducible Builds `[verify]` ⭐
**One sentence:** Anyone can rebuild the app and get byte-identical output.
**Plain English:** Proves the published binary matches the published source — no
hidden backdoor inserted at build time.
**Why it matters here:** ⭐ **For a privacy wallet this is close to essential.**
Users are asked to trust the app with their identity keys. "Here's the source"
means nothing without reproducibility.
**How to implement:** Pin toolchains, eliminate timestamps, publish build
instructions and hashes. Combine with Sigstore (#147).
**Effort:** L ← **major trust signal**

#### 176. Secure Backup of Wallet Contents `[verify]`
**One sentence:** Backing up credentials without creating a honeypot.
**Plain English:** Encrypt locally with a key the backup provider never sees.
**Why it matters here:** `docs/10` Phase 4. Credentials can be re-issued but that
is friction; a backup is much better UX.
**How to implement:** AES-GCM (we have it in `aead.ts`) with a key derived from a
recovery secret; store ciphertext anywhere.
**Effort:** M

#### 177. Screen Recording / Overlay Attacks `[verify]`
**One sentence:** Malware capturing what your wallet displays.
**Plain English:** Overlays can trick users into approving things they didn't
intend.
**Why it matters here:** Directly threatens the consent screen —
[`ConsentScreen.tsx`](../apps/wallet/app/screens/ConsentScreen.tsx) is where a
user approves a disclosure.
**How to implement:** `FLAG_SECURE` on Android, overlay detection, and biometric
confirmation at the *key* level so a spoofed UI still cannot produce a signature.
**Effort:** M

#### 178. Consent UX Research `[verify]` ⭐
**One sentence:** Studies on whether users actually understand what they approve.
**Plain English:** Consistent finding: users click through consent dialogs
without reading. Consent that isn't understood isn't consent, legally or ethically.
**Why it matters here:** ⭐ **Our entire DPDP-compliance story rests on the
consent receipt being meaningful.** If the screen is click-through, the receipt
is a legal fig leaf.
**How to implement:** Design the consent screen against this research: show
**who / what / why / how long** prominently (our RN scaffold already intends
this), use progressive disclosure, and require a deliberate action for sensitive
claims. **Then user-test it.**
**Effort:** M ← **matters more than most crypto work for real-world validity**

---

## Part 11 — Post-quantum: the deadline nobody set (179–186)

#### 179. NIST Post-Quantum Cryptography Standards (FIPS 203/204/205, 2024) `[spec]` ⭐
**One sentence:** The standardised quantum-resistant algorithms.
**Plain English:** ML-KEM (Kyber) for key exchange, ML-DSA (Dilithium) and
SLH-DSA (SPHINCS+) for signatures. Finalised and now being deployed.
**Why it matters here:** ⭐ **Ed25519 — which everything in this repo uses — is
not quantum-safe.** A credential issued today with a 10-year validity may outlive
the security of its own signature.
**How to implement:** Plan a **hybrid** mode: sign with Ed25519 *and* ML-DSA;
verifiers accept if both verify. Our `DataIntegrityProof` structure could carry
both.
**Effort:** L

#### 180. Harvest-Now-Decrypt-Later `[verify]` ⭐
**One sentence:** Recording encrypted data now to break it later.
**Plain English:** Even if quantum computers are 15 years away, data recorded
today is at risk if it's still sensitive then.
**Why it matters here:** ⭐ **Identity data is the worst case for this** — your
date of birth, biometrics, and degree do not expire. A presentation logged today
and broken in 2045 still exposes the same facts.
**How to implement:** State it explicitly in the threat model. Prioritise
PQ **confidentiality** (transport, storage) even before PQ signatures.
**Effort:** S (threat model) + L (implementation)

#### 181. Post-Quantum Anonymous Credentials `[verify]`
**One sentence:** Active research; no mature scheme yet.
**Plain English:** Lattice-based analogues of BBS+ exist in the literature but are
large and slow.
**Why it matters here:** **Honest position: there is currently no good
post-quantum unlinkable credential.** Worth saying plainly rather than implying
the roadmap is solved.
**How to implement:** Track. Don't promise.
**Effort:** — (monitor)

#### 182. Lattice-Based Signatures (Dilithium/ML-DSA) `[spec]`
**One sentence:** The main PQ signature standard.
**Plain English:** Signatures ~2.4KB vs Ed25519's 64 bytes.
**Why it matters here:** **Size is the practical problem.** A QR code holds
~3KB — a PQ presentation may not fit, forcing NFC or a link-based flow.
**How to implement:** Measure the size impact before committing to a transport.
**Effort:** M

#### 183. SPHINCS+ / SLH-DSA `[spec]`
**One sentence:** Hash-based signatures — the most conservative PQ choice.
**Plain English:** Security rests only on hash functions. Very large signatures
(~8–50KB), very high confidence.
**Why it matters here:** Good for **long-lived root keys** (the trust registry
root, the anchor contract owner) where signing is rare and size doesn't matter.
**How to implement:** A candidate for root-of-trust keys specifically.
**Effort:** M

#### 184. Hybrid Classical + PQ Schemes `[spec]` ⭐
**One sentence:** Use both, so you're safe if either survives.
**Plain English:** Sign with Ed25519 and ML-DSA; an attacker must break both.
The standard migration approach.
**Why it matters here:** ⭐ **The right migration strategy**, and our
suite-agnostic proof structure makes it feasible.
**How to implement:** Define a `hybrid-eddsa-mldsa-2026` cryptosuite.
**Effort:** L

#### 185. Post-Quantum ZK Proofs (STARKs, lattice SNARKs) `[verify]`
**One sentence:** ZK systems that survive quantum computers.
**Plain English:** STARKs use only hashes, so they're PQ. Groth16 is not.
**Why it matters here:** Our Groth16 circuits are not quantum-safe. Same
harvest-now concern applies to any recorded proof.
**How to implement:** With #49.
**Effort:** XL

#### 186. Crypto-Agility Design Patterns `[verify]` ⭐
**One sentence:** Building so algorithms can be swapped later.
**Plain English:** Never hardcode an algorithm; carry an identifier and dispatch.
**Why it matters here:** ⭐ **We already do this well** — `cryptosuite` is a
field, not an assumption, and
[`dataIntegrity.ts`](../packages/core/src/vc/dataIntegrity.ts) is explicitly
suite-agnostic. **Worth recognising: this early design call is what makes both
BBS+ and post-quantum migration tractable.**
**How to implement:** Preserve the property. Add a *negotiation* mechanism so a
verifier can state which suites it accepts.
**Effort:** M

---

## Part 12 — Law, regulation, policy (187–194)

#### 187. Digital Personal Data Protection Act 2023 (India) `[spec]` ⭐
**One sentence:** India's privacy law — **this project's primary regulatory target.**
**Plain English:** Key concepts:
- **Data Principal** = the person (you).
- **Data Fiduciary** = whoever decides how data is processed (the verifier).
- **Consent must be free, specific, informed, unconditional, unambiguous, with
  clear affirmative action** — and for a *specified purpose*.
- **Purpose limitation:** data collected for one purpose can't be reused for another.
- **Data minimisation:** collect only what's necessary.
- **Right to erasure** and consent withdrawal.
- **Consent Managers** are a defined, registrable role.
**Why it matters here:** ⭐⭐ **The architecture is unusually well-aligned, and
this is a genuine commercial advantage.**
- Purpose limitation → our per-claim `purpose` requirement, *enforced in code*
  (the SDK throws without it).
- Data minimisation → selective disclosure.
- Right to erasure → **why nothing personal goes on-chain**; blockchain and
  erasure are fundamentally incompatible and our design sidesteps it.
- Consent artifacts → [`receipt.ts`](../packages/core/src/consent/receipt.ts),
  which even uses DPDP's own `dataFiduciary` terminology.
**How to implement:** ⭐ **Commission a formal legal review** and publish a
DPDP compliance mapping document. For enterprise sales this is worth more than
another feature. See [`05_SCALING_AND_BUSINESS_MODEL.md`](05_SCALING_AND_BUSINESS_MODEL.md).
**Effort:** M (legal, not engineering)

#### 188. GDPR (EU) `[spec]` ⭐
**One sentence:** The world's most influential privacy law.
**Plain English:** Lawful basis, data minimisation, purpose limitation, right to
erasure (Art. 17), privacy by design (Art. 25), DPIAs for high-risk processing.
**Why it matters here:** ⭐ **"Privacy by design" is normally a policy claim;
here it is architecturally true** — there is no server-side PII to protect
because none is collected. That is a defensible Article 25 story.
**Also note:** by holding *no* personal data, PrivacyLayer's own operator may
avoid most controller obligations entirely — a significant operational advantage.
**How to implement:** Write a DPIA. Publish the data-flow diagram showing what is
*not* collected.
**Effort:** M (legal)

#### 189. Right to Erasure vs Blockchain Immutability `[verify]` ⭐
**One sentence:** The unresolvable conflict our design avoids.
**Plain English:** GDPR/DPDP give a right to deletion. A blockchain cannot delete.
Any design putting personal data on-chain is in permanent legal violation.
**Why it matters here:** ⭐ **The single strongest architectural argument this
project has.** The original deck put a consent log on-chain;
[`docs/04`](../docs/04_SECURITY_HARDENING.md) V1 identifies it as both a
correlation oracle and an erasure conflict, and the fix — off-chain Merkle log,
only roots anchored — resolves both. **Lead with this in any pitch.**
**How to implement:** Already correct. Make sure it's stated prominently.
**Effort:** —

#### 190. Cryptographers' Analysis of the EUDI Wallet (open letters, 2024) `[verify]` ⭐
**One sentence:** Experts publicly warning that the EU wallet design permits
tracking.
**Plain English:** The core criticism: the chosen credential formats (SD-JWT VC,
mdoc) do **not** provide unlinkability, so a constant issuer signature lets
relying parties correlate presentations. Calls to mandate BBS+-style
unlinkability.
**Why it matters here:** ⭐⭐ **This is the exact flaw PrivacyLayer currently has,
and the exact gap BBS+ closes.** It is simultaneously:
(a) validation that the problem is real and taken seriously at the highest level,
(b) a strong argument for prioritising BBS+, and
(c) **a differentiator**: if PrivacyLayer ships genuine unlinkability, it does
something the EU's own flagship wallet does not.
**How to implement:** Prioritise #23. Then say so loudly.
**Effort:** — (strategy)

#### 191. Aadhaar and India Stack `[verify]` ⭐
**One sentence:** India's national identity infrastructure — 1.3 billion enrolled.
**Plain English:** Aadhaar provides authentication; DigiLocker stores documents;
UPI showed India can adopt new digital rails at extraordinary speed.
**Why it matters here:** ⭐ **Both the competition and the opportunity.**
- **Competition:** Aadhaar eKYC already does identity verification, is free, and
  is universally accepted.
- **Opportunity:** Aadhaar authentication is *centralised and observable* — UIDAI
  sees every authentication. That is exactly the surveillance property this
  project exists to eliminate. **"Aadhaar-grade assurance without
  Aadhaar-grade observation" is a sharp positioning statement.**
- **Integration path:** an issuer could bootstrap from an Aadhaar eKYC once, then
  issue a reusable privacy-preserving credential — one observed event instead of
  hundreds.
**How to implement:** See [`05_SCALING_AND_BUSINESS_MODEL.md`](05_SCALING_AND_BUSINESS_MODEL.md).
**Effort:** — (strategy)

#### 192. DigiLocker `[verify]`
**One sentence:** India's government document wallet.
**Plain English:** Stores issued documents (degrees, licences) and shares them
with consent.
**Why it matters here:** **The closest existing thing to this product in India.**
Key difference: DigiLocker shares *whole documents* and the government
intermediates. PrivacyLayer shares *facts* with no intermediary. **A partnership
is at least as plausible as competition** — DigiLocker as an issuer, PrivacyLayer
as the privacy-preserving presentation layer.
**How to implement:** — (partnership strategy)
**Effort:** —

#### 193. Account Aggregator Framework (India, RBI) `[verify]` ⭐
**One sentence:** India's consent-based financial data sharing network.
**Plain English:** A regulated **Consent Manager** role sits between financial
institutions and users, brokering consented data flows.
**Why it matters here:** ⭐ **The most directly relevant regulatory precedent.**
It establishes that (a) India has a *licensed* consent-manager role, (b) there's
a working commercial model for consent infrastructure, and (c) our
`consent-manager` service maps onto a category regulators already recognise.
**Worth serious study for the business model** — it shows who pays and why.
**How to implement:** See [`05_SCALING_AND_BUSINESS_MODEL.md`](05_SCALING_AND_BUSINESS_MODEL.md).
**Effort:** — (business)

#### 194. Age Verification Regulations (UK OSA, US state laws, EU DSA) `[verify]` ⭐
**One sentence:** Laws requiring age checks — creating a *mandatory* market.
**Plain English:** A growing set of jurisdictions require age verification for
adult content, social media, and alcohol/gambling. Current implementations demand
ID uploads or face scans, which privacy advocates strongly oppose.
**Why it matters here:** ⭐⭐ **This is arguably the strongest go-to-market wedge
in the entire project.**
- The requirement is **legally mandated**, so demand is not discretionary.
- Current solutions are **privacy-hostile** and unpopular.
- `age_gte` **already works** and reveals literally one bit.
- The buyer (a platform facing regulatory fines) has a clear, quantifiable reason
  to pay.
**How to implement:** Make age verification the **first commercial product**, not
a demo feature. See [`05_SCALING_AND_BUSINESS_MODEL.md`](05_SCALING_AND_BUSINESS_MODEL.md) §3.
**Effort:** — (strategy)

---

## Part 13 — Adoption, economics, human factors (195–200)

#### 195. Diffusion of Innovations (Rogers) `[core]`
**One sentence:** How new technologies spread.
**Plain English:** Adoption depends on relative advantage, compatibility,
simplicity, trialability, and observability.
**Why it matters here:** SSI scores badly on simplicity and observability — the
benefit (not being tracked) is *invisible* to users. **The product must sell a
visible benefit (speed, convenience) and deliver privacy as a side effect.**
**How to implement:** Shapes positioning in doc 05.
**Effort:** —

#### 196. Two-Sided Market / Network Effects Theory `[core]` ⭐
**One sentence:** Why identity systems are hard to bootstrap.
**Plain English:** Holders won't get a wallet without verifiers accepting it;
verifiers won't integrate without holders having wallets. **Classic chicken-and-egg.**
**Why it matters here:** ⭐ **The central business problem — bigger than any
technical gap.** Standard solutions: subsidise one side, find a use case with
single-sided value, or start in a closed ecosystem (one university, one campus)
where both sides can be recruited at once.
**How to implement:** See [`05_SCALING_AND_BUSINESS_MODEL.md`](05_SCALING_AND_BUSINESS_MODEL.md) §4.
**Effort:** — (strategy)

#### 197. The Privacy Paradox `[verify]`
**One sentence:** People say they value privacy and then act otherwise.
**Plain English:** Stated preferences don't match revealed behaviour, largely
because privacy costs are deferred and invisible while convenience is immediate.
**Why it matters here:** ⭐ **Do not build a business on users choosing privacy.**
Build on: regulatory compulsion (#194), verifier cost savings (no PII to secure),
and better UX. Privacy is the *architecture*, not the pitch.
**How to implement:** Positioning discipline.
**Effort:** —

#### 198. Trust Frameworks and Governance (ToIP) `[verify]`
**One sentence:** The legal and governance layer above the technology.
**Plain English:** Who is allowed to be an issuer? Who audits them? What happens
when one misbehaves? Technology alone answers none of this.
**Why it matters here:** Our trust registry is the *technical* half; the
governance half doesn't exist. **For real deployment, the governance framework is
as important as the code** — and much harder to retrofit.
**How to implement:** Draft a governance framework alongside any pilot.
**Effort:** L (non-technical)

#### 199. Total Cost of Ownership for Identity Verification `[verify]` ⭐
**One sentence:** What verification actually costs organisations today.
**Plain English:** Per-check fees for KYC/background checks, plus the ongoing
cost of storing and securing PII, plus breach liability and compliance overhead.
**Why it matters here:** ⭐ **The core commercial argument, and it must be
quantified.** Typical Indian KYC/verification costs run in the ₹20–₹100+ range
per check depending on type; background verification for hiring is far higher.
**PrivacyLayer's pitch is not "more private" — it's "cheaper per check, and you
no longer hold a liability."**
**How to implement:** Build the TCO model. See doc 05 §5. **Verify current
pricing with real quotes before using any number externally.**
**Effort:** M (research)

#### 200. Data Breach Cost Studies (e.g. IBM/Ponemon annual reports) `[verify]` ⭐
**One sentence:** Quantifying what a breach costs.
**Plain English:** Annual studies estimate average breach cost globally and by
region and sector; identity data is consistently among the most expensive
categories.
**Why it matters here:** ⭐ **Turns "zero server-side PII" from an architectural
claim into a financial one.** The argument that lands in a boardroom: *the
cheapest way to survive a data breach is to not have the data.*
**How to implement:** Cite current-year figures in sales material. **Get the
actual current numbers — do not use remembered figures.**
**Effort:** S (research)

---

## Part 14 — The future scope, assembled

Everything above, reduced to a prioritised answer to *"where does this project go?"*

### 14.1 The four things that change what the product **is**

| # | Change | Why it's transformative | Entries | Effort |
|---|---|---|---|---|
| **1** | **BBS+ unlinkability** | Turns "private" from a claim into a property. Closes the exact flaw cryptographers publicly flagged in the EU wallet — doing something the EU's own wallet does not. | #9, #23, #24, #190 | L |
| **2** | **Standards interop (OpenID4VCI/VP, SD-JWT VC)** | Changes the project from a self-contained demo into a participant in a global ecosystem. Any conformant wallet/verifier can interoperate. | #106, #111, #112, #119 | L |
| **3** | **Real hardware key binding + attestation** | Moves from "trust our software" to "trust the silicon." Required for any high-value credential. | #152, #153, #155 | L |
| **4** | **Persistence + consistency proofs** | Without it, revocation forgets and anchored roots are unprovable. **Everything else is theatre until this exists.** | #84, #139, #144, #140 | M |

### 14.2 The highest value-per-effort wins

Do these first. Each is small and each closes a real gap.

| Win | Entry | Effort |
|---|---|---|
| Pad `_sd` with decoy digests (stops leaking the hidden-claim count) | #39 | **S** |
| Test that a re-randomised Groth16 proof can't be reused | #71 | **S** |
| Enforce "every comparator input has a range check" as policy | #80 | **S** |
| Sign release artifacts with Sigstore | #147 | **S** |
| Report the *security level* (SE vs TEE), not just a boolean | #167 | **S** |
| Switch to the Perpetual Powers of Tau file | #43 | **S** |
| Wire Picus into the circuit gate | #74 | **M** |
| Benchmark proving on real phones and publish the table | #68 | **M** |
| Oblivious HTTP for status-list fetches | #135 | **M** |
| ECDSA-SD as a stepping stone before BBS+ | #33 | **M** |
| Verifier entitlement enforcement in the wallet | #172 | **M** |

### 14.3 Decisions to make deliberately, not by drift

These are forks in the road. Choosing by default is choosing badly.

1. **PLONK vs Groth16 (#44).** More than 2–3 circuits? Move to a universal setup
   or you'll run a ceremony per circuit forever.
2. **Bulletproofs for `age_gte` (#48).** It's a range proof. Bulletproofs might
   delete the entire ceremony pipeline for our flagship use case. **Prototype
   and measure before scaling the current approach.**
3. **WebAuthn as the login substrate (#155).** Building `login-sdk` *on* passkeys
   instead of beside them may be the single highest-leverage change available.
4. **Semaphore vs finishing `set_membership` (#82).** Ours has no caller;
   Semaphore is audited and maintained. Adopting may beat building.
5. **KERI vs blockchain anchoring (#93).** Does this need a chain at all?
6. **Build vs adopt Credo-TS (#122).** Our core is genuinely better documented;
   their protocol interop is free.
7. **Trillian vs hand-rolled persistence (#140).** Consistency proofs, sharding
   and monitoring already solved.

### 14.4 The research contributions available here

Things this project could *publish*, not just build:

- **CRLite-style revocation cascades for SSI (#128).** Compress all issuers'
  revocations into one small daily artifact. Genuinely novel in this space.
- **Measured mobile proving benchmarks across the Indian device price spectrum
  (#68).** The literature is thin on low-end Android; the data would be cited.
- **A DPDP Act 2023 compliance mapping for SSI architectures (#187).** India's
  law is new; almost nothing rigorous exists.
- **Empirical consent-comprehension study on the wallet consent screen (#178).**
  Does anyone actually understand what they approve?
- **Unlinkability under hardware binding (#34).** The tension between Secure
  Enclave ECDSA and BBS+ is real, current, and unsolved in practice.

### 14.5 Where to go next

→ **[`02_IMPLEMENTATION_AND_FUTURE_SCOPE.md`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md)**
turns all of this into build instructions with file paths and code sketches.

---

*200 entries. Confidence markers are in [`README.md`](README.md) — verify
`[verify]`-marked citations before formal use.*
