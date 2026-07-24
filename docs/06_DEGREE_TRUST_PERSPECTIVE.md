# 06 — Perspective: Does the Degree Model Actually Hold Up?

> A candid opinion piece, not a sales pitch. It engages the strongest objection
> to this whole project head-on — *"why not just phone the university?"* — and
> only then argues for the verifiable-credential design. If the objection wins,
> it should win; the point is to know whether the degree use-case is real or
> just crypto theatre.

---

## The objection, stated at full strength

> If a recruiter wants to know whether a degree is real, they'll just contact
> the university. The university's answer *is* the truth — why would the
> institute lie about its own graduate? Verifying a random student's DID feels
> indirect and iffy. So the whole degree flow looks unnecessary.

This is a good objection. It is not a beginner's misunderstanding — it is the
exact question that decides whether this project is worth building. So let's not
wave it away.

The critique has **one true premise** and **one hidden mistake**, and separating
them is the whole answer.

---

## The hidden mistake: nobody trusts the student's DID

The objection assumes verification means *"trust the student's DID."* It does
not. Trace what the recruiter's software actually checks
([`verifier-sdk/src/index.ts`](../packages/verifier-sdk/src/index.ts) →
`verifyOneCredential`):

1. **Whose signature is on the credential?** The credential is signed by the
   **issuer** — the university's key — over the claim. The recruiter verifies
   *that* signature.
2. **Is that key really the university's?** Checked against the trust registry /
   the university's `did:web` domain — not the student.
3. **Is it still valid / not revoked?** The university's status list.
4. **Is this the person in front of me?** *Only here* does the student's DID
   matter — as holder binding, to stop someone presenting a stranger's degree.

So the student's DID answers exactly one small question: *"are you the person
this was issued to?"* Every question about **authenticity and trust is answered
by the university's signature.**

Here is the line that resolves the whole objection:

> **Verifying the university's signature and phoning the university are the same
> trust source. One is the university speaking in real time; the other is the
> university speaking in advance, in writing, in a way that can't be forged or
> denied later. The authority is identical. Only the delivery differs.**

The recruiter is *not* choosing between "trust the university" and "trust a
student's DID." They are choosing between two ways of hearing the **same
university** say the same thing. That reframes the entire question from *trust*
to *logistics* — and on logistics, the signature wins decisively.

---

## The true premise: for ONE hire, phoning really is fine

Now the part of the objection that is correct, and that a lot of credential
projects dishonestly skip over:

**For a single verification, "just call the university" is simpler and needs
zero infrastructure.** No DIDs, no wallet, no registry, no ceremony. One email,
one phone call, done. If the entire problem were "one recruiter, one candidate,
once," this project would be over-engineering, and the objection would be right.

The verifiable-credential design does **not** earn its keep on a single hire. It
earns it on everything *around* the single hire — scale, privacy, speed,
control, and the failure modes of the phone call that people forget to count.
So the honest case has to be made there, not on the toy example.

---

## What "just call the university" actually costs (the hidden bill)

The phone call looks free because its costs are paid by other people and don't
show up on the recruiter's desk:

| Cost | Who pays | Notice it? |
|---|---|---|
| 3–10 day turnaround, often ignored | recruiter + candidate | yes, painfully |
| University runs a verification desk for every alum, forever | the university | it's their problem |
| "Is the person answering the phone actually authoritative?" | everyone | rarely |
| Phone/email verification is **socially engineerable** — a fake registrar line, a spoofed email domain | the recruiter, silently | almost never |
| **The university learns exactly where its alumni are job-hunting** | the student's privacy | never |
| Doesn't scale — 10,000 applicants = 10,000 phone calls | the whole system | at scale, yes |

That last-but-one row matters more than it looks. "Call the university" is not
privacy-neutral: it **leaks the student's job search back to the institution**,
every time. The student has to expose *where they are applying* just to prove a
fact the university already certified. That is a real, recurring privacy harm
the objection treats as free.

And the "why would the institute lie?" point — true, the institute won't lie.
But the *phone line* can be faked, the *email domain* can be spoofed, and the
*person who picks up* may not be authoritative. Trust in the institution is not
the same as trust in the channel. A cryptographic signature removes the channel
as an attack surface entirely: it doesn't matter who relays it, the math either
verifies against the university's key or it doesn't.

---

## Verdict on Q1

**The degree model is not iffy — but the objection is healthy, and it sets the
bar the design must clear.**

- The objection is *right* that trust must come from the university. ✅
- The objection is *wrong* that the DID scheme asks the recruiter to trust the
  student instead. It doesn't — it moves the university's word into a forgeable-
  proof form and checks *that*. ✅ for the design.
- The objection is *right* that for one-off verification the phone call is
  simpler. ✅ — the VC design must justify itself on scale/privacy/speed, and it
  does.

So my opinion: **the degree use-case is sound, but only if you argue it
honestly.** Don't claim VCs replace trust in the university — they *transmit* it.
Don't claim the phone call is stupid — claim it's slow, leaky, unscalable, and
socially engineerable, and that a signature fixes all four while carrying the
*same* institutional authority. Made that way, the case holds. Made as "blockchain
degrees are the future," it deserves the skepticism.

---

## Q2 — Verify by signature, or keep phoning? And is the flow right?

### The flow is exactly right

```
   Issuer                     Holder                    Verifier
  (College)                  (Student)                 (Recruiter)
      │                          │                          │
      │  1. issues signed VC     │                          │
      │────────────────────────▶│                          │
      │     (degree, signed by   │                          │
      │      college's key)      │                          │
      │                          │   2. presentation request│
      │                          │◀─────────────────────────│
      │                          │      (data-minimized)    │
      │                          │                          │
      │                          │   3. selective disclosure│
      │                          │─────────────────────────▶│
      │                          │      + college's proof   │
      │                          │                          │
      │           4. recruiter verifies the COLLEGE's       │
      │              signature — offline, no call back ─────┤
      │                          │                          │
      X  ← college is NOT contacted at verification time    │
```

This is the standard **issuer → holder → verifier** triangle (sometimes called
the "trust triangle" of verifiable credentials), and yes — `College (issuer) →
Student (holder)`, then `Recruiter (verifier) → Student (holder)` is precisely
correct. The student sits in the middle and **holds** the credential; the
recruiter never talks to the college. The trust still *originates* at the
college (its signature), it just doesn't require the college to be *online and
reachable* at the moment of verification.

The key property this buys: **the college is a dependency at issuance time
(once), not at every verification (N times).** That is the entire dependency-
reduction argument in one sentence.

### The three options, compared

| | A. Phone/email the college | B. Third-party background-check service | C. Verify the signed VC (this design) |
|---|---|---|---|
| **Trust source** | College (live) | The check company (you now trust *them*) | College (signature) — *same as A* |
| **Dependency at verify time** | College must respond | Vendor must be up + paid | **None — offline math** |
| **Speed** | Days | Hours–days | **Milliseconds** |
| **Cost per check** | Staff time both sides | Per-check fee | ~Zero after issuance |
| **Scales to 10k applicants?** | No | Expensively | **Yes** |
| **Student's job search leaked?** | To the college | To the vendor + college | **To no one** |
| **Data minimization** (degree only, not full transcript) | No | No | **Yes** ([`selectiveDisclosure.ts`](../packages/core/src/vc/selectiveDisclosure.ts)) |
| **Channel attackable?** (spoofed line/email) | Yes | Yes | **No — signature or nothing** |
| **New infrastructure needed** | None | Vendor account | Wallet + registry + issuer setup |
| **Works for a one-off, zero setup** | **Yes** | No | No |

Read the columns, not just the rows:

- **Option A** wins exactly one row — "works for a one-off with zero setup." Every
  other row it loses or leaks.
- **Option B** is the worst of both: you add a dependency *and* a new party to
  trust, and still leak the search. It exists today only because A doesn't scale.
- **Option C** matches A's trust source (the college) while removing the
  dependency, the delay, the leak, and the channel attack — at the price of
  up-front infrastructure.

### My opinion on Q2

**Verify by signature — option C — is the right call, but be precise about *why*
it's better, because it's not "more trustworthy."**

It is *equally* trustworthy to phoning the college (same signer, the college),
and **strictly better on dependency, privacy, speed, cost, and channel security.**
That's the honest framing. If someone says "but I trust a phone call more," the
correct answer is: *the phone call and the signature carry the identical
institutional authority — but the phone call can be spoofed and the signature
can't, so the signature is if anything the more trustworthy of the two, not the
less.*

The one caveat worth stating plainly: **option C moves the trust bottleneck from
"can I reach the college?" to "is this signing key really the college's?"** That
question is answered by the trust registry and `did:web` domain proof — which is
exactly why the registry is the load-bearing component of the whole system, and
why its current unauthenticated write endpoint is the most important thing to
fix (see [`04_SECURITY_HARDENING`](./04_SECURITY_HARDENING.md) and the audit
findings). Get the registry right and option C is unambiguously the best of the
three. Get it wrong and you've just moved the single point of failure, not
removed it.

---

## One-paragraph summary

The recruiter never trusts the student's DID — they trust the **college's
signature**, which is the same authority as phoning the college, minus the
delay, the leak, the cost, and the spoofable channel. For a single hire, phoning
is simpler and the objection is fair; at any real scale, signature verification
is equally trustworthy and strictly better on every other axis. The flow
`College(issuer) → Student(holder)` then `Recruiter(verifier) → Student(holder)`
is exactly correct, and the whole design lives or dies on one thing: proving the
signing key really belongs to the college. That is the trust registry's job —
harden it, and the degree model is not iffy at all.
