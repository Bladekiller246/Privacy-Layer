# `roadmap/` — From Demo to Product

> **Why this folder is called `roadmap/`.** The existing [`docs/`](../docs/) folder
> answers *"what is this and why is it built this way?"* — it is design
> documentation for the system that exists today. This folder answers a
> different question: **"what happens next?"** It is the path from a working
> demo to a product real people use. Research → implementation → production →
> deployment → business. That is a roadmap, so that is its name.

**Created:** 2026-08-05 · **Applies to commit:** `c30d2ca`
**Prerequisite reading:** [`../MEMORY.md`](../MEMORY.md) — the full codebase map.

---

## Who this folder is for

Written for **someone doing this for the first time.** Every document assumes
you are smart but new to this field. Jargon is explained the first time it
appears, examples are concrete, and nothing says "simply configure X" without
showing you what X looks like.

If a sentence in here confuses you, that is a bug in the document. The rule I
followed while writing: *if a reader would have to search the web to understand
a sentence, the sentence is incomplete.*

---

## The five documents

| # | Document | Answers | Length |
|---|---|---|---|
| **01** | [Research Survey (200 sources)](01_RESEARCH_SURVEY.md) | What has the world already figured out? What is the future scope of this project? | ~200 entries |
| **02** | [Implementation & Future Scope](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md) | How do I actually build each of those things, in this codebase? What is the final end-user product? | Step-by-step |
| **03** | [Production Readiness Plan](03_PRODUCTION_READINESS_PLAN.md) | It's a demo. How does it become something a real user can rely on — mobile, web, and everything else? | 6 phases |
| **04** | [Deployment Guide](04_DEPLOYMENT_GUIDE.md) | Where does it run, and how do I put it there? (Assumes zero deployment experience.) | Copy-paste ready |
| **05** | [Scaling & Business Model](05_SCALING_AND_BUSINESS_MODEL.md) | Who pays, why, how much, and how does this reach a million people? | Unit economics |

---

## How to read them, depending on why you're here

**"I want to understand the field and where this can go."**
→ Read **01**, at least Part 0 (the glossary) and the ⭐ entries. Then **02** §1.

**"I want to build the next feature."**
→ **02**. It maps each research idea to exact files in this repo. Skim **01**
only for the entries **02** points you at.

**"I want to ship this to real users."**
→ **03** first (what "production" actually means), then **04** (where to put it).

**"I want to pitch this / find funding / find customers."**
→ **05**. Then **03** §1 so you can answer "how far from ready is it?" honestly.

**"I'm presenting this at a hackathon/competition tomorrow."**
→ [`../MEMORY.md`](../MEMORY.md) §5.5 to run the demo, then **05** §2 (the
market framing) and **01** Part 0 (so you can define any term a judge asks about).

---

## An honesty note about the research document

**01 contains 200 entries drawn from my knowledge of this literature.** They are
organised, explained, and connected to this codebase — that part is solid and
is the actual value of the document.

But: **I did not fetch and re-read 200 PDFs while writing it.** Titles, authors
and years come from memory of the field. For the foundational works (Chaum,
Camenisch–Lysyanskaya, Groth16, the W3C/IETF specs) that memory is reliable.
For newer or more obscure entries, **verify the exact venue, year, and DOI
before you cite them in anything formal** — a thesis, a paper, a grant
application.

Each entry carries a confidence marker:

- **`[core]`** — foundational, widely cited, I am confident in the attribution.
- **`[spec]`** — a standard or specification; check the current version number,
  these move.
- **`[verify]`** — real work, but confirm the exact citation details yourself.

This is flagged up front rather than buried, because a survey that quietly
invents citations is worse than no survey at all.

---

## Status of the project as these documents assume it

From [`../MEMORY.md`](../MEMORY.md) §6, all independently verified by running it:

| | |
|---|---|
| Tests | 184, zero failures |
| Typecheck | clean |
| End-to-end demo | works |
| Three services + browser demo | all run |
| Six attack scenarios | all correctly rejected |

**What is real:** Ed25519 credentials, selective disclosure, Merkle transparency
log, revocation status lists, consent receipts, replay-resistant presentations,
`age_gte` ZK circuit, on-chain anchor contract, multi-device recovery.

**What is not:** BBS+ unlinkability, persistence, native secure keystore,
`set_membership` caller, a real deployment.

These documents are written against that reality, not against the pitch.

---

*Every file here is standalone — you can read any one without the others. They
cross-reference rather than repeat.*
