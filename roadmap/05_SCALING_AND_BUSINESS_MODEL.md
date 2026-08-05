# 05 — Scaling & Business Model

> **The question this answers:** *"How does this reach a million people, who pays
> for it, and why?"*
>
> Two kinds of scaling are covered, because they're different problems:
> **technical scaling** (§8 — handling load) and **market scaling** (§2–7 —
> getting users at all). **Market scaling is much harder.** The technology is not
> the bottleneck.

> **⚠️ On the numbers in this document.** Every rupee and dollar figure here is
> an *illustrative model*, not researched market data. The structure of the
> reasoning is the useful part; the inputs must be replaced with real quotes and
> real published figures before you use any of it externally. Places where this
> matters most are marked **[VERIFY]**.

---

## Contents

1. [Vocabulary: business terms, explained](#1-vocabulary-business-terms-explained)
2. [The core problem: a two-sided market](#2-the-core-problem-a-two-sided-market)
3. [The wedge: age verification](#3-the-wedge-age-verification)
4. [Who to target, in order](#4-who-to-target-in-order)
5. [Business models](#5-business-models)
6. [Unit economics](#6-unit-economics)
7. [Go-to-market plan](#7-go-to-market-plan)
8. [Technical scaling](#8-technical-scaling)
9. [Competition](#9-competition)
10. [Risks](#10-risks)
11. [Metrics that matter](#11-metrics-that-matter)
12. [Funding and milestones](#12-funding-and-milestones)

---

## 1. Vocabulary: business terms, explained

Explained where first used, same as the other documents.

**Two-sided market** — a business where two different groups both need each other
to be present. A credit card is useless if no shop accepts it, and no shop
accepts it if nobody carries one. Identity has exactly this shape.

**Network effects** — the product gets more valuable as more people use it. A
wallet accepted by 1,000 places is worth far more than one accepted by 10.

**Chicken-and-egg problem** — the bootstrapping version of the above. **This is
the central business problem of this project.**

**TAM / SAM / SOM** —
- **TAM** (Total Addressable Market): everyone who could conceivably buy.
- **SAM** (Serviceable Addressable Market): those you can actually reach with
  your product and geography.
- **SOM** (Serviceable Obtainable Market): what you could realistically win in a
  few years. *Investors care most about SOM being credible.*

**CAC** (Customer Acquisition Cost) — total spend to win one customer.

**LTV** (Lifetime Value) — total profit from a customer over the relationship.
**Rule of thumb: LTV should be ≥3× CAC.**

**Churn** — the rate customers leave. Low churn is what makes infrastructure
businesses valuable.

**ARR / MRR** — Annual / Monthly Recurring Revenue.

**Gross margin** — revenue minus the direct cost of delivering it. **Software
infrastructure should be 70–90%.** PrivacyLayer's is structurally high because it
stores no data (§6).

**Unit economics** — profit per single transaction. If one verification costs you
₹0.50 and you charge ₹5, that's the unit.

**Burn rate / runway** — monthly cash spend, and how many months until it's gone.

**Freemium** — free tier plus a paid tier.

**PLG** (Product-Led Growth) — the product sells itself; developers adopt before
anyone talks to sales.

**Land and expand** — start small in one department, grow across the organisation.

**Moat** — what stops a competitor copying you. **Be honest about yours** (§9).

---

## 2. The core problem: a two-sided market

```
        Holders                              Verifiers
    "Why get a wallet if                 "Why integrate if
     nowhere accepts it?"                 nobody has a wallet?"
            │                                    │
            └──────────── DEADLOCK ──────────────┘
```

**This, not BBS+ or persistence, is the thing most likely to kill the project.**
Technical gaps are known and fixable. This one has killed many well-built
identity systems.

### The four ways out

| Strategy | How it works | Fit here |
|---|---|---|
| **1. Single-sided value** | Useful with only one side present | ⭐⭐⭐ **Best** |
| **2. Closed ecosystem** | One campus/company where you recruit both sides at once | ⭐⭐⭐ **Best** |
| **3. Subsidise one side** | Pay verifiers to integrate | ⭐ Expensive |
| **4. Regulatory compulsion** | A law forces one side | ⭐⭐⭐ **Best (see §3)** |

**The plan uses 1, 2 and 4 together, and avoids 3.**

**Single-sided value example:** a university issues digital degrees. Value to the
university *on day one*, before any employer integrates: verification requests
stop landing on their registrar's desk. That's a cost saving they get immediately,
regardless of network size.

**Closed ecosystem example:** one campus. The university issues, the placement
cell verifies, students hold. All three sides recruited in one conversation. **A
campus is a complete two-sided market in a box** — this is why it's the right
first deployment.

---

## 3. The wedge: age verification

> **A "wedge" is the narrow first use case that gets you in the door.** Pick it
> wrong and you spend years building for nobody.

**Age verification is the strongest wedge available here.** Five reasons, and
they compound:

**1. The demand is legally mandated, not discretionary.**
A growing set of jurisdictions require age checks for adult content, social
media, alcohol and gambling (survey #194). Platforms facing regulatory penalties
must solve it. **They cannot choose not to buy.**

**2. Current solutions are genuinely bad.**
Today's options: upload a government ID (the platform now holds a passport scan —
a breach liability), or a face-estimation scan (inaccurate at the boundary ages
that matter, and users hate it). Both are privacy-hostile and generate complaints.

**3. It already works in this codebase.**
[`age_gte.circom`](../packages/circuits/circuits/age_gte.circom) is built,
range-checked, fuzzed, and reveals **literally one bit**. This isn't a roadmap
item — it's a demo you can run today (see [`../MEMORY.md`](../MEMORY.md) §5.5).

**4. The demo is five seconds long.**
"Prove you're over 18" → Face ID → done. Anyone understands why that beats
uploading a passport photo. **You do not have to explain zero-knowledge proofs to
sell it** — which is exactly what makes it sellable.

**5. The buyer has a quantifiable reason to pay.**
Not "privacy is nice" but: *avoid a regulatory fine, eliminate ID-storage
liability, reduce checkout abandonment.* Three numbers a business already tracks.

### The pitch, in four sentences

> You're legally required to verify age. Your current method makes you store
> government IDs — which is a breach waiting to happen and a compliance burden.
> With PrivacyLayer, you get a cryptographic proof the user is over 18 and you
> store nothing at all.
> It takes ten lines of code.

**Nothing in that pitch mentions zero-knowledge, DIDs, or blockchain.** That is
deliberate and it is the correct way to sell this.

---

## 4. Who to target, in order

### Tier 1 — Educational institutions (start here)

**Why first:**
- A campus is a **complete two-sided market in a box** (§2).
- Credential fraud is a real, expensive, acknowledged problem.
- Universities have budget for reputational protection.
- Students are early adopters and get new credentials every year — natural cohort
  renewal.
- **[VERIFY]** India has thousands of higher-education institutions and millions
  of graduates annually — confirm current AISHE figures before quoting.

**Who to talk to:** the Registrar (owns credentials), the Placement Cell (feels
the verification pain), and IT (implements).

**Their pain, in their words:** *"We get verification requests constantly and each
one takes staff time. Fake marksheets circulate. We have no way to revoke a
credential once it's issued."*

**What you sell:** issuance licence, per-institution, annual.

### Tier 2 — Employers and background verification

**Why second:** they're the *verifier* side of the Tier 1 market, so Tier 1
creates their demand for you.

**Their pain:** background verification is slow and expensive **[VERIFY current
per-check pricing with real quotes]**, and holding candidate PII is a liability.

**What you sell:** per-verification pricing, undercutting manual verification.

### Tier 3 — Age-restricted commerce and platforms

**Why third:** the §3 wedge. Could arguably run in parallel with Tier 1 — it
depends on wallet distribution, which Tier 1 provides.

**What you sell:** per-check, volume-tiered.

### Tier 4 — Financial services

**Why later:** highest value per check, longest sales cycle, heaviest compliance.

**The India-specific angle:** re-KYC is a recurring cost, and the Account
Aggregator framework (survey #193) has already established a *licensed*
consent-manager role — meaning regulators recognise this category. **Study AA
closely; it is the closest regulatory precedent for what a consent manager can
charge for.**

### Tier 5 — Government

**Why last:** longest cycles, highest bar, but transformative if won. In India,
this means engaging with the DigiLocker / India Stack ecosystem — where
**partnership is at least as plausible as competition** (survey #192).

---

## 5. Business models

### 5.1 The recommended structure

**Free for holders, forever.** Non-negotiable. The holder side is the hard side of
the market; charging users kills adoption. Same shape as payment cards: consumers
free, merchants pay.

**Three revenue lines:**

| Line | Who pays | Model |
|---|---|---|
| **Issuance licence** | Institutions | Annual subscription, tiered by size |
| **Verification** | Businesses | Per check, volume tiers |
| **Enterprise / self-hosted** | Large orgs, government | Annual licence + support |

### 5.2 Verification pricing — the reasoning

**Anchor to what verification costs today, not to your infrastructure cost.**
Your marginal cost per check is a fraction of a rupee; that is a margin
opportunity, not a pricing input.

Illustrative structure **[VERIFY all figures against real market pricing]**:

| Tier | Volume/month | Price per check | Positioning |
|---|---|---|---|
| Free | ≤ 100 | ₹0 | Developers try it without a sales call |
| Starter | ≤ 10,000 | ~₹5 | Small business |
| Growth | ≤ 100,000 | ~₹3 | Scaling platform |
| Enterprise | Unlimited | Negotiated | Volume commitment |

**Why a free tier matters:** it enables product-led growth. A developer integrates
in an afternoon, ships it, and *then* talks to sales — the
[ten-line example](../packages/verifier-sdk/examples/ten-line.ts) is genuinely a
sales asset.

**Anchor comparison for the sales conversation:** if manual background
verification or KYC costs a business ₹X per check **[VERIFY X]**, and this costs
₹3–5, the ROI conversation is short.

### 5.3 Issuance pricing

Annual, tiered by institution size. The value is *cost avoidance* (staff time on
verification requests) plus *risk reduction* (fraud, reputational damage).

**Bundle the wallet distribution.** An institution issuing to 5,000 graduates is
**distributing 5,000 wallets for you.** That is worth more than the licence fee —
price accordingly, and consider discounting aggressively early to buy
distribution.

### 5.4 What NOT to monetise

**❌ Never sell data.** Obvious, but: you *architecturally cannot*, and that fact
is the product. Saying so plainly is a sales asset.

**❌ Never charge holders.** Kills the hard side of the market.

**❌ Don't launch a token.** Regulatory risk, user friction, and volatility
attached to a product whose entire value is trustworthiness.

**❌ Don't sell issuer analytics about where credentials are used.** Issuers will
ask. The answer is *"we architecturally cannot, and that is what you're buying."*
The moment you can answer it, you've rebuilt the surveillance system.

---

## 6. Unit economics

### 6.1 Why margins are structurally high

The architecture creates a real cost advantage, and it's worth understanding
*why* rather than just asserting it:

| Cost most identity companies carry | PrivacyLayer |
|---|---|
| PII storage, encrypted, replicated | **None — no PII exists** |
| Compliance audits for data handling | **Minimal — nothing to audit** |
| Breach insurance priced on data volume | **Low — nothing to breach** |
| Per-check calls to a data provider | **Zero — verification is local maths** |
| Data deletion request handling | **Nothing to delete** |

**The last row is a genuine operational saving** that grows with user count for
competitors and stays at zero here.

### 6.2 Illustrative per-verification economics

**[VERIFY every number — these are modelling placeholders]**

| Item | Estimate |
|---|---|
| Revenue per check (Growth tier) | ₹3.00 |
| CDN bandwidth (status list, cached) | < ₹0.01 |
| Compute (signature verification) | < ₹0.01 |
| Chain anchoring, amortised per check | < ₹0.01 |
| Support, amortised | ~₹0.10 |
| **Gross margin** | **~95%** |

**Why so high:** verification is a signature check plus a cached status lookup.
There's no third-party API call and no database write. **This is the architecture
showing up on the P&L** — and it's a legitimate thing to put in a pitch deck,
because it's structural rather than a temporary efficiency.

### 6.3 The number that decides the business

**CAC vs LTV.** Model it honestly:

- **Institutional sale:** long cycle, high touch, high CAC — but **very low
  churn** (an institution that issues credentials to its graduates does not
  switch casually) and it brings wallet distribution.
- **Self-serve verifier:** near-zero CAC via product-led growth, lower LTV,
  higher churn.

**The healthy shape:** self-serve verifiers fund efficient growth; institutional
deals provide durable revenue *and* distribution. Track both separately from day
one — blending them hides which motion actually works.

---

## 7. Go-to-market plan

### Phase 1 — One campus (months 1–6)

**Goal: prove the loop works end to end with real people.**

1. Sign **one** university. Offer it free or near-free — you're buying a case
   study, not revenue.
2. Issue to one graduating cohort.
3. Sign 3–5 employers who recruit from that campus.
4. Run the full loop: issue → hold → present → verify.
5. **Measure everything:** claim rate, presentation success rate, support tickets,
   time saved by the registrar.

**Success looks like:** >50% of students claim their credential, and the registrar
says verification requests dropped measurably.

**Failure to watch for:** students install the wallet and never use it. If that
happens, the credential isn't valuable enough — **fix the use case before scaling
distribution.** Scaling a product nobody uses is the most expensive mistake
available.

### Phase 2 — Ten campuses + the age-verification wedge (months 6–18)

- Use the case study to sign ten more institutions.
- **In parallel**, launch age verification self-serve with a free tier.
- Publish the SDK, write the integration guide, get developers using it without a
  sales call.
- Target platforms already facing age-verification regulation.

**Success looks like:** 50,000+ wallets, 10+ paying verifiers, and inbound
interest you didn't generate.

### Phase 3 — Category (months 18–36)

- Employers integrate because candidates arrive with credentials.
- Financial services pilots.
- Standards interop (survey #111, #112) makes you a participant rather than a
  silo.
- Government conversations.

### The distribution insight

**The single highest-leverage distribution channel is embedding the wallet inside
an app users already have** (see
[`02_...`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md) §12 — embedded SDK).

Getting someone to install a *new* app for a benefit they can't see is extremely
hard. Getting a bank, a university app, or a super-app to add a credential feature
is far easier — and solves the distribution problem in one deal rather than a
million.

**Take this seriously as a strategy, not a footnote.**

---

## 8. Technical scaling

The good news: this architecture scales unusually well, for structural reasons.

### 8.1 What scales effortlessly

**Verification.** A verifier checks a signature and a cached status list. **No
call to PrivacyLayer is required at all.** Verification is *fully distributed* —
capacity scales with the number of verifiers, not with your servers. This is a
genuine architectural advantage over every centralised identity API.

**Status lists.** A static file on a CDN. Millions of fetches cost very little
and never touch your infrastructure.

**Wallets.** Everything happens on the user's device. Zero marginal server cost
per user.

### 8.2 What needs attention

| Component | Bottleneck | Fix |
|---|---|---|
| **Consent log** | Grows forever; the current `MerkleLog` is O(n) per operation | Incremental tree + persistence ([`02_...`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md) §3.4–3.5) |
| **Status lists** | One list per 131,072 credentials; large issuers need many | Multiple lists, or CRLite cascades (survey #128) |
| **Issuance** | Bulk issuing 50,000 credentials at once | Queue + batch signing |
| **Rate limiter** | Per-process, so N replicas = N× the limit | Shared Redis store |
| **Chain anchoring** | One transaction per batch | Already batched — increase interval if needed |

### 8.3 Scaling stages

| Stage | Users | Infrastructure |
|---|---|---|
| **Pilot** | < 10K | One VPS, SQLite, CDN ([`04_...`](04_DEPLOYMENT_GUIDE.md) Path A) |
| **Growth** | < 1M | 2–3 VPS behind a load balancer, managed Postgres, CDN |
| **Scale** | 10M+ | Multi-region, read replicas, sharded consent log, Trillian |

**Note how modest that is.** A million users needs roughly what a mid-sized SaaS
app needs, because **the heavy work happens on phones and at verifiers, not on
your servers.**

### 8.4 The real scaling constraint

**It's support and trust operations, not compute.**

- Every issuer must be vetted before entering the trust registry — **that's a
  human process** and it does not scale automatically.
- Users lose phones and need help recovering. **[VERIFY with real data]** —
  device loss is common enough that recovery support will be a meaningful cost
  centre.
- Every institution wants some customisation.

**Budget for humans, not just servers.** Teams consistently underestimate this.

---

## 9. Competition

### 9.1 The landscape

| Competitor | Strength | Weakness you exploit |
|---|---|---|
| **Aadhaar eKYC** (survey #191) | Universal, free, trusted, 1.3B enrolled | **Centralised and observable** — UIDAI sees every authentication |
| **DigiLocker** (#192) | Government-backed, wide adoption | Shares whole documents; government intermediates every transaction |
| **Commercial KYC providers** | Established, integrated, trusted by banks | Expensive per check; they *hold the data*, creating liability |
| **Face-estimation age checks** | No document needed | Inaccurate exactly at the boundary ages; users dislike it |
| **Other SSI startups** | Same thesis, some further along | Most lack genuine unlinkability — same gap as the EU wallet (#190) |
| **Big tech identity** | Distribution | *They are the surveillance* — the thing users would be escaping |

### 9.2 The honest positioning

> **"Aadhaar-grade assurance without Aadhaar-grade observation."**

That's a sharp line because it concedes what's true (Aadhaar works, it's trusted,
it's universal) while naming the specific thing it cannot offer. **Don't compete
on trust with a national ID system — compete on observability.**

**Important nuance: Aadhaar is a complement, not only a competitor.** An issuer
can do *one* Aadhaar eKYC to establish identity, then issue a reusable
privacy-preserving credential. **One observed event replaces hundreds.** That is
a partnership story and a technically honest one.

### 9.3 What is actually defensible

Be rigorous here. Weak moats:

- ❌ **The cryptography.** It's all published research; anyone can implement it.
- ❌ **The code.** It's MIT licensed. That's deliberate and correct, but it isn't a moat.
- ❌ **Being first.** Rarely durable.

Real moats, in order of strength:

- ✅ **The trust registry.** Whoever curates the authoritative list of trusted
  issuers occupies the central position. Institutions won't join five registries.
  **This is the strongest available moat and it deserves deliberate strategy.**
- ✅ **Two-sided network effects.** Once holders and verifiers are both present,
  displacement is very hard.
- ✅ **Institutional integrations.** Multi-year contracts, deep workflow
  integration, high switching cost.
- ✅ **Regulatory approval.** Being a recognised/licensed provider is a barrier
  competitors must also clear — see the Account Aggregator precedent (#193).
- 🟡 **Genuine unlinkability.** If BBS+ ships (survey #23) and competitors' don't,
  that is a real technical differentiator — and one the EU's own flagship wallet
  currently lacks (#190). **But it's a lead, not a moat**, because it's
  implementable by anyone.

---

## 10. Risks

| Risk | Severity | Mitigation |
|---|---|---|
| **Chicken-and-egg never breaks** | 🔴 Existential | Closed ecosystems first; single-sided value; the regulatory wedge |
| **Users won't install another app** | 🔴 High | Embedded SDK inside apps they already have (§7) |
| **Government mandates a competitor** | 🔴 High | Interop with standards (#111/#112); position as complementary to DigiLocker |
| **A security breach** | 🔴 High | Audits, ceremony, hardware keys, published transparency ([`03_...`](03_PRODUCTION_READINESS_PLAN.md)) |
| **Privacy isn't a purchase driver** (#197) | 🟡 Medium | Sell cost + compliance; privacy is the architecture, not the pitch |
| **Regulation changes** | 🟡 Medium | Standards alignment; regulatory engagement early |
| **Big tech ships this free** | 🟡 Medium | Their incentive is surveillance; neutrality is the differentiator |
| **Key compromise** | 🟡 Medium | HSM, threshold issuance (#21/#150), rotation via did:webvh (#90) |
| **Quantum computing** | 🟢 Long-term | Crypto-agility already in the design; hybrid PQ (#184) |

**The top two are the ones that actually kill projects like this.** Both are
distribution problems, not technical ones — which is why §7's embedded-SDK
strategy deserves more attention than it usually gets.

---

## 11. Metrics that matter

### Product-market fit signals

| Metric | Why it matters | Healthy sign |
|---|---|---|
| **Credential claim rate** | Do students actually claim? | > 50% |
| **Presentation frequency** | Is it *used*, or just installed? | Growing per user |
| **Verifier integration time** | Is the ten-line promise real? | < 1 day |
| **Wallet 30-day retention** | Does it stay installed? | > 60% |
| **Inbound verifier interest** | Are you being pulled? | Growing without spend |

**The single most important one: presentation frequency per active wallet.**
Installs are vanity. If wallets sit unused, the credential isn't valuable enough
and no amount of distribution fixes that.

### Business metrics

MRR/ARR · CAC by channel · LTV:CAC ratio (target ≥3:1) · Gross margin (target
>85%) · Net revenue retention (target >110% — existing customers growing) · Churn
by segment

### Health metrics

Verification success rate · p99 latency · Uptime against SLO · Support tickets per
1,000 users · **Recovery success rate** (of users who lose a device, how many
recover?) — *this one is genuinely make-or-break for trust.*

---

## 12. Funding and milestones

### What each stage should prove

| Stage | Prove this | Roughly |
|---|---|---|
| **Pre-seed** | The technology works and one institution wants it | Working demo + one signed pilot |
| **Seed** | The loop closes with real users and someone pays | 1 campus live, first paying verifier |
| **Series A** | It repeats without heroics | 10+ institutions, self-serve revenue growing |
| **Series B** | It's becoming infrastructure | Category leadership, regulatory recognition |

### The milestones that unlock each

**To be fundable at pre-seed:**
- [ ] The demo runs (**already true** — [`../MEMORY.md`](../MEMORY.md) §6)
- [ ] One institution has signed a pilot letter
- [ ] The team can explain the two-sided-market strategy credibly

**To be fundable at seed:**
- [ ] Production deployment live ([`03_...`](03_PRODUCTION_READINESS_PLAN.md) Phases 1–3)
- [ ] Mobile app in both stores
- [ ] One campus fully live with measured claim rate
- [ ] First revenue, however small
- [ ] Security audit complete and published

**To be fundable at Series A:**
- [ ] BBS+ shipped — the differentiator is real, not roadmap (survey #23)
- [ ] Standards interop demonstrated with third parties
- [ ] Repeatable sales motion with a documented CAC
- [ ] LTV:CAC ≥ 3:1

### The pitch narrative

**Problem** → Every age check hands over a full identity document. Every degree
check is a phone call that tells the university where you're applying. Every
login tells one company everything you do.

**Insight** → You can prove a *fact* without revealing the *data*. This isn't
speculative — the cryptography is 40 years old (survey #1) and phones are finally
fast enough.

**Product** → Credentials on your device. Verifiers check mathematics, not an API.
Nobody accumulates a database.

**Why now** → Age-verification laws are arriving (#194). India's DPDP Act 2023
mandates purpose limitation and data minimisation (#187). The EU is deploying
wallets to 450 million people (#170) — **and cryptographers have publicly said
its design permits tracking (#190).** The standards finally exist.

**Why us** → A working implementation with verified security properties, not a
whitepaper. **[Once BBS+ ships:]** genuine unlinkability — something the EU's own
flagship wallet does not have.

**Traction** → *(whatever is true — and only what is true; the honesty in this
codebase's documentation is an asset, don't discard it in the pitch deck)*

---

## Appendix — The one-paragraph summary

> PrivacyLayer lets people prove facts about themselves — their age, their
> degree, their identity — without handing over the underlying data. Credentials
> live on the user's device; verifiers check cryptography instead of calling an
> API; nobody accumulates a database of who checked what about whom. The wedge is
> age verification, where new laws create mandatory demand and every existing
> solution requires uploading a government ID. The wallet is free; businesses pay
> per verification. Margins are structurally high because the system stores no
> personal data — there is no database to run, secure, audit, or breach. The hard
> problem is not technology but distribution, and the plan solves it by starting
> in closed ecosystems (one campus at a time) where both sides of the market can
> be recruited in a single conversation.

---

## Where to go next

← [`01_RESEARCH_SURVEY.md`](01_RESEARCH_SURVEY.md) — the research foundation
← [`02_IMPLEMENTATION_AND_FUTURE_SCOPE.md`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md) — what to build
← [`03_PRODUCTION_READINESS_PLAN.md`](03_PRODUCTION_READINESS_PLAN.md) — how to make it real
← [`04_DEPLOYMENT_GUIDE.md`](04_DEPLOYMENT_GUIDE.md) — where to run it
