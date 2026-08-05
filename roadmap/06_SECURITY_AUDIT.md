# 06 — Security Audit: Backdoors, Weaknesses, and How to Fix Every One

> **What this is.** A full-perspective security review of the PrivacyLayer
> codebase at commit `c30d2ca`. Every finding below was **verified by reading the
> code and, where possible, by running an exploit against it** — not inferred.
> Where I proved something, the actual output is included.
>
> **Written to be understandable if this is your first security review.** Every
> finding explains *what it is*, *why it matters*, *how bad it really is*, and
> *exactly what to change*.

**Audit date:** 2026-08-05 · **Scope:** all 8,895 lines of TypeScript, 2 Circom
circuits, 1 Solidity contract, 2 CI workflows, deployment configuration.
**Method:** manual code review + targeted exploit testing on a running instance.

---

## Contents

- [Part 0 — Is there a backdoor? The direct answer](#part-0--is-there-a-backdoor-the-direct-answer)
- [Part 1 — How to think about attacking this system](#part-1--how-to-think-about-attacking-this-system)
- [Part 2 — Findings summary table](#part-2--findings-summary-table)
- [Part 3 — CRITICAL findings](#part-3--critical-findings)
- [Part 4 — HIGH findings](#part-4--high-findings)
- [Part 5 — MEDIUM findings](#part-5--medium-findings)
- [Part 6 — LOW / defence-in-depth findings](#part-6--low--defence-in-depth-findings)
- [Part 7 — What this codebase gets RIGHT](#part-7--what-this-codebase-gets-right)
- [Part 8 — The fix order](#part-8--the-fix-order)
- [Part 9 — Verification checklist](#part-9--verification-checklist)

---

## Part 0 — Is there a backdoor? The direct answer

You asked specifically about backdoors, so let me answer that first and plainly.

### 0.1 Malicious backdoor: **No.**

I scanned for every common mechanism by which malicious code hides in a project.
All clean:

| Checked for | Result |
|---|---|
| `eval()` / `new Function()` (arbitrary code execution) | **None** |
| `child_process` / `execSync` / `spawnSync` in source | **None** |
| Hardcoded private keys, secrets, or tokens | **None** |
| `postinstall` / `preinstall` scripts in our packages | **None** |
| Outbound URLs that could exfiltrate data | **None** — every hardcoded URL is a doc example (`kjsomaiya.ac.in`) or a demo placeholder (`issuer.demo`) |
| Network calls in the crypto core | **None** — `@privacylayer/core` has zero runtime dependencies and performs no I/O |

**Verdict: there is no intentionally malicious code in this repository.** The
codebase is unusually clean in this respect — `@privacylayer/core` being
dependency-free and I/O-free means the security-critical path has essentially no
place to hide anything.

### 0.2 Architectural backdoor: **Yes — one, and it is serious.**

A backdoor doesn't have to be malicious code. It can be **a design property that
lets someone forge or bypass everything, undetectably.** There is exactly one of
those here, and the project's own documentation claims it was eliminated:

> **The zero-knowledge trusted setup is a single-participant ceremony run on one
> machine, finalised with a hardcoded beacon.** Whoever ran it can forge age
> proofs forever, and nobody can detect it. See [**C1**](#c1--the-trusted-setup-is-a-real-backdoor-right-now).

This is not a hypothetical. It is the exact vulnerability class that
[`docs/04_SECURITY_HARDENING.md`](../docs/04_SECURITY_HARDENING.md) lists as V2
and describes as fixed. The *design* for fixing it is correct and written down.
The *execution* is still the development placeholder.

### 0.3 Privacy backdoor: **Yes — one, and it's already documented.**

> **Every credential presentation carries the issuer's signature, which is a
> constant.** Two verifiers who compare notes can identify that they saw the same
> person — even if neither learned a name. See [**C2**](#c2--the-issuer-signature-is-a-permanent-tracking-cookie).

To the project's credit, `README.md` and `docs/09` both state this openly. It is
listed here because a security audit must account for it, not because it's hidden.

### 0.4 The honest summary

**This codebase is well above average for security engineering.** The fail-closed
discipline is real and consistently applied, the comments explain *why* rather
than *what*, and the six attack scenarios in the demo genuinely get rejected
(I ran them — [`../MEMORY.md`](../MEMORY.md) §6).

**But it is not production-safe**, for reasons that are mostly about *operational
maturity* rather than *broken cryptography*:

- The trusted setup is a placeholder (**C1**)
- Nothing survives a restart, so revocation forgets (**H1**)
- One real logic bug lets a credential skip the revocation check entirely (**H2**) — *I found this by testing*
- The trust root's identity rotates on every deploy (**H3**)

The cryptography is sound. The operations around it are not yet.

---

## Part 1 — How to think about attacking this system

Before findings, here's the mental model. **You cannot judge a finding's severity
without knowing who could exploit it.**

### 1.1 The five attackers

| Attacker | What they control | What they want |
|---|---|---|
| **1. A random person on the internet** | Nothing | Forge a credential; DoS the services |
| **2. A malicious holder** | Their own wallet, their own credentials | Present a credential they don't have; reuse a revoked one; lie about their age |
| **3. A malicious verifier** | A registered verifier account | Learn more than they asked for; track users across sessions |
| **4. A malicious/compromised issuer** | An issuer key that IS in the trust registry | Issue false credentials; make their credentials unrevocable |
| **5. An insider** | Server access, admin tokens, or the ceremony machine | Everything |

**The most under-considered is #4.** The trust registry decides who is a valid
issuer, and after that the system extends significant trust. Two findings (**H2**,
**M3**) are only exploitable by a registered issuer — which is exactly why they
matter: *being in the registry should not mean being able to break the rules.*

### 1.2 The five things that must never happen

Judge every finding against these:

1. **Forgery** — someone produces a credential the issuer never signed.
2. **Revocation bypass** — a revoked credential still verifies.
3. **Over-disclosure** — a verifier learns something the holder didn't approve.
4. **Correlation** — two verifiers link the same person.
5. **Availability loss** — people can't prove who they are.

### 1.3 The three trust roots

If any of these fall, everything above them falls too:

| Trust root | Where it lives | If compromised |
|---|---|---|
| **The issuer signing key** | `ISSUER_SEED` (env var today) | Attacker issues any credential from that institution |
| **The trust registry admin token** | `REGISTRY_ADMIN_TOKEN` (env var) | Attacker declares their own key to be "KJ Somaiya" |
| **The ZK ceremony's toxic waste** | Whoever ran `ceremony.sh` | **Attacker forges any age proof, undetectably, forever** |

The third is the one nobody thinks about, and it's the one that's currently open.

---

## Part 2 — Findings summary table

| ID | Finding | Severity | Exploitable by | Effort to fix |
|---|---|---|---|---|
| **C1** | Trusted setup is a single-participant dev ceremony | 🔴 **Critical** | Whoever ran the ceremony | M |
| **C2** | Issuer signature is a permanent tracking cookie | 🔴 **Critical** (privacy) | Any two verifiers | L |
| **H1** | Revocation does not survive a restart | 🟠 High | Anyone, by waiting for a deploy | M |
| **H2** | Empty `statusListIndex` bypasses revocation entirely | 🟠 High | Malicious/buggy registered issuer | **S** |
| **H3** | Trust registry key is ephemeral | 🟠 High | Anyone, by waiting for a deploy | **S** |
| **H4** | Admin tokens are bare bearer secrets | 🟠 High | Anyone who reads a log or env dump | M |
| **M1** | `didWebToUrl` enables SSRF and URL injection | 🟡 Medium | Registry admin / compromised registry | **S** |
| **M2** | Consent log accepts unlimited unauthenticated writes | 🟡 Medium | Anyone on the internet | **S** |
| **M3** | `_sd` array length leaks how many claims are hidden | 🟡 Medium | Any verifier | **S** |
| **M4** | `statusListIndex` is a stable cross-verifier identifier | 🟡 Medium | Any two verifiers | L |
| **M5** | No Merkle consistency proofs — anchoring is decorative | 🟡 Medium | A dishonest log operator | M |
| **M6** | Rate limiter is per-process | 🟡 Medium | Anyone, once you scale out | M |
| **M7** | CI security gates are advisory but documented as blocking | 🟡 Medium | — (process failure) | **S** |
| **M8** | `demo-web` has zero hardening and no auth | 🟡 Medium | Anyone who can reach it | **S** |
| **M9** | Wallet hardware key protection is an unimplemented interface | 🟡 Medium | Malware on the phone | L |
| **L1** | Prototype-pollution surface in `verifyDisclosures` | 🟢 Low | Malicious issuer only | **S** |
| **L2** | `/verify` accepts unvalidated input → 500 instead of 400 | 🟢 Low | Anyone | **S** |
| **L3** | Dead `leaves` array grows without bound | 🟢 Low | Anyone (slowly) | **S** |
| **L4** | Offer single-use guarantee is per-process | 🟢 Low | Holder, under multi-replica | S |
| **L5** | `hexToBytes` silently truncates invalid hex | 🟢 Low | — (robustness) | **S** |
| **L6** | No ESLint / CodeQL / secret scanning | 🟢 Low | — (process) | M |

**Bold effort = fixable in under a day.** Nine of the twenty-one are.

---

## Part 3 — CRITICAL findings

### C1 — The trusted setup is a real backdoor, right now

**Where:** [`packages/circuits/scripts/ceremony.sh`](../packages/circuits/scripts/ceremony.sh)

#### What a trusted setup is, in plain English

Groth16 (the zero-knowledge system used for `age_gte`) needs a one-time secret to
generate its proving and verification keys. That secret is called **toxic waste**.

Here's the crucial part: **anyone who keeps a copy of the toxic waste can create
a valid proof of any statement — including false ones — and the proof will verify
perfectly.** There is no way to detect it. A forged "I am over 18" proof is
mathematically indistinguishable from a real one.

*Analogy:* it's the mould used to strike a coin. Destroy the mould after minting
and the coins are trustworthy. Keep it, and you can print money forever, and
nobody can tell your coins from the real ones.

#### What the code actually does

```bash
# DEV contribution. PRODUCTION: replace with published multi-party contributions.
snarkjs zkey contribute "$OUT/${name}_0000.zkey" "$OUT/${name}_0001.zkey" \
  --name="dev-contribution-1" -e="$(head -c 64 /dev/urandom | base64)"

# Apply a public random beacon (drand round hash goes here in production).
snarkjs zkey beacon "$OUT/${name}_0001.zkey" "$OUT/${name}_final.zkey" \
  0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 10 \
  --name="final beacon"
```

Three separate problems:

**1. One participant.** The security of a ceremony is *"safe if at least one
participant was honest and destroyed their randomness."* With one participant,
that reduces to *"safe if that one person was honest."* That is not a
cryptographic guarantee; it is a promise.

**2. The beacon is hardcoded and predictable.** `0102030405...1f20` is just the
bytes 1 through 32. A beacon is supposed to be **unpredictable public randomness**
(that's what drand provides) so that no participant can precompute around it.
The comment correctly says drand goes here in production — but today it doesn't.

**3. The entropy is passed on the command line.** `-e="$(head -c 64 /dev/urandom
| base64)"` means the toxic waste appears as a **process argument**. It is visible
to `ps` for any other user on the machine, and can land in shell history, process
audit logs, or CI logs. Even an honest operator may leak it without knowing.

#### How bad is it really

**Right now: not bad, because the build artifacts are gitignored and every
developer runs their own ceremony locally.** Each person's `age_gte_final.zkey`
is their own. Nobody is relying on anyone else's.

**The moment you deploy: catastrophic.** Whoever runs the ceremony that produces
the production key can forge every age proof, forever, undetectably. That person
becomes a permanent, invisible single point of total failure.

#### Why this is the "backdoor" answer

[`docs/04_SECURITY_HARDENING.md`](../docs/04_SECURITY_HARDENING.md) lists the
trusted-setup backdoor as **V2** and describes it as eliminated. The *design* is
eliminated — `ptau.sh` genuinely does the hard part right (see
[Part 7](#part-7--what-this-codebase-gets-right)). But **phase 2 is still the
development placeholder**, and the script says so in a comment that is easy to
miss.

**The gap between "we designed the fix" and "we ran the fix" is where this
backdoor lives.**

#### The fix

1. **Never promote a locally-generated zkey to production.** Add a guard: refuse
   to load a zkey whose ceremony transcript isn't in an allow-list.

2. **Run a real ceremony** before any production key exists:
   - **≥10 independent external participants** — ideally people with no
     relationship to each other or to you. One honest participant is enough, and
     ten strangers makes that near-certain.
   - Each contributes from their own machine and publishes their contribution
     hash and an attestation that they destroyed their entropy.
   - **Use a real drand beacon** for the final step, not a hardcoded value.
   - Publish the full transcript so anyone can run `snarkjs zkey verify`.

3. **Fix the entropy leak now**, even for dev — pipe entropy via stdin or a file
   descriptor rather than a command-line argument:
   ```bash
   # instead of -e="$(...)" which exposes it to `ps`
   head -c 64 /dev/urandom | base64 | snarkjs zkey contribute \
     "$OUT/${name}_0000.zkey" "$OUT/${name}_0001.zkey" --name="contribution-1"
   ```

4. **Pin the resulting vkey hash on-chain** via `pinCircuitVkey` and have the
   wallet/SDK refuse proofs against any other vkey. The contract already supports
   this — [`PrivacyLayerAnchor.sol`](../packages/contracts/src/PrivacyLayerAnchor.sol)
   has `circuitVkeyHash`, and `ageGteVkeyHash()` already computes the hash. **The
   plumbing exists; it just isn't wired to a real ceremony.**

5. **Seriously evaluate Bulletproofs** (research survey #48) for `age_gte`.
   It is a range proof, and Bulletproofs need **no trusted setup at all** — which
   deletes this entire class of risk permanently rather than managing it.

**Effort:** M (mostly coordination, not code) · **Gate: nothing ships without this.**

---

### C2 — The issuer signature is a permanent tracking cookie

**Where:** [`packages/core/src/vc/dataIntegrity.ts`](../packages/core/src/vc/dataIntegrity.ts)
(the whole `eddsa-jcs-2022` design)

#### The problem in plain English

When the university signs your degree, the signature is a specific number — say
`z4f9a...`. **Every time you present that credential, you present the same
number.**

- Employer A sees `z4f9a...`
- Employer B sees `z4f9a...`

If A and B ever compare data — through an ad network, a data broker, a shared
background-check vendor, or a breach — **they know it's the same person.**

Hiding your name doesn't help. The signature identifies you just as precisely as
a name would, and unlike a name you cannot decline to present it. It is a tracking
cookie you cannot delete and cannot refuse.

#### Why this is critical, not medium

Because it **contradicts the product's core claim.** The system is built to
prevent correlation — pairwise DIDs, selective disclosure, herd-privacy status
lists all exist for that purpose. Every one of those defences is bypassed by the
signature that travels alongside them.

The project is honest about this — `README.md` says BBS+ "is NOT implemented yet"
and that unlinkability is "a design property here rather than a delivered one."
That honesty is genuinely commendable. **It doesn't reduce the severity; it just
means nobody is being deceived.**

#### Context worth knowing

This is the exact criticism cryptographers publicly levelled at the European
Union's own digital identity wallet (research survey #190). It is a real,
recognised, unsolved problem across the industry — not a mistake unique to this
project.

Which also means: **shipping the fix would put PrivacyLayer ahead of the EU's
flagship wallet on the single property that matters most.**

#### The fix

Implement **BBS+** (`bbs-2023`). Full step-by-step in
[`02_IMPLEMENTATION_AND_FUTURE_SCOPE.md`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md)
§6.1. The short version:

1. Add `@noble/curves` for BLS12-381 (audited, no native build).
2. Implement `bbsSign` / `bbsProofGen` / `bbsProofVerify` per the IETF draft.
3. **Validate against the draft's test vectors before anything else** — a subtly
   wrong BBS implementation still signs and verifies against *itself* while being
   insecure and non-interoperable.
4. Change `dataIntegrity.ts:84` from hard-rejecting non-`eddsa-jcs-2022` to
   **dispatching on** `cryptosuite`.
5. Add per-verifier pseudonyms so login still works without linkability.
6. **Write the test that proves it:** generate two presentations of the same
   credential, assert the proofs share no common bytes.

**Interim, much cheaper option:** implement `ecdsa-sd-2023` first (survey #33).
It doesn't give unlinkability, but it exercises the entire multi-suite code path
that BBS+ needs, at a fraction of the cost.

**Effort:** L · **Also fix M3 and M4 at the same time** — they're the same
correlation problem from different angles.

---

## Part 4 — HIGH findings

### H1 — Revocation does not survive a restart

**Where:** [`consent-manager/src/server.ts:38`](../packages/consent-manager/src/server.ts#L38),
[`issuer-service/src/issuer.ts:58-64`](../packages/issuer-service/src/issuer.ts#L58),
[`trust-registry/src/server.ts:140`](../packages/trust-registry/src/server.ts#L140)

#### What happens

All state is in memory. Restart any service — a deploy, a crash, a server reboot —
and:

- **Every revocation is forgotten.** A credential you revoked for fraud is valid
  again.
- **The consent transparency log is emptied**, while the Merkle root you anchored
  on-chain stays there forever. Previously anchored roots become **unprovable**.
- **The registry version resets to 1**, and since the anchor contract rejects
  non-increasing versions, **on-chain anchoring breaks permanently** after one
  restart.

#### Why it's high, not medium

Because it turns a security control into a lie on a schedule. **Revocation that
forgets is not a persistence gap — it is a security failure**, and it fires every
time you deploy.

The consent log case is arguably worse than never anchoring at all: you've made a
public, permanent commitment to data you can no longer produce.

#### The fix

Full detail in
[`02_IMPLEMENTATION_AND_FUTURE_SCOPE.md`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md)
§3.4. Summary:

1. Define a `Store` interface (`append`, `allLeaves`, `getStatusBit`,
   `setStatusBit`, `getSnapshot`, `putSnapshot`).
2. Implement with **SQLite** first — one file, no ops, fast enough for a long time.
3. **Rebuild the Merkle log from stored leaves on boot.**
4. **Fail loudly in production if no durable store is configured.**
   `resolveIssuerSeed` already set exactly this precedent — copy it.
5. **The definition of done is one test:** append a leaf, record the root,
   `SIGKILL` the process, restart, and prove the original inclusion proof still
   verifies against the recorded root.

**Consider Trillian** (survey #140) instead of hand-rolling — it solves
persistence, consistency proofs, sharding and monitoring already.

**Effort:** M · **This blocks almost everything else.**

---

### H2 — An empty `statusListIndex` bypasses revocation entirely 🔬 *found by testing*

**Where:** [`packages/verifier-sdk/src/index.ts:238`](../packages/verifier-sdk/src/index.ts#L238)

```ts
const revoked = list.get(Number(status.statusListIndex));
```

#### The bug

`statusListIndex` is a **string** in the credential. It gets converted with
`Number()`. JavaScript's `Number()` has surprising behaviour on edge cases:

| Value | `Number()` gives | Result |
|---|---|---|
| `"7"` | `7` | ✅ Correct |
| `""` | **`0`** | 🔴 **Silently checks bit 0 — the wrong bit** |
| `" "` | **`0`** | 🔴 **Same** |
| `"abc"` | `NaN` | 🔴 **Throws an uncaught exception** |
| `"1e999"` | `Infinity` | 🔴 **Throws** |
| `"7.9"` | `7.9` | 🔴 **Throws** |

#### Proof — I ran this

Status list configured so **index 0 is NOT revoked** and **index 3 IS revoked**.
A credential legitimately assigned index 3:

```
  statusListIndex="3"    -> verified=false  reason: credential is revoked
  statusListIndex=""     -> verified=true                    ← REVOCATION BYPASSED
  statusListIndex="abc"  -> *** THREW (uncaught): status index NaN out of range
```

**An empty index makes the credential verify as valid.** The check silently reads
bit 0 — which for any list whose first credential isn't revoked, means "clean."

The `"abc"` case is a second, separate bug: `verifyPresentation` **throws** instead
of returning `{verified: false, reason}`. Every caller — including
[`demo-web/src/server.ts`](../apps/demo-web/src/server.ts) — assumes it returns a
result. In a service this becomes a 500 error rather than a clean rejection,
breaking the API contract the entire codebase otherwise honours.

#### Who can exploit it

`statusListIndex` lives **inside the signed credential**, so an attacker can't
just edit it — the signature check (step 2) runs before the status check (step 4).
The exploiter must be a **registered issuer** that is either malicious or buggy.

**That's still serious, for two reasons:**
1. Being in the trust registry should not grant the ability to opt out of
   revocation. The registry says "this issuer is who they claim to be," not "this
   issuer may break protocol rules."
2. **A merely buggy issuer** — one that emits `""` for a field it didn't populate
   — silently makes all of its credentials unrevocable. No error, no warning.

#### The fix

Validate before converting. In `verifyOneCredential`:

```ts
// statusListIndex is a STRING in the credential. Number() silently maps ""
// and " " to 0 (checking the wrong bit) and produces NaN/Infinity/fractions
// for other malformed input (which throws out of verification entirely).
// Parse strictly and fail closed instead.
const rawIndex = status.statusListIndex;
if (typeof rawIndex !== "string" || !/^\d+$/.test(rawIndex)) {
  return { ok: false, reason: `malformed statusListIndex '${String(rawIndex)}'`, summary };
}
const index = Number(rawIndex);
if (!Number.isSafeInteger(index)) {
  return { ok: false, reason: `statusListIndex out of range '${rawIndex}'`, summary };
}

let revoked: boolean;
try {
  revoked = list.get(index);
} catch (e) {
  // Index beyond the list's size — cannot determine status, so fail closed.
  return { ok: false, reason: `status lookup failed: ${(e as Error).message}`, summary };
}
summary.statusRevoked = revoked;
if (revoked) return { ok: false, reason: "credential is revoked", summary };
```

**Also wrap the whole credential loop** in `verifyPresentation` with a try/catch
that converts any unexpected throw into `{verified: false, reason: "..."}`. The
function's contract is "always returns a result" — make that true unconditionally.

**Add these regression tests:**
- `""`, `" "`, `"abc"`, `"1e999"`, `"7.9"`, `"-1"`, `"0x7"` all → `verified: false`
- `verifyPresentation` never throws, for any input

**Effort:** S (a few hours) · **Do this one first — it's the cheapest real
security fix in the repository.**

---

### H3 — The trust registry's signing key is ephemeral

**Where:** [`packages/trust-registry/src/server.ts:73`](../packages/trust-registry/src/server.ts#L73)

```ts
const registryKey = createHolderKey(); // in prod: did:webvh domain key in KMS
```

A **fresh key on every start.** Two failures:

1. **Every cached snapshot signature breaks.** Verifiers cache the signed registry
   snapshot and verify it against `registryDid`. Restart → new DID → nothing
   verifies.
2. **On-chain anchoring breaks permanently.** `snapshot.version` resets to 1, and
   `updateTrustRegistry` reverts `StaleVersion` unless the version strictly
   increases. After one restart with any prior anchor, every future anchor
   reverts forever.

**This is exactly the bug Fix 4 fixed for the issuer**, never applied to the
registry — whose own file header calls it *"the trust root of the whole system."*
I confirmed there is **no `REGISTRY_SEED` anywhere in the repository**.

**The fix:** add `resolveRegistrySeed()` mirroring `resolveIssuerSeed()` exactly —
valid 64-hex decodes, malformed throws, absent throws in production, absent in dev
warns. Full code in
[`02_IMPLEMENTATION_AND_FUTURE_SCOPE.md`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md)
§3.3.

**Effort:** S · **This is a prerequisite for deploying at all.**

---

### H4 — Admin tokens are bare bearer secrets

**Where:** `requireIssuerAdmin` in
[`issuer-service/src/server.ts`](../packages/issuer-service/src/server.ts),
`requireAdmin` in [`trust-registry/src/server.ts`](../packages/trust-registry/src/server.ts)

A **bearer token** means: whoever holds the string can use it. No binding to a
client, a device, or a request. Copy the string, get full admin.

These tokens control:
- `ISSUER_ADMIN_TOKEN` → what claims may be signed, and revocation of anything
- `REGISTRY_ADMIN_TOKEN` → **who counts as a trusted issuer at all**

Ways such a token leaks: a `docker inspect`, a crash dump, an env var printed in
a stack trace, a CI log, a screenshot in a bug report, a `.env` accidentally
committed, a backup that wasn't encrypted.

**To be fair, the current implementation is already good:** constant-time
comparison via `secretsMatch` (Fix 5), 10-attempts-per-15-minutes rate limiting,
and **disabled-by-default when unset** rather than open. I verified the rate
limiter engages exactly on budget (`401 401 ... 401 429 429 429`).

The remaining weakness is the bearer model itself.

**The fix:** adopt **DPoP** (RFC 9449, survey #115). The client holds a key and
proves possession on every request, so a stolen token is useless without the key.

**Interim, cheaper mitigations:**
- Rotate tokens quarterly with a documented procedure.
- Move them to a secret manager rather than env vars.
- Add IP allow-listing on admin routes.
- **Require dual control for bulk operations** (mass issuance, mass revocation).

**Effort:** M for DPoP, S for the interim measures.

---

## Part 5 — MEDIUM findings

### M1 — `didWebToUrl` enables SSRF and URL injection 🔬 *found by testing*

**Where:** [`packages/core/src/did/didWeb.ts`](../packages/core/src/did/didWeb.ts)

#### The bug: an asymmetry between two functions

`authorityToDidWeb()` (which **builds** a DID) correctly rejects dangerous
characters:
```ts
if (!authority || /[/\s#?]/.test(authority)) throw new Error(...)
```

`didWebToUrl()` (which **parses** a DID into a URL to fetch) **percent-decodes
without re-validating** — reintroducing exactly the characters the other function
blocks.

#### Proof — I ran this

```
construct "evil.com/path"  -> rejected: invalid did:web authority
construct "evil.com?q=1"   -> rejected: invalid did:web authority
construct "evil.com#frag"  -> rejected: invalid did:web authority

...but the PARSE path percent-decodes, re-introducing them:
  did:web:evil.com%2Fpath%2Fx  -> fetches https://evil.com/path/x/.well-known/did.json
  did:web:evil.com%3Fq=1       -> fetches https://evil.com?q=1/.well-known/did.json
  did:web:evil.com%23frag      -> fetches https://evil.com#frag/.well-known/did.json
  did:web:169.254.169.254      -> fetches https://169.254.169.254/.well-known/did.json
  did:web:internal-admin.corp  -> fetches https://internal-admin.corp/.well-known/did.json
```

Two problems:
1. **URL injection.** `%23` (a `#`) truncates the path — the fetch hits the
   domain root, not `/.well-known/did.json`. An attacker chooses the URL shape.
2. **SSRF (Server-Side Request Forgery).** Nothing blocks internal addresses. A
   verifier resolving a registry entry can be made to fetch internal services,
   cloud metadata endpoints, or localhost.

#### How bad

**Medium, not high** — the DIDs fed to the resolver come from registry entries,
which are admin-authenticated. So it requires a compromised or careless registry
admin. But that's precisely the *defence-in-depth* argument: one compromised
control shouldn't hand over the verifier's network position too.

#### The fix

Validate **after** decoding, in `didWebToUrl`:

```ts
const segments = body.split(":").map((s) => decodeURIComponent(s));
const authority = segments[0]!;

// Re-validate AFTER percent-decoding. authorityToDidWeb rejects these on the
// construction path; decoding here would otherwise silently reintroduce them,
// letting a crafted DID choose an arbitrary URL shape (path/query/fragment).
if (!authority || /[/\s#?@\\]/.test(authority)) {
  throw new Error(`invalid did:web authority after decoding: ${authority}`);
}
for (const seg of segments.slice(1)) {
  if (!seg || /[/\s#?@\\]/.test(seg)) {
    throw new Error(`invalid did:web path segment after decoding: ${seg}`);
  }
}
```

**And separately, block private address ranges in the resolver** —
[`didWebResolver.ts`](../packages/verifier-sdk/src/didWebResolver.ts) `fetchLive`
should refuse `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
`169.254.0.0/16` and `::1`, except when an explicit dev flag is set. (Note that
the `localhost` → `http` branch is a deliberate dev convenience — gate it behind
the same flag rather than removing it.)

**Effort:** S

---

### M2 — The consent log accepts unlimited unauthenticated writes

**Where:** [`consent-manager/src/server.ts`](../packages/consent-manager/src/server.ts) `POST /consent`

Anyone on the internet can append entries forever. Each append grows two in-memory
arrays (`log` and the dead `leaves` — see **L3**) with no bound. Eventually the
process runs out of memory and dies, taking the transparency log with it (**H1**).

The global limiter is 300 requests/minute **per IP**, so a modest botnet or a
handful of cloud IPs defeats it easily.

**Why it's unauthenticated is defensible** — every wallet must be able to submit
a blinded receipt hash, and requiring credentials would create the correlation
the design avoids. So the fix isn't authentication; it's **bounds**.

**The fix:**
1. **Proof of work** on submission — a small hashcash puzzle. Free for one honest
   wallet, expensive at volume, and requires no identity.
2. Or **anonymous rate-limiting tokens** (Privacy Pass, survey #136) — the strong
   answer, preserving anonymity while bounding volume.
3. **Cap log growth** with an explicit policy and alerting at thresholds.
4. **Persist to disk** (**H1**) so memory isn't the binding constraint.
5. Tighten the per-IP limit specifically on `POST /consent`.

**Effort:** S for a basic cap + tighter limit, M for proof of work.

---

### M3 — The `_sd` array leaks how many claims are hidden

**Where:** [`packages/core/src/vc/selectiveDisclosure.ts`](../packages/core/src/vc/selectiveDisclosure.ts) `packSubject`

`_sd` is an array of digests, one per claim — **and its length is visible to
every verifier.**

So a credential with 12 hidden fields is distinguishable from one with 3. That's
a fingerprint: it narrows which credential type you hold, and combined with other
signals it aids correlation. The whole point of selective disclosure is that the
verifier learns nothing about what you didn't share — including *how much* you
didn't share.

**The fix:** pad to a fixed bucket size with decoy digests.

```ts
const PAD_TO = 16; // fixed bucket — decoys are indistinguishable from real digests
const _sd = disclosures.map((d) => d.digest);
while (_sd.length < PAD_TO) _sd.push(sha256B64u(randomSalt(32)));
_sd.sort();
```

**This is safe**: `verifyDisclosures` only checks that *presented* digests appear
in `_sd`; it never requires all of `_sd` to be accounted for. Decoys are inert.

**Test:** assert credentials with 2 and 9 claims produce identical `_sd` lengths.

**Effort:** S ← *excellent first contribution*

---

### M4 — `statusListIndex` is a stable cross-verifier identifier

**Where:** [`packages/core/src/status/statusList.ts`](../packages/core/src/status/statusList.ts) (by design)

The bitstring status list gives **herd privacy against the issuer** — the verifier
downloads all 131,072 bits, so the issuer can't tell which credential is being
checked. That part works and is the right call.

But the **index itself is a fixed number attached to your credential**, and every
verifier sees it. Two verifiers comparing notes can match on it, just like the
issuer signature in **C2**.

**The fix (in increasing order of cost):**
1. **Recognise it as part of C2**, and don't treat the status list as a
   privacy win it isn't.
2. **Rotate indices on re-issuance** so the handle is at least not permanent.
3. **Accumulator-based revocation** (survey #6, #127) — prove non-revocation in
   zero knowledge so the verifier learns "valid," not "credential #4172 is valid."
   The blocker is operational (witness updates, survey #131), not cryptographic.
4. **CRLite-style cascades** (survey #128) — arguably better: compresses all
   issuers' revocations into one small daily artifact with **no per-check query at
   all**.

**Effort:** L (and best done alongside C2)

---

### M5 — No Merkle consistency proofs, so anchoring is decorative

**Where:** [`packages/core/src/merkle/merkleTree.ts`](../packages/core/src/merkle/merkleTree.ts)

The consent log anchors its Merkle root on-chain so nobody can secretly rewrite
history. But there is **no consistency proof** — no way to prove that the root
anchored last week is a genuine prefix of today's larger tree.

Without it, a dishonest operator could anchor root A, then quietly build a
*different* tree and anchor root B, and nobody could prove the two are
inconsistent. **The anchor demonstrates that a root existed, not that the log is
append-only** — which is the actual property you wanted.

The code comments already acknowledge the related staleness problem: a proof
cached from an earlier `POST /consent` becomes invalid once more leaves land.

**The fix:** implement RFC 6962's `proof_v1(m, n)`:

```ts
consistencyProof(oldSize: number, newSize: number): ProofStep[];
export function verifyConsistency(
  oldRoot: string, oldSize: number,
  newRoot: string, newSize: number,
  steps: ProofStep[],
): boolean;
```

**Do it together with the incremental-tree rewrite** (see **L3** / performance) —
they touch the same code.

**Test:** append 1,000 leaves; prove an inclusion proof from leaf 5 taken at size
10 reconciles with the root at size 1,000.

**Effort:** M

---

### M6 — The rate limiter is per-process

**Where:** [`packages/service-hardening/src/index.ts`](../packages/service-hardening/src/index.ts)

Each process keeps its own bucket map. Run 3 replicas and the effective limit is
**3× what you configured** — including on the admin endpoints protecting the trust
root.

**The code is admirably honest about this** — the comment says it's *"acceptable
for slowing credential stuffing and unacceptable as a hard quota."* That's the
right judgement. The risk is that it gets forgotten the moment someone enables
autoscaling, and the protection silently weakens as you grow.

**The fix:** a pluggable store interface with a Redis implementation for
multi-replica deployments; keep the in-memory one as the default. Until then,
**document the effective limit as `configured × replica count`** in the deployment
runbook so nobody is surprised.

**Effort:** M

---

### M7 — CI security gates are advisory but documented as blocking

**Where:** [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)

```yaml
- name: Slither static analysis
  continue-on-error: true          # docs/04 §7 says "any finding blocks"
- run: npm audit --audit-level=high || true    # docs say "criticals block"
```

The documentation says these block. The YAML says they don't. **Either policy is
defensible; silently disagreeing is not** — it creates false confidence that a
gate is protecting you.

**The fix:** pick one per gate and make the YAML and
[`docs/04_SECURITY_HARDENING.md`](../docs/04_SECURITY_HARDENING.md) §7 agree.
Recommended: make Slither blocking (the contract is small and dependency-free, so
findings should be rare and worth reading), and keep `npm audit` advisory with a
documented exception process — `SECURITY.md` already documents the three known
dev-only snarkjs advisories well.

**Related good practice already present:** the zkFuzz step gates on **report
text, not exit code**, because zkFuzz returns 0 even when it finds a
counterexample. That lesson was learned the hard way (a real finding was passed
through) and the comment records it. **That's the standard the other gates should
meet.**

**Effort:** S

---

### M8 — `demo-web` has zero hardening and no authentication

**Where:** [`apps/demo-web/src/server.ts`](../apps/demo-web/src/server.ts)

No security headers, no rate limit, no CORS policy, no JSON error handler, no
server timeouts. **Verified live:** `GET /health` returns Express's default HTML
error page (`<pre>Cannot GET /health</pre>`) — the exact leak `errorHandler`
exists to prevent.

Every `/api/*` route is unauthenticated and unthrottled, and each one performs
real cryptographic work (key generation, signing, proof construction). That's a
cheap CPU-exhaustion DoS. It also binds all interfaces by default.

It's a demo — but demos get deployed to show people, and this one is designed to
be shown.

**The fix** (four lines plus a dependency):

```ts
import { hardenApp, notFound, errorHandler, applyServerTimeouts } from "@privacylayer/service-hardening";

hardenApp(app, { service: "demo-web" });                  // BEFORE routes
// ... routes ...
app.use(notFound()); app.use(errorHandler());             // AFTER routes
applyServerTimeouts(app.listen(PORT, "127.0.0.1", ...));  // loopback only
```

Add `@privacylayer/service-hardening` to its `package.json`. Consider a tighter
rate limit on `/api/*` given the crypto cost per request.

**Effort:** S

---

### M9 — Wallet hardware key protection is an unimplemented interface

**Where:** [`apps/wallet/app/native/SecureKeystore.ts`](../apps/wallet/app/native/SecureKeystore.ts)

A well-specified TypeScript interface with **no implementation**. Threat-model
items V12 and V15 rest entirely on it. Today, wallet keys live in ordinary
software, meaning malware with app-level access can steal them — and stealing a
holder key means being able to present that person's credentials.

The issuer-side half (refusing software-only keystores via attestation) doesn't
exist either, so there's no way to even detect it.

**The fix:** implement both halves — see
[`02_IMPLEMENTATION_AND_FUTURE_SCOPE.md`](02_IMPLEMENTATION_AND_FUTURE_SCOPE.md)
§4.1–4.2. Note the architectural constraint documented there: **Secure Enclaves
support ECDSA P-256, not Ed25519 or BBS**, so this decision interacts with C2.
Resolve it before writing native code.

**Two cheap improvements available now:**
- Make `isHardwareBacked()` return a **level** (`"strongbox" | "tee" |
  "software"`) rather than a boolean — a TEE and a Secure Element are not the
  same security guarantee (survey #167).
- Add `FLAG_SECURE` on Android to block screenshots of credential screens.

**Effort:** L

---

## Part 6 — LOW / defence-in-depth findings

### L1 — Prototype-pollution surface in `verifyDisclosures`

**Where:** [`selectiveDisclosure.ts`](../packages/core/src/vc/selectiveDisclosure.ts)

```ts
const claims: Record<string, Json> = {};
// ...
claims[d.claim] = d.value;      // d.claim is never validated to be a string
```

If `d.claim` were `"__proto__"`, this would modify the object's prototype rather
than setting a property.

**Currently not exploitable** — `verifyDisclosures` first checks
`sdSet.has(d.digest)`, so the disclosure must have been signed by the issuer. An
attacker can't forge one. But it's one signature-check away from being real, and
the fix is trivial.

**The fix:**
```ts
const claims: Record<string, Json> = Object.create(null);  // no prototype to pollute
```
And validate types in `decodeDisclosure`:
```ts
if (!Array.isArray(arr) || arr.length !== 3
    || typeof arr[0] !== "string" || typeof arr[1] !== "string") {
  throw new Error("malformed disclosure");
}
if (arr[1] === "__proto__" || arr[1] === "constructor" || arr[1] === "prototype") {
  throw new Error(`illegal claim name '${arr[1]}'`);
}
```

**Effort:** S

---

### L2 — `/verify` accepts unvalidated input and returns 500 instead of 400

**Where:** [`consent-manager/src/server.ts`](../packages/consent-manager/src/server.ts) `POST /verify`

`leafHex` is checked to be a string but **not** validated as hex (unlike
`POST /consent`, which correctly uses `/^[0-9a-f]{64}$/i`). And `proof` is cast
with `proof as InclusionProof` without checking that `proof.steps` is an array.

Send `{"leafHex":"x","proof":{},"expectedRoot":"y"}` and `for (const step of
proof.steps)` throws on `undefined`, producing a 500 "internal error" rather than
a clean 400.

**The fix:** apply the same validation `POST /consent` already uses, plus a shape
check on the proof:
```ts
if (typeof leafHex !== "string" || !/^[0-9a-f]{64}$/i.test(leafHex)) {
  return res.status(400).json({ error: "leafHex must be a 32-byte hex string" });
}
if (!Array.isArray((proof as InclusionProof)?.steps)) {
  return res.status(400).json({ error: "proof.steps must be an array" });
}
```

**Effort:** S

---

### L3 — Dead `leaves` array grows without bound

**Where:** [`consent-manager/src/server.ts:39`](../packages/consent-manager/src/server.ts#L39) and `:67`

```ts
const leaves: Uint8Array[] = [];   // written at line 67, NEVER read
```

A second copy of every leaf, serving no purpose, doubling the memory cost of
**M2**'s DoS.

It looks like the beginning of the persistence work — it's exactly the array
you'd need to rebuild the log on boot. **Either delete it, or make it the seed of
the H1 fix.** Don't leave it as-is.

**Related, same file:** `MerkleLog.root()` and `.proof()` rebuild the entire tree
from scratch on every call — O(n) per operation, O(n²) over n appends. `POST
/consent` calls all three. Fix with an incremental tree (survey #84), alongside
**M5**.

**Effort:** S

---

### L4 — The offer single-use guarantee is per-process

**Where:** [`issuer-service/src/issuer.ts`](../packages/issuer-service/src/issuer.ts)

`issue()` is fully synchronous, and Node is single-threaded, so **within one
process the single-use check is safe** — I verified there's no `await` between
the `claimed` check and the assignment.

But offers live in a per-process `Map`. Run 2+ replicas (which
[`04_DEPLOYMENT_GUIDE.md`](04_DEPLOYMENT_GUIDE.md) recommends for HA) and an
offer created on process A is **invisible to process B** — so redemption fails
randomly depending on which replica you hit, and the single-use guarantee no
longer holds across the fleet.

**The fix:** falls out of **H1**. Make `takeOffer` an **atomic** database
operation (`UPDATE ... WHERE claimed = 0 RETURNING *`) rather than a
read-then-write.

**Effort:** S (once H1 lands)

---

### L5 — `hexToBytes` silently truncates invalid hex

**Where:** [`packages/core/src/crypto/encoding.ts`](../packages/core/src/crypto/encoding.ts)

`Buffer.from(hex, "hex")` silently stops at the first invalid character and
truncates odd-length input. `hexToBytes("zz")` returns an empty array;
`hexToBytes("abc")` returns 1 byte.

It's used on attacker-controlled input in `verifyInclusion` (`step.sibling`).
It doesn't create a forgery — the root comparison still has to match — but
silent truncation is exactly how a "that can't happen" bug happens.

**The fix:**
```ts
export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error(`invalid hex string (length ${hex.length})`);
  }
  return new Uint8Array(Buffer.from(hex, "hex"));
}
```
Then check callers handle the throw — `POST /consent` already validates first, so
it's unaffected.

**Effort:** S

---

### L6 — No ESLint, CodeQL, Semgrep, or secret scanning

The SDLC table in `docs/04` lists all four; the repository has none. For a
zero-runtime-dependency crypto codebase, `eslint-plugin-security` is worth an
afternoon, and CodeQL plus secret scanning are near-free on GitHub.

**Secret scanning with push protection matters most here** — this project has
five high-value secrets (Part 1.3) and a `.env.example` pattern that makes an
accidental `.env` commit plausible.

**Effort:** M

---

## Part 7 — What this codebase gets RIGHT

**This section matters as much as the findings.** These are deliberate, correct
security decisions. **Do not "simplify" any of them** — each one has a real attack
behind it, and removing it reintroduces a named vulnerability.

### Fail-closed everywhere, consistently

- `verifyPresentation` **requires** a trust registry — enforced as both a
  TypeScript type *and* a runtime guard, because the SDK is consumed from plain
  JS too. Without it, a self-issued credential would pass.
- `requireStatus` **defaults to true**. A credential is rejected unless
  revocation is actually checkable.
- Unset admin token → endpoint **disabled (503)**, not open.
- did:web key mismatch → **unresolvable**, never a guess between two candidates.
- Partial anchor config → **throws**, rather than silently half-working.

### Signatures bound to identities, not to themselves

`verifyCredential` checks that the proof's `verificationMethod` is controlled by
the credential's `issuer`. Without it, an attacker signs arbitrary claims with
their own key while naming a trusted issuer. **The demo's "forge" attack tests
exactly this, and it correctly fails.**

Same principle in `verifyInclusion`, which requires an external `expectedRoot`
rather than trusting `proof.root` — the comment puts it perfectly: *"exactly as
meaningful as an ID card that vouches for its own photo."*

### Replay protection that actually works

Nonce + audience bound into every presentation. I confirmed live: replaying a
presentation to a different verifier fails with `nonce mismatch (possible
replay)`, and a tampered request is refused by the wallet **before** any
disclosure happens.

### The wallet authenticates requests before disclosing

`respondToRequest` verifies the verifier's signature *first*. A man-in-the-middle
who rewrites the audience gets nothing — verified live.

### Constant-time secret comparison, done properly

`secretsMatch` hashes **both** sides to 32 bytes before `timingSafeEqual`, so a
length mismatch can't leak through `timingSafeEqual`'s own length check before
the constant-time comparison runs. That's a subtle detail most implementations
get wrong.

### Privacy-preserving audit logs

`auditLog` records method, path, status, duration and a **per-process salted IP
pseudonym** — deliberately no body, no `Authorization` header, no raw IP. The
comment nails the reasoning: an audit log of a credential service that records
what was issued to whom is the same PII honeypot the architecture exists to avoid.

**⚠️ Protect this when adding observability** — most APM agents capture request
bodies and IPs by default and would silently undo it.

### Powers-of-Tau verified against a *published* hash

[`ptau.sh`](../packages/circuits/scripts/ptau.sh) verifies phase 1 against the
hash **iden3 publishes**, and the comment explicitly explains why a self-computed
hash would be *"trust-on-first-use and would prove nothing."* That is exactly the
right reasoning and it is rare to see stated so clearly.

**This is why C1 is specifically about phase 2** — phase 1 is genuinely handled
correctly.

### The circuit range-check fix (Fix 8)

`Num2Bits(32)` on both comparands of `LessEqThan(32)`. Without it, a prover
supplying `dobDays = p−1` wraps the field subtraction and gets `valid = 1` for a
"date of birth" that isn't a day count. **A real forgery, found by a fuzzer in
generation 0, and correctly fixed.** The comment documents the reproduction.

### Nothing personal on-chain, ever

`PrivacyLayerAnchor.sol` stores three 32-byte commitments and nothing else. This
simultaneously eliminates the public correlation oracle *and* resolves the
right-to-erasure conflict that any on-chain personal data would create. **This is
the single strongest architectural decision in the project.**

### Documentation that admits what isn't built

`README.md` says BBS+ is not implemented. `docs/09` lists what's missing with file
references. The code comments explain trade-offs rather than hiding them. **In a
security context this is worth a great deal** — it means the threat model can be
trusted, which is more than most projects can say.

---

## Part 8 — The fix order

Ordered by *risk reduced per hour spent*, not by severity alone.

### This week — cheap and high-value (all ≤1 day each)

| # | Fix | Why now |
|---|---|---|
| 1 | **H2** — strict `statusListIndex` parsing | A real revocation bypass, fixable in hours |
| 2 | **H3** — `REGISTRY_SEED` | Blocks deployment; trust root rotates on every restart |
| 3 | **M1** — validate did:web authority after decoding | SSRF, one regex |
| 4 | **M3** — pad `_sd` with decoys | Closes a real information leak |
| 5 | **M8** — harden demo-web | Four lines |
| 6 | **M7** — make CI gates match the docs | False confidence is worse than no gate |
| 7 | **L1, L2, L3, L5** — input validation batch | All trivial, all reduce surface |
| 8 | Fix the ceremony entropy leak (part of **C1**) | One line, stops `ps` exposure today |

**Together: roughly one focused week, and it closes every cheap hole.**

### Next month

| # | Fix | Effort |
|---|---|---|
| 9 | **H1** — persistence | M — *blocks nearly everything else* |
| 10 | **M5** — consistency proofs + incremental tree | M |
| 11 | **M2** — bound the consent log | S–M |
| 12 | **L6** — CodeQL + secret scanning + ESLint | M |
| 13 | **H4** — DPoP, or the interim mitigations | M |

### Before any production launch — non-negotiable gates

| # | Fix | Why it's a gate |
|---|---|---|
| 14 | **C1** — real multi-party ceremony | Otherwise one person can forge every age proof forever |
| 15 | **M9** — hardware keys + attestation | Otherwise malware steals holder keys |
| 16 | **M6** — shared-store rate limiter | Otherwise admin protection weakens as you scale |
| 17 | External security audit | Including a **ZK-specialist firm** for the circuits — a separate skill |

### The strategic one

| # | Fix | Effort |
|---|---|---|
| 18 | **C2** — BBS+ unlinkability (and **M4** with it) | L |

C2 doesn't block launch — it's a *claims* problem, and the docs are already honest
about it. But it is the difference between "a well-built credential system" and
"the thing that does what the EU wallet couldn't."

---

## Part 9 — Verification checklist

How to *prove* each fix landed. Every item is a test you can run, not a judgement
call.

### Findings verification

- [ ] **H2** — `statusListIndex` of `""`, `" "`, `"abc"`, `"1e999"`, `"7.9"`,
      `"-1"`, `"0x7"` all produce `verified: false`; `verifyPresentation` never
      throws for any input
- [ ] **H3** — two starts with the same `REGISTRY_SEED` produce an identical DID;
      a snapshot signed in run 1 verifies in run 2
- [ ] **H1** — append a leaf, record the root, `SIGKILL`, restart, and the
      original inclusion proof still verifies against the recorded root
- [ ] **M1** — `didWebToUrl("did:web:evil.com%2Fpath")` throws; the resolver
      refuses `127.0.0.1`, `169.254.169.254`, and RFC 1918 ranges without a dev flag
- [ ] **M3** — credentials with 2 and 9 claims produce identical `_sd` lengths
- [ ] **M5** — an inclusion proof from leaf 5 at size 10 reconciles with the root
      at size 1,000
- [ ] **M8** — `GET /nope` on demo-web returns JSON with security headers
- [ ] **L1** — a disclosure claiming `__proto__` is rejected
- [ ] **L2** — malformed `/verify` input returns 400, never 500
- [ ] **C1** — ceremony transcript published, ≥10 independent participants,
      third-party `snarkjs zkey verify` passes, vkey hash pinned on-chain matches
      `ageGteVkeyHash()`
- [ ] **C2** — two presentations of the same credential share no common bytes

### Regression protection (so none of these come back)

- [ ] Every finding above has a test in the suite, not just a fix
- [ ] `npm test` still reports zero failures
- [ ] All six demo attacks still correctly rejected
- [ ] CI gates actually fail the build when they should — **test this by
      deliberately introducing a finding**, not by assuming

### Ongoing

- [ ] Secret scanning with push protection enabled
- [ ] Dependency scanning with a documented exception process
- [ ] Circuit gate runs Circomspect **and Picus** (survey #74 — currently
      documented but not running) **and** zkFuzz
- [ ] `set_membership` fuzzed to completion out-of-band before any production key
- [ ] Security review required for changes to `packages/core/src/crypto/`,
      `vc/`, and `packages/circuits/`

---

## Closing assessment

**Security engineering quality: high.** The fail-closed discipline is real and
consistent, the reasoning is documented rather than assumed, and the attack tests
genuinely pass. Several details — binding signatures to issuer identity, external
`expectedRoot`, hashing before constant-time comparison, verifying the ptau
against a *published* hash — are the kind of thing that only appears when someone
actually thought about the attack.

**Production readiness: not yet**, and the reasons are almost entirely
operational rather than cryptographic:

1. The trusted setup is still the development placeholder (**C1**)
2. Nothing survives a restart, so revocation forgets (**H1**)
3. One parsing bug lets a credential skip revocation entirely (**H2**)
4. The trust root's identity rotates on every deploy (**H3**)

**The encouraging part:** #2, #3 and #4 are all fixable in under two weeks of
focused work, and #1 is a coordination exercise rather than an engineering one.
None of them require rethinking the architecture — which is the expensive kind of
problem, and this project doesn't have it.

---

*Audit performed 2026-08-05 against commit `c30d2ca`. Findings marked 🔬 were
discovered by running exploits against a live instance, with output reproduced
above. Re-audit after the Part 8 fixes, and commission an independent external
review before production — a self-audit, however careful, is not a substitute.*
