# RUN_VERIFY.md — Run everything, and see it working

**Every command in this file was executed on 2026-09-15 and the output pasted
below is real.** If yours differs, something is wrong — §6 lists the traps.

For the general project guide see [`RUN.md`](RUN.md). This file is narrower: it
is the *prove it works* playbook, including the new OIDC bridge.

---

## 0. Prerequisite — Node 22 (not optional)

```bash
node --version      # must print v22.x
```

**If this prints v20.x, stop and install Node 22.** `packages/storage` uses the
built-in `node:sqlite` module, which does not exist before Node 22. On Node 20
exactly **20 tests fail** with `ERR_UNKNOWN_BUILTIN_MODULE: node:sqlite` and all
three services refuse to start. That is an environment problem, never a code bug.

Install (pick one):

```powershell
winget install OpenJS.NodeJS.LTS          # Windows
```
```bash
nvm install 22 && nvm use 22              # with nvm / nvm-windows
```

`.nvmrc` already pins `22`, and `package.json` now declares `"engines": {"node": ">=22"}`.

---

## 1. One-time setup

```bash
cd /path/to/Privacy-Layer
npm install
```

> **If you see `ERR_MODULE_NOT_FOUND: Cannot find package '@privacylayer/core'`,**
> your `node_modules` workspace symlinks are stale (they point at a path the
> repository no longer lives at — e.g. after moving or renaming the folder).
> `npm install` recreates them.

> **After any `npm install`, check the lockfile before committing.** A plain
> install on this machine injects ~3,500 extraneous `ganache` entries:
> ```bash
> node scripts/check-lockfile.mjs      # must say "OK"
> git diff --stat package-lock.json    # should be empty unless you changed a dep
> ```
> If it is polluted: `npm install --package-lock-only` (not by hand).

---

## 2. The four verification commands

Run these in order. **All four must pass.**

```bash
npm run typecheck                    # 1. types
node scripts/check-lockfile.mjs      # 2. supply chain
npm test                             # 3. the suite
npm run demo                         # 4. end-to-end story
```

### Expected output

**1. typecheck** — prints the tsc banner and nothing else:
```
> tsc -p tsconfig.json --pretty
```

**2. lockfile**
```
package-lock.json OK — 259 entries, none extraneous or wrongly-mandatory
```

**3. tests**
```
# tests 291
# pass 277
# fail 0
# skipped 14
```

> **The 14 skips are expected and correct.** They are the Groth16 proving tests,
> which self-skip because the circuit artifacts are not built. Building them
> needs the `circom` toolchain (a separate Rust binary) — see [`RUN.md`](RUN.md).
> `pass 277 · fail 0` is a green run.

**4. demo** ends with:
```
=== demo complete: zero server-side PII, pairwise DIDs, consent-logged ===
```

---

## 3. See the OIDC bridge working (the new integration layer)

One command. It starts a real HTTP server, drives a complete OpenID Connect
login over the network, and prints what each party learns:

```bash
npm run demo:bridge
```

Real output:

```
1. A university issues a degree credential to the student's wallet.
   claims  : degree, gpa, name  (all three are in the credential)

2. Bridge is listening on http://127.0.0.1:63732
   ✓ discovery served — subject_types_supported = ["pairwise"]

4. The wallet discloses only `degree` and signs the response.
   ✓ presentation verified: binding → issuer signature → trust registry →
     revocation → disclosure

5. The portal receives a standard id_token.
   {
     "iss": "http://127.0.0.1",
     "sub": "OWamt4l0fwV6a0i0fmyO7-xgF_EQanRJhp0nxiAEXHU",
     "aud": "jobs-portal",
     "nonce": "nc-1",
     "degree": "B.Tech Computer Engineering"
   }
   ✓ gpa  NOT present: true   (it was in the credential)
   ✓ name NOT present: true   (it was in the credential)
   ✓ the raw DID never appears: true

6. The SAME user logs in to a DIFFERENT site.
   sub at jobs-portal : OWamt4l0fwV6a0i0fmyO7-xgF_EQanRJ…
   sub at other-site  : woTea4QCnPgS3338BrB04zlmnWGhCYw_…
   ✓ different subjects — the two sites CANNOT discover they share a user

7. What the bridge itself remembers afterwards.
   in-flight entries still held: 0
   ✓ zero. There is no record of who signed in, or where.
```

**What this proves:** a relying party integrates by adding one identity
provider — no wallet SDK, no new protocol — and still never learns the user's
DID, their GPA, or their name.

---

## 4. Run the services and poke them by hand

### 4.1 Start them

Seeds are **required** — the services refuse to start in production without
them rather than silently using a throwaway key.

```bash
mkdir -p .data
export ISSUER_SEED=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
export REGISTRY_SEED=$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")
export ISSUER_ADMIN_TOKEN=dev-issuer-token
export REGISTRY_ADMIN_TOKEN=dev-registry-token
export STORAGE_PATH=./.data/

# four terminals, or append & to each
PORT=4001 BASE_URL=http://localhost:4001 npm run issuer
PORT=4002 npm run consent
PORT=4003 npm run registry
PORT=4000 npm run demo:web
```

| Service | Port | Check |
|---|---|---|
| Issuer | 4001 | `curl localhost:4001/health` |
| Consent manager | 4002 | `curl localhost:4002/health` |
| Trust registry | 4003 | `curl localhost:4003/health` |
| **Browser demo** | 4000 | open <http://localhost:4000> |

Real health output:
```json
{"ok":true,"issuer":"KJ Somaiya (dev)","did":"did:key:z6MktSm1U751qRxXZ…"}
{"ok":true,"size":0}
{"ok":true,"version":1,"entries":0}
```

### 4.2 Prove the security properties over HTTP

**Admin endpoints are authenticated** — no token means disabled, not open:

```bash
curl -s -o /dev/null -w "%{http_code}\n" -X POST localhost:4001/credential-offer \
  -H 'content-type: application/json' -d '{"types":["X"],"claims":{"a":1}}'
# -> 401
```

**Issue a credential, then prove the offer is single-use:**

```bash
HOLDER=did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH

OFFER=$(curl -s -X POST localhost:4001/credential-offer \
  -H 'content-type: application/json' -H 'authorization: Bearer dev-issuer-token' \
  -d "{\"holderDid\":\"$HOLDER\",\"types\":[\"UniversityDegreeCredential\"],\"claims\":{\"degree\":\"B.Tech Computer Engineering\",\"gpa\":8.7}}")
OFFER_ID=$(echo "$OFFER" | sed -n 's/.*"offerId":"\([^"]*\)".*/\1/p')

# redeem — note NO admin token: the offerId itself is the secret
curl -s -X POST localhost:4001/credential -H 'content-type: application/json' \
  -d "{\"offerId\":\"$OFFER_ID\",\"holderDid\":\"$HOLDER\"}"

# replay the same offer
curl -s -w "\n%{http_code}\n" -X POST localhost:4001/credential \
  -H 'content-type: application/json' -d "{\"offerId\":\"$OFFER_ID\",\"holderDid\":\"$HOLDER\"}"
```

Real output — the credential's claims are **hashes**, not values, and the replay
is refused:
```json
{"credential":{"credentialSubject":{"_sd":["X5QRe6kqh71XQHJol1tCVYOUqG8Esztu…"],"_sd_alg":"sha-256", …}}}
{"error":"offer already claimed"}
409
```

**A Merkle proof cannot vouch for itself** (security Fix 6):

```bash
LEAF=aa11bb22cc33dd44ee55ff6600778899aabbccddeeff00112233445566778899
curl -s -X POST localhost:4002/consent -H 'content-type: application/json' -d "{\"leafHex\":\"$LEAF\"}"
PROOF=$(curl -s localhost:4002/proof/0)
ROOT=$(curl -s localhost:4002/root | sed -n 's/.*"root":"\([^"]*\)".*/\1/p')

# against the TRUE root
curl -s -X POST localhost:4002/verify -H 'content-type: application/json' \
  -d "{\"leafHex\":\"$LEAF\",\"proof\":$PROOF,\"expectedRoot\":\"$ROOT\"}"
# -> {"verified":true}

# against a WRONG root
curl -s -X POST localhost:4002/verify -H 'content-type: application/json' \
  -d "{\"leafHex\":\"$LEAF\",\"proof\":$PROOF,\"expectedRoot\":\"$(printf '0%.0s' {1..64})\"}"
# -> {"verified":false}
```

**Security headers are present and the framework fingerprint is off:**

```bash
curl -s -D - -o /dev/null localhost:4001/health | grep -iE "x-content-type|x-frame|referrer|x-powered-by"
```
```
x-content-type-options: nosniff
x-frame-options: DENY
referrer-policy: no-referrer
```
(`x-powered-by` is absent — that is the point.)

---

## 5. The six attacks (the best thing to show someone)

Open <http://localhost:4000> and use the "try to break it" panel, or drive it
over HTTP:

```bash
curl -s -X POST localhost:4000/api/reset  -o /dev/null
curl -s -X POST localhost:4000/api/issue  -o /dev/null
curl -s -X POST localhost:4000/api/present -H 'content-type: application/json' -d '{"ask":["degree"]}' -o /dev/null
curl -s -X POST localhost:4000/api/verify | node -pe "JSON.parse(require('fs').readFileSync(0,'utf8')).data.verified"

for k in forge tamper replay revoked expired forgeRequest; do
  curl -s -X POST localhost:4000/api/attack -H 'content-type: application/json' -d "{\"kind\":\"$k\"}" \
  | node -pe "const a=JSON.parse(require('fs').readFileSync(0,'utf8')).data; a.rejected?('REJECTED  '+a.kind+'  ->  '+a.reason):('NOT BLOCKED  '+a.kind)"
done
```

> The attack names are `forge tamper replay revoked expired forgeRequest`.
> Anything else returns `{"ok":false,"error":"unknown attack …"}` — which is the
> API rejecting a typo, **not** a security result.

Real output — all six rejected, with the actual cryptographic reason:

```
REJECTED  forge         issuer signature: proof verificationMethod is not controlled by the credential issuer
REJECTED  tamper        disclosure: disclosure digest not in credential (degree)
REJECTED  replay        binding: nonce mismatch (possible replay)
REJECTED  revoked       credential is revoked
REJECTED  expired       binding: request expired
REJECTED  forgeRequest  refusing to respond to an unauthenticated presentation request: verifier signature invalid
```

And the happy path:
```
verified: true
learned : {"degree":"B.Tech Computer Engineering"}
```

---

## 6. Traps that will waste your time

| Symptom | Cause | Fix |
|---|---|---|
| 20 tests fail, all `node:sqlite` | You are on Node 20 | Install Node 22 (§0) |
| `ERR_MODULE_NOT_FOUND: @privacylayer/core` | Stale workspace symlinks from the folder rename | `npm install` |
| `npm run <script>` prints its header then **nothing**, exit 0 | A broken npm install — it silently skips the script. This masked a real type error for several steps during development | Use the system npm; verify with `npm --version` |
| `node --version` still shows the old version after setting `PATH` | Git Bash needs `/c/...`, not `C:/...`, in `PATH` | `export PATH="/c/path/to/node:$PATH"` |
| `npm test` can't find test files | `node --test` does not expand globs on Node 20 | Node 22, or `node --import tsx --test packages/*/test/*.test.ts apps/*/test/*.test.ts` |
| `git diff` shows ~3,500 lockfile lines | `npm install` pollution | `npm install --package-lock-only` |
| Services exit at startup | `ISSUER_SEED` / `REGISTRY_SEED` unset in production mode | §4.1 — this is fail-closed behaviour, not a bug |

---

## 7. What is *not* built

Do not go looking for these; [`docs/STATUS.md`](docs/STATUS.md) is the
machine-checked list and a test fails the build if it drifts.

- **BBS+ / unlinkability** — the issuer signature is still a stable correlation
  handle across verifiers. Pairwise DIDs limit this; they do not remove it.
- **ISO mdoc** — so Safari's Digital Credentials API cannot be used yet.
- **Native secure keystore** — `SecureKeystore.ts` is an interface, not a
  StrongBox/Enclave implementation.
- **Aadhaar / DigiLocker issuance** — designed in
  [`docs/13`](docs/13_INTEGRATION_ARCHITECTURE.md) §4, blocked on a decision.
- **ZK proving artifacts** — hence the 14 skipped tests.
