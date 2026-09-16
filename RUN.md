# RUN.md — How to run PrivacyLayer, step by step

This guide takes you from a fresh clone to a working demo. It is split by **what
you want to run**, because different parts need different tools.

## Do I need Android Studio?

**No — not for 90% of this project.** Here is the honest breakdown:

| You want to… | Tool needed | Android Studio? |
|---|---|---|
| Run the core library, all tests, the end-to-end demo | **Node.js only** | ❌ No |
| Run the issuer / consent / trust-registry **backend services** | **Node.js only** | ❌ No |
| Use the **verifier SDK** in your own app | **Node.js only** | ❌ No |
| Build/prove the **ZK circuits** for real | Node + `circom` + `snarkjs` | ❌ No |
| Deploy/test the **smart contract** | [Foundry](https://book.getfoundry.sh) | ❌ No |
| Run the **mobile wallet app on an Android emulator/phone** | Expo + **Android Studio** (Android) or **Xcode** (iOS) | ✅ Yes (only here) |

The wallet's *logic* (`apps/wallet/src/walletCore.ts`) is fully tested on the
laptop **without** Android Studio. Android Studio only comes in when you want to
see the app running on an emulated/real phone.

---

## 0. Prerequisites (laptop — required for everything)

- **Node.js ≥ 22** (22 LTS). Check: `node --version`

  > **Node 22 is a hard requirement, not a recommendation.** `packages/storage`
  > — which holds the consent transparency log and every service's durable
  > state — uses the built-in `node:sqlite` module, which does not exist before
  > Node 22. On Node 20 it fails at import with
  > `ERR_UNKNOWN_BUILTIN_MODULE: node:sqlite`, taking ~20 tests and all three
  > services down with it. `.nvmrc` pins 22.
- **npm ≥ 10** (ships with Node). Check: `npm --version`
- **git**

> Windows: use **PowerShell** or **Git Bash**. Commands below note where syntax differs.

### One-time setup

```bash
git clone https://github.com/Bladekiller246/Privacy-Layer.git
cd Privacy-Layer
npm install
```

That's it — the core has **zero runtime dependencies**, so `npm install` only
pulls dev tools (TypeScript, tsx) and the services' web framework.

---

## Part A — Run on your laptop (no Android Studio)

### A1. Typecheck the whole monorepo
```bash
npm run typecheck
```
Expected: no output + exit 0 (clean).

### A2. Run all unit tests (184 tests)
```bash
npm test
```
Expected tail:
```
ℹ tests 46
ℹ pass 46
ℹ fail 0
```
This exercises real Ed25519 signatures, VC issue/verify, selective disclosure,
the Merkle transparency log, the status list, consent receipts, and the
**replay-attack rejection** test.

### A3. Run the end-to-end demo (the best way to see it work)
```bash
npm run demo
```
This wires **every package together in one process** (no servers needed) and
prints the whole story: issuance → the wallet disclosing **only the degree** →
consent receipt logged to a Merkle tree → verifier verifying → revocation
rejecting the same credential → a zero-knowledge age≥18 witness.

You should see:
```
✓ PRESENTATION VERIFIED
• The verifier learned exactly: {"degree":"B.Tech Computer Engineering"}
✓ After issuer revocation, the same presentation is REJECTED
=== demo complete: zero server-side PII, unlinkable, consent-logged ===
```

---

## Part B — Run the backend services (no Android Studio)

The three services are independent HTTP servers. Open **three terminals** (all
in the repo root), or run them one at a time.

```bash
# Terminal 1 — Issuer (OpenID4VCI issuance + status list)   -> http://localhost:4001
npm run issuer

# Terminal 2 — Consent Manager (Merkle transparency log)    -> http://localhost:4002
npm run consent

# Terminal 3 — Trust Registry (signed issuer/verifier list) -> http://localhost:4003
npm run registry
```

Each prints its DID and the URL it's listening on.

### B1. Talk to the services (in a 4th terminal)

**Health checks:**
```bash
curl http://localhost:4001/health
curl http://localhost:4002/health
curl http://localhost:4003/health
```

**Full issuance walkthrough** (create an offer, then issue against it):
```bash
# 1) Issuer creates a credential offer
curl -s -X POST http://localhost:4001/credential-offer \
  -H "content-type: application/json" \
  -d '{"types":["UniversityDegreeCredential"],"claims":{"degree":"B.Tech","gpa":8.7}}'
# -> returns { "offerId": "offer_xxx", ... }

# 2) A holder redeems the offer (use the offerId from step 1, and any did:key)
curl -s -X POST http://localhost:4001/credential \
  -H "content-type: application/json" \
  -d '{"holderDid":"did:key:z6MkexampleHolderDid","offerId":"offer_xxx"}'
# -> returns the signed Verifiable Credential + selective-disclosure material

# 3) Fetch the herd-privacy status list
curl -s http://localhost:4001/status/1
```

> **PowerShell note:** if `curl` maps to `Invoke-WebRequest`, use `curl.exe ...`
> or `Invoke-RestMethod`. In Git Bash, plain `curl` works.

**Consent log:**
```bash
# Append a blinded 32-byte receipt hash, get an inclusion proof back
curl -s -X POST http://localhost:4002/consent \
  -H "content-type: application/json" \
  -d '{"leafHex":"'$(node -e "console.log(require('crypto').randomBytes(32).toString('hex'))")'"}'

curl -s http://localhost:4002/root   # the root that gets anchored on-chain
```

Stop any service with `Ctrl+C`.

---

## Part C — ZK circuits (optional; no Android Studio)

The JS reference and its tests already run in `npm test`. To build and prove the
**real Groth16 circuits**, install the circom toolchain:

```bash
# install the circom compiler (Rust) once
cargo install --git https://github.com/iden3/circom

# from the repo root:
npm run build    -w @privacylayer/circuits     # compile circuits -> build/*.r1cs, *.wasm
# download a public Powers-of-Tau file to packages/circuits/build/pot.ptau, then:
npm run ceremony -w @privacylayer/circuits     # phase-2 MPC -> proving/verification keys
npm run prove    -w @privacylayer/circuits     # generate + verify a real age≥18 proof
```

Details and the security gate (Circomspect + Picus + zkFuzz) are in
[`packages/circuits/README.md`](packages/circuits/README.md).

---

## Part D — Smart contract (optional; no Android Studio)

```bash
# install Foundry once
curl -L https://foundry.paradigm.xyz | bash && foundryup

cd packages/contracts
forge install foundry-rs/forge-std   # test dependency
forge build
forge test -vvv                      # runs the anchor-contract tests
```

Deploy to Polygon **Amoy** testnet (Mumbai is dead): see
[`packages/contracts/README.md`](packages/contracts/README.md).

---

## Part E — Mobile wallet app (this is where Android Studio comes in)

The wallet's **protocol logic already runs and is tested on the laptop**:
```bash
npm test -w @privacylayer/wallet
```

To run the **actual app on a phone/emulator**, you need the React Native / Expo
runtime and a device target. The Expo/native dependencies are intentionally kept
out of the monorepo install (so laptop CI stays lean), so you scaffold them once.

### E1. Install mobile tooling

- **Node.js** (already installed).
- **Expo CLI** (comes via `npx`, nothing to install globally).
- **For Android:** [Android Studio](https://developer.android.com/studio) — used for:
  - the **Android SDK + platform tools**, and
  - the **Android Virtual Device (emulator)**.
  After installing, open Android Studio → *More Actions* → *Virtual Device Manager*
  → create a device (e.g. Pixel 7, API 34) and start it.
- **For iOS (Mac only):** Xcode + an iOS Simulator.
- **Easiest path (no emulator):** install the **Expo Go** app on your physical
  phone from the Play Store / App Store, and scan the QR code Expo prints.

### E2. Scaffold and run the app

```bash
cd apps/wallet

# one-time: create the Expo/React Native project files in this folder
npx create-expo-app@latest . --template blank-typescript

# add the native modules the wallet uses
npx expo install expo-secure-store expo-camera react-native-keychain

# point the app entry at the provided UI scaffold (app/App.tsx) and reuse
# src/walletCore.ts for the logic (see apps/wallet/README.md), then start:
npx expo start
```

Then:
- **Physical phone:** open **Expo Go** and scan the QR code in the terminal.
- **Android emulator:** press `a` in the Expo terminal (needs Android Studio + a running emulator).
- **iOS simulator (Mac):** press `i` (needs Xcode).

> The screens in [`apps/wallet/app/`](apps/wallet/app/) (Home, Consent) are the UI
> scaffold; the tested logic lives in [`apps/wallet/src/walletCore.ts`](apps/wallet/src/walletCore.ts).
> Production key storage uses the Secure Enclave / StrongBox via a native module —
> see [`apps/wallet/app/native/SecureKeystore.ts`](apps/wallet/app/native/SecureKeystore.ts).

---

## Quick reference — commands

| Command | What it does | Needs |
|---|---|---|
| `npm install` | install dev tooling | Node |
| `npm run typecheck` | typecheck the monorepo | Node |
| `npm test` | 46 unit tests | Node |
| `npm run demo` | full end-to-end walkthrough | Node |
| `npm run issuer` / `consent` / `registry` | start a backend service | Node |
| `npm test -w @privacylayer/wallet` | test the wallet logic | Node |
| `npm run build -w @privacylayer/circuits` | compile ZK circuits | + circom |
| `forge test` (in `packages/contracts`) | test the anchor contract | + Foundry |
| `npx expo start` (in `apps/wallet`) | run the mobile app | + Expo (+ Android Studio / Xcode) |

---

## Troubleshooting

- **`tsx`/`node --import` errors** → ensure Node ≥ 20 (`node --version`). Re-run `npm install`.
- **`npm run demo` can't find a package** → run `npm install` in the repo root first (it links the workspaces).
- **Port already in use** (services) → set another port: Bash `PORT=5001 npm run issuer`; PowerShell `$env:PORT=5001; npm run issuer`.
- **`curl` behaves oddly on Windows** → use `curl.exe` or run in Git Bash.
- **`npm audit` shows 3 highs** → dev-only transitive deps of `snarkjs`, not in the runtime path. Explained in [`SECURITY.md`](SECURITY.md).
- **Android emulator won't boot** → in Android Studio, enable hardware acceleration (Intel HAXM / Hyper-V / AVD “Cold Boot”), and make sure virtualization is on in BIOS.

For the full architecture and stack, read [`docs/`](docs/) starting at
[`docs/README.md`](docs/README.md).
