# @privacylayer/wallet

The user-owned identity wallet. **All PII lives here and nowhere else.**

## Structure

| Path | What | Tested in CI |
|---|---|---|
| [`src/walletCore.ts`](src/walletCore.ts) | UI-agnostic protocol logic: pairwise DIDs, selective disclosure, consent receipts, ZK witness building | ✅ `npm test -w @privacylayer/wallet` |
| [`app/`](app/) | React Native / Expo UI scaffold (Home, Consent screens) + native keystore bridge | typechecks in the Expo toolchain |

`walletCore` is deliberately separated from the UI so the security-critical logic
is unit-testable in Node and reused by the [e2e demo](../../scripts/e2e-demo.ts).

## Key handling (production)

Keys are generated **non-exportable** inside Android StrongBox / iOS Secure
Enclave with key-level biometric enforcement — the OS releases a signature only
after biometrics, and the app never sees private bytes
([04_SECURITY_HARDENING V12/V15](../../docs/04_SECURITY_HARDENING.md)). See
[`app/native/SecureKeystore.ts`](app/native/SecureKeystore.ts).

## Running the RN app

The Expo/React Native runtime deps are added at app-scaffold time (kept out of
the monorepo install so Node CI stays lean):

```bash
cd apps/wallet
npx create-expo-app@latest . --template blank-typescript   # once, if not already
npx expo install react-native-keychain expo-secure-store expo-camera
# wire app/App.tsx as the entry, then:
npx expo start
```

The tech stack (Credo-TS, Askar, mopro/rapidsnark, OpenID4VC) is in
[05_TECH_STACK.md](../../docs/05_TECH_STACK.md).
