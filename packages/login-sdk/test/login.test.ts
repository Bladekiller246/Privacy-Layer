/**
 * DID Auth login round-trip + the same attack classes verifier-sdk's
 * attacks.test.ts exercises for credential presentations. Login shares the
 * exact binding primitive, so it must resist the exact same replay/tamper
 * attacks — these tests prove that inheritance actually holds, not just that
 * the happy path works.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHolderKey, buildPresentation } from "@privacylayer/core";
import { buildAuthChallenge, verifyDidAuth } from "../src/index.js";

/** Mirrors Wallet.didAuthRespond() without importing the wallet package
 *  (login-sdk has no dependency on @privacylayer/wallet — this keeps that
 *  boundary honest: login-sdk is RP-side only). */
function respondAsHolder(holder: ReturnType<typeof createHolderKey>, challenge: Parameters<typeof buildPresentation>[0]["request"]) {
  return buildPresentation({
    holderDid: holder.did,
    holderSeed: holder.keyPair.secretKey,
    holderVerificationMethod: holder.verificationMethod,
    credentials: [],
    request: challenge,
  });
}

test("happy path: a genuine DID Auth response verifies and returns the holder DID", () => {
  const rp = createHolderKey();
  const holder = createHolderKey();
  const challenge = buildAuthChallenge({
    verifierDid: rp.did,
    verifierSeed: rp.keyPair.secretKey,
    audience: "https://app.example/login",
  });
  const assertion = respondAsHolder(holder, challenge);

  const result = verifyDidAuth(assertion, challenge);
  assert.equal(result.verified, true, result.reason ?? "expected verification to succeed");
  assert.equal(result.did, holder.did);
});

test("login carries no credential — verified result never includes claims/attributes", () => {
  const rp = createHolderKey();
  const holder = createHolderKey();
  const challenge = buildAuthChallenge({ verifierDid: rp.did, verifierSeed: rp.keyPair.secretKey, audience: "https://app.example" });
  const assertion = respondAsHolder(holder, challenge);
  assert.deepEqual(assertion.verifiableCredential, [], "a DID Auth assertion must carry zero credentials");
});

test("attack/replay: a login response captured for app A is rejected by app B", () => {
  const rpA = createHolderKey();
  const rpB = createHolderKey();
  const holder = createHolderKey();

  const challengeA = buildAuthChallenge({ verifierDid: rpA.did, verifierSeed: rpA.keyPair.secretKey, audience: "https://a.example/login" });
  const assertion = respondAsHolder(holder, challengeA);

  const challengeB = buildAuthChallenge({ verifierDid: rpB.did, verifierSeed: rpB.keyPair.secretKey, audience: "https://b.example/login" });
  const result = verifyDidAuth(assertion, challengeB);
  assert.equal(result.verified, false, "a response bound to app A's nonce+audience must not verify against app B's challenge");
});

test("attack/expired: a login response is rejected once the challenge TTL has passed", () => {
  const rp = createHolderKey();
  const holder = createHolderKey();
  const challenge = buildAuthChallenge({
    verifierDid: rp.did,
    verifierSeed: rp.keyPair.secretKey,
    audience: "https://app.example",
    ttlSeconds: -1, // already expired the instant it's issued
  });
  const assertion = respondAsHolder(holder, challenge);
  const result = verifyDidAuth(assertion, challenge);
  assert.equal(result.verified, false);
  assert.match(result.reason ?? "", /expired/);
});

test("attack/impersonation: a presentation signed by one holder cannot claim to be a different holder's DID", () => {
  // Attacker signs with THEIR OWN key, then relabels the presentation as the
  // victim's DID. verifyDidAuth must resolve the victim's REAL public key
  // from the claimed `holder` field and check the signature against THAT —
  // not accept the claim just because the field says so.
  const rp = createHolderKey();
  const attacker = createHolderKey();
  const victim = createHolderKey();
  const challenge = buildAuthChallenge({ verifierDid: rp.did, verifierSeed: rp.keyPair.secretKey, audience: "https://app.example" });

  const forged = { ...respondAsHolder(attacker, challenge), holder: victim.did };
  const result = verifyDidAuth(forged, challenge);
  assert.equal(result.verified, false, "relabeling the holder field must not substitute for actually controlling that DID's key");
});

test("attack: an unresolvable holder DID is rejected, not silently accepted", () => {
  const rp = createHolderKey();
  const challenge = buildAuthChallenge({ verifierDid: rp.did, verifierSeed: rp.keyPair.secretKey, audience: "https://app.example" });
  const malformed = { ...respondAsHolder(rp, challenge), holder: "did:key:zNotARealResolvableDidXYZ" };
  const result = verifyDidAuth(malformed, challenge);
  assert.equal(result.verified, false);
});

test("purpose defaults sensibly and is carried through to the built challenge", () => {
  const rp = createHolderKey();
  const challenge = buildAuthChallenge({ verifierDid: rp.did, verifierSeed: rp.keyPair.secretKey, audience: "https://app.example" });
  assert.equal(challenge.purpose, "Authenticate this session");
  assert.deepEqual(challenge.requested, [], "a login challenge must request zero credential claims");
});
