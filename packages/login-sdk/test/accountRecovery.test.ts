/**
 * Multi-device accounts and the "I got a new phone" story
 * (10_DEVICE_LOSS_AND_RECOVERY §3.1, §3.3).
 *
 * `verifyDidAuth` alone gives the RP a signing DID, and an RP that stores that
 * DID as the account has built one that dies with the phone — there is no
 * issuer to re-issue a login. These tests exercise the fix end to end: the
 * account is keyed on `policy.subject`, several devices satisfy it, and a
 * rotation moves it to a new device while cutting the lost one off.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createHolderKey,
  buildPresentation,
  createRecoveryPolicy,
  createRotationStatement,
  signRotationStatement,
  verifyRotationStatement,
  applyRotation,
} from "@privacylayer/core";
import { buildAuthChallenge, verifyDidAuth, verifyDidAuthForAccount } from "../src/index.js";

const AUDIENCE = "https://app.example/login";

function respondAsHolder(
  holder: ReturnType<typeof createHolderKey>,
  challenge: Parameters<typeof buildPresentation>[0]["request"],
) {
  return buildPresentation({
    holderDid: holder.did,
    holderSeed: holder.keyPair.secretKey,
    holderVerificationMethod: holder.verificationMethod,
    credentials: [],
    request: challenge,
  });
}

function challengeFrom(rp: ReturnType<typeof createHolderKey>) {
  return buildAuthChallenge({ verifierDid: rp.did, verifierSeed: rp.keyPair.secretKey, audience: AUDIENCE });
}

test("a second device logs into the SAME account — the whole point of enrolling one", () => {
  const rp = createHolderKey();
  const phone = createHolderKey();
  const tablet = createHolderKey();
  const policy = createRecoveryPolicy({
    subject: phone.did,
    devices: [phone.did, tablet.did],
    signerSeed: phone.keyPair.secretKey,
  });

  for (const device of [phone, tablet]) {
    const challenge = challengeFrom(rp);
    const result = verifyDidAuthForAccount(respondAsHolder(device, challenge), challenge, policy);
    assert.equal(result.verified, true, result.reason ?? "expected verification to succeed");
    assert.equal(result.did, device.did, "the RP still learns which device signed in");
    assert.equal(result.account, phone.did, "but the ACCOUNT is the policy subject, not the device");
  }
});

test("a device the policy does not list is authentic but not authorised", () => {
  const rp = createHolderKey();
  const phone = createHolderKey();
  const stranger = createHolderKey();
  const policy = createRecoveryPolicy({ subject: phone.did, signerSeed: phone.keyPair.secretKey });

  const challenge = challengeFrom(rp);
  const assertion = respondAsHolder(stranger, challenge);

  assert.equal(verifyDidAuth(assertion, challenge).verified, true, "the signature itself is perfectly valid");
  const scoped = verifyDidAuthForAccount(assertion, challenge, policy);
  assert.equal(scoped.verified, false, "authentication is not authorisation");
  assert.match(scoped.reason!, /not an authorised device/);
});

test("end to end: lost phone, recovered by guardians, old phone cut off", () => {
  const rp = createHolderKey();
  const phone = createHolderKey();
  const newPhone = createHolderKey();
  const guardians = [createHolderKey(), createHolderKey(), createHolderKey()];

  // Single-device holder: nothing survives without an anchor, so guardians it is.
  const policy = createRecoveryPolicy({
    subject: phone.did,
    guardians: guardians.map((g) => g.did),
    threshold: 2,
    delayHours: 48,
    signerSeed: phone.keyPair.secretKey,
  });

  // The new phone cannot simply log in — it is nobody yet.
  const before = challengeFrom(rp);
  assert.equal(
    verifyDidAuthForAccount(respondAsHolder(newPhone, before), before, policy).verified,
    false,
    "a fresh device is not the account",
  );

  // Recovery: 2 of 3 guardians sign a rotation for THIS relying party.
  const at = new Date("2026-08-01T00:00:00Z");
  const rpNonce = "rp-issued-nonce";
  let stmt = createRotationStatement({
    oldDid: phone.did,
    newDid: newPhone.did,
    policyVersion: policy.policyVersion,
    nonce: rpNonce,
    audience: AUDIENCE,
    issuedAt: at.toISOString(),
  });
  stmt = signRotationStatement(stmt, guardians[0]!.did, guardians[0]!.keyPair.secretKey);
  stmt = signRotationStatement(stmt, guardians[2]!.did, guardians[2]!.keyPair.secretKey);

  const check = verifyRotationStatement(stmt, policy, { nonce: rpNonce, audience: AUDIENCE, at });
  assert.equal(check.verified, true, check.reason ?? "expected verification to succeed");
  assert.equal(check.authority, "guardians");
  assert.equal(check.effectiveAt, "2026-08-03T00:00:00.000Z", "48h for the real owner to veto");

  // ... the RP waits out the delay, notifies, nobody vetoes, then applies it.
  const rotated = applyRotation(policy, stmt);

  const after = challengeFrom(rp);
  const recovered = verifyDidAuthForAccount(respondAsHolder(newPhone, after), after, rotated);
  assert.equal(recovered.verified, true, recovered.reason ?? "expected verification to succeed");
  assert.equal(recovered.account, newPhone.did);

  const thiefAttempt = challengeFrom(rp);
  assert.equal(
    verifyDidAuthForAccount(respondAsHolder(phone, thiefAttempt), thiefAttempt, rotated).verified,
    false,
    "whoever holds the old phone loses access the moment recovery completes",
  );
});

test("end to end: a surviving second device recovers with no delay at all", () => {
  const rp = createHolderKey();
  const phone = createHolderKey();
  const tablet = createHolderKey();
  const newPhone = createHolderKey();
  const policy = createRecoveryPolicy({
    subject: phone.did,
    devices: [phone.did, tablet.did],
    delayHours: 48,
    signerSeed: phone.keyPair.secretKey,
  });

  const at = new Date("2026-08-01T00:00:00Z");
  const stmt = signRotationStatement(
    createRotationStatement({
      oldDid: phone.did,
      newDid: newPhone.did,
      policyVersion: policy.policyVersion,
      nonce: "n1",
      audience: AUDIENCE,
      issuedAt: at.toISOString(),
    }),
    tablet.did,
    tablet.keyPair.secretKey,
  );

  const check = verifyRotationStatement(stmt, policy, { nonce: "n1", audience: AUDIENCE, at });
  assert.equal(check.verified, true, check.reason ?? "expected verification to succeed");
  assert.equal(check.effectiveAt, at.toISOString(), "no veto window is needed when you already hold a key");

  const rotated = applyRotation(policy, stmt);
  const challenge = challengeFrom(rp);
  assert.equal(verifyDidAuthForAccount(respondAsHolder(newPhone, challenge), challenge, rotated).verified, true);
  assert.equal(
    verifyDidAuthForAccount(respondAsHolder(tablet, challengeFrom(rp)), challengeFrom(rp), rotated).verified,
    false,
    "sanity: a challenge is single-use and audience-bound, so a mismatched pair must fail",
  );
});
