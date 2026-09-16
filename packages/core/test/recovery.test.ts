/**
 * Device loss & recovery — Phase 1 (10_DEVICE_LOSS_AND_RECOVERY §8).
 *
 * These tests are written as attacks, because every rule in policy.ts and
 * rotation.ts exists to stop a specific one. The scenario throughout: a holder
 * with a phone and a tablet, an offline recovery key, and 3 guardians (2 of 3),
 * registered with one relying party.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHolderKey, type HolderKey } from "../src/did/didKey.js";
import {
  createRecoveryPolicy,
  verifyRecoveryPolicy,
  verifyPolicyUpdate,
  isAuthorisedDevice,
} from "../src/recovery/policy.js";
import {
  createRotationStatement,
  signRotationStatement,
  verifyRotationStatement,
  applyRotation,
} from "../src/recovery/rotation.js";

const AUDIENCE = "https://rp.example";
const NONCE = "nonce-0001";

interface World {
  phone: HolderKey;
  tablet: HolderKey;
  newPhone: HolderKey;
  offline: HolderKey;
  guardians: HolderKey[];
  thief: HolderKey;
}

function world(): World {
  return {
    phone: createHolderKey(),
    tablet: createHolderKey(),
    newPhone: createHolderKey(),
    offline: createHolderKey(),
    guardians: [createHolderKey(), createHolderKey(), createHolderKey()],
    thief: createHolderKey(),
  };
}

function policyFor(w: World, overrides: Partial<Parameters<typeof createRecoveryPolicy>[0]> = {}) {
  return createRecoveryPolicy({
    subject: w.phone.did,
    devices: [w.phone.did, w.tablet.did],
    recoveryKey: w.offline.did,
    guardians: w.guardians.map((g) => g.did),
    threshold: 2,
    delayHours: 48,
    signer: w.phone.did,
    signerSeed: w.phone.keyPair.secretKey,
    ...overrides,
  });
}

function rotation(w: World, policyVersion = 1, newDid?: string) {
  return createRotationStatement({
    oldDid: w.phone.did,
    newDid: newDid ?? w.newPhone.did,
    policyVersion,
    nonce: NONCE,
    audience: AUDIENCE,
  });
}

const opts = { nonce: NONCE, audience: AUDIENCE };

// ── Policy ────────────────────────────────────────────────────────────────

test("a policy signed by one of its own devices verifies", () => {
  const w = world();
  assert.equal(verifyRecoveryPolicy(policyFor(w)).verified, true);
});

test("a policy signed by a device it does not list is rejected", () => {
  const w = world();
  const p = policyFor(w);
  const forged = createRecoveryPolicy({
    subject: w.phone.did,
    devices: [w.phone.did, w.tablet.did],
    signer: w.phone.did,
    signerSeed: w.thief.keyPair.secretKey, // thief's key, honest device DID
  });
  assert.equal(verifyRecoveryPolicy(forged).verified, false, "signature must actually be by the named device");
  assert.equal(verifyRecoveryPolicy(p).verified, true);
});

test("tampering with a signed policy invalidates it", () => {
  const w = world();
  const tampered = { ...policyFor(w), devices: [world().thief.did] };
  assert.equal(verifyRecoveryPolicy(tampered).verified, false);
});

test("guardians without a threshold are refused at construction", () => {
  const w = world();
  assert.throws(
    () =>
      createRecoveryPolicy({
        subject: w.phone.did,
        guardians: w.guardians.map((g) => g.did),
        signerSeed: w.phone.keyPair.secretKey,
      }),
    /requires a `threshold`/,
  );
});

test("an unsatisfiable threshold is refused at construction", () => {
  const w = world();
  assert.throws(
    () =>
      createRecoveryPolicy({
        subject: w.phone.did,
        guardians: [w.guardians[0]!.did],
        threshold: 3,
        signerSeed: w.phone.keyPair.secretKey,
      }),
    /not satisfiable/,
  );
});

// ── Policy updates ────────────────────────────────────────────────────────

test("adding a device takes effect immediately", () => {
  const w = world();
  const current = policyFor(w);
  const laptop = createHolderKey();
  const next = policyFor(w, {
    devices: [w.phone.did, w.tablet.did, laptop.did],
    policyVersion: 2,
  });
  const at = new Date("2026-08-01T00:00:00Z");
  const res = verifyPolicyUpdate(next, current, at);
  assert.equal(res.verified, true);
  assert.equal(res.sensitive, false, "adding an authority weakens nothing");
  assert.equal(res.effectiveAt, at.toISOString());
});

test("REMOVING a device is delayed, so the owner can veto from it", () => {
  const w = world();
  const current = policyFor(w);
  const next = policyFor(w, { devices: [w.phone.did], policyVersion: 2 }); // tablet dropped
  const at = new Date("2026-08-01T00:00:00Z");
  const res = verifyPolicyUpdate(next, current, at);
  assert.equal(res.verified, true);
  assert.equal(res.sensitive, true);
  assert.equal(res.effectiveAt, "2026-08-03T00:00:00.000Z", "48h veto window");
});

test("ATTACK: a thief cannot shorten the veto window by proposing delayHours: 0", () => {
  const w = world();
  const current = policyFor(w); // delayHours 48
  // Thief holds the unlocked phone: swaps in their own guardians AND tries to
  // make the change instant.
  const next = policyFor(w, {
    guardians: [w.thief.did, w.guardians[0]!.did],
    threshold: 1,
    delayHours: 0,
    policyVersion: 2,
  });
  const at = new Date("2026-08-01T00:00:00Z");
  const res = verifyPolicyUpdate(next, current, at);
  assert.equal(res.verified, true, "the update is well-formed — it is the TIMING that defends");
  assert.equal(res.sensitive, true);
  assert.equal(
    res.effectiveAt,
    "2026-08-03T00:00:00.000Z",
    "the delay applied is the CURRENT policy's 48h, never the attacker's proposed 0",
  );
});

test("an update signed by a device not authorised in the CURRENT policy is rejected", () => {
  const w = world();
  const current = policyFor(w);
  const next = createRecoveryPolicy({
    subject: w.phone.did,
    devices: [w.phone.did, w.thief.did],
    policyVersion: 2,
    signer: w.thief.did, // authorises itself
    signerSeed: w.thief.keyPair.secretKey,
  });
  const res = verifyPolicyUpdate(next, current);
  assert.equal(res.verified, false);
  assert.match(res.reason!, /not signed by a device authorised in the current policy/);
});

test("policy versions must advance by exactly one", () => {
  const w = world();
  const current = policyFor(w);
  for (const v of [1, 3, 0]) {
    const res = verifyPolicyUpdate(policyFor(w, { policyVersion: v }), current);
    assert.equal(res.verified, false, `policyVersion ${v} must be rejected`);
  }
});

test("a policy update cannot change the account identity", () => {
  const w = world();
  const current = policyFor(w);
  const next = createRecoveryPolicy({
    subject: w.newPhone.did,
    devices: [w.newPhone.did, w.phone.did],
    policyVersion: 2,
    signer: w.phone.did,
    signerSeed: w.phone.keyPair.secretKey,
  });
  const res = verifyPolicyUpdate(next, current);
  assert.equal(res.verified, false);
  assert.match(res.reason!, /cannot change `subject`/);
});

// ── Rotation ──────────────────────────────────────────────────────────────

test("a surviving device rotates the account immediately — no waiting", () => {
  const w = world();
  const policy = policyFor(w);
  const at = new Date("2026-08-01T00:00:00Z");
  const stmt = signRotationStatement(
    { ...rotation(w), issuedAt: at.toISOString() },
    w.tablet.did,
    w.tablet.keyPair.secretKey,
  );
  const res = verifyRotationStatement(stmt, policy, { ...opts, at });
  assert.equal(res.verified, true);
  assert.equal(res.authority, "device");
  assert.equal(res.effectiveAt, at.toISOString(), "holding a working device IS authentication");
});

test("the offline recovery key rotates, but only after the delay", () => {
  const w = world();
  const policy = policyFor(w);
  const at = new Date("2026-08-01T00:00:00Z");
  const stmt = signRotationStatement(
    { ...rotation(w), issuedAt: at.toISOString() },
    w.offline.did,
    w.offline.keyPair.secretKey,
  );
  const res = verifyRotationStatement(stmt, policy, { ...opts, at });
  assert.equal(res.verified, true);
  assert.equal(res.authority, "recoveryKey");
  assert.equal(res.effectiveAt, "2026-08-03T00:00:00.000Z");
});

test("2 of 3 guardians rotate, after the delay", () => {
  const w = world();
  const policy = policyFor(w);
  const at = new Date("2026-08-01T00:00:00Z");
  let stmt = { ...rotation(w), issuedAt: at.toISOString() };
  stmt = signRotationStatement(stmt, w.guardians[0]!.did, w.guardians[0]!.keyPair.secretKey);
  stmt = signRotationStatement(stmt, w.guardians[2]!.did, w.guardians[2]!.keyPair.secretKey);
  const res = verifyRotationStatement(stmt, policy, { ...opts, at });
  assert.equal(res.verified, true);
  assert.equal(res.authority, "guardians");
  assert.equal(res.acceptedSigners?.length, 2);
  assert.equal(res.effectiveAt, "2026-08-03T00:00:00.000Z");
});

test("ATTACK: one guardian signing twice does not reach a threshold of two", () => {
  const w = world();
  const policy = policyFor(w);
  let stmt = rotation(w);
  stmt = signRotationStatement(stmt, w.guardians[0]!.did, w.guardians[0]!.keyPair.secretKey);
  stmt = signRotationStatement(stmt, w.guardians[0]!.did, w.guardians[0]!.keyPair.secretKey);
  const res = verifyRotationStatement(stmt, policy, opts);
  assert.equal(res.verified, false);
  assert.match(res.reason!, /1 of 2 required guardian signatures/);
});

test("ATTACK: padding with signatures from unknown keys does not reach the threshold", () => {
  const w = world();
  const policy = policyFor(w);
  let stmt = rotation(w);
  stmt = signRotationStatement(stmt, w.guardians[1]!.did, w.guardians[1]!.keyPair.secretKey);
  for (let i = 0; i < 5; i++) {
    const stranger = createHolderKey();
    stmt = signRotationStatement(stmt, stranger.did, stranger.keyPair.secretKey);
  }
  const res = verifyRotationStatement(stmt, policy, opts);
  assert.equal(res.verified, false, "signers the policy never named carry no weight");
  assert.match(res.reason!, /1 of 2/);
});

test("ATTACK: a signature that does not verify is ignored even if the signer is a guardian", () => {
  const w = world();
  const policy = policyFor(w);
  let stmt = rotation(w);
  stmt = signRotationStatement(stmt, w.guardians[0]!.did, w.guardians[0]!.keyPair.secretKey);
  // Claim guardian 1 signed, using the thief's key.
  stmt = signRotationStatement(stmt, w.guardians[1]!.did, w.thief.keyPair.secretKey);
  const res = verifyRotationStatement(stmt, policy, opts);
  assert.equal(res.verified, false);
  assert.match(res.reason!, /1 of 2/);
});

test("ATTACK: replaying a rotation collected for another relying party", () => {
  const w = world();
  const policy = policyFor(w);
  const stmt = signRotationStatement(
    createRotationStatement({
      oldDid: w.phone.did,
      newDid: w.newPhone.did,
      policyVersion: 1,
      nonce: NONCE,
      audience: "https://other-rp.example",
    }),
    w.offline.did,
    w.offline.keyPair.secretKey,
  );
  const res = verifyRotationStatement(stmt, policy, opts);
  assert.equal(res.verified, false);
  assert.match(res.reason!, /audience mismatch/);
});

test("ATTACK: replaying with a stale nonce", () => {
  const w = world();
  const policy = policyFor(w);
  const stmt = signRotationStatement(rotation(w), w.offline.did, w.offline.keyPair.secretKey);
  const res = verifyRotationStatement(stmt, policy, { ...opts, nonce: "nonce-0002" });
  assert.equal(res.verified, false);
  assert.match(res.reason!, /nonce mismatch/);
});

test("ATTACK: a statement built against a superseded policy is stale", () => {
  const w = world();
  const policy = policyFor(w, { policyVersion: 4 });
  // Collected while the policy was still v1 — e.g. before a removed guardian
  // was dropped.
  const stmt = signRotationStatement(rotation(w, 1), w.offline.did, w.offline.keyPair.secretKey);
  const res = verifyRotationStatement(stmt, policy, opts);
  assert.equal(res.verified, false);
  assert.match(res.reason!, /stale policyVersion/);
});

test("an expired rotation statement is refused", () => {
  const w = world();
  const policy = policyFor(w);
  const issuedAt = new Date("2026-08-01T00:00:00Z");
  const stmt = signRotationStatement(
    { ...rotation(w), issuedAt: issuedAt.toISOString() },
    w.offline.did,
    w.offline.keyPair.secretKey,
  );
  const res = verifyRotationStatement(stmt, policy, {
    ...opts,
    at: new Date("2026-08-01T00:20:00Z"), // 20 min later, ttl is 15
  });
  assert.equal(res.verified, false);
  assert.match(res.reason!, /expired/);
});

test("rotating to the same DID, or to something that is not a did:key, is refused", () => {
  const w = world();
  const policy = policyFor(w);
  const same = signRotationStatement(rotation(w, 1, w.phone.did), w.offline.did, w.offline.keyPair.secretKey);
  assert.match(verifyRotationStatement(same, policy, opts).reason!, /must differ/);

  const junk = signRotationStatement(rotation(w, 1, "did:web:evil.example"), w.offline.did, w.offline.keyPair.secretKey);
  assert.match(verifyRotationStatement(junk, policy, opts).reason!, /not a resolvable did:key/);
});

test("an unsigned rotation statement authorises nothing", () => {
  const w = world();
  const res = verifyRotationStatement(rotation(w), policyFor(w), opts);
  assert.equal(res.verified, false);
  assert.match(res.reason!, /no valid signatures/);
});

// ── Applying a rotation ───────────────────────────────────────────────────

test("applying a rotation moves the account and REVOKES the lost device", () => {
  const w = world();
  const policy = policyFor(w);
  const stmt = signRotationStatement(rotation(w), w.offline.did, w.offline.keyPair.secretKey);
  const rotated = applyRotation(policy, stmt);

  assert.equal(rotated.subject, w.newPhone.did, "the account is now keyed on the new device");
  assert.equal(isAuthorisedDevice(rotated, w.newPhone.did), true);
  assert.equal(
    isAuthorisedDevice(rotated, w.phone.did),
    false,
    "a thief still holding the old phone must lose access the moment recovery completes",
  );
  assert.equal(isAuthorisedDevice(rotated, w.tablet.did), true, "other devices keep working");
  assert.equal(rotated.policyVersion, policy.policyVersion + 1, "old statements cannot be replayed against it");
  assert.equal(rotated.recoveryKey, policy.recoveryKey, "recovery anchors survive the rotation");
});

// ── Revoking a lost recovery anchor: strengthening applies immediately ───────
// docs/14 §7.1. Without this asymmetry, revoking a stolen recovery card had to
// wait out delayHours — during which the thief holding that card could start
// their own recovery. Victim and thief raced.

test("revoking a lost recovery key applies IMMEDIATELY when a device signs it", () => {
  const w = world();
  const current = policyFor(w);
  const next = policyFor(w, { recoveryKey: undefined, policyVersion: 2 });

  const r = verifyPolicyUpdate(next, current);
  assert.equal(r.verified, true, r.reason ?? "");
  assert.equal(r.strengthening, true);
  assert.equal(r.sensitive, false, "removing an anchor must not wait out the veto window");
  // effectiveAt is "now", not now + 48h.
  assert.ok(
    Date.parse(r.effectiveAt!) - Date.now() < 1000,
    `expected immediate effect, got ${r.effectiveAt}`,
  );
});

test("dropping guardians applies immediately; adding one does not", () => {
  const w = world();
  const current = policyFor(w);

  // Remove one guardian, keep the bar at 2 of the remaining 2.
  const fewer = policyFor(w, {
    guardians: w.guardians.slice(0, 2).map((g) => g.did),
    threshold: 2,
    policyVersion: 2,
  });
  const r1 = verifyPolicyUpdate(fewer, current);
  assert.equal(r1.verified, true, r1.reason ?? "");
  assert.equal(r1.strengthening, true);
  assert.equal(r1.sensitive, false);

  // Adding a guardian is an escalation and must still be delayed.
  const extra = createHolderKey();
  const more = policyFor(w, {
    guardians: [...w.guardians.map((g) => g.did), extra.did],
    threshold: 2,
    policyVersion: 2,
  });
  const r2 = verifyPolicyUpdate(more, current);
  assert.equal(r2.verified, true, r2.reason ?? "");
  assert.equal(r2.strengthening, false);
  assert.equal(r2.sensitive, true, "adding a guardian must wait");
});

test("a SWAPPED recovery key is still delayed — only removal is fast", () => {
  // Substituting the attacker's own key is an escalation dressed as a change.
  const w = world();
  const attackerKey = createHolderKey();
  const current = policyFor(w);
  const swapped = policyFor(w, { recoveryKey: attackerKey.did, policyVersion: 2 });

  const r = verifyPolicyUpdate(swapped, current);
  assert.equal(r.verified, true, r.reason ?? "");
  assert.equal(r.strengthening, false);
  assert.equal(r.sensitive, true);
  assert.ok(Date.parse(r.effectiveAt!) - Date.now() > 47 * 3600_000);
});

test("lowering the guardian threshold is never treated as strengthening", () => {
  const w = world();
  const current = policyFor(w);
  // Fewer guardians AND an easier bar — the removal must not smuggle in the
  // threshold reduction.
  const next = policyFor(w, {
    guardians: w.guardians.slice(0, 2).map((g) => g.did),
    threshold: 1,
    policyVersion: 2,
  });
  const r = verifyPolicyUpdate(next, current);
  assert.equal(r.strengthening, false);
  assert.equal(r.sensitive, true);
});

test("shrinking the veto window is never treated as strengthening", () => {
  const w = world();
  const current = policyFor(w);
  const next = policyFor(w, { recoveryKey: undefined, delayHours: 0, policyVersion: 2 });
  const r = verifyPolicyUpdate(next, current);
  assert.equal(r.strengthening, false, "delayHours 48 -> 0 is a weakening");
  assert.equal(r.sensitive, true);
  // And the delay applied is the OLD one, so the attacker cannot shorten it.
  assert.ok(Date.parse(r.effectiveAt!) - Date.now() > 47 * 3600_000);
});

test("removing a device is still delayed even alongside an anchor removal", () => {
  // Cutting the owner's other phone out is how a thief removes the veto.
  const w = world();
  const current = policyFor(w);
  const next = policyFor(w, {
    devices: [w.phone.did],
    recoveryKey: undefined,
    policyVersion: 2,
  });
  const r = verifyPolicyUpdate(next, current);
  assert.equal(r.verified, true, r.reason ?? "");
  assert.equal(r.sensitive, true, "device removal must always wait");
  assert.ok(Date.parse(r.effectiveAt!) - Date.now() > 47 * 3600_000);
});

test("a thief holding ONLY the recovery key cannot use the fast path at all", () => {
  // The whole safety argument: the fast path requires a signature from a device
  // in the CURRENT policy. The offline key is not a device, so this is rejected
  // outright rather than merely delayed.
  const w = world();
  const current = policyFor(w);

  // Layer 1: the constructor will not even build a policy signed by a
  // non-device, so the straightforward attempt fails before it starts.
  assert.throws(
    () =>
      createRecoveryPolicy({
        subject: w.phone.did,
        devices: [w.phone.did, w.tablet.did],
        recoveryKey: undefined,
        delayHours: 48,
        policyVersion: 2,
        signer: w.offline.did,
        signerSeed: w.offline.keyPair.secretKey,
      }),
    /signer must be one of `devices`/,
  );

  // Layer 2: so the thief self-authorises instead — listing their own offline
  // key as a device. The policy is now internally consistent and correctly
  // signed, and is STILL rejected, because authority to update comes from the
  // STORED policy, which has never heard of that device.
  const forged = createRecoveryPolicy({
    subject: w.phone.did,
    devices: [w.phone.did, w.tablet.did, w.offline.did],
    recoveryKey: undefined,
    delayHours: 48,
    policyVersion: 2,
    signer: w.offline.did,
    signerSeed: w.offline.keyPair.secretKey,
  });
  assert.equal(verifyRecoveryPolicy(forged).verified, true, "forgery is structurally valid");

  const r = verifyPolicyUpdate(forged, current);
  assert.equal(r.verified, false);
  assert.match(r.reason ?? "", /not signed by a device authorised in the current policy/);
});

test("a no-op update is not mistaken for a reduction", () => {
  const w = world();
  const current = policyFor(w);
  const same = policyFor(w, { policyVersion: 2 });
  const r = verifyPolicyUpdate(same, current);
  assert.equal(r.verified, true, r.reason ?? "");
  assert.equal(r.strengthening, false, "nothing was given up");
  assert.equal(r.sensitive, false, "and nothing changed, so no delay either");
});
