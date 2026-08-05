/**
 * Issuer state survives a restart (09_IMPROVEMENT_BACKLOG 2.2).
 *
 * A revocation that evaporates on reboot is not a lost feature — it tells
 * every verifier that a withdrawn credential is still good, silently and
 * indefinitely. And an issuance counter that rewinds hands somebody else's
 * status-list slot to the next holder, so revoking one credential revokes a
 * stranger's.
 *
 * "Restart" here means constructing a brand-new IssuerService over the same
 * durable store, which is exactly what the process does on boot.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { MemoryStorage } from "@privacylayer/storage";
import { IssuerService } from "../src/issuer.js";

const SEED = new Uint8Array(32).fill(7);

function bootIssuer(storage: MemoryStorage): IssuerService {
  return new IssuerService({
    name: "KJ Somaiya",
    baseUrl: "https://issuer.test",
    issuerSeed: SEED,
    store: storage.kv("issuer"),
  });
}

test("a revocation survives a restart", () => {
  const storage = new MemoryStorage();

  const before = bootIssuer(storage);
  const offer = before.createOffer(["UniversityDegreeCredential"], { degree: "B.Tech" });
  const issued = before.issue("did:key:z6MkholderAAA", offer.offerId);
  const index = Number(issued.credential.credentialStatus!.statusListIndex);
  assert.equal(before.statusListObject().get(index), false, "not revoked yet");
  before.revoke(index);
  assert.equal(before.statusListObject().get(index), true);

  // ---- process restarts ----
  const after = bootIssuer(storage);
  assert.equal(
    after.statusListObject().get(index),
    true,
    "a credential revoked before the restart must still be revoked after it",
  );
  assert.equal(
    after.encodedStatusList(),
    before.encodedStatusList(),
    "the published list must be byte-identical, or verifiers see a different revocation set",
  );
});

test("the issuance counter does not rewind, so status slots are never reused", () => {
  const storage = new MemoryStorage();

  const before = bootIssuer(storage);
  const firstIndexes = ["a", "b", "c"].map((h) => {
    const offer = before.createOffer(["T"], { x: h });
    return Number(before.issue(`did:key:z6Mkholder${h}`, offer.offerId).credential.credentialStatus!.statusListIndex);
  });
  assert.deepEqual(firstIndexes, [0, 1, 2]);

  // ---- process restarts ----
  const after = bootIssuer(storage);
  const offer = after.createOffer(["T"], { x: "d" });
  const next = Number(after.issue("did:key:z6Mkholderd", offer.offerId).credential.credentialStatus!.statusListIndex);
  assert.equal(next, 3, "reusing index 0 would put a new holder in a slot someone else's revocation controls");
});

test("unredeemed offers do NOT survive a restart — they carry raw claims", () => {
  const storage = new MemoryStorage();

  const before = bootIssuer(storage);
  const offer = before.createOffer(["UniversityDegreeCredential"], {
    degree: "B.Tech",
    dateOfBirth: "2000-01-01",
  });

  // ---- process restarts ----
  const after = bootIssuer(storage);
  assert.throws(
    () => after.issue("did:key:z6MkholderAAA", offer.offerId),
    /unknown offer/,
    "persisting offers would turn a transient buffer into a standing store of personal data; " +
      "failing closed and making the holder request a new offer is the cheaper trade",
  );
});

test("issuance bookkeeping is stored as a salted hash, never as the holder DID", () => {
  const storage = new MemoryStorage();
  const issuer = bootIssuer(storage);
  const offer = issuer.createOffer(["T"], { x: 1 });
  const holderDid = "did:key:z6MkVeryIdentifiableHolder";
  issuer.issue(holderDid, offer.offerId);

  const rows = storage.kv("issuer").entries();
  const dump = JSON.stringify(rows);
  assert.ok(!dump.includes(holderDid), "the plaintext DID would make this a durable linkage table");
  assert.ok(
    rows.some(([k, v]) => k.startsWith("issued:idx:") && /^[0-9a-f]{64}$/.test(v)),
    "bookkeeping must still exist — just not in an enumerable form",
  );
});

test("a corrupt issuance counter is fatal, not silently reset to zero", () => {
  const storage = new MemoryStorage();
  storage.kv("issuer").set("status:nextIndex", "not-a-number");
  assert.throws(() => bootIssuer(storage), /corrupt issuance counter/);
});
