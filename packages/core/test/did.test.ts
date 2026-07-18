import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createHolderKey,
  holderKeyFromSeed,
  encodeDidKey,
  decodeDidKey,
} from "../src/index.js";

test("did:key encodes and decodes back to the public key", () => {
  const holder = createHolderKey();
  assert.match(holder.did, /^did:key:z6Mk/); // ed25519 did:key prefix
  const pub = decodeDidKey(holder.did);
  assert.deepEqual([...pub], [...holder.keyPair.publicKey]);
});

test("did:key round-trips from a stored seed", () => {
  const holder = createHolderKey();
  const restored = holderKeyFromSeed(holder.keyPair.secretKey);
  assert.equal(restored.did, holder.did);
  assert.equal(restored.verificationMethod, holder.verificationMethod);
});

test("verification method fragment matches did body", () => {
  const holder = createHolderKey();
  const body = holder.did.slice("did:key:".length);
  assert.equal(holder.verificationMethod, `${holder.did}#${body}`);
});

test("pairwise DIDs are unique (no correlation by DID reuse)", () => {
  const a = createHolderKey();
  const b = createHolderKey();
  assert.notEqual(a.did, b.did);
});

test("decodeDidKey rejects malformed input", () => {
  assert.throws(() => decodeDidKey("did:key:zINVALID_0OIl"));
  assert.throws(() => decodeDidKey("did:web:example.com"));
});

test("encodeDidKey is stable for a given key", () => {
  const holder = createHolderKey();
  assert.equal(encodeDidKey(holder.keyPair.publicKey), holder.did);
});
