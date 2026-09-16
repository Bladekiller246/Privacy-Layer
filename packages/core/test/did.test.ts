import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createHolderKey,
  holderKeyFromSeed,
  encodeDidKey,
  decodeDidKey,
  decodeDidKeyWithCurve,
  didKeyVerify,
  encodeMultikey,
  decodeMultikey,
  encodeMultikeyEd25519,
  decodeMultikeyEd25519,
  generateEd25519,
  ed25519Sign,
  generateP256,
  p256Sign,
  base58btcEncode,
  concatBytes,
  utf8,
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

// ── P-256 did:key (dual-curve support) ──────────────────────────────────────

test("did:key round-trips a P-256 key and is distinguishable from ed25519", () => {
  const p = generateP256();
  const did = encodeDidKey(p.publicKey, "p256");

  // Multicodec 0x1200 (varint 0x80 0x24) renders as a zDn... prefix.
  assert.ok(did.startsWith("did:key:zDn"), `expected zDn prefix, got ${did}`);

  const decoded = decodeDidKeyWithCurve(did);
  assert.equal(decoded.curve, "p256");
  assert.deepEqual(decoded.publicKey, p.publicKey);

  // Ed25519 still renders as z6Mk...
  const e = createHolderKey();
  assert.ok(e.did.startsWith("did:key:z6Mk"), `expected z6Mk prefix, got ${e.did}`);
  assert.equal(decodeDidKeyWithCurve(e.did).curve, "ed25519");
});

test("decodeDidKey refuses a P-256 DID instead of returning the wrong key type", () => {
  // The eight existing call sites feed this straight into ed25519Verify. If it
  // silently returned a P-256 point, they would verify with the wrong algorithm.
  const p = generateP256();
  const did = encodeDidKey(p.publicKey, "p256");
  assert.throws(() => decodeDidKey(did), /expects ed25519/);
});

test("encodeDidKey rejects a key of the wrong length for its curve", () => {
  const e = generateEd25519();
  const p = generateP256();
  assert.throws(() => encodeDidKey(e.publicKey, "p256"), /must be 33 bytes/);
  assert.throws(() => encodeDidKey(p.publicKey, "ed25519"), /must be 32 bytes/);
});

test("decodeDidKeyWithCurve rejects an unknown multicodec rather than guessing", () => {
  // 0x9999 is not a codec we support; must throw, not default to ed25519.
  const bogus = concatBytes(new Uint8Array([0x99, 0x99]), new Uint8Array(32));
  const did = `did:key:z${base58btcEncode(bogus)}`;
  assert.throws(() => decodeDidKeyWithCurve(did), /unsupported did:key multicodec/);
});

test("didKeyVerify dispatches on the curve named by the DID", () => {
  const p = generateP256();
  const pDid = encodeDidKey(p.publicKey, "p256");
  const msg = utf8("dispatch me");
  const pSig = p256Sign(p.secretKey, msg);
  assert.equal(didKeyVerify(pDid, msg, pSig), true);
  assert.equal(didKeyVerify(pDid, utf8("other"), pSig), false);

  const e = createHolderKey();
  const eSig = ed25519Sign(e.keyPair.secretKey, msg);
  assert.equal(didKeyVerify(e.did, msg, eSig), true);
  assert.equal(didKeyVerify(e.did, utf8("other"), eSig), false);

  // A signature made with one curve must not verify under the other's DID.
  assert.equal(didKeyVerify(pDid, msg, eSig), false);
  assert.equal(didKeyVerify(e.did, msg, pSig), false);

  // Malformed DID fails closed rather than throwing.
  assert.equal(didKeyVerify("did:web:example.com", msg, pSig), false);
});

test("multikey round-trips both curves and refuses cross-curve decode", () => {
  const p = generateP256();
  const mk = encodeMultikey(p.publicKey, "p256");
  const decoded = decodeMultikey(mk);
  assert.equal(decoded.curve, "p256");
  assert.deepEqual(decoded.publicKey, p.publicKey);
  assert.throws(() => decodeMultikeyEd25519(mk), /expects ed25519/);

  const e = generateEd25519();
  const emk = encodeMultikeyEd25519(e.publicKey);
  assert.deepEqual(decodeMultikeyEd25519(emk), e.publicKey);
  assert.equal(decodeMultikey(emk).curve, "ed25519");
});
