import { test } from "node:test";
import assert from "node:assert/strict";
import {
  generateP256,
  p256Sign,
  p256Verify,
  p256PublicFromSeed,
  p256CompressPoint,
  generateEd25519,
  utf8,
} from "../src/index.js";

test("p256 sign/verify round-trips and rejects tampering", () => {
  const kp = generateP256();
  const msg = utf8("hello privacylayer");
  const sig = p256Sign(kp.secretKey, msg);
  assert.equal(p256Verify(kp.publicKey, msg, sig), true);

  const tampered = utf8("hello privacylayerX");
  assert.equal(p256Verify(kp.publicKey, tampered, sig), false);

  const otherKp = generateP256();
  assert.equal(p256Verify(otherKp.publicKey, msg, sig), false);
});

test("p256 key and signature sizes are exactly the wire sizes", () => {
  const kp = generateP256();
  assert.equal(kp.secretKey.length, 32, "private scalar is 32 bytes");
  assert.equal(kp.publicKey.length, 33, "public key is a COMPRESSED point");
  assert.ok(
    kp.publicKey[0] === 0x02 || kp.publicKey[0] === 0x03,
    "compressed point starts with 0x02 or 0x03",
  );

  const sig = p256Sign(kp.secretKey, utf8("size check"));
  assert.equal(sig.length, 64, "signature is raw r‖s, not DER");
});

test("p256 public key derivation is deterministic from the scalar", () => {
  const kp = generateP256();
  const derived = p256PublicFromSeed(kp.secretKey);
  assert.deepEqual(derived, kp.publicKey);
  // Same input, same output, every time.
  assert.deepEqual(p256PublicFromSeed(kp.secretKey), derived);
});

test("p256 signatures are verifiable across independent key reconstructions", () => {
  // Signing from a bare scalar must produce something a verifier holding only
  // the compressed public key can check — the wallet/verifier split.
  const kp = generateP256();
  const msg = utf8("cross-reconstruction");
  const sig = p256Sign(kp.secretKey, msg);
  assert.equal(p256Verify(p256PublicFromSeed(kp.secretKey), msg, sig), true);
});

test("p256 rejects out-of-range private scalars rather than producing a key", () => {
  // Node itself accepts a zero scalar in a PKCS#8 wrapper without complaint,
  // so this guard is ours and must not be removed.
  const zero = new Uint8Array(32);
  assert.throws(() => p256PublicFromSeed(zero), /out of range/);
  assert.throws(() => p256Sign(zero, utf8("x")), /out of range/);

  // n itself is out of range (valid scalars are [1, n-1]).
  const order = Buffer.from(
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    "hex",
  );
  assert.throws(() => p256PublicFromSeed(new Uint8Array(order)), /out of range/);

  // All-0xff is above the order.
  const tooBig = new Uint8Array(32).fill(0xff);
  assert.throws(() => p256PublicFromSeed(tooBig), /out of range/);
});

test("p256 rejects wrong-sized scalars and malformed points", () => {
  assert.throws(() => p256PublicFromSeed(new Uint8Array(31)), /32 bytes/);
  assert.throws(() => p256Sign(new Uint8Array(33), utf8("x")), /32 bytes/);

  const kp = generateP256();
  const sig = p256Sign(kp.secretKey, utf8("m"));
  // A point that is not on the curve must not verify.
  const offCurve = new Uint8Array(33);
  offCurve[0] = 0x02;
  offCurve.fill(0xaa, 1);
  assert.equal(p256Verify(offCurve, utf8("m"), sig), false);
  // Wrong prefix byte.
  const badPrefix = Uint8Array.from(kp.publicKey);
  badPrefix[0] = 0x05;
  assert.equal(p256Verify(badPrefix, utf8("m"), sig), false);
});

test("p256 rejects DER-encoded signatures, not just wrong ones", () => {
  // A DER signature is variable-length and typically 70-72 bytes. Accepting it
  // silently would mean two encodings are valid on the same path.
  const kp = generateP256();
  const msg = utf8("encoding discipline");
  const raw = p256Sign(kp.secretKey, msg);

  const derish = new Uint8Array(71);
  derish.set(raw.subarray(0, 64), 0);
  assert.equal(p256Verify(kp.publicKey, msg, derish), false);
  assert.equal(p256Verify(kp.publicKey, msg, raw.subarray(0, 63)), false);
});

test("p256 tampered signatures fail", () => {
  const kp = generateP256();
  const msg = utf8("tamper me");
  const sig = p256Sign(kp.secretKey, msg);

  const flipped = Uint8Array.from(sig);
  flipped[0]! ^= 0x01;
  assert.equal(p256Verify(kp.publicKey, msg, flipped), false);

  const sFlipped = Uint8Array.from(sig);
  sFlipped[63]! ^= 0x01;
  assert.equal(p256Verify(kp.publicKey, msg, sFlipped), false);
});

test("p256 point compression round-trips", () => {
  const kp = generateP256();
  // Compressing an already-compressed point is a no-op.
  assert.deepEqual(p256CompressPoint(kp.publicKey), kp.publicKey);
  // Verification accepts the uncompressed form too, since decompressPoint
  // normalises both.
  const sig = p256Sign(kp.secretKey, utf8("compress"));
  assert.equal(p256Verify(kp.publicKey, utf8("compress"), sig), true);
});

test("p256 and ed25519 keys are not interchangeable", () => {
  // Cross-curve confusion must fail closed rather than throw or half-succeed.
  const p = generateP256();
  const e = generateEd25519();
  const msg = utf8("curve separation");
  const sig = p256Sign(p.secretKey, msg);

  // An Ed25519 public key is 32 bytes — not a valid P-256 point at all.
  assert.equal(p256Verify(e.publicKey, msg, sig), false);
});

test("p256 generates distinct keys across calls", () => {
  const a = generateP256();
  const b = generateP256();
  assert.notDeepEqual(a.secretKey, b.secretKey);
  assert.notDeepEqual(a.publicKey, b.publicKey);
});
