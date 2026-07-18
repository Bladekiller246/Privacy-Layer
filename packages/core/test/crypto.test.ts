import { test } from "node:test";
import assert from "node:assert/strict";
import {
  generateEd25519,
  ed25519Sign,
  ed25519Verify,
  ed25519PublicFromSeed,
  base58btcEncode,
  base58btcDecode,
  bytesToB64u,
  b64uToBytes,
  aesGcmSeal,
  aesGcmOpen,
  randomBytes,
  utf8,
  canonicalize,
} from "../src/index.js";

test("ed25519 sign/verify round-trips and rejects tampering", () => {
  const kp = generateEd25519();
  const msg = utf8("hello privacylayer");
  const sig = ed25519Sign(kp.secretKey, msg);
  assert.equal(ed25519Verify(kp.publicKey, msg, sig), true);

  const tampered = utf8("hello privacylayerX");
  assert.equal(ed25519Verify(kp.publicKey, tampered, sig), false);

  const otherKp = generateEd25519();
  assert.equal(ed25519Verify(otherKp.publicKey, msg, sig), false);
});

test("public key derives deterministically from seed", () => {
  const kp = generateEd25519();
  const derived = ed25519PublicFromSeed(kp.secretKey);
  assert.deepEqual([...derived], [...kp.publicKey]);
});

test("base58btc round-trips including leading zeros", () => {
  const cases = [
    new Uint8Array([0, 0, 1, 2, 3]),
    new Uint8Array([255, 254, 253]),
    randomBytes(34),
  ];
  for (const c of cases) {
    assert.deepEqual([...base58btcDecode(base58btcEncode(c))], [...c]);
  }
});

test("base64url round-trips", () => {
  const b = randomBytes(40);
  assert.deepEqual([...b64uToBytes(bytesToB64u(b))], [...b]);
});

test("AES-256-GCM seals and opens; tampering fails", () => {
  const key = randomBytes(32);
  const pt = utf8("device secret credential blob");
  const box = aesGcmSeal(key, pt);
  assert.deepEqual([...aesGcmOpen(key, box)], [...pt]);

  const bad = { ...box, tag: bytesToB64u(randomBytes(16)) };
  assert.throws(() => aesGcmOpen(key, bad));
});

test("canonicalize sorts keys and is stable", () => {
  const a = canonicalize({ b: 1, a: 2, c: [3, { z: 1, y: 2 }] });
  const b = canonicalize({ c: [3, { y: 2, z: 1 }], a: 2, b: 1 });
  assert.equal(a, b);
  assert.equal(a, '{"a":2,"b":1,"c":[3,{"y":2,"z":1}]}');
});
