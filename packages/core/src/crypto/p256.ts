/**
 * ECDSA P-256 (secp256r1 / prime256v1) signatures via Node's built-in crypto.
 *
 * Why a second curve exists at all, when Ed25519 is the better primitive:
 * three separate requirements converge on P-256 and none of them can be met
 * with Ed25519 (docs/14 §4.1).
 *
 *   1. Secure elements — smart cards, NFC credential cards, Android StrongBox —
 *      implement ECDSA P-256 in hardware. Ed25519 support is inconsistent and
 *      frequently absent, so a hardware-held key must be P-256.
 *   2. ISO mdoc / mDL (18013-5) and the OpenID4VC HAIP profile require P-256.
 *      Safari's Digital Credentials API speaks ONLY mdoc.
 *   3. W3C VC Data Integrity's `ecdsa-jcs-2019` suite is P-256.
 *
 * This module mirrors ed25519.ts deliberately: same shape, same argument order,
 * same raw-bytes-in/raw-bytes-out discipline, same reconstruct-KeyObject-on-
 * demand approach. Ed25519 remains the default rail; this is strictly additive.
 *
 * Representation choices, and why:
 *   - secretKey is the raw 32-byte private scalar `d`.
 *   - publicKey is the 33-byte COMPRESSED SEC1 point (0x02/0x03 ‖ x), because
 *     that is what did:key requires normatively.
 *   - Signatures are raw 64-byte r‖s (IEEE P1363), NOT DER. DER signatures are
 *     variable-length and do not interoperate with JOSE/COSE, which is where
 *     these signatures have to land.
 */
import {
  sign as nodeSign,
  verify as nodeVerify,
  createPrivateKey,
  createPublicKey,
  createECDH,
  ECDH,
} from "node:crypto";
import { collectSeed } from "./entropy.js";

export interface P256KeyPair {
  publicKey: Uint8Array; // 33 bytes, compressed SEC1
  secretKey: Uint8Array; // 32-byte private scalar
}

/**
 * DER wrappers for P-256.
 *
 * PKCS#8 carrying an RFC 5915 ECPrivateKey with the OPTIONAL public key
 * OMITTED — which is what makes a fixed-length prefix possible at all. Node
 * derives the public point when asked, so nothing is lost by leaving it out.
 */
const PKCS8_PREFIX = Buffer.from(
  "3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420",
  "hex",
);
/** SPKI up to and including the 0x04 uncompressed-point marker. */
const SPKI_PREFIX = Buffer.from(
  "3059301306072a8648ce3d020106082a8648ce3d03010703420004",
  "hex",
);

/** Order of the P-256 group. A valid private scalar is in [1, n-1]. */
const CURVE_ORDER = BigInt(
  "0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
);

function scalarInRange(seed: Uint8Array): boolean {
  if (seed.length !== 32) return false;
  let d = 0n;
  for (const b of seed) d = (d << 8n) | BigInt(b);
  return d > 0n && d < CURVE_ORDER;
}

/**
 * Node accepts a PKCS#8 built around an out-of-range scalar — including ZERO —
 * without complaint, and only fails later in ways that are hard to attribute.
 * Verified experimentally on Node 22. So the range check is enforced here,
 * once, on the way in: an invalid scalar is never allowed to become a key.
 */
function privateKeyObjectFromSeed(seed: Uint8Array) {
  if (seed.length !== 32) throw new Error("p256 private scalar must be 32 bytes");
  if (!scalarInRange(seed)) {
    throw new Error("p256 private scalar out of range (must be in [1, n-1])");
  }
  const der = Buffer.concat([PKCS8_PREFIX, Buffer.from(seed)]);
  return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

function publicKeyObjectFromRaw(publicKey: Uint8Array) {
  const uncompressed = decompressPoint(publicKey);
  const der = Buffer.concat([SPKI_PREFIX, Buffer.from(uncompressed.subarray(1))]);
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

/**
 * Expand a compressed point to uncompressed form.
 *
 * Recovering y from x is a modular square root over the P-256 prime. Rather
 * than hand-roll that arithmetic on the most security-critical path in the
 * codebase, this defers to Node's own ECDH.convertKey, which also rejects
 * points that are not on the curve — a check we would otherwise have to
 * remember to write ourselves.
 */
function decompressPoint(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length === 65) {
    if (publicKey[0] !== 0x04) throw new Error("p256 uncompressed point must start with 0x04");
    return publicKey;
  }
  if (publicKey.length !== 33) {
    throw new Error("p256 public key must be 33 bytes (compressed) or 65 bytes (uncompressed)");
  }
  if (publicKey[0] !== 0x02 && publicKey[0] !== 0x03) {
    throw new Error("p256 compressed point must start with 0x02 or 0x03");
  }
  // Throws if the point is not on the curve.
  return new Uint8Array(
    ECDH.convertKey(Buffer.from(publicKey), "prime256v1", null as never, null as never, "uncompressed") as Buffer,
  );
}

/** Compress an uncompressed SEC1 point to 33 bytes. */
export function p256CompressPoint(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length === 33) return publicKey;
  return new Uint8Array(
    ECDH.convertKey(Buffer.from(publicKey), "prime256v1", null as never, null as never, "compressed") as Buffer,
  );
}

export function generateP256(): P256KeyPair {
  // Same entropy discipline as Ed25519: the scalar is MIXED from every
  // registered source, never taken from a single generator (see entropy.ts).
  //
  // Unlike Ed25519 — where any 32 bytes is a valid seed — a P-256 scalar must
  // land in [1, n-1]. The rejection probability is around 2^-32, so this loop
  // effectively never runs twice; it exists so that the rare case is CORRECT
  // rather than silently producing an unusable key.
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const secretKey = collectSeed(32);
    if (!scalarInRange(secretKey)) continue;
    return { publicKey: p256PublicFromSeed(secretKey), secretKey };
  }
  throw new Error("p256 key generation failed to produce an in-range scalar");
}

/** Derive the 33-byte compressed public key from a 32-byte private scalar. */
export function p256PublicFromSeed(seed: Uint8Array): Uint8Array {
  if (seed.length !== 32) throw new Error("p256 private scalar must be 32 bytes");
  if (!scalarInRange(seed)) {
    throw new Error("p256 private scalar out of range (must be in [1, n-1])");
  }
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(Buffer.from(seed));
  return new Uint8Array(ecdh.getPublicKey(null as never, "compressed"));
}

export function p256Sign(seed: Uint8Array, message: Uint8Array): Uint8Array {
  const key = privateKeyObjectFromSeed(seed);
  return new Uint8Array(
    nodeSign("sha256", Buffer.from(message), { key, dsaEncoding: "ieee-p1363" }),
  );
}

export function p256Verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    // A raw P1363 signature is exactly 64 bytes. Rejecting other lengths here
    // keeps a DER-encoded signature from being quietly accepted by a verifier
    // that expected the raw form.
    if (signature.length !== 64) return false;
    const key = publicKeyObjectFromRaw(publicKey);
    return nodeVerify(
      "sha256",
      Buffer.from(message),
      { key, dsaEncoding: "ieee-p1363" },
      Buffer.from(signature),
    );
  } catch {
    return false;
  }
}
