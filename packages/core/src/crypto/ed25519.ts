/**
 * Ed25519 signatures via Node's built-in crypto (no external dependency).
 *
 * We keep keys as raw bytes so they serialize cleanly and can be wrapped by a
 * device secure-enclave key at rest. KeyObjects are reconstructed on demand
 * from the standard PKCS#8 / SPKI DER wrappers for Ed25519.
 *
 * secretKey is the 32-byte Ed25519 seed. publicKey is the raw 32-byte point.
 */
import {
  sign as nodeSign,
  verify as nodeVerify,
  createPrivateKey,
  createPublicKey,
} from "node:crypto";
import { collectSeed } from "./entropy.js";

export interface Ed25519KeyPair {
  publicKey: Uint8Array; // 32 bytes
  secretKey: Uint8Array; // 32-byte seed
}

// DER wrappers for Ed25519 (RFC 8410).
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function privateKeyObjectFromSeed(seed: Uint8Array) {
  if (seed.length !== 32) throw new Error("ed25519 seed must be 32 bytes");
  const der = Buffer.concat([PKCS8_PREFIX, Buffer.from(seed)]);
  return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

function publicKeyObjectFromRaw(publicKey: Uint8Array) {
  if (publicKey.length !== 32) throw new Error("ed25519 public key must be 32 bytes");
  const der = Buffer.concat([SPKI_PREFIX, Buffer.from(publicKey)]);
  return createPublicKey({ key: der, format: "der", type: "spki" });
}

export function generateEd25519(): Ed25519KeyPair {
  // The seed is MIXED from every registered entropy source rather than taken
  // from one generator (see entropy.ts). Coldcard's 2026 loss came from a
  // single source silently dropping off the code path while still producing
  // well-formed keys; mixing means one sound source is enough to keep a key
  // strong, and fewer than two sources refuses to produce a key at all.
  //
  // Note this also replaces the old generateKeyPairSync + JWK export dance:
  // deriving the public key from the seed is fewer moving parts on the most
  // security-critical path in the codebase.
  const secretKey = collectSeed(32);
  return { publicKey: ed25519PublicFromSeed(secretKey), secretKey };
}

/** Derive the public key from a 32-byte seed. */
export function ed25519PublicFromSeed(seed: Uint8Array): Uint8Array {
  const priv = privateKeyObjectFromSeed(seed);
  const pub = createPublicKey(priv);
  const der = pub.export({ type: "spki", format: "der" });
  return new Uint8Array(der.subarray(der.length - 32));
}

export function ed25519Sign(seed: Uint8Array, message: Uint8Array): Uint8Array {
  const key = privateKeyObjectFromSeed(seed);
  return new Uint8Array(nodeSign(null, Buffer.from(message), key));
}

export function ed25519Verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  try {
    const key = publicKeyObjectFromRaw(publicKey);
    return nodeVerify(null, Buffer.from(message), key, Buffer.from(signature));
  } catch {
    return false;
  }
}
