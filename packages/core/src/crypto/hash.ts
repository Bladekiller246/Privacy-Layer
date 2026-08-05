import { createHash } from "node:crypto";
import { bytesToB64u, utf8 } from "./encoding.js";
import { collectSeed } from "./entropy.js";

export function sha256(data: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha256").update(data).digest());
}

export function sha512(data: Uint8Array): Uint8Array {
  return new Uint8Array(createHash("sha512").update(data).digest());
}

export function sha256Hex(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** SHA-256 of a UTF-8 string, returned as base64url (used by SD-JWT digests). */
export function sha256B64u(input: string): string {
  return bytesToB64u(sha256(utf8(input)));
}

/**
 * Random bytes for nonces, salts and blinding factors.
 *
 * Routed through the same multi-source mixer as key generation (entropy.ts).
 * These are not "just" nonces: a consent-receipt salt with weak entropy makes
 * the blinded transparency log guessable, and a presentation nonce with weak
 * entropy makes replay prediction possible. Same failure class, same defence.
 */
export function randomBytes(n: number): Uint8Array {
  return collectSeed(n);
}

/** Cryptographically-random URL-safe salt, base64url encoded. */
export function randomSalt(byteLength = 16): string {
  return bytesToB64u(randomBytes(byteLength));
}
