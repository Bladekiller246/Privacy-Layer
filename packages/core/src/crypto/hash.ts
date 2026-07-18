import { createHash, randomBytes as nodeRandomBytes } from "node:crypto";
import { bytesToB64u, utf8 } from "./encoding.js";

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

export function randomBytes(n: number): Uint8Array {
  return new Uint8Array(nodeRandomBytes(n));
}

/** Cryptographically-random URL-safe salt, base64url encoded. */
export function randomSalt(byteLength = 16): string {
  return bytesToB64u(randomBytes(byteLength));
}
