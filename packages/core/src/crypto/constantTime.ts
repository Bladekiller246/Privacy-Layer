/**
 * Constant-time secret comparison, shared by every service that gates an
 * admin endpoint behind a bearer token (trust-registry, issuer-service).
 *
 * Hashing both sides first means the buffers compared by `timingSafeEqual`
 * are always the same length (32 bytes), so a raw length mismatch between the
 * provided and expected secret never leaks through `timingSafeEqual`'s own
 * length check before the constant-time comparison even runs.
 */
import { timingSafeEqual } from "node:crypto";
import { sha256Hex } from "./hash.js";
import { utf8 } from "./encoding.js";

export function secretsMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(sha256Hex(utf8(provided)), "hex");
  const b = Buffer.from(sha256Hex(utf8(expected)), "hex");
  return timingSafeEqual(a, b);
}
