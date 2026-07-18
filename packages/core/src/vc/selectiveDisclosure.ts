/**
 * Hash-based selective disclosure (SD-JWT VC flavour).
 *
 * Each claim becomes a salted disclosure `[salt, name, value]`; only the SHA-256
 * digests are signed into the credential (`_sd`). The holder later reveals the
 * subset of disclosures the verifier requested, and nothing else.
 *
 * IMPORTANT (03_RESEARCH_SURVEY gap G1): this rail is LINKABLE across verifiers
 * because the issuer signature is constant. It is the interop/export rail. The
 * default unlinkable rail is BBS+ derived proofs (see docs). The UI surfaces
 * this distinction to the user.
 */
import type { Json } from "../crypto/canonicalize.js";
import { sha256B64u, randomSalt } from "../crypto/hash.js";
import { bytesToB64u, b64uToBytes, utf8, fromUtf8 } from "../crypto/encoding.js";

export const SD_ALG = "sha-256";

export interface Disclosure {
  salt: string;
  claim: string;
  value: Json;
  /** base64url(JSON.stringify([salt, claim, value])) */
  encoded: string;
  /** sha256 digest of `encoded`, base64url */
  digest: string;
}

export function makeDisclosure(claim: string, value: Json, salt = randomSalt()): Disclosure {
  const encoded = bytesToB64u(utf8(JSON.stringify([salt, claim, value])));
  return { salt, claim, value, encoded, digest: sha256B64u(encoded) };
}

export function decodeDisclosure(encoded: string): Disclosure {
  const arr = JSON.parse(fromUtf8(b64uToBytes(encoded))) as [string, string, Json];
  if (!Array.isArray(arr) || arr.length !== 3) {
    throw new Error("malformed disclosure");
  }
  return { salt: arr[0], claim: arr[1], value: arr[2], encoded, digest: sha256B64u(encoded) };
}

export interface PackedSubject {
  subject: { id?: string; _sd: string[]; _sd_alg?: string };
  disclosures: Disclosure[];
}

/**
 * Convert a plaintext credentialSubject into an SD subject (`_sd` digests) plus
 * the disclosures the holder keeps. `id` (holder binding) is left in clear.
 */
export function packSubject(subject: { id?: string; [k: string]: Json | undefined }): PackedSubject {
  const disclosures: Disclosure[] = [];
  for (const [claim, value] of Object.entries(subject)) {
    if (claim === "id" || value === undefined) continue;
    disclosures.push(makeDisclosure(claim, value));
  }
  // Sort digests so their order leaks nothing about claim identities.
  const _sd = disclosures.map((d) => d.digest).sort();
  const out: PackedSubject = {
    subject: { _sd, _sd_alg: SD_ALG },
    disclosures,
  };
  if (subject.id !== undefined) out.subject.id = subject.id;
  return out;
}

/** Holder side: pick which claims to reveal for a given presentation. */
export function selectDisclosures(all: Disclosure[], reveal: string[]): string[] {
  const wanted = new Set(reveal);
  return all.filter((d) => wanted.has(d.claim)).map((d) => d.encoded);
}

export interface DisclosedResult {
  verified: boolean;
  claims: Record<string, Json>;
  reason?: string;
}

/**
 * Verifier side: given the signed `_sd` set and the encoded disclosures the
 * holder presented, verify each digest is present and reconstruct the claims.
 * Rejects unknown digests (tampering) and duplicates.
 */
export function verifyDisclosures(sd: string[], presented: string[]): DisclosedResult {
  const sdSet = new Set(sd);
  const claims: Record<string, Json> = {};
  const seen = new Set<string>();
  for (const encoded of presented) {
    let d: Disclosure;
    try {
      d = decodeDisclosure(encoded);
    } catch (e) {
      return { verified: false, claims: {}, reason: (e as Error).message };
    }
    if (!sdSet.has(d.digest)) {
      return { verified: false, claims: {}, reason: `disclosure digest not in credential (${d.claim})` };
    }
    if (seen.has(d.digest)) {
      return { verified: false, claims: {}, reason: `duplicate disclosure (${d.claim})` };
    }
    seen.add(d.digest);
    claims[d.claim] = d.value;
  }
  return { verified: true, claims };
}
