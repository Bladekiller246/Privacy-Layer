/**
 * Verify a Verifiable Credential's issuer signature and validity window.
 * Status (revocation) is checked separately against a fetched status list so
 * this function stays pure and offline-capable.
 */
import type { Json } from "../crypto/canonicalize.js";
import { verifyProof } from "./dataIntegrity.js";
import type { VerifiableCredential } from "./types.js";

export interface VerifyCredentialResult {
  verified: boolean;
  reason?: string;
}

export interface VerifyCredentialOptions {
  /** Resolved issuer public key (for did:web/did:webvh issuers). Omit for did:key. */
  issuerPublicKey?: Uint8Array;
  /** Defaults to now(). */
  at?: Date;
}

export function verifyCredential(
  credential: VerifiableCredential,
  options: VerifyCredentialOptions = {},
): VerifyCredentialResult {
  const proof = credential.proof;
  if (!proof) return { verified: false, reason: "credential has no proof" };

  const at = options.at ?? new Date();
  if (credential.validFrom && new Date(credential.validFrom) > at) {
    return { verified: false, reason: "credential not yet valid (validFrom)" };
  }
  if (credential.validUntil && new Date(credential.validUntil) < at) {
    return { verified: false, reason: "credential expired (validUntil)" };
  }

  const { proof: _omit, ...document } = credential;
  void _omit;
  const result = verifyProof(
    document as unknown as Record<string, Json>,
    proof,
    options.issuerPublicKey,
  );
  return result.verified ? { verified: true } : { verified: false, reason: result.reason };
}
