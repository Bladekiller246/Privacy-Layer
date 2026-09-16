/**
 * Verify a Verifiable Credential's issuer signature and validity window.
 * Status (revocation) is checked separately against a fetched status list so
 * this function stays pure and offline-capable.
 */
import type { Json } from "../crypto/canonicalize.js";
import { verifyProof } from "./dataIntegrity.js";
import { decodeDidKeyWithCurve } from "../did/didKey.js";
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

  // Bind the signature to the credential's ISSUER — not to whatever key the
  // proof names. The verificationMethod must be controlled by the issuer, and
  // for did:key issuers (whose key IS their DID) the verification key is derived
  // from `issuer`. Without this, a forger could re-sign arbitrary claims with
  // their own key while naming a trusted issuer DID (self-vouching proof).
  const vmController = proof.verificationMethod.split("#")[0];
  if (vmController !== credential.issuer) {
    return {
      verified: false,
      reason: "proof verificationMethod is not controlled by the credential issuer",
    };
  }

  let issuerKey: Uint8Array;
  if (options.issuerPublicKey) {
    // Resolved out-of-band by the caller (e.g. did:web / did:webvh issuers).
    issuerKey = options.issuerPublicKey;
  } else if (credential.issuer.startsWith("did:key:z")) {
    try {
      // Curve-aware: a did:key issuer may be ed25519 or P-256. verifyProof
      // then enforces that the key size matches the proof's cryptosuite, so a
      // key of the wrong curve is rejected rather than silently mis-verified.
      issuerKey = decodeDidKeyWithCurve(credential.issuer).publicKey;
    } catch (e) {
      return { verified: false, reason: `cannot resolve issuer key: ${(e as Error).message}` };
    }
  } else {
    return {
      verified: false,
      reason: "issuer key unavailable (supply issuerPublicKey for non-did:key issuers)",
    };
  }

  const { proof: _omit, ...document } = credential;
  void _omit;
  const result = verifyProof(document as unknown as Record<string, Json>, proof, issuerKey);
  return result.verified ? { verified: true } : { verified: false, reason: result.reason };
}
