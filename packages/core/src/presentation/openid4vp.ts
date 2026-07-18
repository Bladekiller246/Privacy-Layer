/**
 * OpenID4VP-style presentation exchange with nonce + audience binding
 * (02_ARCHITECTURE §5.2). The verifier's request is SIGNED (relying-party
 * accountability, eIDAS-style) and the holder's presentation binds the
 * verifier's `nonce` and `audience` so a captured presentation cannot be
 * replayed to another verifier or reused later (04_SECURITY_HARDENING V4).
 */
import { canonicalize, type Json } from "../crypto/canonicalize.js";
import { utf8, base58btcEncode, base58btcDecode } from "../crypto/encoding.js";
import { randomSalt } from "../crypto/hash.js";
import { ed25519Sign, ed25519Verify } from "../crypto/ed25519.js";
import { decodeDidKey } from "../did/didKey.js";
import { addProof, verifyProof } from "../vc/dataIntegrity.js";
import type { VerifiableCredential, VerifiablePresentation } from "../vc/types.js";

export interface ClaimRequest {
  /** attribute name for selective disclosure, or predicate id e.g. "age_gte_18" */
  claim: string;
  /** purpose per claim — enforces data minimization in the SDK request builder */
  purpose: string;
  predicate?: boolean;
}

export interface PresentationRequest {
  type: "PresentationRequest";
  verifier: string; // verifier DID (registered relying party)
  nonce: string;
  audience: string; // where the presentation may be sent (client_id / origin)
  purpose: string;
  requested: ClaimRequest[];
  issuedAt: string;
  expiresAt: string;
  proofValue?: string; // verifier signature (z-base58btc)
}

export interface CreateRequestParams {
  verifier: string;
  verifierSeed: Uint8Array;
  audience: string;
  purpose: string;
  requested: ClaimRequest[];
  ttlSeconds?: number;
}

function requestSigningBytes(r: PresentationRequest): Uint8Array {
  const { proofValue, ...rest } = r;
  void proofValue;
  return utf8(canonicalize(rest as unknown as Json));
}

export function createPresentationRequest(params: CreateRequestParams): PresentationRequest {
  const now = Date.now();
  const req: PresentationRequest = {
    type: "PresentationRequest",
    verifier: params.verifier,
    nonce: randomSalt(24),
    audience: params.audience,
    purpose: params.purpose,
    requested: params.requested,
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + (params.ttlSeconds ?? 120) * 1000).toISOString(),
  };
  const sig = ed25519Sign(params.verifierSeed, requestSigningBytes(req));
  req.proofValue = `z${base58btcEncode(sig)}`;
  return req;
}

export function verifyPresentationRequest(req: PresentationRequest): { verified: boolean; reason?: string } {
  if (!req.proofValue?.startsWith("z")) return { verified: false, reason: "unsigned request" };
  let verifierKey: Uint8Array;
  try {
    verifierKey = decodeDidKey(req.verifier);
  } catch (e) {
    return { verified: false, reason: `cannot resolve verifier DID: ${(e as Error).message}` };
  }
  const ok = ed25519Verify(verifierKey, requestSigningBytes(req), base58btcDecode(req.proofValue.slice(1)));
  return ok ? { verified: true } : { verified: false, reason: "verifier signature invalid" };
}

export interface BuildPresentationParams {
  holderDid: string;
  holderSeed: Uint8Array;
  holderVerificationMethod: string;
  credentials: VerifiableCredential[];
  request: PresentationRequest;
}

/** Holder builds a VP whose proof is bound to the request nonce + audience. */
export function buildPresentation(params: BuildPresentationParams): VerifiablePresentation {
  const unsigned: VerifiablePresentation = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiablePresentation"],
    holder: params.holderDid,
    verifiableCredential: params.credentials,
  };
  const proof = addProof(unsigned as unknown as Record<string, Json>, {
    seed: params.holderSeed,
    verificationMethod: params.holderVerificationMethod,
    proofPurpose: "authentication",
    challenge: params.request.nonce,
    domain: params.request.audience,
  });
  return { ...unsigned, proof };
}

export interface VerifyPresentationBindingResult {
  verified: boolean;
  reason?: string;
}

/**
 * Verify that the presentation's holder proof is valid AND bound to this
 * request's nonce + audience, and that the request itself has not expired.
 * (Credential-level issuer/status checks are done by the verifier SDK.)
 */
export function verifyPresentationBinding(
  presentation: VerifiablePresentation,
  request: PresentationRequest,
  at: Date = new Date(),
): VerifyPresentationBindingResult {
  const proof = presentation.proof;
  if (!proof) return { verified: false, reason: "presentation has no proof" };
  if (new Date(request.expiresAt) < at) return { verified: false, reason: "request expired" };
  if (proof.challenge !== request.nonce) return { verified: false, reason: "nonce mismatch (possible replay)" };
  if (proof.domain !== request.audience) return { verified: false, reason: "audience mismatch (wrong verifier)" };

  const holderKey = (() => {
    try {
      return decodeDidKey(presentation.holder);
    } catch {
      return undefined;
    }
  })();
  if (!holderKey) return { verified: false, reason: "cannot resolve holder DID" };

  const { proof: _omit, ...document } = presentation;
  void _omit;
  const res = verifyProof(document as unknown as Record<string, Json>, proof, holderKey);
  return res.verified ? { verified: true } : { verified: false, reason: res.reason };
}
