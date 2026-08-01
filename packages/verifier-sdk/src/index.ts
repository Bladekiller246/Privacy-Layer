/**
 * @privacylayer/verifier-sdk
 *
 * The deck's best idea — a ~10-line verifier integration — preserved and
 * hardened. The request builder ENFORCES data minimization (a purpose string
 * per requested claim); the verify pipeline checks, in order:
 *   1. presentation binding (nonce + audience + expiry + holder signature)
 *   2. issuer signature on each credential
 *   3. issuer ∈ signed trust registry
 *   4. credential status (not revoked) against a herd-privacy status list
 *   5. selective-disclosure reconstruction of exactly the requested claims
 */
import {
  createPresentationRequest,
  verifyPresentationBinding,
  verifyCredential,
  verifyDisclosures,
  BitstringStatusList,
  type PresentationRequest,
  type ClaimRequest,
  type VerifiablePresentation,
  type VerifiableCredential,
  type Json,
} from "@privacylayer/core";
import { TrustRegistryClient } from "./trustRegistry.js";

export * from "./trustRegistry.js";
export * from "./didWebResolver.js";
export * from "./agePredicate.js";
export type {
  PresentationRequest,
  ClaimRequest,
  VerifiablePresentation,
} from "@privacylayer/core";

export interface RequestClaim {
  claim: string;
  purpose: string;
  predicate?: boolean;
}

export interface BuildRequestParams {
  verifierDid: string;
  verifierSeed: Uint8Array;
  audience: string;
  purpose: string;
  claims: RequestClaim[];
  ttlSeconds?: number;
}

/**
 * Build a signed, data-minimized presentation request. Throws if any claim
 * lacks a purpose — the SDK will not let a verifier ask for data without
 * declaring why (gap G12; DPDP purpose limitation).
 */
export function buildPresentationRequest(params: BuildRequestParams): PresentationRequest {
  if (params.claims.length === 0) throw new Error("request must ask for at least one claim");
  for (const c of params.claims) {
    if (!c.purpose || c.purpose.trim() === "") {
      throw new Error(`claim '${c.claim}' is missing a purpose (data minimization is enforced)`);
    }
  }
  const requested: ClaimRequest[] = params.claims.map((c) => ({
    claim: c.claim,
    purpose: c.purpose,
    ...(c.predicate ? { predicate: true } : {}),
  }));
  return createPresentationRequest({
    verifier: params.verifierDid,
    verifierSeed: params.verifierSeed,
    audience: params.audience,
    purpose: params.purpose,
    requested,
    ...(params.ttlSeconds ? { ttlSeconds: params.ttlSeconds } : {}),
  });
}

/** Wire object the wallet returns: a VP plus the per-credential disclosures. */
export interface DisclosedPresentation {
  presentation: VerifiablePresentation;
  /** encoded disclosures, aligned by index with presentation.verifiableCredential */
  disclosures: string[][];
}

export interface VerifyOptions {
  /**
   * REQUIRED — issuer trust cannot be skipped.
   *
   * A valid signature only proves that *someone* controls a key. It says
   * nothing about whether that key belongs to an institution the verifier
   * trusts: anyone can generate a key and issue themselves a credential. The
   * registry is what binds a key to a real issuer, so it is not optional.
   */
  trustRegistry: TrustRegistryClient;
  /** Preloaded status lists keyed by statusListCredential URL. */
  statusLists?: Map<string, BitstringStatusList>;
  /**
   * Require revocation to be *determinable*. DEFAULTS TO TRUE (fail closed).
   *
   * When true, a credential is rejected unless it declares a
   * `credentialStatus` AND the matching list was supplied in `statusLists` —
   * otherwise "not revoked" would be an assumption rather than a check. Set
   * false only if you knowingly accept credentials whose revocation state you
   * cannot see.
   */
  requireStatus?: boolean;
  at?: Date;
}

export interface CredentialCheck {
  issuer: string;
  signatureValid: boolean;
  issuerTrusted: boolean | "unchecked";
  statusRevoked: boolean | "unchecked";
  claims: Record<string, Json>;
}

export interface VerifyResult {
  verified: boolean;
  reason?: string;
  /** union of all disclosed claims across credentials */
  claims: Record<string, Json>;
  perCredential: CredentialCheck[];
}

export function verifyPresentation(
  disclosed: DisclosedPresentation,
  request: PresentationRequest,
  options: VerifyOptions,
): VerifyResult {
  // Fail closed. TypeScript makes `trustRegistry` mandatory, but this SDK is
  // consumed from plain JS too — and a verifier that silently skipped issuer
  // trust would accept a self-issued credential as readily as a real one.
  if (!options?.trustRegistry) {
    return {
      verified: false,
      reason:
        "verifyPresentation requires options.trustRegistry — issuer trust cannot be skipped",
      claims: {},
      perCredential: [],
    };
  }

  const at = options.at ?? new Date();
  const perCredential: CredentialCheck[] = [];
  const allClaims: Record<string, Json> = {};

  // 1. Binding: nonce + audience + expiry + holder proof.
  const binding = verifyPresentationBinding(disclosed.presentation, request, at);
  if (!binding.verified) {
    return { verified: false, reason: `binding: ${binding.reason}`, claims: {}, perCredential };
  }

  const creds = disclosed.presentation.verifiableCredential;
  for (let i = 0; i < creds.length; i++) {
    const cred = creds[i]!;
    const check = verifyOneCredential(cred, disclosed.disclosures[i] ?? [], options, at);
    perCredential.push(check.summary);
    if (!check.ok) {
      return { verified: false, reason: check.reason, claims: {}, perCredential };
    }
    Object.assign(allClaims, check.summary.claims);
  }

  // 5b. Ensure every requested (non-predicate) claim was actually disclosed.
  for (const req of request.requested) {
    if (req.predicate) continue; // predicate proofs are verified via the ZK rail
    if (!(req.claim in allClaims)) {
      return {
        verified: false,
        reason: `requested claim '${req.claim}' was not disclosed`,
        claims: {},
        perCredential,
      };
    }
  }

  return { verified: true, claims: allClaims, perCredential };
}

interface OneResult {
  ok: boolean;
  reason?: string;
  summary: CredentialCheck;
}

function verifyOneCredential(
  cred: VerifiableCredential,
  disclosures: string[],
  options: VerifyOptions,
  at: Date,
): OneResult {
  const issuer = cred.issuer;
  const summary: CredentialCheck = {
    issuer,
    signatureValid: false,
    issuerTrusted: "unchecked",
    statusRevoked: "unchecked",
    claims: {},
  };

  // 2. Issuer signature.
  const issuerKey = options.trustRegistry.resolveIssuerKey(issuer);
  const sig = verifyCredential(cred, {
    ...(issuerKey ? { issuerPublicKey: issuerKey } : {}),
    at,
  });
  summary.signatureValid = sig.verified;
  if (!sig.verified) return { ok: false, reason: `issuer signature: ${sig.reason}`, summary };

  // 3. Trust registry.
  const trusted = options.trustRegistry.isTrustedIssuer(issuer);
  summary.issuerTrusted = trusted;
  if (!trusted) return { ok: false, reason: `issuer '${issuer}' not in trust registry`, summary };

  // 4. Status (revocation) — fail closed unless explicitly opted out.
  const requireStatus = options.requireStatus !== false;
  const status = cred.credentialStatus;
  if (!status) {
    if (requireStatus) {
      return {
        ok: false,
        reason: "credential declares no revocation status (pass requireStatus:false to accept)",
        summary,
      };
    }
  } else {
    const list = options.statusLists?.get(status.statusListCredential);
    if (!list) {
      if (requireStatus) {
        return {
          ok: false,
          reason: `status list '${status.statusListCredential}' not supplied (pass requireStatus:false to skip)`,
          summary,
        };
      }
    } else {
      const revoked = list.get(Number(status.statusListIndex));
      summary.statusRevoked = revoked;
      if (revoked) return { ok: false, reason: "credential is revoked", summary };
    }
  }

  // 5. Selective-disclosure reconstruction.
  const sd = (cred.credentialSubject._sd as string[] | undefined) ?? [];
  const disclosedResult = verifyDisclosures(sd, disclosures);
  if (!disclosedResult.verified) {
    return { ok: false, reason: `disclosure: ${disclosedResult.reason}`, summary };
  }
  summary.claims = disclosedResult.claims;

  return { ok: true, summary };
}
