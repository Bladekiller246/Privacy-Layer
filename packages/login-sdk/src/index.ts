/**
 * @privacylayer/login-sdk — DID Auth: "Sign in with your own key" instead of
 * "Sign in with Google".
 *
 * Login is a CHALLENGE-RESPONSE SIGNATURE, not a credential presentation:
 *   1. The relying party (RP) sends a signed, nonce-bound challenge.
 *   2. The wallet proves control of its DID by signing the challenge back
 *      (`Wallet.didAuthRespond` in @privacylayer/wallet/core).
 *   3. The RP verifies the signature, the nonce, and the audience — no
 *      credential, no issuer, no trust registry involved.
 *
 * This is deliberately a THIN profile over the same presentation-binding
 * primitive verifier-sdk uses for credential presentations
 * (`@privacylayer/core`'s `createPresentationRequest` / `buildPresentation` /
 * `verifyPresentationBinding`) — a `PresentationRequest` with zero requested
 * claims, and a `VerifiablePresentation` with zero attached credentials. No
 * new cryptography; login and credential-presentation share one audited
 * binding mechanism.
 *
 * AUTHENTICATION vs AUTHORIZATION: this module answers "who is this DID?"
 * only. It never asks "is this DID allowed to do X?" — that question belongs
 * to verifier-sdk's trust-registry + credential checks, presented as a
 * SEPARATE, later request if the RP needs an attribute (age, role, degree).
 * Don't conflate the two: a successful DID Auth proves control of a key, not
 * membership in any group.
 */
import {
  createPresentationRequest,
  verifyPresentationBinding,
  isAuthorisedDevice,
  type PresentationRequest,
  type VerifiablePresentation,
  type RecoveryPolicy,
} from "@privacylayer/core";

export type { PresentationRequest, VerifiablePresentation } from "@privacylayer/core";

export interface BuildAuthChallengeParams {
  /** the RP's own registered DID (its long-lived identity, not the holder's) */
  verifierDid: string;
  verifierSeed: Uint8Array;
  /** where the response may be sent — origin or client_id, checked on verify */
  audience: string;
  purpose?: string;
  /** challenge lifetime in seconds (default 120, matching verifier-sdk) */
  ttlSeconds?: number;
}

/**
 * Build a signed, single-use login challenge. `requested: []` is the whole
 * trick: it's a `PresentationRequest` that asks for no credential claims —
 * the wallet has nothing to disclose, only a signature to produce.
 */
export function buildAuthChallenge(params: BuildAuthChallengeParams): PresentationRequest {
  return createPresentationRequest({
    verifier: params.verifierDid,
    verifierSeed: params.verifierSeed,
    audience: params.audience,
    purpose: params.purpose ?? "Authenticate this session",
    requested: [],
    ...(params.ttlSeconds !== undefined ? { ttlSeconds: params.ttlSeconds } : {}),
  });
}

export interface DidAuthResult {
  verified: boolean;
  reason?: string;
  /**
   * The authenticated holder DID — use this as the RP's session key once
   * `verified` is true. Absent when verification fails.
   */
  did?: string;
}

/**
 * Verify a DID-Auth response against the challenge that produced it: holder
 * signature valid, bound to this exact `nonce` + `audience`, not expired.
 * Exactly `verifyPresentationBinding` — no credential/issuer/status checks
 * exist to run, because login carries no credential.
 */
export function verifyDidAuth(
  assertion: VerifiablePresentation,
  challenge: PresentationRequest,
  at: Date = new Date(),
): DidAuthResult {
  const result = verifyPresentationBinding(assertion, challenge, at);
  if (!result.verified) {
    return { verified: false, ...(result.reason ? { reason: result.reason } : {}) };
  }
  return { verified: true, did: assertion.holder };
}

export interface DidAuthAccountResult extends DidAuthResult {
  /**
   * The stable account identifier — `policy.subject`. Key the RP's account
   * record on THIS, never on `did`, which is merely whichever authorised device
   * happened to sign in.
   */
  account?: string;
}

/**
 * Verify a DID-Auth response against an account's registered recovery policy
 * (10_DEVICE_LOSS_AND_RECOVERY §3.1).
 *
 * WHY THIS EXISTS. `verifyDidAuth` returns the signing DID, and an RP that
 * stores that DID as the account has built an account which dies with the
 * phone: there is no issuer to re-issue a login, so a lost key is a lost
 * account, permanently. Binding the account to `policy.subject` and accepting
 * any DID in `policy.devices` makes a second device — the cheapest recovery
 * anchor there is — sufficient to survive losing the first.
 *
 * This deliberately does NOT accept a rotation statement inline. Rotation
 * changes who controls an account, so it belongs on its own endpoint with its
 * own nonce, delay and notification (`verifyRotationStatement`), not as a side
 * effect of a login attempt.
 */
export function verifyDidAuthForAccount(
  assertion: VerifiablePresentation,
  challenge: PresentationRequest,
  policy: RecoveryPolicy,
  at: Date = new Date(),
): DidAuthAccountResult {
  const result = verifyDidAuth(assertion, challenge, at);
  if (!result.verified) return result;
  if (!result.did || !isAuthorisedDevice(policy, result.did)) {
    return {
      verified: false,
      reason: "authenticated DID is not an authorised device for this account",
      ...(result.did ? { did: result.did } : {}),
    };
  }
  return { verified: true, did: result.did, account: policy.subject };
}
