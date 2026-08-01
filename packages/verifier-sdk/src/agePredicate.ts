/**
 * Age predicate verification (ZKP rail) — the counterpart to
 * verifyPresentation's credential/selective-disclosure rail.
 *
 * The verifier learns ONLY the boolean the circuit outputs (age >= threshold)
 * — never the date of birth. There is no `claims` object to leak into
 * anywhere; the single fact that crosses this function's boundary is
 * `qualifies: boolean`.
 */
import {
  verifyPresentationRequest,
  type PresentationRequest,
} from "@privacylayer/core";
import { verifyAgeGteProof, type AgeGteProof } from "@privacylayer/circuits/age-prover";
import { fieldFromString, computeCutoffDays } from "@privacylayer/circuits/age-reference";

export interface AgePredicateResult {
  verified: boolean;
  reason?: string;
  /** true iff the holder's (hidden) DOB satisfies the threshold the request asked for */
  qualifies?: boolean;
}

/** `age_gte_<N>` — the convention this SDK's request builder and this verifier agree on for predicate claims. */
function parseAgeThresholdYears(claim: string): number | undefined {
  const m = /^age_gte_(\d+)$/.exec(claim);
  return m ? Number(m[1]) : undefined;
}

/**
 * Verify a Groth16 age_gte proof against the signed presentation request that
 * asked for it:
 *
 *   1. the request must genuinely be signed by this verifier (rejects
 *      checking a proof against a request nobody here ever issued) and must
 *      not have expired;
 *   2. the request must contain a recognized `age_gte_<N>` predicate claim —
 *      that N is the threshold this verification is actually checking;
 *   3. the Groth16 proof must be cryptographically valid against the pinned
 *      verification key;
 *   4. `cutoffDays` in the proof's public signals must equal what THIS
 *      verifier independently computes for threshold N as of `at` — the
 *      holder does not get to supply their own favorable cutoff. Without
 *      this check a holder could satisfy "age >= 18" by proving against a
 *      self-chosen cutoff far in the future, which any DOB satisfies;
 *   5. `nonce`/`audienceHash` in the public signals must match this exact
 *      request, recomputed via the SAME `fieldFromString` the wallet used —
 *      otherwise a proof made for one verifier/session could be replayed to
 *      another (the predicate rail's equivalent of nonce/audience binding).
 */
export async function verifyAgePredicate(
  assertion: AgeGteProof,
  request: PresentationRequest,
  at: Date = new Date(),
): Promise<AgePredicateResult> {
  const reqCheck = verifyPresentationRequest(request);
  if (!reqCheck.verified) return { verified: false, reason: `request: ${reqCheck.reason}` };
  if (new Date(request.expiresAt) < at) return { verified: false, reason: "request expired" };

  const predicateClaim = request.requested.find((r) => r.predicate)?.claim;
  if (!predicateClaim) return { verified: false, reason: "request has no predicate claim to check the proof against" };
  const thresholdYears = parseAgeThresholdYears(predicateClaim);
  if (thresholdYears === undefined) {
    return { verified: false, reason: `unrecognized age predicate claim '${predicateClaim}'` };
  }

  const { cryptoValid, circuitOutputValid, publicSignals } = await verifyAgeGteProof(assertion.proof, assertion.publicSignals);
  if (!cryptoValid) return { verified: false, reason: "Groth16 proof is invalid" };

  // publicSignals order per age_gte.circom: [valid, cutoffDays, nonce, audienceHash].
  const [, actualCutoffDays, actualNonce, actualAudienceHash] = publicSignals;

  const expectedCutoffDays = String(computeCutoffDays(at, thresholdYears));
  if (actualCutoffDays !== expectedCutoffDays) {
    return {
      verified: false,
      reason: `cutoffDays mismatch: proof was generated for a different age threshold or reference date than requested (expected ${expectedCutoffDays}, got ${actualCutoffDays})`,
    };
  }

  const expectedNonce = fieldFromString(request.nonce);
  if (actualNonce !== expectedNonce) return { verified: false, reason: "nonce mismatch (possible replay)" };

  const expectedAudienceHash = fieldFromString(request.audience);
  if (actualAudienceHash !== expectedAudienceHash) return { verified: false, reason: "audience mismatch (wrong verifier)" };

  return { verified: true, qualifies: circuitOutputValid };
}
