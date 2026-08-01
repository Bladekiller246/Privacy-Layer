/**
 * JS reference for the age_gte circuit.
 *
 * The verifier computes `cutoffDays` here (trusted calendar math), and the
 * circuit proves `dobDays <= cutoffDays` in zero knowledge. Keeping this logic
 * in one place means the reference and the circuit witness are guaranteed to
 * agree — and it is unit-testable without the circom toolchain.
 */
import { createHash } from "node:crypto";
import { poseidon1 } from "poseidon-lite";

const MS_PER_DAY = 86_400_000;

// The BN254 scalar field modulus circom/circomlib circuits are compiled
// against — matches poseidon-lite's own internal field exactly.
const BN254_FIELD_PRIME =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/**
 * Map an arbitrary-length string to a BN254-safe field element (decimal
 * string), for binding a request's nonce/audience into age_gte's public
 * inputs. SHA-256 compresses arbitrary-length input with a real cryptographic
 * hash and is reduced mod the field prime; Poseidon over that single field
 * element produces the value that actually enters the circuit's public-input
 * space, using the SAME hash family set_membership.circom already uses
 * in-circuit — not a separate, unaudited construction.
 *
 * SHARED between the wallet (which builds the witness) and the verifier
 * (which must independently recompute this to check the proof's public
 * signals are bound to ITS OWN request, not replayed from another session) —
 * they must never drift into two different implementations.
 */
export function fieldFromString(s: string): string {
  const digest = createHash("sha256").update(s, "utf8").digest("hex");
  const reduced = BigInt(`0x${digest}`) % BN254_FIELD_PRIME;
  return poseidon1([reduced]).toString();
}

/** Whole days since the Unix epoch for the calendar date (UTC) of `date`. */
export function toEpochDays(date: Date): number {
  return Math.floor(
    Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()) / MS_PER_DAY,
  );
}

/**
 * The latest date-of-birth (as epoch days) that still satisfies
 * age >= thresholdYears as of `today`. Subtracting years via the Date API
 * handles leap days correctly (Feb 29 → Feb 28/Mar 1 per JS normalization).
 */
export function computeCutoffDays(today: Date, thresholdYears: number): number {
  const cutoff = new Date(
    Date.UTC(today.getUTCFullYear() - thresholdYears, today.getUTCMonth(), today.getUTCDate()),
  );
  return toEpochDays(cutoff);
}

/** Reference predicate: true iff the holder is at least `thresholdYears` old. */
export function ageGtePredicate(dob: Date, today: Date, thresholdYears: number): boolean {
  return toEpochDays(dob) <= computeCutoffDays(today, thresholdYears);
}

export interface AgeGteWitness {
  /** private */
  dobDays: string;
  /** public */
  cutoffDays: string;
  /** public */
  nonce: string;
  /** public */
  audienceHash: string;
}

/**
 * Build the exact witness the age_gte circuit expects. `nonce` and
 * `audienceHash` must be field elements (decimal strings) derived from the
 * verifier's presentation request (see verifier-sdk).
 */
export function buildAgeGteWitness(
  dob: Date,
  today: Date,
  thresholdYears: number,
  nonce: string,
  audienceHash: string,
): AgeGteWitness {
  return {
    dobDays: String(toEpochDays(dob)),
    cutoffDays: String(computeCutoffDays(today, thresholdYears)),
    nonce,
    audienceHash,
  };
}
