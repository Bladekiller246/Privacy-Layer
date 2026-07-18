/**
 * JS reference for the age_gte circuit.
 *
 * The verifier computes `cutoffDays` here (trusted calendar math), and the
 * circuit proves `dobDays <= cutoffDays` in zero knowledge. Keeping this logic
 * in one place means the reference and the circuit witness are guaranteed to
 * agree — and it is unit-testable without the circom toolchain.
 */

const MS_PER_DAY = 86_400_000;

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
