/**
 * verifyAgePredicate — real Groth16 proofs (no mocked cryptography), checked
 * against real presentation requests. Skips cleanly if the circuit artifacts
 * haven't been built (gitignored), matching the rest of the circuits test
 * suite's convention.
 *
 * Each test reuses ONE real generated proof where possible (proving takes
 * real, if small, wall-clock time) and varies only the request/claim it's
 * checked against — the interesting behavior here is in the BINDING checks,
 * not in re-proving the same circuit repeatedly.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createHolderKey } from "@privacylayer/core";
import { buildAgeGteWitness, fieldFromString } from "@privacylayer/circuits/age-reference";
import { proveAgeGte, releaseProverResources, type AgeGteProof } from "@privacylayer/circuits/age-prover";
import { buildPresentationRequest, verifyAgePredicate } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const artifactsBuilt = existsSync(join(here, "..", "..", "circuits", "build", "age_gte_final.zkey"));

// See packages/circuits/test/ageProver.test.ts for why this is required.
after(async () => {
  await releaseProverResources();
});

function ageRequest(verifier: ReturnType<typeof createHolderKey>, claim = "age_gte_18", audience = "https://careers.example/verify") {
  return buildPresentationRequest({
    verifierDid: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience,
    purpose: "Confirm the candidate is old enough",
    claims: [{ claim, purpose: "Age gate", predicate: true }],
  });
}

async function proveFor(request: ReturnType<typeof ageRequest>, dob: Date, thresholdYears: number, today = new Date(Date.UTC(2026, 6, 18))): Promise<AgeGteProof> {
  const nonce = fieldFromString(request.nonce);
  const audienceHash = fieldFromString(request.audience);
  const witness = buildAgeGteWitness(dob, today, thresholdYears, nonce, audienceHash);
  return proveAgeGte(witness);
}

test("happy path: a genuine, correctly-bound proof verifies and reports qualifies=true", { skip: !artifactsBuilt }, async () => {
  const verifier = createHolderKey();
  const request = ageRequest(verifier);
  const assertion = await proveFor(request, new Date(Date.UTC(2000, 0, 1)), 18);

  const result = await verifyAgePredicate(assertion, request, new Date(Date.UTC(2026, 6, 18)));
  assert.equal(result.verified, true, result.reason ?? "expected verification to succeed");
  assert.equal(result.qualifies, true);
});

test("a genuine proof of NOT qualifying: verified=true (the proof is real), qualifies=false — callers must check BOTH", { skip: !artifactsBuilt }, async () => {
  const verifier = createHolderKey();
  const request = ageRequest(verifier);
  const assertion = await proveFor(request, new Date(Date.UTC(2020, 0, 1)), 18); // too young

  const result = await verifyAgePredicate(assertion, request, new Date(Date.UTC(2026, 6, 18)));
  assert.equal(result.verified, true, result.reason ?? "expected verification to succeed");
  assert.equal(result.qualifies, false, "an honest proof of not qualifying must not be reported as qualifying");
});

test("attack/replay: a proof bound to verifier A's request is rejected against verifier B's", { skip: !artifactsBuilt }, async () => {
  // Pin `at` explicitly and consistently on both sides, so cutoffDays lines
  // up and the ONLY difference between A and B is nonce/audience — isolating
  // exactly the check this test means to exercise (not the separate
  // cutoffDays-mismatch check, which has its own dedicated test above).
  const at = new Date(Date.UTC(2026, 6, 18));
  const verifierA = createHolderKey();
  const verifierB = createHolderKey();
  const requestA = ageRequest(verifierA, "age_gte_18", "https://a.example/verify");
  const assertion = await proveFor(requestA, new Date(Date.UTC(2000, 0, 1)), 18, at);

  const requestB = ageRequest(verifierB, "age_gte_18", "https://b.example/verify");
  const result = await verifyAgePredicate(assertion, requestB, at);
  assert.equal(result.verified, false);
  assert.match(result.reason ?? "", /nonce mismatch|audience mismatch|request:/);
});

test("a proof generated for a DIFFERENT threshold is rejected — the holder cannot pick a favorable cutoff", { skip: !artifactsBuilt }, async () => {
  // The request asks for age_gte_18, but the proof was built for a
  // threshold of 1 year — cutoffDays therefore reflects a far more
  // permissive cutoff than the request actually asked for.
  const verifier = createHolderKey();
  const request = ageRequest(verifier, "age_gte_18");
  const proofForWrongThreshold = await proveFor(request, new Date(Date.UTC(2020, 0, 1)), 1);

  const result = await verifyAgePredicate(proofForWrongThreshold, request, new Date(Date.UTC(2026, 6, 18)));
  assert.equal(result.verified, false, "a proof for the wrong threshold must not silently pass as the requested one");
  assert.match(result.reason ?? "", /cutoffDays mismatch/);
});

test("attack/expired: a proof is rejected once the request's TTL has passed", { skip: !artifactsBuilt }, async () => {
  const verifier = createHolderKey();
  const request = buildPresentationRequest({
    verifierDid: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience: "https://careers.example/verify",
    purpose: "Age gate",
    claims: [{ claim: "age_gte_18", purpose: "Age gate", predicate: true }],
    ttlSeconds: -1,
  });
  const assertion = await proveFor(request, new Date(Date.UTC(2000, 0, 1)), 18);
  const result = await verifyAgePredicate(assertion, request);
  assert.equal(result.verified, false);
  assert.match(result.reason ?? "", /expired/);
});

test("a request with no predicate claim cannot be used to check an age proof", { skip: !artifactsBuilt }, async () => {
  const verifier = createHolderKey();
  const nonPredicateRequest = buildPresentationRequest({
    verifierDid: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience: "https://careers.example/verify",
    purpose: "test",
    claims: [{ claim: "degree", purpose: "Eligibility" }], // no predicate: true
  });
  const witness = buildAgeGteWitness(new Date(Date.UTC(2000, 0, 1)), new Date(), 18, "1", "2");
  const assertion = await proveAgeGte(witness);
  const result = await verifyAgePredicate(assertion, nonPredicateRequest);
  assert.equal(result.verified, false);
  assert.match(result.reason ?? "", /no predicate claim/);
});
