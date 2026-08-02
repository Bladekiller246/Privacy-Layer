/**
 * Real Groth16 proving/verification for age_gte — no mocked cryptography.
 * Requires `npm run build && npm run ceremony` to have produced the circuit
 * artifacts (gitignored); skips cleanly if they're absent, matching
 * scripts/prove.mjs's own behavior so this doesn't fail CI before the
 * toolchain is provisioned.
 */
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { buildAgeGteWitness } from "../src/ageReference.js";
import { proveAgeGte, verifyAgeGteProof, ageGteVkeyHash, releaseProverResources } from "../src/ageProver.js";

const here = dirname(fileURLToPath(import.meta.url));
const artifactsBuilt = existsSync(join(here, "..", "build", "age_gte_final.zkey"));

const today = new Date(Date.UTC(2026, 6, 18));

// snarkjs's curve implementation opens a worker-thread pool on first use and
// never closes it on its own — without this, `node --test` hangs after all
// assertions pass because the event loop never drains.
after(async () => {
  await releaseProverResources();
});

test("a genuine proof for a QUALIFYING dob verifies and outputs valid=true", { skip: !artifactsBuilt }, async () => {
  const witness = buildAgeGteWitness(new Date(Date.UTC(2000, 0, 1)), today, 18, "111", "222");
  const { proof, publicSignals } = await proveAgeGte(witness);
  const result = await verifyAgeGteProof(proof, publicSignals);
  assert.equal(result.cryptoValid, true, "the proof itself must be cryptographically valid");
  assert.equal(result.circuitOutputValid, true, "a qualifying DOB must produce valid=1");
});

test("a genuine proof for a NON-qualifying dob still verifies cryptographically, but outputs valid=false", { skip: !artifactsBuilt }, async () => {
  // The circuit proves "I correctly computed the comparator", not "the
  // comparator was true" — a prover can legitimately prove they DON'T
  // qualify. Callers must check circuitOutputValid, not just cryptoValid.
  const witness = buildAgeGteWitness(new Date(Date.UTC(2020, 0, 1)), today, 18, "111", "222");
  const { proof, publicSignals } = await proveAgeGte(witness);
  const result = await verifyAgeGteProof(proof, publicSignals);
  assert.equal(result.cryptoValid, true, "a proof of NOT qualifying is still a valid proof");
  assert.equal(result.circuitOutputValid, false, "an under-threshold DOB must produce valid=0");
});

test("a tampered proof does not verify", { skip: !artifactsBuilt }, async () => {
  const witness = buildAgeGteWitness(new Date(Date.UTC(2000, 0, 1)), today, 18, "111", "222");
  const { proof, publicSignals } = await proveAgeGte(witness);
  const tampered = { ...proof, pi_a: [...proof.pi_a].reverse() };
  const result = await verifyAgeGteProof(tampered, publicSignals);
  assert.equal(result.cryptoValid, false);
});

test("a proof does not verify against publicSignals it wasn't generated for", { skip: !artifactsBuilt }, async () => {
  const witness = buildAgeGteWitness(new Date(Date.UTC(2000, 0, 1)), today, 18, "111", "222");
  const { proof, publicSignals } = await proveAgeGte(witness);
  const swapped = [...publicSignals];
  swapped[2] = "999999"; // claim a different nonce than the proof was bound to
  const result = await verifyAgeGteProof(proof, swapped);
  assert.equal(result.cryptoValid, false, "public signals are part of what the proof commits to, not free-form metadata");
});

/*
 * Adversarial witnesses — the comparator's range assumption.
 *
 * LessEqThan(32) evaluates `in[0] + 2^32 - in[1]` in the field and reads bit 32
 * of the result. Before the Num2Bits range checks landed, a prover could pass a
 * field element near the modulus as the PRIVATE dobDays, wrap that subtraction,
 * and obtain valid=1 with a proof that verified against the real vkey — a
 * forged "over 18". zkFuzz found it in CI run #17; see 07_SECURITY_FIXES.md
 * Fix 8. These two tests fail loudly if the range checks are ever removed.
 */
const BN254_P = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

test("a dobDays outside 32 bits is rejected at witness generation, not proven", { skip: !artifactsBuilt }, async () => {
  const forged = { dobDays: String(BN254_P - 1n), cutoffDays: "14078", nonce: "111", audienceHash: "222" };
  await assert.rejects(
    () => proveAgeGte(forged),
    /Assert Failed/,
    "a wrapped field element must never reach the comparator",
  );
});

test("a cutoffDays outside 32 bits is rejected at witness generation", { skip: !artifactsBuilt }, async () => {
  const forged = { dobDays: "10957", cutoffDays: String(BN254_P - 82n), nonce: "111", audienceHash: "222" };
  await assert.rejects(() => proveAgeGte(forged), /Assert Failed/);
});

test("ageGteVkeyHash is deterministic and looks like a sha256 hex digest", { skip: !artifactsBuilt }, () => {
  const h1 = ageGteVkeyHash();
  const h2 = ageGteVkeyHash();
  assert.equal(h1, h2);
  assert.match(h1, /^[0-9a-f]{64}$/);
});
