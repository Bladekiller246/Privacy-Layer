/**
 * Real Groth16 proving/verification for age_gte — the Node/reference path.
 *
 * Production mobile wallets use a native prover (mopro/rapidsnark) for
 * phone-class performance; this module is what that native path must agree
 * with, and it is what CI/tests exercise directly (snarkjs's WASM prover,
 * fully real — no mocking of the cryptography).
 *
 * Requires the circuit to be built and a phase-2 ceremony run first:
 *   npm run build   -w @privacylayer/circuits
 *   npm run ceremony -w @privacylayer/circuits
 * (build artifacts are gitignored — regenerate them locally; see
 * packages/circuits/README.md)
 */
import { existsSync, readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import type { Groth16Proof } from "snarkjs";
import type { AgeGteWitness } from "./ageReference.js";

const here = dirname(fileURLToPath(import.meta.url));
const BUILD_DIR = join(here, "..", "build");
const WASM_PATH = join(BUILD_DIR, "age_gte_js", "age_gte.wasm");
const ZKEY_PATH = join(BUILD_DIR, "age_gte_final.zkey");
const VKEY_PATH = join(BUILD_DIR, "age_gte_vkey.json");

function assertArtifactsBuilt(): void {
  if (![WASM_PATH, ZKEY_PATH, VKEY_PATH].every(existsSync)) {
    throw new Error(
      "age_gte circuit artifacts not built. Run: npm run build -w @privacylayer/circuits && npm run ceremony -w @privacylayer/circuits",
    );
  }
}

export interface AgeGteProof {
  proof: Groth16Proof;
  /** [valid, cutoffDays, nonce, audienceHash] as decimal-string field elements, per the circuit's declared public inputs/outputs. */
  publicSignals: string[];
}

/** Generate a real Groth16 proof for the age_gte circuit from a witness. */
export async function proveAgeGte(witness: AgeGteWitness): Promise<AgeGteProof> {
  assertArtifactsBuilt();
  const { groth16 } = await import("snarkjs");
  const input = {
    dobDays: witness.dobDays,
    cutoffDays: witness.cutoffDays,
    nonce: witness.nonce,
    audienceHash: witness.audienceHash,
  };
  const { proof, publicSignals } = await groth16.fullProve(input, WASM_PATH, ZKEY_PATH);
  return { proof, publicSignals };
}

export interface AgeGteVerifyResult {
  /** the Groth16 proof itself is well-formed and checks out against the pinned verification key */
  cryptoValid: boolean;
  /** the circuit's own output signal: true iff the (hidden) DOB satisfies age >= threshold */
  circuitOutputValid: boolean;
  publicSignals: string[];
}

/**
 * Verify a Groth16 age_gte proof's cryptographic validity and read its output.
 * Does NOT check nonce/audience binding — that requires the caller's own
 * trusted request context, see verifier-sdk's `verifyAgePredicate`, which
 * wraps this and adds that check (same separation of concerns as
 * `verifyInclusion` taking an external `expectedRoot` rather than trusting a
 * self-reported field).
 */
export async function verifyAgeGteProof(
  proof: Groth16Proof,
  publicSignals: string[],
): Promise<AgeGteVerifyResult> {
  assertArtifactsBuilt();
  const { groth16 } = await import("snarkjs");
  const vkey = JSON.parse(readFileSync(VKEY_PATH, "utf8")) as object;
  const cryptoValid = await groth16.verify(vkey, publicSignals, proof);
  return { cryptoValid, circuitOutputValid: publicSignals[0] === "1", publicSignals };
}

/**
 * SHA-256 of the verification key JSON — this is what gets pinned on-chain
 * (`PrivacyLayerAnchor.pinCircuitVkey`) so a swapped vkey fails closed rather
 * than silently accepting proofs against a different, possibly-compromised
 * circuit.
 */
export function ageGteVkeyHash(): string {
  assertArtifactsBuilt();
  return createHash("sha256").update(readFileSync(VKEY_PATH)).digest("hex");
}

/**
 * Release the WASM/worker-thread pool snarkjs's curve implementation
 * (ffjavascript) opens on first use and caches on `globalThis.curve_bn128`.
 * Node will NOT exit naturally after calling proveAgeGte/verifyAgeGteProof
 * until this runs — call it once, when a process is done with ALL
 * proving/verification for good (a test suite's `after()` hook, or the end
 * of a one-off script). A long-running server should generally never call
 * this: keeping the curve warm between requests is the point there, and
 * server processes don't need to "exit cleanly" the way a script does.
 */
export async function releaseProverResources(): Promise<void> {
  const curve = (globalThis as { curve_bn128?: { terminate: () => Promise<void> } }).curve_bn128;
  if (curve) await curve.terminate();
}
