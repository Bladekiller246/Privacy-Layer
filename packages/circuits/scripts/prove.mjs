#!/usr/bin/env node
/**
 * Generate and verify a real Groth16 age_gte proof end-to-end.
 * Requires the circuit to be built + the ceremony run first:
 *
 *   npm run build   -w @privacylayer/circuits
 *   npm run ceremony -w @privacylayer/circuits
 *   npm run prove   -w @privacylayer/circuits
 *
 * If the artifacts are missing it prints instructions and exits 0 (so it is
 * safe to call from CI before the toolchain is provisioned).
 */
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const build = join(here, "..", "build");
const wasm = join(build, "age_gte_js", "age_gte.wasm");
const zkey = join(build, "age_gte_final.zkey");
const vkeyPath = join(build, "age_gte_vkey.json");

if (![wasm, zkey, vkeyPath].every(existsSync)) {
  console.log("age_gte artifacts not built yet. Run build.sh + ceremony.sh first.");
  console.log("Skipping live proof (this is expected before the toolchain is set up).");
  process.exit(0);
}

const { groth16 } = await import("snarkjs");
const { readFileSync } = await import("node:fs");

// Holder DOB 2000-01-01; today 2026-07-18; threshold 18. Qualifies.
const MS = 86400000;
const dobDays = Math.floor(Date.UTC(2000, 0, 1) / MS);
const cutoffDays = Math.floor(Date.UTC(2026 - 18, 6, 18) / MS);

const input = {
  dobDays: String(dobDays),
  cutoffDays: String(cutoffDays),
  nonce: "1234567890",
  audienceHash: "9876543210",
};

console.log("Generating proof for input:", input);
const { proof, publicSignals } = await groth16.fullProve(input, wasm, zkey);

const vkey = JSON.parse(readFileSync(vkeyPath, "utf8"));
const ok = await groth16.verify(vkey, publicSignals, proof);

// publicSignals[0] is the circuit output `valid`.
console.log("public signals:", publicSignals);
console.log("proof verifies:", ok, "| age>=18:", publicSignals[0] === "1");
process.exit(ok && publicSignals[0] === "1" ? 0 : 1);
