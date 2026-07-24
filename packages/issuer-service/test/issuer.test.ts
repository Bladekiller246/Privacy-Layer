/**
 * Stable issuer key (audit "Fix 4").
 *
 * Without a persistent seed the issuer mints a fresh key — and a new DID — on
 * every restart, which invalidates every credential it ever issued and drops it
 * out of the trust registry. These tests pin the two behaviours that matter:
 * a fixed seed reproduces the DID, and the env resolver fails loud rather than
 * silently falling back to an ephemeral key in production.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, bytesToHex } from "@privacylayer/core";
import { IssuerService, resolveIssuerSeed } from "../src/issuer.js";

test("a fixed seed reproduces the same issuer DID (survives a restart)", () => {
  const seed = randomBytes(32);
  const a = new IssuerService({ name: "KJ Somaiya", baseUrl: "https://issuer.demo", issuerSeed: seed });
  const b = new IssuerService({ name: "KJ Somaiya", baseUrl: "https://issuer.demo", issuerSeed: seed });
  assert.equal(a.did, b.did, "same seed must reproduce the same DID");
});

test("no seed yields an ephemeral DID — the restart hazard the seed fixes", () => {
  const a = new IssuerService({ name: "x", baseUrl: "https://issuer.demo" });
  const b = new IssuerService({ name: "x", baseUrl: "https://issuer.demo" });
  assert.notEqual(a.did, b.did, "two ephemeral issuers must differ");
});

test("resolveIssuerSeed: a valid 64-char hex string decodes to the 32-byte seed", () => {
  const seed = randomBytes(32);
  assert.deepEqual(resolveIssuerSeed({ ISSUER_SEED: bytesToHex(seed) }), seed);
});

test("resolveIssuerSeed: absent in dev/test returns undefined (ephemeral fallback)", () => {
  assert.equal(resolveIssuerSeed({ NODE_ENV: "development" }), undefined);
  assert.equal(resolveIssuerSeed({}), undefined);
});

test("resolveIssuerSeed: absent in production throws (fail loud)", () => {
  assert.throws(() => resolveIssuerSeed({ NODE_ENV: "production" }), /required in production/);
});

test("resolveIssuerSeed: malformed hex throws instead of silently going ephemeral", () => {
  assert.throws(() => resolveIssuerSeed({ ISSUER_SEED: "not-a-valid-hex-seed" }), /64 hex/);
  assert.throws(() => resolveIssuerSeed({ ISSUER_SEED: "abcd" }), /64 hex/); // too short
});
