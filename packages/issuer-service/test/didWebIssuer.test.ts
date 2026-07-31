/**
 * Fix 3 — did:web issuer identity. An issuer configured for did:web proves
 * control of a domain (it must serve a matching DID Document from it) rather
 * than merely asserting a self-generated did:key.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { randomBytes, extractKeyFromDidWebDocument } from "@privacylayer/core";
import { IssuerService } from "../src/issuer.js";

test("did:web mode: DID is domain-derived, not self-generated", () => {
  const seed = randomBytes(32);
  const issuer = new IssuerService({
    name: "KJ Somaiya",
    baseUrl: "https://issuer.demo",
    issuerSeed: seed,
    didMethod: "web",
    didWebAuthority: "kjsomaiya.ac.in",
  });
  assert.equal(issuer.did, "did:web:kjsomaiya.ac.in");
});

test("did:web mode requires a persistent seed — an identity bound to a domain cannot be ephemeral", () => {
  assert.throws(
    () =>
      new IssuerService({
        name: "x",
        baseUrl: "https://issuer.demo",
        didMethod: "web",
        didWebAuthority: "kjsomaiya.ac.in",
        // no issuerSeed
      }),
    /require a persistent issuerSeed/,
  );
});

test("did:web mode requires an authority", () => {
  assert.throws(
    () =>
      new IssuerService({
        name: "x",
        baseUrl: "https://issuer.demo",
        issuerSeed: randomBytes(32),
        didMethod: "web",
        // no didWebAuthority
      }),
    /require didWebAuthority/,
  );
});

test("did:key mode (default) exposes no didWebDocument", () => {
  const issuer = new IssuerService({ name: "x", baseUrl: "https://issuer.demo", issuerSeed: randomBytes(32) });
  assert.match(issuer.did, /^did:key:/);
  assert.equal(issuer.didWebDocument, undefined);
});

test("did:web mode's served document contains a key that resolves back to the issuer's own signing key", () => {
  const seed = randomBytes(32);
  const issuer = new IssuerService({
    name: "KJ Somaiya",
    baseUrl: "https://issuer.demo",
    issuerSeed: seed,
    didMethod: "web",
    didWebAuthority: "kjsomaiya.ac.in",
  });

  const doc = issuer.didWebDocument!;
  assert.equal(doc.id, issuer.did);

  // This is the exact check a verifier's resolver performs against a fetched
  // document — proving the served document actually authenticates this issuer.
  const recoveredKey = extractKeyFromDidWebDocument(doc, issuer.did);
  assert.deepEqual([...recoveredKey], [...issuer.key.keyPair.publicKey]);
});

test("same seed + same authority reproduces the same did:web identity (restart-stable, Fix 4 + Fix 3 together)", () => {
  const seed = randomBytes(32);
  const a = new IssuerService({
    name: "x",
    baseUrl: "https://issuer.demo",
    issuerSeed: seed,
    didMethod: "web",
    didWebAuthority: "kjsomaiya.ac.in",
  });
  const b = new IssuerService({
    name: "x",
    baseUrl: "https://issuer.demo",
    issuerSeed: seed,
    didMethod: "web",
    didWebAuthority: "kjsomaiya.ac.in",
  });
  assert.equal(a.did, b.did);
  assert.deepEqual(a.didWebDocument, b.didWebDocument);
});
