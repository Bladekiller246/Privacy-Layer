import { test } from "node:test";
import assert from "node:assert/strict";
import {
  randomBytes,
  authorityToDidWeb,
  didWebToUrl,
  didWebKeyFromSeed,
  buildDidWebDocument,
  extractKeyFromDidWebDocument,
} from "../src/index.js";

test("authorityToDidWeb: bare domain", () => {
  assert.equal(authorityToDidWeb("kjsomaiya.ac.in"), "did:web:kjsomaiya.ac.in");
});

test("authorityToDidWeb: percent-encodes the port colon", () => {
  assert.equal(authorityToDidWeb("localhost:4001"), "did:web:localhost%3A4001");
});

test("authorityToDidWeb rejects an authority with a path/space/hash", () => {
  assert.throws(() => authorityToDidWeb("example.com/evil"));
  assert.throws(() => authorityToDidWeb("example.com#frag"));
  assert.throws(() => authorityToDidWeb("exa mple.com"));
});

test("didWebToUrl: bare domain resolves to https .well-known", () => {
  assert.equal(didWebToUrl("did:web:kjsomaiya.ac.in"), "https://kjsomaiya.ac.in/.well-known/did.json");
});

test("didWebToUrl: localhost with port resolves to http (dev convenience)", () => {
  assert.equal(didWebToUrl("did:web:localhost%3A4001"), "http://localhost:4001/.well-known/did.json");
});

test("didWebToUrl: path-form DID resolves without .well-known", () => {
  assert.equal(didWebToUrl("did:web:example.com:issuer:main"), "https://example.com/issuer/main/did.json");
});

test("didWebToUrl strips a DID URL fragment before resolving", () => {
  assert.equal(
    didWebToUrl("did:web:kjsomaiya.ac.in#key-1"),
    "https://kjsomaiya.ac.in/.well-known/did.json",
  );
});

test("didWebToUrl rejects non-did:web input", () => {
  assert.throws(() => didWebToUrl("did:key:z6Mk..."));
});

test("didWebKeyFromSeed is deterministic for the same seed+authority", () => {
  const seed = randomBytes(32);
  const a = didWebKeyFromSeed(seed, "kjsomaiya.ac.in");
  const b = didWebKeyFromSeed(seed, "kjsomaiya.ac.in");
  assert.equal(a.did, "did:web:kjsomaiya.ac.in");
  assert.equal(a.did, b.did);
  assert.deepEqual([...a.keyPair.publicKey], [...b.keyPair.publicKey]);
});

test("buildDidWebDocument shape + extractKeyFromDidWebDocument round-trip", () => {
  const seed = randomBytes(32);
  const key = didWebKeyFromSeed(seed, "kjsomaiya.ac.in");
  const doc = buildDidWebDocument(key);

  assert.equal(doc.id, key.did);
  assert.equal(doc.verificationMethod.length, 1);
  assert.equal(doc.verificationMethod[0]!.controller, key.did);
  assert.equal(doc.verificationMethod[0]!.type, "Ed25519VerificationKey2020");
  assert.deepEqual(doc.assertionMethod, [key.verificationMethod]);

  const recovered = extractKeyFromDidWebDocument(doc, key.did);
  assert.deepEqual([...recovered], [...key.keyPair.publicKey]);
});

test("extractKeyFromDidWebDocument rejects an id mismatch (wrong DID served)", () => {
  const key = didWebKeyFromSeed(randomBytes(32), "kjsomaiya.ac.in");
  const doc = buildDidWebDocument(key);
  assert.throws(() => extractKeyFromDidWebDocument(doc, "did:web:evil.com"));
});

test("extractKeyFromDidWebDocument rejects malformed documents", () => {
  assert.throws(() => extractKeyFromDidWebDocument(null, "did:web:x.com"));
  assert.throws(() => extractKeyFromDidWebDocument({ id: "did:web:x.com" }, "did:web:x.com"));
  assert.throws(() =>
    extractKeyFromDidWebDocument({ id: "did:web:x.com", verificationMethod: [] }, "did:web:x.com"),
  );
});
