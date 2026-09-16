import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createHolderKey,
  issueCredential,
  verifyCredential,
  packSubject,
  selectDisclosures,
  verifyDisclosures,
  addProof,
  verifyProof,
  encodeDidKey,
  generateEd25519,
  generateP256,
  CRYPTOSUITE_EDDSA,
  CRYPTOSUITE_ECDSA,
  type VerifiableCredential,
} from "../src/index.js";

function setup() {
  const issuer = createHolderKey(); // did:key issuer for the test
  const holder = createHolderKey();
  const issued = issueCredential({
    issuerDid: issuer.did,
    issuerSeed: issuer.keyPair.secretKey,
    issuerVerificationMethod: issuer.verificationMethod,
    holderDid: holder.did,
    types: ["UniversityDegreeCredential"],
    claims: {
      degree: "B.Tech Computer Engineering",
      dateOfBirth: "2005-03-14",
      name: "Test Student",
      gpa: 8.7,
    },
    validUntil: new Date(Date.now() + 86400_000).toISOString(),
  });
  return { issuer, holder, issued };
}

test("issued credential verifies against issuer did:key", () => {
  const { issued } = setup();
  const res = verifyCredential(issued.credential);
  assert.equal(res.verified, true, res.reason ?? "expected verification to succeed");
});

test("tampering with a signed credential breaks verification", () => {
  const { issued } = setup();
  const tampered: VerifiableCredential = JSON.parse(JSON.stringify(issued.credential));
  tampered.issuer = "did:key:z6MkfakeIssuer";
  const res = verifyCredential(tampered);
  assert.equal(res.verified, false);
});

test("selective disclosure reveals only chosen claims", () => {
  const { issued } = setup();
  // Holder reveals only `degree`, hides DOB, name, gpa.
  const presented = selectDisclosures(issued.disclosures, ["degree"]);
  const sd = issued.credential.credentialSubject._sd as string[];

  const result = verifyDisclosures(sd, presented);
  assert.equal(result.verified, true, result.reason ?? "expected verification to succeed");
  assert.deepEqual(Object.keys(result.claims), ["degree"]);
  assert.equal(result.claims.degree, "B.Tech Computer Engineering");
});

test("forged disclosure (not in _sd) is rejected", () => {
  const { issued } = setup();
  const sd = issued.credential.credentialSubject._sd as string[];
  const forged = packSubject({ id: "x", gpa: 10.0 }).disclosures[0]!.encoded;
  const result = verifyDisclosures(sd, [forged]);
  assert.equal(result.verified, false);
});

test("expired credential fails the validity window", () => {
  const issuer = createHolderKey();
  const holder = createHolderKey();
  const issued = issueCredential({
    issuerDid: issuer.did,
    issuerSeed: issuer.keyPair.secretKey,
    issuerVerificationMethod: issuer.verificationMethod,
    holderDid: holder.did,
    types: ["TestCredential"],
    claims: { x: 1 },
    validFrom: new Date(Date.now() - 2000).toISOString(),
    validUntil: new Date(Date.now() - 1000).toISOString(),
  });
  const res = verifyCredential(issued.credential);
  assert.equal(res.verified, false);
  assert.match(res.reason ?? "", /expired/);
});

test("_sd digests are sorted (order leaks nothing)", () => {
  const { issued } = setup();
  const sd = issued.credential.credentialSubject._sd as string[];
  const sorted = [...sd].sort();
  assert.deepEqual(sd, sorted);
});

// ── ecdsa-jcs-2019 (P-256) Data Integrity suite ─────────────────────────────

test("data integrity round-trips under both cryptosuites", () => {
  const doc = { hello: "world", n: 42 };

  const e = generateEd25519();
  const eProof = addProof({ ...doc }, {
    seed: e.secretKey,
    verificationMethod: "did:example:e#k",
  });
  assert.equal(eProof.cryptosuite, CRYPTOSUITE_EDDSA, "ed25519 remains the default");
  assert.equal(verifyProof({ ...doc }, eProof, e.publicKey).verified, true);

  const p = generateP256();
  const pProof = addProof({ ...doc }, {
    seed: p.secretKey,
    verificationMethod: "did:example:p#k",
    cryptosuite: CRYPTOSUITE_ECDSA,
  });
  assert.equal(pProof.cryptosuite, CRYPTOSUITE_ECDSA);
  assert.equal(verifyProof({ ...doc }, pProof, p.publicKey).verified, true);
});

test("data integrity detects document tampering under P-256", () => {
  const p = generateP256();
  const proof = addProof({ hello: "world" }, {
    seed: p.secretKey,
    verificationMethod: "did:example:p#k",
    cryptosuite: CRYPTOSUITE_ECDSA,
  });
  const bad = verifyProof({ hello: "WORLD" }, proof, p.publicKey);
  assert.equal(bad.verified, false);
  assert.match(bad.reason ?? "", /signature check failed/);
});

test("a key of the wrong curve is rejected with a diagnosable reason", () => {
  const doc = { a: 1 };
  const p = generateP256();
  const e = generateEd25519();

  const pProof = addProof({ ...doc }, {
    seed: p.secretKey,
    verificationMethod: "did:example:p#k",
    cryptosuite: CRYPTOSUITE_ECDSA,
  });
  // 32-byte ed25519 key offered for an ECDSA proof.
  const r1 = verifyProof({ ...doc }, pProof, e.publicKey);
  assert.equal(r1.verified, false);
  assert.match(r1.reason ?? "", /wrong curve for this suite/);

  const eProof = addProof({ ...doc }, {
    seed: e.secretKey,
    verificationMethod: "did:example:e#k",
  });
  // 33-byte P-256 key offered for an EdDSA proof.
  const r2 = verifyProof({ ...doc }, eProof, p.publicKey);
  assert.equal(r2.verified, false);
  assert.match(r2.reason ?? "", /wrong curve for this suite/);
});

test("swapping the cryptosuite on a signed proof invalidates it", () => {
  // cryptosuite is inside the proof configuration, which is hashed into the
  // signing input — so algorithm substitution cannot survive verification.
  const doc = { a: 1 };
  const p = generateP256();
  const proof = addProof({ ...doc }, {
    seed: p.secretKey,
    verificationMethod: "did:example:p#k",
    cryptosuite: CRYPTOSUITE_ECDSA,
  });
  const swapped = { ...proof, cryptosuite: CRYPTOSUITE_EDDSA };
  assert.equal(verifyProof({ ...doc }, swapped, p.publicKey).verified, false);
});

test("an unknown cryptosuite is rejected, not defaulted", () => {
  const doc = { a: 1 };
  const e = generateEd25519();
  const proof = addProof({ ...doc }, {
    seed: e.secretKey,
    verificationMethod: "did:example:e#k",
  });
  const bogus = { ...proof, cryptosuite: "eddsa-rdfc-2022" };
  const r = verifyProof({ ...doc }, bogus, e.publicKey);
  assert.equal(r.verified, false);
  assert.match(r.reason ?? "", /unsupported cryptosuite/);

  assert.throws(
    () => addProof({ ...doc }, {
      seed: e.secretKey,
      verificationMethod: "did:example:e#k",
      cryptosuite: "made-up-2030" as never,
    }),
    /unsupported cryptosuite/,
  );
});

test("a full credential issued under a P-256 did:key issuer verifies", () => {
  // End-to-end: P-256 issuer DID -> ecdsa-jcs-2019 proof -> verifyCredential
  // resolving the key from the issuer DID, not from the proof.
  const p = generateP256();
  const issuerDid = encodeDidKey(p.publicKey, "p256");
  const holder = createHolderKey();

  const issued = issueCredential({
    issuerDid,
    issuerSeed: p.secretKey,
    issuerVerificationMethod: `${issuerDid}#${issuerDid.slice("did:key:".length)}`,
    holderDid: holder.did,
    types: ["DegreeCredential"],
    claims: { degree: "B.Tech Computer Engineering" },
    cryptosuite: CRYPTOSUITE_ECDSA,
  });

  const result = verifyCredential(issued.credential, {});
  assert.equal(result.verified, true, result.reason ?? "");
});

test("a P-256 issuer cannot be impersonated by re-signing with another key", () => {
  const p = generateP256();
  const issuerDid = encodeDidKey(p.publicKey, "p256");
  const holder = createHolderKey();
  const attacker = generateP256();

  const issued = issueCredential({
    issuerDid,
    issuerSeed: p.secretKey,
    issuerVerificationMethod: `${issuerDid}#${issuerDid.slice("did:key:".length)}`,
    holderDid: holder.did,
    types: ["DegreeCredential"],
    claims: { degree: "B.Tech" },
    cryptosuite: CRYPTOSUITE_ECDSA,
  });

  // Attacker re-signs the same document with their own key, keeping the
  // trusted issuer DID in place.
  const { proof: _drop, ...doc } = issued.credential;
  void _drop;
  const forgedProof = addProof(doc as never, {
    seed: attacker.secretKey,
    verificationMethod: `${issuerDid}#${issuerDid.slice("did:key:".length)}`,
    cryptosuite: CRYPTOSUITE_ECDSA,
  });
  const forged = { ...issued.credential, proof: forgedProof } as VerifiableCredential;

  const result = verifyCredential(forged, {});
  assert.equal(result.verified, false);
});
