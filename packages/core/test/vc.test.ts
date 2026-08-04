import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createHolderKey,
  issueCredential,
  verifyCredential,
  packSubject,
  selectDisclosures,
  verifyDisclosures,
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
