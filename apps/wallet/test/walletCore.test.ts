import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createHolderKey,
  issueCredential,
  buildPresentationRequestForTest,
  buildAuthChallengeForTest,
} from "./helpers.js";
import {
  verifyPresentation,
  TrustRegistryClient,
  type PresentationRequest,
} from "@privacylayer/verifier-sdk";
import { verifyDidAuth } from "@privacylayer/login-sdk";
import { Wallet } from "../src/walletCore.js";

/** Minimal single-issuer allow-list; verifyPresentation requires one. */
function registryFor(issuerDid: string): TrustRegistryClient {
  return new TrustRegistryClient({
    version: 1,
    updated: new Date().toISOString(),
    entries: [{ did: issuerDid, name: "Test University", role: "issuer" }],
  });
}

test("wallet issues pairwise DIDs per counterparty (no correlation)", () => {
  const wallet = new Wallet();
  const didA = wallet.didFor("did:key:zVerifierA");
  const didB = wallet.didFor("did:key:zVerifierB");
  assert.notEqual(didA, didB);
  // stable per counterparty
  assert.equal(wallet.didFor("did:key:zVerifierA"), didA);
});

test("wallet responds to a request revealing only requested claims + full verify", () => {
  const issuer = createHolderKey();
  const verifier = createHolderKey();
  const wallet = new Wallet();

  const holderDidForIssuer = wallet.didFor(issuer.did);
  const issued = issueCredential({
    issuerDid: issuer.did,
    issuerSeed: issuer.keyPair.secretKey,
    issuerVerificationMethod: issuer.verificationMethod,
    holderDid: holderDidForIssuer,
    types: ["UniversityDegreeCredential"],
    claims: { degree: "B.Tech", gpa: 9.1, name: "Ravi" },
  });
  wallet.storeCredential(issued, holderDidForIssuer);

  const request = buildPresentationRequestForTest(verifier, ["degree"]);
  const response = wallet.respondToRequest(request);

  // The consent receipt is present and hashes to a blinded leaf.
  assert.match(response.receiptLogLeafHex, /^[0-9a-f]{64}$/);

  // This test credential carries no status list, so revocation is opted out.
  const result = verifyPresentation(response.disclosed, request, {
    trustRegistry: registryFor(issuer.did),
    requireStatus: false,
  });
  assert.equal(result.verified, true, result.reason ?? "expected verification to succeed");
  assert.deepEqual(Object.keys(result.claims), ["degree"]);
  assert.equal(result.claims.degree, "B.Tech");
});

test("wallet refuses a request it cannot satisfy", () => {
  const verifier = createHolderKey();
  const wallet = new Wallet();
  const request = buildPresentationRequestForTest(verifier, ["passportNumber"]);
  assert.throws(() => wallet.respondToRequest(request), /no credential/);
});

// attack/forgeRequest: a man-in-the-middle rewrites the request's audience after
// the verifier signed it, to redirect the disclosure to themselves. The wallet
// must authenticate the request BEFORE disclosing anything.
test("wallet refuses a request whose audience was tampered with after signing", () => {
  const issuer = createHolderKey();
  const verifier = createHolderKey();
  const wallet = new Wallet();

  // Store a credential that WOULD satisfy the request, so a rejection can only
  // come from the signature check and not from the "no credential" path.
  const holderDid = wallet.didFor(issuer.did);
  const issued = issueCredential({
    issuerDid: issuer.did,
    issuerSeed: issuer.keyPair.secretKey,
    issuerVerificationMethod: issuer.verificationMethod,
    holderDid,
    types: ["UniversityDegreeCredential"],
    claims: { degree: "B.Tech" },
  });
  wallet.storeCredential(issued, holderDid);

  const request = buildPresentationRequestForTest(verifier, ["degree"]);
  const tampered: PresentationRequest = { ...request, audience: "https://evil.example/callback" };

  assert.throws(
    () => wallet.respondToRequest(tampered),
    /unauthenticated presentation request/,
    "the wallet must not disclose claims off a tampered request",
  );
});

test("age proof witness satisfies dobDays <= cutoffDays when of age", () => {
  const verifier = createHolderKey();
  const wallet = new Wallet();
  const request = buildPresentationRequestForTest(verifier, ["age_gte_18"], true);
  const today = new Date(Date.UTC(2026, 6, 18));
  const witness = wallet.ageProofWitness(verifier.did, new Date(Date.UTC(2000, 0, 1)), 18, request, today);
  assert.ok(Number(witness.dobDays) <= Number(witness.cutoffDays));
  assert.ok(/^[0-9]+$/.test(witness.nonce));
  assert.ok(/^[0-9]+$/.test(witness.audienceHash));
});

// The nonce/audienceHash field-mapping (Poseidon(SHA-256(s)) mod BN254 field)
// replaced a non-cryptographic FNV-style fold that made collisions trivial to
// construct — which would let a Groth16 age proof be replayed to a different
// verifier/session than the one it was bound to. These tests pin the
// properties that actually matter for that binding to hold.
const BN254_FIELD_PRIME =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

test("nonce/audienceHash field mapping is deterministic for the same request", () => {
  const verifier = createHolderKey();
  const wallet = new Wallet();
  const request = buildPresentationRequestForTest(verifier, ["age_gte_18"], true);
  const dob = new Date(Date.UTC(2000, 0, 1));
  const w1 = wallet.ageProofWitness(verifier.did, dob, 18, request);
  const w2 = wallet.ageProofWitness(verifier.did, dob, 18, request);
  assert.equal(w1.nonce, w2.nonce, "the same request nonce must map to the same field element every time");
  assert.equal(w1.audienceHash, w2.audienceHash);
});

test("nonce/audienceHash field mapping stays within the BN254 field", () => {
  const verifier = createHolderKey();
  const wallet = new Wallet();
  const request = buildPresentationRequestForTest(verifier, ["age_gte_18"], true);
  const witness = wallet.ageProofWitness(verifier.did, new Date(Date.UTC(2000, 0, 1)), 18, request);
  assert.ok(BigInt(witness.nonce) < BN254_FIELD_PRIME, "nonce must be a valid field element");
  assert.ok(BigInt(witness.audienceHash) < BN254_FIELD_PRIME, "audienceHash must be a valid field element");
});

test("different requests map to different nonce/audienceHash field elements", () => {
  const verifier = createHolderKey();
  const wallet = new Wallet();
  const dob = new Date(Date.UTC(2000, 0, 1));
  const requestA = buildPresentationRequestForTest(verifier, ["age_gte_18"], true);
  const requestB = buildPresentationRequestForTest(verifier, ["age_gte_18"], true); // fresh nonce
  const witnessA = wallet.ageProofWitness(verifier.did, dob, 18, requestA);
  const witnessB = wallet.ageProofWitness(verifier.did, dob, 18, requestB);
  assert.notEqual(witnessA.nonce, witnessB.nonce, "distinct request nonces must not collide");
});

// DID Auth login (@privacylayer/login-sdk): the wallet's half of "sign in
// with your own key" — no Google, no credential, just proof of DID control.
test("wallet answers a genuine DID Auth login challenge; the RP recovers the holder DID", () => {
  const rp = createHolderKey();
  const wallet = new Wallet();
  const challenge = buildAuthChallengeForTest(rp);

  const assertion = wallet.didAuthRespond(challenge);
  assert.deepEqual(assertion.verifiableCredential, [], "login discloses no credential");

  const result = verifyDidAuth(assertion, challenge);
  assert.equal(result.verified, true, result.reason ?? "expected verification to succeed");
  assert.equal(result.did, wallet.didFor(rp.did), "the RP learns the wallet's pairwise DID for this relationship");
});

test("wallet refuses to answer a login challenge whose audience was tampered with after signing", () => {
  const rp = createHolderKey();
  const wallet = new Wallet();
  const challenge = buildAuthChallengeForTest(rp);
  const tampered: PresentationRequest = { ...challenge, audience: "https://evil.example/login" };

  assert.throws(
    () => wallet.didAuthRespond(tampered),
    /unauthenticated login challenge/,
    "the wallet must authenticate the challenge before signing anything, exactly like respondToRequest()",
  );
});

test("the same wallet presents a STABLE, pairwise DID to the same RP across separate logins", () => {
  const rp = createHolderKey();
  const wallet = new Wallet();

  const challenge1 = buildAuthChallengeForTest(rp);
  const first = verifyDidAuth(wallet.didAuthRespond(challenge1), challenge1);

  const challenge2 = buildAuthChallengeForTest(rp); // a fresh nonce, same RP
  const second = verifyDidAuth(wallet.didAuthRespond(challenge2), challenge2);

  assert.equal(first.verified, true, first.reason ?? "expected verification to succeed");
  assert.equal(second.verified, true, second.reason ?? "expected verification to succeed");
  assert.equal(first.did, second.did, "logins to the same RP must resolve to the same pairwise DID, so sessions persist");
});
