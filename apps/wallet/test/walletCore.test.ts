import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createHolderKey,
  issueCredential,
  buildPresentationRequestForTest,
} from "./helpers.js";
import {
  verifyPresentation,
  TrustRegistryClient,
  type PresentationRequest,
} from "@privacylayer/verifier-sdk";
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
  assert.equal(result.verified, true, result.reason);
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
