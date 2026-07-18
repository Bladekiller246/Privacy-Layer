import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createHolderKey,
  issueCredential,
  buildPresentation,
  selectDisclosures,
  BitstringStatusList,
  type CredentialStatusRef,
} from "@privacylayer/core";
import {
  buildPresentationRequest,
  verifyPresentation,
  TrustRegistryClient,
  type DisclosedPresentation,
  type TrustRegistrySnapshot,
} from "../src/index.js";

const STATUS_URL = "https://issuer.example/status/1";

function scenario(opts: { revokedIndex?: number } = {}) {
  const issuer = createHolderKey();
  const holder = createHolderKey();
  const verifier = createHolderKey();

  const status: CredentialStatusRef = {
    id: `${STATUS_URL}#7`,
    type: "BitstringStatusListEntry",
    statusPurpose: "revocation",
    statusListIndex: "7",
    statusListCredential: STATUS_URL,
  };

  const issued = issueCredential({
    issuerDid: issuer.did,
    issuerSeed: issuer.keyPair.secretKey,
    issuerVerificationMethod: issuer.verificationMethod,
    holderDid: holder.did,
    types: ["UniversityDegreeCredential"],
    claims: { degree: "B.Tech Computer Engineering", gpa: 8.7, name: "Asha" },
    status,
  });

  const registry: TrustRegistrySnapshot = {
    version: 1,
    updated: new Date().toISOString(),
    entries: [
      { did: issuer.did, name: "KJ Somaiya", role: "issuer" },
      { did: verifier.did, name: "Placement Co", role: "verifier" },
    ],
  };
  const trustRegistry = new TrustRegistryClient(registry);

  const statusList = new BitstringStatusList();
  if (opts.revokedIndex !== undefined) statusList.set(opts.revokedIndex, true);
  const statusLists = new Map([[STATUS_URL, statusList]]);

  const request = buildPresentationRequest({
    verifierDid: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience: "https://careers.example/verify",
    purpose: "Confirm the candidate's degree",
    claims: [{ claim: "degree", purpose: "Role eligibility" }],
  });

  const vp = buildPresentation({
    holderDid: holder.did,
    holderSeed: holder.keyPair.secretKey,
    holderVerificationMethod: holder.verificationMethod,
    credentials: [issued.credential],
    request,
  });

  const disclosed: DisclosedPresentation = {
    presentation: vp,
    disclosures: [selectDisclosures(issued.disclosures, ["degree"])],
  };

  return { disclosed, request, trustRegistry, statusLists, issuer, verifier };
}

test("happy path: verifies and discloses only the degree", () => {
  const s = scenario();
  const res = verifyPresentation(s.disclosed, s.request, {
    trustRegistry: s.trustRegistry,
    statusLists: s.statusLists,
    requireStatus: true,
  });
  assert.equal(res.verified, true, res.reason);
  assert.deepEqual(Object.keys(res.claims), ["degree"]);
  assert.equal(res.claims.degree, "B.Tech Computer Engineering");
  assert.equal(res.perCredential[0]!.issuerTrusted, true);
  assert.equal(res.perCredential[0]!.statusRevoked, false);
});

test("revoked credential is rejected", () => {
  const s = scenario({ revokedIndex: 7 });
  const res = verifyPresentation(s.disclosed, s.request, {
    trustRegistry: s.trustRegistry,
    statusLists: s.statusLists,
    requireStatus: true,
  });
  assert.equal(res.verified, false);
  assert.match(res.reason ?? "", /revoked/);
});

test("untrusted issuer is rejected", () => {
  const s = scenario();
  const emptyRegistry = new TrustRegistryClient({ version: 1, updated: "", entries: [] });
  const res = verifyPresentation(s.disclosed, s.request, {
    trustRegistry: emptyRegistry,
  });
  assert.equal(res.verified, false);
  assert.match(res.reason ?? "", /trust registry/);
});

test("data minimization: request without purpose throws", () => {
  const verifier = createHolderKey();
  assert.throws(
    () =>
      buildPresentationRequest({
        verifierDid: verifier.did,
        verifierSeed: verifier.keyPair.secretKey,
        audience: "https://x/y",
        purpose: "p",
        claims: [{ claim: "degree", purpose: "" }],
      }),
    /purpose/,
  );
});

test("holder cannot hide a requested claim (must disclose degree)", () => {
  const issuer = createHolderKey();
  const holder = createHolderKey();
  const verifier = createHolderKey();
  const issued = issueCredential({
    issuerDid: issuer.did,
    issuerSeed: issuer.keyPair.secretKey,
    issuerVerificationMethod: issuer.verificationMethod,
    holderDid: holder.did,
    types: ["UniversityDegreeCredential"],
    claims: { degree: "B.Tech", gpa: 9.0 },
  });
  const request = buildPresentationRequest({
    verifierDid: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience: "https://a/b",
    purpose: "p",
    claims: [{ claim: "degree", purpose: "eligibility" }],
  });
  const vp = buildPresentation({
    holderDid: holder.did,
    holderSeed: holder.keyPair.secretKey,
    holderVerificationMethod: holder.verificationMethod,
    credentials: [issued.credential],
    request,
  });
  // Holder discloses NOTHING.
  const disclosed: DisclosedPresentation = { presentation: vp, disclosures: [[]] };
  const res = verifyPresentation(disclosed, request);
  assert.equal(res.verified, false);
  assert.match(res.reason ?? "", /not disclosed/);
});
