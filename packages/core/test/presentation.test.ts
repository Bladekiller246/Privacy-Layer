import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createHolderKey,
  issueCredential,
  createPresentationRequest,
  verifyPresentationRequest,
  buildPresentation,
  verifyPresentationBinding,
} from "../src/index.js";

function fullSetup() {
  const issuer = createHolderKey();
  const holder = createHolderKey();
  const verifier = createHolderKey();
  const issued = issueCredential({
    issuerDid: issuer.did,
    issuerSeed: issuer.keyPair.secretKey,
    issuerVerificationMethod: issuer.verificationMethod,
    holderDid: holder.did,
    types: ["UniversityDegreeCredential"],
    claims: { degree: "B.Tech" },
  });
  return { issuer, holder, verifier, issued };
}

test("verifier request is signed and verifies", () => {
  const { verifier } = fullSetup();
  const req = createPresentationRequest({
    verifier: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience: "https://verifier.example/callback",
    purpose: "Employment verification",
    requested: [{ claim: "degree", purpose: "Confirm qualification" }],
  });
  assert.equal(verifyPresentationRequest(req).verified, true);
});

test("presentation bound to nonce+audience verifies", () => {
  const { holder, verifier, issued } = fullSetup();
  const req = createPresentationRequest({
    verifier: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience: "https://verifier.example/callback",
    purpose: "Employment verification",
    requested: [{ claim: "degree", purpose: "Confirm qualification" }],
  });
  const vp = buildPresentation({
    holderDid: holder.did,
    holderSeed: holder.keyPair.secretKey,
    holderVerificationMethod: holder.verificationMethod,
    credentials: [issued.credential],
    request: req,
  });
  assert.equal(verifyPresentationBinding(vp, req).verified, true);
});

test("replay to a different verifier (audience) is rejected", () => {
  const { holder, verifier, issued } = fullSetup();
  const attacker = createHolderKey();

  const legitReq = createPresentationRequest({
    verifier: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience: "https://good.example/cb",
    purpose: "p",
    requested: [{ claim: "degree", purpose: "q" }],
  });
  const vp = buildPresentation({
    holderDid: holder.did,
    holderSeed: holder.keyPair.secretKey,
    holderVerificationMethod: holder.verificationMethod,
    credentials: [issued.credential],
    request: legitReq,
  });

  // Attacker crafts their own request with a different audience/nonce and
  // tries to reuse the captured VP.
  const attackerReq = createPresentationRequest({
    verifier: attacker.did,
    verifierSeed: attacker.keyPair.secretKey,
    audience: "https://attacker.example/cb",
    purpose: "p",
    requested: [{ claim: "degree", purpose: "q" }],
  });
  const res = verifyPresentationBinding(vp, attackerReq);
  assert.equal(res.verified, false);
  assert.match(res.reason ?? "", /nonce|audience/);
});

test("expired request is rejected", () => {
  const { holder, verifier, issued } = fullSetup();
  const req = createPresentationRequest({
    verifier: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience: "https://verifier.example/cb",
    purpose: "p",
    requested: [{ claim: "degree", purpose: "q" }],
    ttlSeconds: 1,
  });
  const vp = buildPresentation({
    holderDid: holder.did,
    holderSeed: holder.keyPair.secretKey,
    holderVerificationMethod: holder.verificationMethod,
    credentials: [issued.credential],
    request: req,
  });
  const future = new Date(Date.now() + 5000);
  const res = verifyPresentationBinding(vp, req, future);
  assert.equal(res.verified, false);
  assert.match(res.reason ?? "", /expired/);
});
