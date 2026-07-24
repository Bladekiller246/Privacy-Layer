/**
 * Attack suite — each test mounts a real attack against the real verification
 * pipeline and asserts it is REJECTED, with the reason the pipeline actually
 * produced. These guard the defences documented in:
 *
 *   - vc/verify.ts        (verificationMethod must be controlled by the issuer)
 *   - vc/selectiveDisclosure.ts (disclosure digests must be in the signed `_sd`)
 *   - presentation/openid4vp.ts (nonce + audience binding, request TTL)
 *   - status/statusList.ts      (revocation)
 *
 * Ported from the demo-web attack panel so they run in CI instead of only in a
 * browser demo.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createHolderKey,
  issueCredential,
  buildPresentation,
  selectDisclosures,
  packSubject,
  addProof,
  BitstringStatusList,
  type CredentialStatusRef,
  type VerifiableCredential,
  type Json,
} from "@privacylayer/core";
import {
  buildPresentationRequest,
  verifyPresentation,
  TrustRegistryClient,
  type DisclosedPresentation,
} from "../src/index.js";

const STATUS_URL = "https://issuer.example/status/1";
const STATUS_INDEX = 0;
const AUDIENCE = "https://careers.example/verify";

/** A genuine, verifiable issuance -> presentation over fresh actors, for attacks to perturb. */
function scenario(reveal: string[] = ["degree"], ttlSeconds?: number) {
  const issuer = createHolderKey();
  const holder = createHolderKey();
  const verifier = createHolderKey();

  const status: CredentialStatusRef = {
    id: `${STATUS_URL}#${STATUS_INDEX}`,
    type: "BitstringStatusListEntry",
    statusPurpose: "revocation",
    statusListIndex: String(STATUS_INDEX),
    statusListCredential: STATUS_URL,
  };

  const issued = issueCredential({
    issuerDid: issuer.did,
    issuerSeed: issuer.keyPair.secretKey,
    issuerVerificationMethod: issuer.verificationMethod,
    holderDid: holder.did,
    types: ["UniversityDegreeCredential"],
    claims: { degree: "B.Tech Computer Engineering", dateOfBirth: "2004-05-20", name: "Asha Verma", gpa: 8.7 },
    status,
  });

  const trustRegistry = new TrustRegistryClient({
    version: 1,
    updated: new Date().toISOString(),
    entries: [
      { did: issuer.did, name: "KJ Somaiya", role: "issuer" },
      { did: verifier.did, name: "Placement Co", role: "verifier" },
    ],
  });

  const request = buildPresentationRequest({
    verifierDid: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience: AUDIENCE,
    purpose: "Confirm the candidate's credential",
    claims: reveal.map((c) => ({ claim: c, purpose: "Role eligibility" })),
    ...(ttlSeconds !== undefined ? { ttlSeconds } : {}),
  });

  const disclosed: DisclosedPresentation = {
    presentation: buildPresentation({
      holderDid: holder.did,
      holderSeed: holder.keyPair.secretKey,
      holderVerificationMethod: holder.verificationMethod,
      credentials: [issued.credential],
      request,
    }),
    disclosures: [selectDisclosures(issued.disclosures, reveal)],
  };

  return { issuer, holder, verifier, trustRegistry, request, disclosed };
}

test("attack/forge: credential claiming a trusted issuer but signed with the attacker's key", () => {
  const s = scenario();
  const attacker = createHolderKey();
  const packed = packSubject({ id: s.holder.did, degree: "PhD (forged)", clearance: "TOP SECRET" });

  const unsigned: VerifiableCredential = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiableCredential", "UniversityDegreeCredential"],
    issuer: s.issuer.did, // spoofed: names the trusted issuer
    validFrom: new Date().toISOString(),
    credentialSubject: packed.subject,
    _sd_alg: packed.subject._sd_alg,
  };
  const proof = addProof(unsigned as unknown as Record<string, Json>, {
    seed: attacker.keyPair.secretKey, // ...but signed by the attacker
    verificationMethod: attacker.verificationMethod,
    proofPurpose: "assertionMethod",
  });
  const forged: VerifiableCredential = { ...unsigned, proof };

  const vp = buildPresentation({
    holderDid: s.holder.did,
    holderSeed: s.holder.keyPair.secretKey,
    holderVerificationMethod: s.holder.verificationMethod,
    credentials: [forged],
    request: s.request,
  });
  const disclosed: DisclosedPresentation = {
    presentation: vp,
    disclosures: [packed.disclosures.map((d) => d.encoded)],
  };

  const res = verifyPresentation(disclosed, s.request, { trustRegistry: s.trustRegistry });
  assert.equal(res.verified, false, "a self-vouching proof must never verify");
  assert.match(res.reason ?? "", /verificationMethod is not controlled by the credential issuer/);
});

test("attack/tamper: swapping a disclosed claim for a value the issuer never signed", () => {
  const s = scenario();
  const forgedDisclosure = packSubject({ id: s.holder.did, degree: "M.Tech (tampered)" }).disclosures[0]!.encoded;

  const disclosed: DisclosedPresentation = {
    presentation: s.disclosed.presentation,
    disclosures: [[forgedDisclosure]],
  };

  // requireStatus:false so the run reaches the disclosure stage — this test is
  // about digest checking, not revocation.
  const res = verifyPresentation(disclosed, s.request, {
    trustRegistry: s.trustRegistry,
    requireStatus: false,
  });
  assert.equal(res.verified, false, "a disclosure absent from the signed _sd set must be rejected");
  assert.match(res.reason ?? "", /disclosure digest not in credential/);
});

test("attack/replay: presentation captured for verifier A, replayed to verifier B", () => {
  const s = scenario();
  const otherVerifier = createHolderKey();
  const otherRequest = buildPresentationRequest({
    verifierDid: otherVerifier.did,
    verifierSeed: otherVerifier.keyPair.secretKey,
    audience: "https://evil.example/steal",
    purpose: "replay",
    claims: [{ claim: "degree", purpose: "replay" }],
  });

  const res = verifyPresentation(s.disclosed, otherRequest, { trustRegistry: s.trustRegistry });
  assert.equal(res.verified, false, "nonce/audience binding must stop cross-verifier replay");
  assert.match(res.reason ?? "", /nonce mismatch|audience mismatch/);
});

test("attack/expired: presenting against a request whose TTL has already passed", () => {
  const s = scenario(["degree"], -1); // request expired one second before it was built
  const res = verifyPresentation(s.disclosed, s.request, { trustRegistry: s.trustRegistry });
  assert.equal(res.verified, false, "an expired request must not be honoured");
  assert.match(res.reason ?? "", /request expired/);
});

test("attack/revoked: issuer flips the status bit, holder presents anyway", () => {
  const s = scenario();
  const statusList = new BitstringStatusList();
  statusList.set(STATUS_INDEX, true);

  const res = verifyPresentation(s.disclosed, s.request, {
    trustRegistry: s.trustRegistry,
    statusLists: new Map([[STATUS_URL, statusList]]),
    requireStatus: true,
  });
  assert.equal(res.verified, false, "a revoked credential must be rejected");
  assert.match(res.reason ?? "", /revoked/);
});
