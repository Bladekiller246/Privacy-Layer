import {
  createHolderKey as coreCreateHolderKey,
  issueCredential as coreIssue,
} from "@privacylayer/core";
import { buildPresentationRequest, type PresentationRequest } from "@privacylayer/verifier-sdk";
import { buildAuthChallenge } from "@privacylayer/login-sdk";
import type { HolderKey } from "@privacylayer/core";

export const createHolderKey = coreCreateHolderKey;
export const issueCredential = coreIssue;

export function buildAuthChallengeForTest(rp: HolderKey, audience = "https://app.example/login"): PresentationRequest {
  return buildAuthChallenge({ verifierDid: rp.did, verifierSeed: rp.keyPair.secretKey, audience });
}

export function buildPresentationRequestForTest(
  verifier: HolderKey,
  claims: string[],
  predicate = false,
): PresentationRequest {
  return buildPresentationRequest({
    verifierDid: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience: "https://verifier.example/cb",
    purpose: "test",
    claims: claims.map((c) => ({ claim: c, purpose: "test purpose", ...(predicate ? { predicate: true } : {}) })),
  });
}
