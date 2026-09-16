/**
 * Issue a W3C Verifiable Credential 2.0 with selective disclosure.
 *
 * The issuer signs the SD form of the credential (claims replaced by `_sd`
 * digests) so that later selective presentation does not break the signature.
 * The plaintext disclosures are returned to be delivered to the holder over the
 * encrypted OpenID4VCI channel and stored on-device only.
 */
import type { Json } from "../crypto/canonicalize.js";
import { addProof, type Cryptosuite } from "./dataIntegrity.js";
import { packSubject, type Disclosure } from "./selectiveDisclosure.js";
import {
  VC_CONTEXT_V2,
  type VerifiableCredential,
  type CredentialStatusRef,
} from "./types.js";

export interface IssueParams {
  issuerDid: string;
  issuerSeed: Uint8Array;
  issuerVerificationMethod: string;
  holderDid: string;
  types: string[];
  claims: Record<string, Json>;
  id?: string;
  validFrom?: string;
  validUntil?: string;
  status?: CredentialStatusRef;
  extraContexts?: (string | Json)[];
  /** Signature suite. Defaults to `eddsa-jcs-2022`; `ecdsa-jcs-2019` for P-256 issuers. */
  cryptosuite?: Cryptosuite;
}

export interface IssuedCredential {
  /** The signed, SD-form credential that travels to the holder. */
  credential: VerifiableCredential;
  /** Plaintext disclosures kept by the holder (never leave the device). */
  disclosures: Disclosure[];
}

export function issueCredential(params: IssueParams): IssuedCredential {
  const packed = packSubject({ id: params.holderDid, ...params.claims });

  const unsigned: VerifiableCredential = {
    "@context": [VC_CONTEXT_V2, ...(params.extraContexts ?? [])],
    type: ["VerifiableCredential", ...params.types],
    issuer: params.issuerDid,
    validFrom: params.validFrom ?? new Date().toISOString(),
    credentialSubject: packed.subject,
    _sd_alg: packed.subject._sd_alg,
  };
  if (params.id) unsigned.id = params.id;
  if (params.validUntil) unsigned.validUntil = params.validUntil;
  if (params.status) unsigned.credentialStatus = params.status;

  const proof = addProof(unsigned as unknown as Record<string, Json>, {
    seed: params.issuerSeed,
    verificationMethod: params.issuerVerificationMethod,
    proofPurpose: "assertionMethod",
    ...(params.cryptosuite ? { cryptosuite: params.cryptosuite } : {}),
  });

  return {
    credential: { ...unsigned, proof },
    disclosures: packed.disclosures,
  };
}
