import type { Json } from "../crypto/canonicalize.js";

export const VC_CONTEXT_V2 = "https://www.w3.org/ns/credentials/v2";

export interface DataIntegrityProof {
  type: "DataIntegrityProof";
  /** eddsa-jcs-2022 here; bbs-2023 is the production unlinkable suite (see docs). */
  cryptosuite: string;
  created: string;
  verificationMethod: string;
  proofPurpose: string;
  /** multibase (z-base58btc) encoded signature. */
  proofValue: string;
  /** Anti-replay nonce/domain for presentation proofs (OpenID4VP binding). */
  challenge?: string;
  domain?: string;
}

export interface CredentialSubject {
  id?: string;
  [claim: string]: Json | undefined;
}

export interface VerifiableCredential {
  "@context": (string | Json)[];
  id?: string;
  type: string[];
  issuer: string;
  validFrom?: string;
  validUntil?: string;
  credentialStatus?: CredentialStatusRef;
  credentialSubject: CredentialSubject;
  /** SD-JWT-style disclosure digests for hidden claims. */
  _sd?: string[];
  _sd_alg?: string;
  proof?: DataIntegrityProof;
}

export interface CredentialStatusRef {
  id: string;
  type: "BitstringStatusListEntry";
  statusPurpose: "revocation" | "suspension";
  statusListIndex: string;
  statusListCredential: string;
}

export interface VerifiablePresentation {
  "@context": string[];
  type: string[];
  holder: string;
  verifiableCredential: VerifiableCredential[];
  proof?: DataIntegrityProof;
}
