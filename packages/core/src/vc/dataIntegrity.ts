/**
 * Data Integrity proof over a JSON document using Ed25519 + JCS canonicalization
 * (an `eddsa-jcs-2022`-style suite implemented on Node built-ins).
 *
 * Hashing follows the Data Integrity shape: hash the canonicalized proof
 * configuration and the canonicalized document separately, concatenate, and
 * sign. Verification recomputes the same pre-image. This is the mechanism the
 * BBS `bbs-2023` cryptosuite replaces in production to gain unlinkability
 * (03_RESEARCH_SURVEY gap G1); the interface here is suite-agnostic.
 */
import { canonicalize, type Json } from "../crypto/canonicalize.js";
import { sha256 } from "../crypto/hash.js";
import { concatBytes, base58btcEncode, base58btcDecode, utf8 } from "../crypto/encoding.js";
import { ed25519Sign, ed25519Verify } from "../crypto/ed25519.js";
import { decodeDidKey } from "../did/didKey.js";
import type { DataIntegrityProof } from "./types.js";

export const CRYPTOSUITE_EDDSA = "eddsa-jcs-2022";

export interface SignParams {
  seed: Uint8Array;
  verificationMethod: string;
  proofPurpose?: string;
  created?: string;
  challenge?: string;
  domain?: string;
}

function proofConfig(p: DataIntegrityProof): Json {
  const { proofValue, ...config } = p;
  void proofValue;
  return config as unknown as Json;
}

function signingInput(document: Json, proof: DataIntegrityProof): Uint8Array {
  const cfgHash = sha256(utf8(canonicalize(proofConfig(proof))));
  const docHash = sha256(utf8(canonicalize(document)));
  return concatBytes(cfgHash, docHash);
}

/**
 * Attach a proof to `document`. `document` MUST NOT already contain a `proof`
 * member (or it will be signed over — pass the unsigned document).
 */
export function addProof(document: Record<string, Json>, params: SignParams): DataIntegrityProof {
  const proof: DataIntegrityProof = {
    type: "DataIntegrityProof",
    cryptosuite: CRYPTOSUITE_EDDSA,
    created: params.created ?? new Date().toISOString(),
    verificationMethod: params.verificationMethod,
    proofPurpose: params.proofPurpose ?? "assertionMethod",
    proofValue: "",
    ...(params.challenge ? { challenge: params.challenge } : {}),
    ...(params.domain ? { domain: params.domain } : {}),
  };
  const signature = ed25519Sign(params.seed, signingInput(document, proof));
  proof.proofValue = `z${base58btcEncode(signature)}`;
  return proof;
}

export interface VerifyProofResult {
  verified: boolean;
  reason?: string;
}

/**
 * Verify a Data Integrity proof. The verification key is derived from the
 * proof's verificationMethod when it is a did:key; otherwise the caller must
 * supply the resolved raw public key.
 */
export function verifyProof(
  document: Record<string, Json>,
  proof: DataIntegrityProof,
  resolvedPublicKey?: Uint8Array,
): VerifyProofResult {
  if (proof.type !== "DataIntegrityProof") {
    return { verified: false, reason: "unsupported proof type" };
  }
  if (proof.cryptosuite !== CRYPTOSUITE_EDDSA) {
    return { verified: false, reason: `unsupported cryptosuite ${proof.cryptosuite}` };
  }
  if (!proof.proofValue.startsWith("z")) {
    return { verified: false, reason: "proofValue must be z-base58btc multibase" };
  }

  let publicKey: Uint8Array;
  try {
    publicKey = resolvedPublicKey ?? decodeDidKey(proof.verificationMethod);
  } catch (e) {
    return { verified: false, reason: `cannot resolve verification key: ${(e as Error).message}` };
  }

  const signature = base58btcDecode(proof.proofValue.slice(1));
  const ok = ed25519Verify(publicKey, signingInput(document, proof), signature);
  return ok ? { verified: true } : { verified: false, reason: "signature check failed" };
}
