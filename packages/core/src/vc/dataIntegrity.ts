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
import { p256Sign, p256Verify } from "../crypto/p256.js";
import type { DataIntegrityProof } from "./types.js";

export const CRYPTOSUITE_EDDSA = "eddsa-jcs-2022";
/** W3C VC-DI-ECDSA over P-256 with JCS canonicalization. Required by ISO mdoc / HAIP profiles. */
export const CRYPTOSUITE_ECDSA = "ecdsa-jcs-2019";

export type Cryptosuite = typeof CRYPTOSUITE_EDDSA | typeof CRYPTOSUITE_ECDSA;

/**
 * The supported suites, and the key sizes they are defined over.
 *
 * `publicKeyLength` is enforced at verification time. Both curves take a
 * 32-byte secret, so without this check an Ed25519 key handed to the ECDSA
 * branch (or the reverse) would fail deep inside the primitive with a generic
 * "signature check failed" — true, but useless for diagnosis, and it leaves the
 * caller unsure whether they hit a forgery or a configuration mistake.
 */
const SUITES: Record<
  Cryptosuite,
  {
    publicKeyLength: number;
    sign(seed: Uint8Array, message: Uint8Array): Uint8Array;
    verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean;
  }
> = {
  [CRYPTOSUITE_EDDSA]: { publicKeyLength: 32, sign: ed25519Sign, verify: ed25519Verify },
  [CRYPTOSUITE_ECDSA]: { publicKeyLength: 33, sign: p256Sign, verify: p256Verify },
};

function isSupportedSuite(name: string): name is Cryptosuite {
  return Object.prototype.hasOwnProperty.call(SUITES, name);
}

export interface SignParams {
  seed: Uint8Array;
  verificationMethod: string;
  proofPurpose?: string;
  created?: string;
  challenge?: string;
  domain?: string;
  /** Defaults to `eddsa-jcs-2022`. Ed25519 remains the default rail. */
  cryptosuite?: Cryptosuite;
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
  const cryptosuite = params.cryptosuite ?? CRYPTOSUITE_EDDSA;
  if (!isSupportedSuite(cryptosuite)) {
    throw new Error(`unsupported cryptosuite ${cryptosuite}`);
  }
  const proof: DataIntegrityProof = {
    type: "DataIntegrityProof",
    cryptosuite,
    created: params.created ?? new Date().toISOString(),
    verificationMethod: params.verificationMethod,
    proofPurpose: params.proofPurpose ?? "assertionMethod",
    proofValue: "",
    ...(params.challenge ? { challenge: params.challenge } : {}),
    ...(params.domain ? { domain: params.domain } : {}),
  };
  // `cryptosuite` is part of the proof configuration, which is hashed into the
  // signing input — so an attacker cannot swap the algorithm on a signed proof
  // without invalidating the signature.
  const signature = SUITES[cryptosuite].sign(params.seed, signingInput(document, proof));
  proof.proofValue = `z${base58btcEncode(signature)}`;
  return proof;
}

export interface VerifyProofResult {
  verified: boolean;
  reason?: string;
}

/**
 * Verify a Data Integrity proof against a caller-supplied verification key.
 *
 * SECURITY: `publicKey` MUST be resolved from the identity the caller
 * independently trusts — a credential's `issuer`, a presentation's `holder` —
 * and NEVER from the proof's own `verificationMethod`. A signature that vouches
 * for its own key proves nothing (an attacker just signs with a key they own).
 * This primitive only checks that `publicKey` signed the canonicalized document
 * + proof configuration; binding that key to a trusted identity is the caller's
 * responsibility (see `verifyCredential` / `verifyPresentationBinding`).
 */
export function verifyProof(
  document: Record<string, Json>,
  proof: DataIntegrityProof,
  publicKey: Uint8Array,
): VerifyProofResult {
  if (proof.type !== "DataIntegrityProof") {
    return { verified: false, reason: "unsupported proof type" };
  }
  if (!isSupportedSuite(proof.cryptosuite)) {
    return { verified: false, reason: `unsupported cryptosuite ${proof.cryptosuite}` };
  }
  if (!proof.proofValue.startsWith("z")) {
    return { verified: false, reason: "proofValue must be z-base58btc multibase" };
  }

  const suite = SUITES[proof.cryptosuite];
  // Refuse a key that cannot belong to this suite rather than letting the
  // primitive fail opaquely. Ed25519 keys are 32 bytes; P-256 compressed
  // points are 33.
  if (publicKey.length !== suite.publicKeyLength) {
    return {
      verified: false,
      reason:
        `key is ${publicKey.length} bytes, but ${proof.cryptosuite} requires ` +
        `${suite.publicKeyLength} — wrong curve for this suite`,
    };
  }

  const signature = base58btcDecode(proof.proofValue.slice(1));
  const ok = suite.verify(publicKey, signingInput(document, proof), signature);
  return ok ? { verified: true } : { verified: false, reason: "signature check failed" };
}
