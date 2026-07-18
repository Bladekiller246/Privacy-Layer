/**
 * did:key (Ed25519) — the holder DID method for PrivacyLayer.
 *
 * Per 02_ARCHITECTURE §3, holders use PAIRWISE did:key per relationship: no
 * ledger writes, free, erasable, and non-correlatable across verifiers. This
 * module creates such DIDs and resolves them back to a verification key.
 *
 * Encoding: did:key:z<base58btc(0xed 0x01 || ed25519-pubkey)>  (multicodec
 * ed25519-pub = 0xed, varint-encoded as 0xed 0x01).
 */
import {
  generateEd25519,
  ed25519PublicFromSeed,
  type Ed25519KeyPair,
} from "../crypto/ed25519.js";
import {
  base58btcEncode,
  base58btcDecode,
  concatBytes,
} from "../crypto/encoding.js";

const ED25519_MULTICODEC = new Uint8Array([0xed, 0x01]);

export interface HolderKey {
  did: string;
  /** DID URL of the verification method, e.g. did:key:z6Mk...#z6Mk... */
  verificationMethod: string;
  keyPair: Ed25519KeyPair;
}

export function encodeDidKey(publicKey: Uint8Array): string {
  const multikey = concatBytes(ED25519_MULTICODEC, publicKey);
  return `did:key:z${base58btcEncode(multikey)}`;
}

/** Extract the raw Ed25519 public key from a did:key string. */
export function decodeDidKey(did: string): Uint8Array {
  const match = /^did:key:z([1-9A-HJ-NP-Za-km-z]+)$/.exec(did.split("#")[0]!);
  if (!match) throw new Error(`not a valid did:key: ${did}`);
  const decoded = base58btcDecode(match[1]!);
  if (
    decoded.length !== 34 ||
    decoded[0] !== ED25519_MULTICODEC[0] ||
    decoded[1] !== ED25519_MULTICODEC[1]
  ) {
    throw new Error("unsupported did:key multicodec (only ed25519-pub)");
  }
  return decoded.subarray(2);
}

export function createHolderKey(): HolderKey {
  const keyPair = generateEd25519();
  const did = encodeDidKey(keyPair.publicKey);
  const fragment = did.slice("did:key:".length);
  return { did, verificationMethod: `${did}#${fragment}`, keyPair };
}

/** Reconstruct a HolderKey from a stored 32-byte seed (e.g. after unwrap). */
export function holderKeyFromSeed(seed: Uint8Array): HolderKey {
  const publicKey = ed25519PublicFromSeed(seed);
  const did = encodeDidKey(publicKey);
  const fragment = did.slice("did:key:".length);
  return {
    did,
    verificationMethod: `${did}#${fragment}`,
    keyPair: { publicKey, secretKey: seed },
  };
}

/**
 * Minimal DID resolution: returns the verification key material for a did:key
 * or a did:key verification-method URL. (did:web / did:webvh issuer resolution
 * lives in the issuer/verifier services, which fetch and verify the DID doc.)
 */
export function resolveVerificationKey(didOrUrl: string): Uint8Array {
  return decodeDidKey(didOrUrl);
}
