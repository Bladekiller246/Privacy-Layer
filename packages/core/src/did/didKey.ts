/**
 * did:key — the holder DID method for PrivacyLayer.
 *
 * Per 02_ARCHITECTURE §3, holders use PAIRWISE did:key per relationship: no
 * ledger writes, free, erasable, and non-correlatable across verifiers. This
 * module creates such DIDs and resolves them back to a verification key.
 *
 * Encoding: did:key:z<base58btc(multicodec-varint || pubkey)>
 *
 *   | curve   | multicodec | varint bytes | looks like |
 *   |---------|------------|--------------|------------|
 *   | Ed25519 | 0xed       | 0xed 0x01    | did:key:z6Mk... |
 *   | P-256   | 0x1200     | 0x80 0x24    | did:key:zDn...  |
 *
 * P-256 exists here because secure elements, ISO mdoc and the `ecdsa-jcs-2019`
 * Data Integrity suite all require it (see crypto/p256.ts). Ed25519 remains the
 * default.
 *
 * ── A deliberate asymmetry in this module ──────────────────────────────────
 * `decodeDidKey` still accepts ONLY Ed25519 and throws on anything else. That
 * is not an oversight. Its eight call sites across core and verifier-sdk each
 * pass the result straight into `ed25519Verify`; if this function silently
 * started returning 33-byte P-256 points, those verifiers would be handed key
 * material for the wrong algorithm. Curve-aware callers use
 * `decodeDidKeyWithCurve` or `didKeyVerify` instead, which dispatch explicitly.
 */
import {
  generateEd25519,
  ed25519PublicFromSeed,
  ed25519Verify,
  type Ed25519KeyPair,
} from "../crypto/ed25519.js";
import { p256Verify } from "../crypto/p256.js";
import {
  base58btcEncode,
  base58btcDecode,
  concatBytes,
} from "../crypto/encoding.js";

const ED25519_MULTICODEC = new Uint8Array([0xed, 0x01]);
/** multicodec p256-pub = 0x1200, varint-encoded as 0x80 0x24. */
const P256_MULTICODEC = new Uint8Array([0x80, 0x24]);

export type DidKeyCurve = "ed25519" | "p256";

/** Raw public key length per curve: Ed25519 is a 32-byte point, P-256 a 33-byte compressed point. */
const KEY_LENGTH: Record<DidKeyCurve, number> = { ed25519: 32, p256: 33 };
const MULTICODEC: Record<DidKeyCurve, Uint8Array> = {
  ed25519: ED25519_MULTICODEC,
  p256: P256_MULTICODEC,
};

export interface HolderKey {
  did: string;
  /** DID URL of the verification method, e.g. did:key:z6Mk...#z6Mk... */
  verificationMethod: string;
  keyPair: Ed25519KeyPair;
}

export interface DecodedDidKey {
  curve: DidKeyCurve;
  publicKey: Uint8Array;
}

/**
 * Encode a public key as a did:key.
 *
 * The curve is an explicit parameter rather than inferred from byte length.
 * Inference would work today (32 vs 33 bytes) but would silently mis-encode the
 * moment a curve with a colliding length is added, and a wrong multicodec
 * produces a DID that resolves to the wrong algorithm rather than failing.
 */
export function encodeDidKey(publicKey: Uint8Array, curve: DidKeyCurve = "ed25519"): string {
  const expected = KEY_LENGTH[curve];
  if (publicKey.length !== expected) {
    throw new Error(`${curve} public key must be ${expected} bytes, got ${publicKey.length}`);
  }
  return `did:key:z${base58btcEncode(concatBytes(MULTICODEC[curve], publicKey))}`;
}

/** Decode a did:key of any supported curve, reporting which one it found. */
export function decodeDidKeyWithCurve(did: string): DecodedDidKey {
  const match = /^did:key:z([1-9A-HJ-NP-Za-km-z]+)$/.exec(did.split("#")[0]!);
  if (!match) throw new Error(`not a valid did:key: ${did}`);
  const decoded = base58btcDecode(match[1]!);

  for (const curve of ["ed25519", "p256"] as const) {
    const codec = MULTICODEC[curve];
    if (
      decoded.length === codec.length + KEY_LENGTH[curve] &&
      decoded[0] === codec[0] &&
      decoded[1] === codec[1]
    ) {
      return { curve, publicKey: decoded.subarray(codec.length) };
    }
  }
  // Unknown prefix, or a known prefix with the wrong key length. Never guess.
  throw new Error("unsupported did:key multicodec (expected ed25519-pub or p256-pub)");
}

/**
 * Extract the raw Ed25519 public key from a did:key string.
 *
 * Throws for P-256 DIDs BY DESIGN — see the module header. Callers that can
 * handle both curves must use `decodeDidKeyWithCurve` or `didKeyVerify`.
 */
export function decodeDidKey(did: string): Uint8Array {
  const { curve, publicKey } = decodeDidKeyWithCurve(did);
  if (curve !== "ed25519") {
    throw new Error(
      `did:key uses ${curve}, but this call site expects ed25519; ` +
        "use decodeDidKeyWithCurve or didKeyVerify to handle multiple curves",
    );
  }
  return publicKey;
}

/**
 * Verify a signature against whatever curve the did:key names.
 *
 * This is the curve-agnostic entry point: it dispatches on the multicodec so a
 * caller never has to pick the verification algorithm itself — which is exactly
 * the mistake that lets an attacker pick it for them.
 */
export function didKeyVerify(did: string, message: Uint8Array, signature: Uint8Array): boolean {
  let decoded: DecodedDidKey;
  try {
    decoded = decodeDidKeyWithCurve(did);
  } catch {
    return false;
  }
  return decoded.curve === "ed25519"
    ? ed25519Verify(decoded.publicKey, message, signature)
    : p256Verify(decoded.publicKey, message, signature);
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
