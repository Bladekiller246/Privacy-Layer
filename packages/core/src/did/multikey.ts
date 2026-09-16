/**
 * "Multikey" encode/decode: 'z' + base58btc(multicodec-varint || pubkey).
 *
 * did:key uses this AS the identifier (the key is the DID). did:web uses the
 * same encoding for the `publicKeyMultibase` field inside its served DID
 * Document, since a did:web identifier does not carry key material itself —
 * the key lives at the domain, not in the string.
 *
 * Supported codecs: ed25519-pub (0xed -> 0xed 0x01) and p256-pub
 * (0x1200 -> 0x80 0x24).
 *
 * As in didKey.ts, the Ed25519-specific helpers stay Ed25519-only and throw on
 * a P-256 input rather than returning key material for an algorithm the caller
 * did not expect. Curve-aware callers use the `*Multikey` pair below.
 */
import { base58btcEncode, base58btcDecode, concatBytes } from "../crypto/encoding.js";
import type { DidKeyCurve } from "./didKey.js";

const ED25519_MULTICODEC = new Uint8Array([0xed, 0x01]);
const P256_MULTICODEC = new Uint8Array([0x80, 0x24]);

const KEY_LENGTH: Record<DidKeyCurve, number> = { ed25519: 32, p256: 33 };
const MULTICODEC: Record<DidKeyCurve, Uint8Array> = {
  ed25519: ED25519_MULTICODEC,
  p256: P256_MULTICODEC,
};

export interface DecodedMultikey {
  curve: DidKeyCurve;
  publicKey: Uint8Array;
}

/** Encode a public key as a multikey for the given curve. */
export function encodeMultikey(publicKey: Uint8Array, curve: DidKeyCurve = "ed25519"): string {
  const expected = KEY_LENGTH[curve];
  if (publicKey.length !== expected) {
    throw new Error(`${curve} public key must be ${expected} bytes, got ${publicKey.length}`);
  }
  return `z${base58btcEncode(concatBytes(MULTICODEC[curve], publicKey))}`;
}

/** Decode a multikey of any supported curve, reporting which one it found. */
export function decodeMultikey(multibase: string): DecodedMultikey {
  if (!multibase.startsWith("z")) {
    throw new Error("expected z-base58btc multikey");
  }
  const decoded = base58btcDecode(multibase.slice(1));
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
  throw new Error("unsupported multikey codec (expected ed25519-pub or p256-pub)");
}

export function encodeMultikeyEd25519(publicKey: Uint8Array): string {
  return encodeMultikey(publicKey, "ed25519");
}

/** Ed25519-only by design; throws for P-256. See the module header. */
export function decodeMultikeyEd25519(multibase: string): Uint8Array {
  const { curve, publicKey } = decodeMultikey(multibase);
  if (curve !== "ed25519") {
    throw new Error(
      `multikey uses ${curve}, but this call site expects ed25519; use decodeMultikey instead`,
    );
  }
  return publicKey;
}
