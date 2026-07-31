/**
 * Ed25519 "multikey" encode/decode: 'z' + base58btc(0xed 0x01 || pubkey).
 *
 * did:key uses this AS the identifier (the key is the DID). did:web uses the
 * same encoding for the `publicKeyMultibase` field inside its served DID
 * Document, since a did:web identifier does not carry key material itself —
 * the key lives at the domain, not in the string.
 */
import { base58btcEncode, base58btcDecode, concatBytes } from "../crypto/encoding.js";

const ED25519_MULTICODEC = new Uint8Array([0xed, 0x01]);

export function encodeMultikeyEd25519(publicKey: Uint8Array): string {
  return `z${base58btcEncode(concatBytes(ED25519_MULTICODEC, publicKey))}`;
}

export function decodeMultikeyEd25519(multibase: string): Uint8Array {
  if (!multibase.startsWith("z")) {
    throw new Error("expected z-base58btc multikey");
  }
  const decoded = base58btcDecode(multibase.slice(1));
  if (decoded.length !== 34 || decoded[0] !== ED25519_MULTICODEC[0] || decoded[1] !== ED25519_MULTICODEC[1]) {
    throw new Error("unsupported multikey codec (only ed25519-pub)");
  }
  return decoded.subarray(2);
}
