/**
 * W3C Bitstring Status List v1.1 (herd-privacy revocation).
 *
 * A single large bitstring (default 131,072 entries) holds one bit per
 * credential. Because a status list is shared by a huge cohort and served as a
 * static file via CDN, checking a credential's status reveals nothing about
 * which credential is being checked (gap G6, 04_SECURITY_HARDENING V16).
 *
 * Encoding: GZIP(bitstring) then base64url, per the spec.
 */
import { gzipSync, gunzipSync } from "node:zlib";
import { bytesToB64u, b64uToBytes } from "../crypto/encoding.js";

export const DEFAULT_LIST_SIZE = 131072; // 16 KiB of bits — spec minimum for herd privacy

export class BitstringStatusList {
  private readonly bits: Uint8Array;

  constructor(public readonly size: number = DEFAULT_LIST_SIZE) {
    if (size % 8 !== 0) throw new Error("status list size must be a multiple of 8");
    this.bits = new Uint8Array(size / 8);
  }

  static fromEncoded(encoded: string, size: number = DEFAULT_LIST_SIZE): BitstringStatusList {
    const list = new BitstringStatusList(size);
    const raw = new Uint8Array(gunzipSync(Buffer.from(b64uToBytes(encoded))));
    if (raw.length !== size / 8) throw new Error("decoded status list length mismatch");
    list.bits.set(raw);
    return list;
  }

  set(index: number, revoked: boolean): void {
    this.assertIndex(index);
    const byte = index >> 3;
    const bit = 7 - (index & 7); // most-significant-bit-first, per spec
    if (revoked) this.bits[byte]! |= 1 << bit;
    else this.bits[byte]! &= ~(1 << bit) & 0xff;
  }

  get(index: number): boolean {
    this.assertIndex(index);
    const byte = index >> 3;
    const bit = 7 - (index & 7);
    return (this.bits[byte]! >> bit & 1) === 1;
  }

  encode(): string {
    return bytesToB64u(new Uint8Array(gzipSync(Buffer.from(this.bits))));
  }

  private assertIndex(index: number): void {
    if (!Number.isInteger(index) || index < 0 || index >= this.size) {
      throw new Error(`status index ${index} out of range [0, ${this.size})`);
    }
  }
}
