/**
 * AES-256-GCM authenticated encryption for on-device credential storage
 * (04_SECURITY_HARDENING §3.2 "At-rest (device)").
 *
 * In production the data-encryption key is wrapped by a non-exportable
 * Secure Enclave / StrongBox key; here we model the AEAD layer that sits
 * above that wrapping. The key is never derived from a value that leaves
 * the device.
 */
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { bytesToB64u, b64uToBytes } from "./encoding.js";

export interface SealedBox {
  /** base64url */ iv: string;
  /** base64url */ ciphertext: string;
  /** base64url */ tag: string;
}

const IV_BYTES = 12;

export function aesGcmSeal(
  key: Uint8Array,
  plaintext: Uint8Array,
  associatedData?: Uint8Array,
): SealedBox {
  if (key.length !== 32) throw new Error("AES-256-GCM key must be 32 bytes");
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  if (associatedData) cipher.setAAD(Buffer.from(associatedData));
  const ct = Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final()]);
  return {
    iv: bytesToB64u(new Uint8Array(iv)),
    ciphertext: bytesToB64u(new Uint8Array(ct)),
    tag: bytesToB64u(new Uint8Array(cipher.getAuthTag())),
  };
}

export function aesGcmOpen(
  key: Uint8Array,
  box: SealedBox,
  associatedData?: Uint8Array,
): Uint8Array {
  if (key.length !== 32) throw new Error("AES-256-GCM key must be 32 bytes");
  const decipher = createDecipheriv("aes-256-gcm", key, b64uToBytes(box.iv));
  if (associatedData) decipher.setAAD(Buffer.from(associatedData));
  decipher.setAuthTag(b64uToBytes(box.tag));
  const pt = Buffer.concat([
    decipher.update(b64uToBytes(box.ciphertext)),
    decipher.final(),
  ]);
  return new Uint8Array(pt);
}
