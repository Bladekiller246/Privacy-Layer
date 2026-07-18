/**
 * Consent receipts — DPDP Act 2023-aligned, holder-signed consent artifacts
 * (02_ARCHITECTURE §5.3, gap G10). Every data exchange is preceded by one of
 * these; the holder KEEPS the receipt, and only a blinded hash is appended to
 * the off-chain transparency log. This gives non-repudiation without a public
 * per-user trail.
 */
import { canonicalize, type Json } from "../crypto/canonicalize.js";
import { sha256, sha256Hex, randomSalt } from "../crypto/hash.js";
import { utf8, base58btcEncode, base58btcDecode } from "../crypto/encoding.js";
import { ed25519Sign, ed25519Verify } from "../crypto/ed25519.js";
import { decodeDidKey } from "../did/didKey.js";

export type ConsentAction = "grant" | "deny" | "revoke";

export interface ConsentReceipt {
  version: "PL-Consent-1.0";
  action: ConsentAction;
  holder: string; // holder DID (pairwise)
  verifier: string; // verifier DID
  purpose: string; // DPDP §6: specific, informed purpose
  dataFiduciary?: string; // legal entity name (DPDP terminology)
  claims: string[]; // which attributes/predicates were requested
  issuedAt: string;
  expiresAt?: string;
  /** random salt so the blinded log hash is not guessable/correlatable */
  salt: string;
  proofValue?: string; // z-base58btc Ed25519 signature by the holder
}

export interface NewReceiptParams {
  action: ConsentAction;
  holder: string;
  verifier: string;
  purpose: string;
  claims: string[];
  holderSeed: Uint8Array;
  dataFiduciary?: string;
  expiresAt?: string;
  issuedAt?: string;
}

function receiptSigningBytes(r: ConsentReceipt): Uint8Array {
  const { proofValue, ...rest } = r;
  void proofValue;
  return utf8(canonicalize(rest as unknown as Json));
}

export function createConsentReceipt(params: NewReceiptParams): ConsentReceipt {
  const receipt: ConsentReceipt = {
    version: "PL-Consent-1.0",
    action: params.action,
    holder: params.holder,
    verifier: params.verifier,
    purpose: params.purpose,
    claims: [...params.claims].sort(),
    issuedAt: params.issuedAt ?? new Date().toISOString(),
    salt: randomSalt(),
    ...(params.dataFiduciary ? { dataFiduciary: params.dataFiduciary } : {}),
    ...(params.expiresAt ? { expiresAt: params.expiresAt } : {}),
  };
  const sig = ed25519Sign(params.holderSeed, receiptSigningBytes(receipt));
  receipt.proofValue = `z${base58btcEncode(sig)}`;
  return receipt;
}

export function verifyConsentReceipt(receipt: ConsentReceipt): boolean {
  if (!receipt.proofValue?.startsWith("z")) return false;
  let publicKey: Uint8Array;
  try {
    publicKey = decodeDidKey(receipt.holder);
  } catch {
    return false;
  }
  const sig = base58btcDecode(receipt.proofValue.slice(1));
  return ed25519Verify(publicKey, receiptSigningBytes(receipt), sig);
}

/**
 * The blinded leaf committed to the transparency log: SHA-256 over the FULL
 * canonical receipt (including its signature). Contains no identities in the
 * clear (the random salt makes it non-guessable/non-correlatable), yet the
 * holder can later prove inclusion by revealing the exact receipt.
 */
function canonicalReceiptBytes(receipt: ConsentReceipt): Uint8Array {
  return utf8(canonicalize(receipt as unknown as Json));
}

export function receiptLogLeaf(receipt: ConsentReceipt): Uint8Array {
  return sha256(canonicalReceiptBytes(receipt));
}

export function receiptLogLeafHex(receipt: ConsentReceipt): string {
  return sha256Hex(canonicalReceiptBytes(receipt));
}
