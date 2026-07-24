/**
 * Issuer domain logic (transport-agnostic so it is reusable by the e2e demo
 * and unit tests). In production the `issuerSeed` is an HSM/KMS handle, never a
 * raw seed in process memory (04_SECURITY_HARDENING V10).
 */
import {
  createHolderKey,
  holderKeyFromSeed,
  issueCredential,
  BitstringStatusList,
  randomSalt,
  hexToBytes,
  type Json,
  type IssuedCredential,
  type CredentialStatusRef,
  type HolderKey,
} from "@privacylayer/core";

export interface IssuerConfig {
  name: string;
  /** base URL where this issuer serves its status list */
  baseUrl: string;
  statusListId?: string;
  /** 32-byte seed; omit to generate an ephemeral dev key */
  issuerSeed?: Uint8Array;
}

export interface CredentialOffer {
  offerId: string;
  types: string[];
  claims: Record<string, Json>;
  validUntil?: string;
  claimed: boolean;
}

export class IssuerService {
  readonly key: HolderKey;
  readonly name: string;
  private readonly baseUrl: string;
  private readonly statusListId: string;
  private readonly statusList = new BitstringStatusList();
  private nextStatusIndex = 0;
  private readonly offers = new Map<string, CredentialOffer>();
  /** statusListIndex -> holder DID that received it (issuer-side bookkeeping only) */
  private readonly issuedIndex = new Map<number, string>();

  constructor(config: IssuerConfig) {
    this.key = config.issuerSeed ? holderKeyFromSeed(config.issuerSeed) : createHolderKey();
    this.name = config.name;
    this.baseUrl = config.baseUrl.replace(/\/$/, "");
    this.statusListId = config.statusListId ?? "1";
  }

  get did(): string {
    return this.key.did;
  }

  get statusListUrl(): string {
    return `${this.baseUrl}/status/${this.statusListId}`;
  }

  createOffer(types: string[], claims: Record<string, Json>, validUntil?: string): CredentialOffer {
    const offerId = `offer_${randomSalt(12)}`;
    const offer: CredentialOffer = { offerId, types, claims, claimed: false };
    if (validUntil) offer.validUntil = validUntil;
    this.offers.set(offerId, offer);
    return offer;
  }

  /** Redeem an offer for a specific holder. One-time use. */
  issue(holderDid: string, offerId: string): IssuedCredential {
    const offer = this.offers.get(offerId);
    if (!offer) throw new Error("unknown offer");
    if (offer.claimed) throw new Error("offer already claimed");

    const index = this.nextStatusIndex++;
    const status: CredentialStatusRef = {
      id: `${this.statusListUrl}#${index}`,
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: String(index),
      statusListCredential: this.statusListUrl,
    };

    const issued = issueCredential({
      issuerDid: this.did,
      issuerSeed: this.key.keyPair.secretKey,
      issuerVerificationMethod: this.key.verificationMethod,
      holderDid,
      types: offer.types,
      claims: offer.claims,
      status,
      ...(offer.validUntil ? { validUntil: offer.validUntil } : {}),
    });

    offer.claimed = true;
    this.issuedIndex.set(index, holderDid);
    return issued;
  }

  revoke(index: number): void {
    this.statusList.set(index, true);
  }

  unrevoke(index: number): void {
    this.statusList.set(index, false);
  }

  /** Encoded (gzip+base64url) status list, served via CDN in production. */
  encodedStatusList(): string {
    return this.statusList.encode();
  }

  statusListObject(): BitstringStatusList {
    return this.statusList;
  }
}

/** The subset of the environment `resolveIssuerSeed` reads (injectable for tests). */
export interface IssuerSeedEnv {
  ISSUER_SEED?: string;
  NODE_ENV?: string;
}

/**
 * Resolve a PERSISTENT 32-byte issuer signing seed from the environment.
 *
 * Without a fixed seed the issuer generates a fresh key — and therefore a new
 * DID — on every restart, which silently invalidates every credential it has
 * ever issued and drops it out of the trust registry. So:
 *   - a valid `ISSUER_SEED` (64 hex chars) is decoded and returned;
 *   - a malformed one throws (misconfiguration must not fall through to a
 *     silent ephemeral key);
 *   - when absent, dev/test returns `undefined` (caller falls back to an
 *     ephemeral key AND warns), but PRODUCTION throws — an issuer whose identity
 *     resets on reboot has no place in production (04_SECURITY_HARDENING V10).
 */
export function resolveIssuerSeed(env: IssuerSeedEnv = process.env): Uint8Array | undefined {
  const hex = (env.ISSUER_SEED ?? "").trim();
  if (hex) {
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
      throw new Error("ISSUER_SEED must be exactly 64 hex characters (a 32-byte seed)");
    }
    return hexToBytes(hex);
  }
  if (env.NODE_ENV === "production") {
    throw new Error(
      "ISSUER_SEED is required in production: an ephemeral key changes the issuer DID on every restart, invalidating every credential ever issued",
    );
  }
  return undefined;
}
