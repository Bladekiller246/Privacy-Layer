/**
 * Issuer domain logic (transport-agnostic so it is reusable by the e2e demo
 * and unit tests). In production the `issuerSeed` is an HSM/KMS handle, never a
 * raw seed in process memory (04_SECURITY_HARDENING V10).
 */
import type { KeyValueStore } from "@privacylayer/storage";
import {
  createHolderKey,
  holderKeyFromSeed,
  didWebKeyFromSeed,
  buildDidWebDocument,
  issueCredential,
  BitstringStatusList,
  randomSalt,
  sha256Hex,
  utf8,
  hexToBytes,
  type Json,
  type IssuedCredential,
  type CredentialStatusRef,
  type HolderKey,
  type DidWebDocument,
} from "@privacylayer/core";

export interface IssuerConfig {
  name: string;
  /** base URL where this issuer serves its status list */
  baseUrl: string;
  statusListId?: string;
  /** 32-byte seed; omit to generate an ephemeral dev key */
  issuerSeed?: Uint8Array;
  /**
   * Durable state (09_IMPROVEMENT_BACKLOG 2.2). Omit and the issuer keeps its
   * status list in memory, which means every revocation is forgotten on
   * restart — a revoked credential silently becoming valid again is a
   * security failure, not a missing feature. `openStorage` refuses to hand
   * this service ephemeral storage in production.
   */
  store?: KeyValueStore;
  /**
   * DID method for this issuer's identity (Fix 3).
   *   "key" (default) — self-generated did:key. Anyone can mint one, so the
   *     issuer's name is only as trustworthy as the trust-registry entry that
   *     labels it.
   *   "web"  — did:web:<didWebAuthority>. The identity is bound to a domain
   *     this service must serve /.well-known/did.json from, so impersonating
   *     the name requires controlling that domain, not just registering a DID.
   * did:web REQUIRES a persistent `issuerSeed` — an identity bound to a domain
   * cannot silently regenerate on every restart (see Fix 4).
   */
  didMethod?: "key" | "web";
  /** required when didMethod is "web", e.g. "kjsomaiya.ac.in" or "localhost:4001" */
  didWebAuthority?: string;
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
  private statusList = new BitstringStatusList();
  private nextStatusIndex = 0;
  /**
   * Offers are DELIBERATELY NOT PERSISTED. They carry the raw claims until
   * redeemed, and writing them to disk would turn a transient buffer into a
   * standing store of personal data — the exact thing the zero-server-side-PII
   * invariant exists to prevent. The cost is that a restart invalidates
   * unredeemed offers and the holder requests a new one, which fails closed.
   */
  private readonly offers = new Map<string, CredentialOffer>();
  /**
   * statusListIndex -> SALTED HASH of the holder DID.
   *
   * The plaintext DID would make this a durable linkage table: anyone holding
   * it could turn the public revocation bitstring into "this named holder's
   * credential was revoked", which is precisely the correlation the status
   * list is designed to prevent. The hash keeps the bookkeeping checkable
   * without making it enumerable.
   */
  private readonly issuedIndex = new Map<number, string>();
  private readonly store: KeyValueStore | undefined;
  private issuedSalt: string;

  constructor(config: IssuerConfig) {
    const method = config.didMethod ?? "key";
    if (method === "web") {
      if (!config.issuerSeed) {
        throw new Error(
          "did:web issuers require a persistent issuerSeed — an identity bound to a domain cannot regenerate on every restart",
        );
      }
      if (!config.didWebAuthority) {
        throw new Error("did:web issuers require didWebAuthority, e.g. 'kjsomaiya.ac.in' or 'localhost:4001'");
      }
      this.key = didWebKeyFromSeed(config.issuerSeed, config.didWebAuthority);
    } else {
      this.key = config.issuerSeed ? holderKeyFromSeed(config.issuerSeed) : createHolderKey();
    }
    this.name = config.name;
    this.baseUrl = config.baseUrl.replace(/\/$/, "");
    this.statusListId = config.statusListId ?? "1";

    // Restore durable state. Revocations and the issuance counter MUST come
    // back: a forgotten revocation tells verifiers a withdrawn credential is
    // still good, and a rewound counter reissues status slots that already
    // belong to somebody else.
    this.store = config.store;
    this.issuedSalt = this.store?.get("issued:salt") ?? randomSalt(16);
    if (this.store && !this.store.get("issued:salt")) this.store.set("issued:salt", this.issuedSalt);

    const encoded = this.store?.get("status:list");
    if (encoded) this.statusList = BitstringStatusList.fromEncoded(encoded);
    const nextIndex = this.store?.get("status:nextIndex");
    if (nextIndex !== undefined) {
      const parsed = Number(nextIndex);
      if (!Number.isInteger(parsed) || parsed < 0) {
        throw new Error(`corrupt issuance counter in storage: ${JSON.stringify(nextIndex)}`);
      }
      this.nextStatusIndex = parsed;
    }
    for (const [k, v] of this.store?.entries() ?? []) {
      if (k.startsWith("issued:idx:")) this.issuedIndex.set(Number(k.slice("issued:idx:".length)), v);
    }
  }

  /** Rows survive a restart only if they are written when they change. */
  private persistStatus(): void {
    if (!this.store) return;
    this.store.set("status:list", this.statusList.encode());
    this.store.set("status:nextIndex", String(this.nextStatusIndex));
  }

  /** How many credentials this issuer has handed out — restored across restarts. */
  get issuedCount(): number {
    return this.nextStatusIndex;
  }

  get did(): string {
    return this.key.did;
  }

  /** The DID Document to serve at /.well-known/did.json — only meaningful in did:web mode. */
  get didWebDocument(): DidWebDocument | undefined {
    return this.did.startsWith("did:web:") ? buildDidWebDocument(this.key) : undefined;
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
    const holderRef = sha256Hex(utf8(`${this.issuedSalt}:${holderDid}`));
    this.issuedIndex.set(index, holderRef);
    this.store?.set(`issued:idx:${index}`, holderRef);
    this.persistStatus();
    return issued;
  }

  revoke(index: number): void {
    this.statusList.set(index, true);
    this.persistStatus();
  }

  unrevoke(index: number): void {
    this.statusList.set(index, false);
    this.persistStatus();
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
