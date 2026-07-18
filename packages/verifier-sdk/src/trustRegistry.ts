/**
 * Trust registry client (gap G11 / 04_SECURITY_HARDENING V18).
 *
 * Verifiers must not trust an issuer just because a DID resolves — they check a
 * signed, versioned allow-list. The snapshot is served from a did:webvh domain
 * and its version-hash is anchored on-chain, so tampering is detectable. This
 * client works fully offline against a cached snapshot.
 */
import { decodeDidKey, base58btcDecode } from "@privacylayer/core";

export interface TrustRegistryEntry {
  did: string;
  name: string;
  role: "issuer" | "verifier";
  /** did:key-style multikey ('z' + base58btc(0xed01 || pubkey)) for did:web(vh) issuers */
  publicKeyMultibase?: string;
  schemas?: string[];
  revoked?: boolean;
}

export interface TrustRegistrySnapshot {
  version: number;
  updated: string;
  entries: TrustRegistryEntry[];
}

const ED25519_MULTICODEC = [0xed, 0x01];

function decodeMultikey(multibase: string): Uint8Array {
  if (!multibase.startsWith("z")) throw new Error("expected z-base58btc multikey");
  const decoded = base58btcDecode(multibase.slice(1));
  if (decoded[0] !== ED25519_MULTICODEC[0] || decoded[1] !== ED25519_MULTICODEC[1]) {
    throw new Error("unsupported multikey codec");
  }
  return decoded.subarray(2);
}

export class TrustRegistryClient {
  private readonly byDid: Map<string, TrustRegistryEntry>;

  constructor(private readonly snapshot: TrustRegistrySnapshot) {
    this.byDid = new Map(snapshot.entries.map((e) => [e.did, e]));
  }

  get version(): number {
    return this.snapshot.version;
  }

  get(did: string): TrustRegistryEntry | undefined {
    return this.byDid.get(did);
  }

  isTrustedIssuer(did: string): boolean {
    const e = this.byDid.get(did);
    return !!e && e.role === "issuer" && !e.revoked;
  }

  isTrustedVerifier(did: string): boolean {
    const e = this.byDid.get(did);
    return !!e && e.role === "verifier" && !e.revoked;
  }

  /** Resolve an issuer's Ed25519 public key from did:key or the registry entry. */
  resolveIssuerKey(did: string): Uint8Array | undefined {
    if (did.startsWith("did:key:z")) {
      try {
        return decodeDidKey(did);
      } catch {
        return undefined;
      }
    }
    const entry = this.byDid.get(did);
    if (entry?.publicKeyMultibase) {
      try {
        return decodeMultikey(entry.publicKeyMultibase);
      } catch {
        return undefined;
      }
    }
    return undefined;
  }
}
