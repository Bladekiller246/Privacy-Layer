/**
 * did:web resolution (Fix 3) — the hybrid "cached vs live" key source.
 *
 * The trust-registry MEMBERSHIP check (`isTrustedIssuer` / `isTrustedVerifier`)
 * is NEVER optional and is completely unaffected by anything in this file —
 * this module only decides WHERE the public-key BYTES for an already-listed
 * did:web issuer come from. Bypassing the registry via a "trust the live
 * domain more" policy would reopen the lookalike-domain attack (a valid
 * did:web at kjsomaiya-verify.com is still not KJ Somaiya); only the registry
 * curates which domains are genuine.
 *
 *   "cached"           — always use the key pinned in the signed registry
 *                         entry (`publicKeyMultibase`). Fully offline.
 *   "liveWithFallback" — try fetching the issuer's own did.json first (proves
 *                         CURRENT domain control); if unreachable, silently
 *                         fall back to the registry-pinned key. RECOMMENDED
 *                         DEFAULT — online gets freshness, offline still works.
 *   "liveRequired"     — fetch only; fails closed if the domain is unreachable.
 *
 * MISMATCH HANDLING: if a live fetch succeeds but the key disagrees with the
 * registry-pinned key, that is never resolved by guessing which is right —
 * it is either a stale registry entry (the issuer rotated keys and the
 * registry hasn't caught up) or an active spoof. Both FAIL CLOSED: the key is
 * treated as unresolvable, so verification rejects rather than trusting an
 * unverified pick.
 *
 * Live results are cached with a TTL so verification does not perform a fresh
 * network fetch per presentation — a per-check fetch would let the issuer's
 * web server log "someone verified my DID just now" (server access logs, not
 * "which holder" — far weaker than the phone-call leak this whole project
 * avoids, but still unnecessary chatter worth not generating).
 */
import { didWebToUrl, extractKeyFromDidWebDocument, encodeMultikeyEd25519, decodeMultikeyEd25519 } from "@privacylayer/core";
import type { TrustRegistryEntry, TrustRegistrySnapshot } from "./trustRegistry.js";

export type ResolutionPolicy = "cached" | "liveWithFallback" | "liveRequired";
export type ResolutionSource = "cache" | "live" | "registry-pinned" | "unavailable";

export interface DidWebResolverOptions {
  policy?: ResolutionPolicy;
  /** how long a live-fetched key is trusted before re-fetching (default 1h) */
  ttlMs?: number;
  /** injectable for tests; defaults to the global fetch */
  fetchImpl?: typeof fetch;
  /** per-request timeout in ms (default 5s) */
  timeoutMs?: number;
}

export interface ResolutionResult {
  did: string;
  key: Uint8Array | undefined;
  source: ResolutionSource;
  mismatch: boolean;
  reason?: string;
}

interface CacheEntry {
  key: Uint8Array;
  fetchedAt: number;
}

const DEFAULT_TTL_MS = 60 * 60 * 1000; // 1 hour
const DEFAULT_TIMEOUT_MS = 5000;

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export class DidWebResolver {
  private readonly policy: ResolutionPolicy;
  private readonly ttlMs: number;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly cache = new Map<string, CacheEntry>();

  constructor(options: DidWebResolverOptions = {}) {
    this.policy = options.policy ?? "liveWithFallback";
    this.ttlMs = options.ttlMs ?? DEFAULT_TTL_MS;
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  private async fetchLive(did: string): Promise<Uint8Array> {
    const url = didWebToUrl(did);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(url, { signal: controller.signal });
      if (!res.ok) throw new Error(`fetch ${url} failed: HTTP ${res.status}`);
      const doc: unknown = await res.json();
      return extractKeyFromDidWebDocument(doc, did);
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Resolve the key for `did` (a did:web identifier). `pinnedKey`, if
   * present, is the key currently on file in the signed registry entry — used
   * as the offline fallback (liveWithFallback) and as the mismatch baseline.
   */
  async resolve(did: string, pinnedKey: Uint8Array | undefined): Promise<ResolutionResult> {
    if (this.policy === "cached") {
      return pinnedKey
        ? { did, key: pinnedKey, source: "registry-pinned", mismatch: false }
        : {
            did,
            key: undefined,
            source: "unavailable",
            mismatch: false,
            reason: "no pinned key in registry and policy is 'cached'",
          };
    }

    const cached = this.cache.get(did);
    if (cached && Date.now() - cached.fetchedAt < this.ttlMs) {
      return this.compareOrReject(did, cached.key, pinnedKey, "cache");
    }

    try {
      const liveKey = await this.fetchLive(did);
      this.cache.set(did, { key: liveKey, fetchedAt: Date.now() });
      return this.compareOrReject(did, liveKey, pinnedKey, "live");
    } catch (e) {
      const message = (e as Error).message;
      if (this.policy === "liveRequired") {
        return {
          did,
          key: undefined,
          source: "unavailable",
          mismatch: false,
          reason: `live resolution required but failed: ${message}`,
        };
      }
      // liveWithFallback: the network failed, not the credential — fall back
      // to the offline pinned key rather than rejecting outright.
      return pinnedKey
        ? {
            did,
            key: pinnedKey,
            source: "registry-pinned",
            mismatch: false,
            reason: `live fetch failed, used registry-pinned key: ${message}`,
          }
        : {
            did,
            key: undefined,
            source: "unavailable",
            mismatch: false,
            reason: `live fetch failed and no pinned key available: ${message}`,
          };
    }
  }

  private compareOrReject(
    did: string,
    resolvedKey: Uint8Array,
    pinnedKey: Uint8Array | undefined,
    source: "cache" | "live",
  ): ResolutionResult {
    if (pinnedKey && !bytesEqual(resolvedKey, pinnedKey)) {
      // FAIL CLOSED: never guess which key is right. This is either a stale
      // registry entry (benign — needs an update) or an active spoof
      // (malicious) — both must be rejected, not silently resolved.
      return {
        did,
        key: undefined,
        source,
        mismatch: true,
        reason: "resolved key does not match the registry-pinned key — possible stale registry entry or spoofed domain",
      };
    }
    return { did, key: resolvedKey, source, mismatch: false };
  }
}

export interface RefreshDiagnostic {
  did: string;
  name: string;
  outcome: ResolutionSource;
  mismatch: boolean;
  reason?: string;
}

export interface RefreshResult {
  snapshot: TrustRegistrySnapshot;
  diagnostics: RefreshDiagnostic[];
}

/**
 * Pre-verification step: for every did:web entry in `snapshot`, resolve its
 * key per the resolver's policy and return an UPDATED snapshot whose
 * `publicKeyMultibase` reflects that resolution — cleared to `undefined`
 * (unresolvable) on failure or mismatch, matching the fail-closed default used
 * throughout this codebase's verification pipeline.
 *
 * did:key entries pass through untouched — their key is derived from the DID
 * string itself and never needs resolving. Trust-registry MEMBERSHIP is never
 * affected by this step; only the key bytes used to check the signature are.
 *
 * Call this BEFORE constructing the `TrustRegistryClient` handed to
 * `verifyPresentation`, exactly like `statusLists` is pre-fetched today —
 * this keeps the synchronous verification pipeline unchanged.
 */
export async function refreshRegistrySnapshot(
  snapshot: TrustRegistrySnapshot,
  resolver: DidWebResolver,
): Promise<RefreshResult> {
  const diagnostics: RefreshDiagnostic[] = [];

  const entries: TrustRegistryEntry[] = await Promise.all(
    snapshot.entries.map(async (entry): Promise<TrustRegistryEntry> => {
      if (!entry.did.startsWith("did:web:")) return entry;

      const pinnedKey = entry.publicKeyMultibase ? decodeMultikeyEd25519(entry.publicKeyMultibase) : undefined;
      const result = await resolver.resolve(entry.did, pinnedKey);
      diagnostics.push({
        did: entry.did,
        name: entry.name,
        outcome: result.source,
        mismatch: result.mismatch,
        ...(result.reason ? { reason: result.reason } : {}),
      });

      if (!result.key) {
        const { publicKeyMultibase, ...rest } = entry;
        void publicKeyMultibase;
        return rest;
      }
      return { ...entry, publicKeyMultibase: encodeMultikeyEd25519(result.key) };
    }),
  );

  return { snapshot: { ...snapshot, entries }, diagnostics };
}
