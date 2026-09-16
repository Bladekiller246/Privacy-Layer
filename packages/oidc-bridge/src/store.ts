/**
 * In-flight authorization state — and nothing else.
 *
 * THE RULE THIS FILE ENFORCES: the bridge sits between every user and every
 * relying party. If it kept a user table, it would become a log of who signed
 * in where — the exact surveillance intermediary this project exists to remove
 * (docs/13 §3.3). So the ONLY state here is the handful of seconds between an
 * /authorize redirect and the /token exchange that completes it.
 *
 * Three properties make that safe, and all three are tested:
 *
 *  1. TTL-BOUNDED. Every entry carries an expiry and is swept. Nothing
 *     accumulates.
 *  2. SINGLE-USE. Taking an entry deletes it. An authorization code that could
 *     be redeemed twice is a replay vulnerability, not a convenience.
 *  3. CAPPED. The map has a hard size limit, so an attacker who floods
 *     /authorize exhausts their own rate-limit budget rather than the bridge's
 *     memory. (Same reasoning as the bounded limiter in service-hardening:
 *     a defence that is itself a memory-exhaustion vector is not a defence.)
 *
 * There is deliberately NO persistence adapter here. `packages/storage` exists
 * and would be easy to wire in — that is why this comment exists. Do not. If
 * this state survived a restart it would stop being in-flight state and start
 * being a record, and the property above would be gone.
 */

export interface PendingAuthorization {
  clientId: string;
  redirectUri: string;
  /** RP's nonce, echoed into the id_token. */
  nonce?: string;
  /** RP's state, echoed back on the redirect. */
  state?: string;
  /** Nonce embedded in the presentation request — binds the wallet's reply. */
  requestNonce: string;
  scopes: string[];
  expiresAt: number;
  /** Set once the wallet has presented and verification has succeeded. */
  result?: {
    ppid: string;
    claims: Record<string, unknown>;
  };
}

export interface PendingStoreOptions {
  /** How long an authorization may stay in flight. Default 5 minutes. */
  ttlMs?: number;
  /** Hard cap on concurrent in-flight authorizations. Default 10,000. */
  maxEntries?: number;
  now?: () => number;
}

export class PendingStore {
  readonly #entries = new Map<string, PendingAuthorization>();
  readonly #ttlMs: number;
  readonly #maxEntries: number;
  readonly #now: () => number;

  constructor(options: PendingStoreOptions = {}) {
    this.#ttlMs = options.ttlMs ?? 5 * 60_000;
    this.#maxEntries = options.maxEntries ?? 10_000;
    this.#now = options.now ?? (() => Date.now());
  }

  get ttlMs(): number {
    return this.#ttlMs;
  }

  /** Number of entries currently in flight. Used by the "stores nothing" test. */
  get size(): number {
    this.#sweep();
    return this.#entries.size;
  }

  #sweep(): void {
    const now = this.#now();
    for (const [key, entry] of this.#entries) {
      if (entry.expiresAt <= now) this.#entries.delete(key);
    }
  }

  put(key: string, value: Omit<PendingAuthorization, "expiresAt">): void {
    this.#sweep();
    if (this.#entries.size >= this.#maxEntries) {
      throw new Error("too many in-flight authorizations");
    }
    this.#entries.set(key, { ...value, expiresAt: this.#now() + this.#ttlMs });
  }

  /** Read without consuming — used while the flow is still in progress. */
  peek(key: string): PendingAuthorization | undefined {
    this.#sweep();
    return this.#entries.get(key);
  }

  update(key: string, patch: Partial<PendingAuthorization>): boolean {
    const existing = this.peek(key);
    if (!existing) return false;
    this.#entries.set(key, { ...existing, ...patch });
    return true;
  }

  /** Read AND delete. Authorization codes are single-use. */
  take(key: string): PendingAuthorization | undefined {
    const entry = this.peek(key);
    if (entry) this.#entries.delete(key);
    return entry;
  }

  /** Drop everything. Test helper; also a legitimate panic button. */
  clear(): void {
    this.#entries.clear();
  }
}
