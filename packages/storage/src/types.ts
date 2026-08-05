/**
 * Storage contracts.
 *
 * Two shapes, because the services need exactly two and no more. Resisting a
 * general-purpose ORM here is deliberate: the smaller this surface, the less
 * there is to get wrong in the layer that now holds the evidence trail.
 */

/**
 * Append-only, contiguous, ordered. Backing store for the consent transparency
 * log, whose Merkle root is anchored on-chain — so ORDER IS PART OF THE
 * COMMITMENT. Entries can never be rewritten or removed through this
 * interface, because a transparency log that supports deletion is not a
 * transparency log.
 */
export interface AppendOnlyLog {
  /** Append one entry, returning its index. Indices are dense and start at 0. */
  append(entry: Uint8Array): number;
  size(): number;
  /** One entry by index, or undefined if out of range. */
  get(index: number): Uint8Array | undefined;
  /** Every entry in append order — used to rebuild the Merkle tree on boot. */
  entries(): Uint8Array[];
}

/** Small mutable state: status-list bits, offers, issuance bookkeeping, registry snapshots. */
export interface KeyValueStore {
  get(key: string): string | undefined;
  set(key: string, value: string): void;
  delete(key: string): void;
  /** All pairs, sorted by key, for rebuilding in-memory maps on boot. */
  entries(): Array<[string, string]>;
}

export interface Storage {
  /** A named append-only log. Created on first use. */
  log(name: string): AppendOnlyLog;
  /** A named key/value namespace. Created on first use. */
  kv(name: string): KeyValueStore;
  /** True when nothing survives a restart — memory backing, dev only. */
  readonly ephemeral: boolean;
  /** Human-readable description of where the data actually lives, for startup logs. */
  readonly description: string;
  close(): void;
}
