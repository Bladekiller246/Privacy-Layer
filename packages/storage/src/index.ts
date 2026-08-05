/**
 * @privacylayer/storage — durable state for the three services
 * (09_IMPROVEMENT_BACKLOG 2.2).
 *
 * WHY THIS IS A SECURITY FIX AND NOT A FEATURE. Every service kept its state
 * in process memory, which meant a restart:
 *
 *   - EMPTIED THE TRANSPARENCY LOG while the Merkle root it committed to stays
 *     anchored on-chain forever. Anchoring a root you can no longer produce
 *     inclusion proofs against is worse than never anchoring: the chain asserts
 *     a commitment the operator can't honour, and a user's consent receipt
 *     becomes unprovable through no fault of theirs.
 *   - RESET THE STATUS LIST, so every revocation silently un-happened.
 *     Revocation that forgets is not a missing feature, it is a system that
 *     tells verifiers a withdrawn credential is still good.
 *
 * Built on `node:sqlite` (flag-free since Node 22.13, and CI pins 22.x) so the
 * zero-runtime-dependency property survives. SQLite rather than hand-rolled
 * file writes on purpose: torn writes, partial flushes and lost tails are
 * exactly the failure modes a transparency log cannot have, and they are
 * precisely what everyone gets wrong when hand-rolling durability.
 *
 * `node:sqlite` is marked "Stability 1.1 - Active development", so its API may
 * shift. That is a real cost, accepted deliberately: the alternative is a
 * native dependency requiring compilation, or writing durability by hand. Both
 * are worse trades for this codebase.
 */
export type { AppendOnlyLog, KeyValueStore, Storage } from "./types.js";
export { openStorage, resolveStoragePath } from "./open.js";
export { MemoryStorage } from "./memory.js";
export { SqliteStorage } from "./sqlite.js";
