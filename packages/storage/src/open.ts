/**
 * Choosing a backend — and refusing to choose badly.
 *
 * Follows the precedent `ISSUER_SEED` set (07_SECURITY_FIXES Fix 4): a
 * misconfiguration that silently degrades security must be fatal, not a
 * warning nobody reads. An issuer whose revocations evaporate on reboot has no
 * more business in production than one whose DID changes on reboot.
 */
import { MemoryStorage } from "./memory.js";
import { SqliteStorage } from "./sqlite.js";
import type { Storage } from "./types.js";

export interface StorageEnv {
  /** absolute or relative path to the SQLite file */
  STORAGE_PATH?: string;
  NODE_ENV?: string;
}

export interface OpenStorageOptions {
  /** service name, used to derive a default filename and for error messages */
  service: string;
  env?: StorageEnv;
}

/**
 * Resolve the configured path, or `undefined` for "not configured".
 *
 * A per-service filename is derived from STORAGE_PATH when it names a
 * directory-like location, so the three services can share one setting without
 * clobbering each other's databases.
 */
export function resolveStoragePath(service: string, env: StorageEnv = process.env): string | undefined {
  const configured = (env.STORAGE_PATH ?? "").trim();
  if (!configured) return undefined;
  return configured.endsWith("/") || configured.endsWith("\\")
    ? `${configured}${service}.sqlite`
    : configured.includes(".")
      ? configured
      : `${configured}/${service}.sqlite`;
}

/**
 * Open durable storage for a service.
 *
 * - `STORAGE_PATH` set  -> SQLite at that path.
 * - unset, non-production -> in-memory, with a loud warning. Keeps `npm run
 *   demo` and the test suite zero-setup.
 * - unset, production -> **throws**. See the module comment: silent amnesia is
 *   the bug this package exists to remove, so it must not be reachable by
 *   forgetting an environment variable.
 */
export function openStorage(options: OpenStorageOptions): Storage {
  const env = options.env ?? process.env;
  const path = resolveStoragePath(options.service, env);
  if (path) return new SqliteStorage(path);

  if (env.NODE_ENV === "production") {
    throw new Error(
      `STORAGE_PATH is required in production: without it ${options.service} keeps its state in memory, ` +
        `so a restart drops the consent transparency log and resets every revocation. ` +
        `Set STORAGE_PATH=/var/lib/privacylayer/ (a directory) or a full .sqlite path.`,
    );
  }

  console.warn(
    `[${options.service}] WARNING: no STORAGE_PATH set — using EPHEMERAL in-memory storage. ` +
      `Anchored Merkle roots will become unprovable and revocations will be forgotten on restart. ` +
      `Set STORAGE_PATH for anything you intend to keep.`,
  );
  return new MemoryStorage();
}
