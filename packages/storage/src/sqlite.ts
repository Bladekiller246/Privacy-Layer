/**
 * SQLite-backed storage.
 *
 * Durability settings are chosen for a system of record, not for throughput:
 * losing the tail of the consent log after a crash means losing inclusion
 * proofs for receipts whose root is already anchored on-chain. Slow and
 * correct beats fast and occasionally amnesiac.
 */
import { DatabaseSync, type StatementSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type { AppendOnlyLog, KeyValueStore, Storage } from "./types.js";

/** Table/namespace names are interpolated into SQL, so they are constrained hard. */
function assertSafeName(name: string): void {
  if (!/^[a-z][a-z0-9_]{0,62}$/.test(name)) {
    throw new Error(
      `invalid storage namespace '${name}': must match /^[a-z][a-z0-9_]{0,62}$/ ` +
        `(names reach SQL as identifiers, so they are never taken on trust)`,
    );
  }
}

class SqliteAppendOnlyLog implements AppendOnlyLog {
  private readonly insert: StatementSync;
  private readonly countStmt: StatementSync;
  private readonly getStmt: StatementSync;
  private readonly allStmt: StatementSync;

  constructor(db: DatabaseSync, table: string) {
    // `idx` is explicit rather than AUTOINCREMENT: the index IS the position
    // in the Merkle tree, so it must be dense and gap-free, and a deleted row
    // must never let a later append silently reuse a committed index.
    db.exec(`CREATE TABLE IF NOT EXISTS ${table} (idx INTEGER PRIMARY KEY, entry BLOB NOT NULL)`);
    this.insert = db.prepare(`INSERT INTO ${table} (idx, entry) VALUES (?, ?)`);
    this.countStmt = db.prepare(`SELECT COUNT(*) AS n, MAX(idx) AS maxIdx FROM ${table}`);
    this.getStmt = db.prepare(`SELECT entry FROM ${table} WHERE idx = ?`);
    this.allStmt = db.prepare(`SELECT entry FROM ${table} ORDER BY idx ASC`);
    this.assertContiguous();
  }

  /**
   * A log with holes cannot be reduced to the same Merkle root it published,
   * so an inconsistent table is fatal at open time rather than silently
   * producing a different root later.
   */
  private assertContiguous(): void {
    const row = this.countStmt.get() as { n: number; maxIdx: number | null };
    if (row.n > 0 && row.maxIdx !== row.n - 1) {
      throw new Error(
        `append-only log is not contiguous: ${row.n} entries but highest index ${row.maxIdx}. ` +
          `Refusing to serve a log that cannot reproduce its published root.`,
      );
    }
  }

  append(entry: Uint8Array): number {
    const index = this.size();
    this.insert.run(index, entry);
    return index;
  }

  size(): number {
    return (this.countStmt.get() as { n: number }).n;
  }

  get(index: number): Uint8Array | undefined {
    const row = this.getStmt.get(index) as { entry: Uint8Array } | undefined;
    return row ? new Uint8Array(row.entry) : undefined;
  }

  entries(): Uint8Array[] {
    return (this.allStmt.all() as Array<{ entry: Uint8Array }>).map((r) => new Uint8Array(r.entry));
  }
}

class SqliteKeyValueStore implements KeyValueStore {
  private readonly upsert: StatementSync;
  private readonly select: StatementSync;
  private readonly remove: StatementSync;
  private readonly allStmt: StatementSync;

  constructor(db: DatabaseSync, table: string) {
    db.exec(`CREATE TABLE IF NOT EXISTS ${table} (k TEXT PRIMARY KEY, v TEXT NOT NULL)`);
    this.upsert = db.prepare(`INSERT INTO ${table} (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v`);
    this.select = db.prepare(`SELECT v FROM ${table} WHERE k = ?`);
    this.remove = db.prepare(`DELETE FROM ${table} WHERE k = ?`);
    this.allStmt = db.prepare(`SELECT k, v FROM ${table} ORDER BY k ASC`);
  }

  get(key: string): string | undefined {
    return (this.select.get(key) as { v: string } | undefined)?.v;
  }

  set(key: string, value: string): void {
    this.upsert.run(key, value);
  }

  delete(key: string): void {
    this.remove.run(key);
  }

  entries(): Array<[string, string]> {
    return (this.allStmt.all() as Array<{ k: string; v: string }>).map((r) => [r.k, r.v]);
  }
}

export class SqliteStorage implements Storage {
  readonly ephemeral = false;
  readonly description: string;
  private readonly db: DatabaseSync;
  private readonly logs = new Map<string, AppendOnlyLog>();
  private readonly kvs = new Map<string, KeyValueStore>();

  constructor(path: string) {
    mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    // WAL so a reader (an inclusion-proof request) never blocks the append that
    // is committing someone's consent receipt.
    this.db.exec("PRAGMA journal_mode = WAL");
    // FULL, not NORMAL: NORMAL can lose recently committed transactions on an
    // OS crash. For a log whose root is published on-chain, a lost tail is a
    // commitment we can no longer honour.
    this.db.exec("PRAGMA synchronous = FULL");
    this.db.exec("PRAGMA foreign_keys = ON");
    this.description = `sqlite:${path}`;
  }

  log(name: string): AppendOnlyLog {
    assertSafeName(name);
    let existing = this.logs.get(name);
    if (!existing) {
      existing = new SqliteAppendOnlyLog(this.db, `log_${name}`);
      this.logs.set(name, existing);
    }
    return existing;
  }

  kv(name: string): KeyValueStore {
    assertSafeName(name);
    let existing = this.kvs.get(name);
    if (!existing) {
      existing = new SqliteKeyValueStore(this.db, `kv_${name}`);
      this.kvs.set(name, existing);
    }
    return existing;
  }

  close(): void {
    this.db.close();
  }
}
