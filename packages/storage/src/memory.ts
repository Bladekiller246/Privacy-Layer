/**
 * In-memory storage — tests and local development only.
 *
 * It exists so tests do not touch the filesystem, and so `npm run demo` still
 * works with no setup. It is `ephemeral: true`, and `openStorage` refuses to
 * hand it to a production process: the whole point of this package is that the
 * services stopped forgetting on restart, and a silent fallback to memory
 * would quietly restore the bug it was written to remove.
 */
import type { AppendOnlyLog, KeyValueStore, Storage } from "./types.js";

class MemoryAppendOnlyLog implements AppendOnlyLog {
  private readonly rows: Uint8Array[] = [];

  append(entry: Uint8Array): number {
    this.rows.push(new Uint8Array(entry));
    return this.rows.length - 1;
  }
  size(): number {
    return this.rows.length;
  }
  get(index: number): Uint8Array | undefined {
    const row = this.rows[index];
    return row ? new Uint8Array(row) : undefined;
  }
  entries(): Uint8Array[] {
    return this.rows.map((r) => new Uint8Array(r));
  }
}

class MemoryKeyValueStore implements KeyValueStore {
  private readonly map = new Map<string, string>();

  get(key: string): string | undefined {
    return this.map.get(key);
  }
  set(key: string, value: string): void {
    this.map.set(key, value);
  }
  delete(key: string): void {
    this.map.delete(key);
  }
  entries(): Array<[string, string]> {
    return [...this.map.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  }
}

export class MemoryStorage implements Storage {
  readonly ephemeral = true;
  readonly description = "memory (NOTHING SURVIVES RESTART)";
  private readonly logs = new Map<string, AppendOnlyLog>();
  private readonly kvs = new Map<string, KeyValueStore>();

  log(name: string): AppendOnlyLog {
    let existing = this.logs.get(name);
    if (!existing) {
      existing = new MemoryAppendOnlyLog();
      this.logs.set(name, existing);
    }
    return existing;
  }

  kv(name: string): KeyValueStore {
    let existing = this.kvs.get(name);
    if (!existing) {
      existing = new MemoryKeyValueStore();
      this.kvs.set(name, existing);
    }
    return existing;
  }

  close(): void {
    /* nothing to flush — which is exactly the problem with it */
  }
}
