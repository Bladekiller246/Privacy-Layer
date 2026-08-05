/**
 * Durable storage (09_IMPROVEMENT_BACKLOG 2.2).
 *
 * The load-bearing test is `survives a full restart`: it closes the database,
 * reopens it from disk, rebuilds the Merkle tree and checks that an inclusion
 * proof issued BEFORE the restart still verifies against the root that was
 * anchored on-chain. That is the property the whole package exists for —
 * anchoring a root you can no longer prove membership in is worse than never
 * anchoring at all.
 */
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MerkleLog, verifyInclusion, sha256, utf8 } from "@privacylayer/core";
import { SqliteStorage, MemoryStorage, openStorage, resolveStoragePath } from "../src/index.js";

const dirs: string[] = [];
function tempDb(name = "test.sqlite"): string {
  const dir = mkdtempSync(join(tmpdir(), "pl-storage-"));
  dirs.push(dir);
  return join(dir, name);
}
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

// ── The reason this package exists ────────────────────────────────────────

test("survives a full restart: an inclusion proof from before still verifies against the anchored root", () => {
  const path = tempDb();

  // ---- process 1: receipts arrive, a root gets anchored on-chain ----
  const first = new SqliteStorage(path);
  const log1 = first.log("consent");
  const receipts = ["receipt-a", "receipt-b", "receipt-c", "receipt-d", "receipt-e"].map((r) => sha256(utf8(r)));
  for (const leaf of receipts) log1.append(leaf);

  const tree1 = new MerkleLog();
  for (const leaf of log1.entries()) tree1.append(leaf);
  const anchoredRoot = tree1.root();
  const usersProof = tree1.proof(2); // the user keeps this
  first.close();

  // ---- the process dies ----
  assert.ok(existsSync(path), "the database must actually be on disk");

  // ---- process 2: cold start, rebuild from storage ----
  const second = new SqliteStorage(path);
  const log2 = second.log("consent");
  assert.equal(log2.size(), receipts.length, "every receipt survived");

  const tree2 = new MerkleLog();
  for (const leaf of log2.entries()) tree2.append(leaf);

  assert.equal(tree2.root(), anchoredRoot, "the rebuilt tree must reproduce the root that is anchored on-chain");
  assert.equal(
    verifyInclusion(receipts[2]!, usersProof, anchoredRoot),
    true,
    "a receipt proof issued before the restart must still verify — otherwise the on-chain anchor is a promise we cannot keep",
  );
  second.close();
});

test("revocations survive a restart", () => {
  const path = tempDb();
  const first = new SqliteStorage(path);
  first.kv("issuer").set("status:bitstring", "H4sIAAAA-fake-encoded-list");
  first.kv("issuer").set("status:nextIndex", "42");
  first.close();

  const second = new SqliteStorage(path);
  assert.equal(second.kv("issuer").get("status:bitstring"), "H4sIAAAA-fake-encoded-list");
  assert.equal(second.kv("issuer").get("status:nextIndex"), "42", "the index must not rewind and reissue used slots");
  second.close();
});

// ── Append-only guarantees ────────────────────────────────────────────────

test("indices are dense, ordered, and start at zero", () => {
  const s = new SqliteStorage(tempDb());
  const log = s.log("consent");
  for (let i = 0; i < 10; i++) assert.equal(log.append(utf8(`e${i}`)), i);
  assert.equal(log.size(), 10);
  assert.deepEqual([...log.get(7)!], [...utf8("e7")]);
  assert.equal(log.get(10), undefined);
  s.close();
});

test("entries come back in append order, byte-identical", () => {
  const s = new SqliteStorage(tempDb());
  const log = s.log("consent");
  const written = Array.from({ length: 50 }, (_, i) => sha256(utf8(`leaf-${i}`)));
  for (const w of written) log.append(w);
  const read = log.entries();
  assert.equal(read.length, written.length);
  for (let i = 0; i < written.length; i++) assert.deepEqual([...read[i]!], [...written[i]!], `entry ${i}`);
  s.close();
});

test("a log with a hole in it refuses to open", () => {
  const path = tempDb();
  const s = new SqliteStorage(path);
  const log = s.log("consent");
  for (let i = 0; i < 5; i++) log.append(utf8(`e${i}`));
  s.close();

  // Simulate tampering or corruption: delete a committed row.
  const db = new DatabaseSync(path);
  db.exec("DELETE FROM log_consent WHERE idx = 2");
  db.close();

  // The handle must be closed even though .log() throws, or Windows keeps the
  // file locked and the temp-dir cleanup fails.
  const reopened = new SqliteStorage(path);
  try {
    assert.throws(
      () => reopened.log("consent"),
      /not contiguous/,
      "a log that cannot reproduce its published root must fail loudly at open, not quietly at proof time",
    );
  } finally {
    reopened.close();
  }
});

test("namespace names are constrained — they reach SQL as identifiers", () => {
  const s = new SqliteStorage(tempDb());
  for (const bad of ["consent; DROP TABLE log_consent", "Consent", "1consent", "", "a".repeat(64)]) {
    assert.throws(() => s.log(bad), /invalid storage namespace/, `must reject ${JSON.stringify(bad)}`);
    assert.throws(() => s.kv(bad), /invalid storage namespace/);
  }
  s.close();
});

// ── Key/value ─────────────────────────────────────────────────────────────

test("key/value round-trips, overwrites, deletes and sorts", () => {
  const s = new SqliteStorage(tempDb());
  const kv = s.kv("registry");
  assert.equal(kv.get("missing"), undefined);
  kv.set("b", "2");
  kv.set("a", "1");
  kv.set("b", "22");
  assert.equal(kv.get("b"), "22", "set must overwrite, not duplicate");
  assert.deepEqual(kv.entries(), [
    ["a", "1"],
    ["b", "22"],
  ]);
  kv.delete("a");
  assert.equal(kv.get("a"), undefined);
  s.close();
});

test("logs and kv namespaces are isolated from each other", () => {
  const s = new SqliteStorage(tempDb());
  s.log("consent").append(utf8("x"));
  s.log("other").append(utf8("y"));
  s.kv("issuer").set("k", "1");
  s.kv("registry").set("k", "2");
  assert.equal(s.log("consent").size(), 1);
  assert.equal(s.log("other").size(), 1);
  assert.equal(s.kv("issuer").get("k"), "1");
  assert.equal(s.kv("registry").get("k"), "2");
  s.close();
});

// ── Fail closed ───────────────────────────────────────────────────────────

test("FAILS CLOSED: production without STORAGE_PATH throws rather than forgetting", () => {
  assert.throws(
    () => openStorage({ service: "consent", env: { NODE_ENV: "production" } }),
    /STORAGE_PATH is required in production/,
    "a forgotten env var must not silently reinstate the bug this package removes",
  );
});

test("development without STORAGE_PATH warns loudly and is marked ephemeral", () => {
  const warnings: string[] = [];
  const realWarn = console.warn;
  console.warn = (msg: string) => void warnings.push(String(msg));
  try {
    const s = openStorage({ service: "consent", env: {} });
    assert.equal(s.ephemeral, true);
    assert.match(s.description, /NOTHING SURVIVES RESTART/);
    assert.equal(warnings.length, 1);
    assert.match(warnings[0]!, /EPHEMERAL/);
    s.close();
  } finally {
    console.warn = realWarn;
  }
});

test("STORAGE_PATH resolution gives each service its own database", () => {
  assert.equal(resolveStoragePath("issuer", { STORAGE_PATH: "/var/lib/pl/" }), "/var/lib/pl/issuer.sqlite");
  assert.equal(resolveStoragePath("consent", { STORAGE_PATH: "/var/lib/pl" }), "/var/lib/pl/consent.sqlite");
  assert.equal(resolveStoragePath("issuer", { STORAGE_PATH: "/data/custom.sqlite" }), "/data/custom.sqlite");
  assert.equal(resolveStoragePath("issuer", {}), undefined);
  assert.equal(resolveStoragePath("issuer", { STORAGE_PATH: "   " }), undefined);
});

test("the memory backend satisfies the same contract, and admits what it is", () => {
  const s = new MemoryStorage();
  assert.equal(s.ephemeral, true);
  const log = s.log("consent");
  assert.equal(log.append(utf8("a")), 0);
  assert.equal(log.append(utf8("b")), 1);
  assert.deepEqual([...log.get(1)!], [...utf8("b")]);
  assert.equal(log.entries().length, 2);
  s.kv("x").set("k", "v");
  assert.equal(s.kv("x").get("k"), "v");
  s.close();
});

test("memory storage returns copies, so callers cannot mutate stored bytes", () => {
  const s = new MemoryStorage();
  const log = s.log("consent");
  const original = utf8("immutable");
  log.append(original);
  original[0] = 0x00; // caller mutates their copy afterwards
  assert.notEqual(log.get(0)![0], 0x00, "stored bytes must not alias the caller's buffer");
  const fetched = log.get(0)!;
  fetched[0] = 0x00;
  assert.notEqual(log.get(0)![0], 0x00, "reads must not hand out the internal buffer either");
});
