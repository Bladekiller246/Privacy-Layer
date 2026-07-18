import { test } from "node:test";
import assert from "node:assert/strict";
import { MerkleLog, verifyInclusion, utf8 } from "../src/index.js";

test("inclusion proofs verify for every leaf across many tree sizes", () => {
  for (let size = 1; size <= 33; size++) {
    const log = new MerkleLog();
    const datas: Uint8Array[] = [];
    for (let i = 0; i < size; i++) {
      const d = utf8(`consent-receipt-${size}-${i}`);
      datas.push(d);
      log.append(d);
    }
    for (let i = 0; i < size; i++) {
      const proof = log.proof(i);
      assert.equal(verifyInclusion(datas[i]!, proof), true, `size=${size} leaf=${i}`);
    }
  }
});

test("a wrong leaf does not verify against a valid proof", () => {
  const log = new MerkleLog();
  for (let i = 0; i < 10; i++) log.append(utf8(`leaf-${i}`));
  const proof = log.proof(3);
  assert.equal(verifyInclusion(utf8("leaf-3"), proof), true);
  assert.equal(verifyInclusion(utf8("leaf-4"), proof), false);
});

test("root changes when the log grows (append-only)", () => {
  const log = new MerkleLog();
  log.append(utf8("a"));
  const r1 = log.root();
  log.append(utf8("b"));
  const r2 = log.root();
  assert.notEqual(r1, r2);
});

test("tampering with the proof path breaks verification", () => {
  const log = new MerkleLog();
  for (let i = 0; i < 8; i++) log.append(utf8(`x-${i}`));
  const proof = log.proof(5);
  if (proof.steps.length > 0) {
    proof.steps[0]!.sibling = "00".repeat(32);
    assert.equal(verifyInclusion(utf8("x-5"), proof), false);
  }
});
