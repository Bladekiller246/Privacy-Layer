import { test } from "node:test";
import assert from "node:assert/strict";
import { MerkleLog, verifyInclusion, hashLeaf, bytesToHex, utf8 } from "../src/index.js";

test("inclusion proofs verify for every leaf across many tree sizes", () => {
  for (let size = 1; size <= 33; size++) {
    const log = new MerkleLog();
    const datas: Uint8Array[] = [];
    for (let i = 0; i < size; i++) {
      const d = utf8(`consent-receipt-${size}-${i}`);
      datas.push(d);
      log.append(d);
    }
    const root = log.root();
    for (let i = 0; i < size; i++) {
      const proof = log.proof(i);
      assert.equal(verifyInclusion(datas[i]!, proof, root), true, `size=${size} leaf=${i}`);
    }
  }
});

test("a wrong leaf does not verify against a valid proof", () => {
  const log = new MerkleLog();
  for (let i = 0; i < 10; i++) log.append(utf8(`leaf-${i}`));
  const proof = log.proof(3);
  const root = log.root();
  assert.equal(verifyInclusion(utf8("leaf-3"), proof, root), true);
  assert.equal(verifyInclusion(utf8("leaf-4"), proof, root), false);
});

test("a forged proof.root does not help — verification checks the CALLER's expectedRoot, not the proof's own field", () => {
  // The exact attack audit finding #5 demonstrated: fabricate a proof whose
  // embedded `root` matches a fake leaf's own hash (a trivially "consistent"
  // single-node proof), then present it alongside a REAL log's data.
  const real = new MerkleLog();
  real.append(utf8("genuine-consent-event"));

  const fabricatedLeaf = utf8("consent-that-never-happened");
  const selfConsistentButFakeProof = {
    leafIndex: 0,
    treeSize: 1,
    steps: [],
    root: bytesToHex(hashLeaf(fabricatedLeaf)), // self-vouching: matches its OWN leaf
  };

  // The forged proof's own `root` field would "verify" against itself...
  assert.equal(selfConsistentButFakeProof.root, bytesToHex(hashLeaf(fabricatedLeaf)));
  // ...but it must be rejected against the log's ACTUAL trusted root.
  assert.equal(
    verifyInclusion(fabricatedLeaf, selfConsistentButFakeProof, real.root()),
    false,
    "a proof must never verify merely because it agrees with itself",
  );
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
  const root = log.root();
  if (proof.steps.length > 0) {
    proof.steps[0]!.sibling = "00".repeat(32);
    assert.equal(verifyInclusion(utf8("x-5"), proof, root), false);
  }
});
