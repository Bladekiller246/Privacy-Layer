import { test } from "node:test";
import assert from "node:assert/strict";
import {
  BitstringStatusList,
  DEFAULT_LIST_SIZE,
  createHolderKey,
  createConsentReceipt,
  verifyConsentReceipt,
  receiptLogLeaf,
  MerkleLog,
  verifyInclusion,
} from "../src/index.js";

test("status list sets/gets bits and survives encode/decode", () => {
  const list = new BitstringStatusList();
  assert.equal(list.size, DEFAULT_LIST_SIZE);
  list.set(42, true);
  list.set(131071, true);
  assert.equal(list.get(42), true);
  assert.equal(list.get(43), false);

  const restored = BitstringStatusList.fromEncoded(list.encode());
  assert.equal(restored.get(42), true);
  assert.equal(restored.get(131071), true);
  assert.equal(restored.get(43), false);
});

test("status list rejects out-of-range indices", () => {
  const list = new BitstringStatusList(64);
  assert.throws(() => list.set(64, true));
  assert.throws(() => list.get(-1));
});

test("consent receipt is signed by holder and verifies", () => {
  const holder = createHolderKey();
  const verifier = createHolderKey();
  const receipt = createConsentReceipt({
    action: "grant",
    holder: holder.did,
    verifier: verifier.did,
    purpose: "Age verification for venue entry",
    claims: ["age_gte_18"],
    holderSeed: holder.keyPair.secretKey,
    dataFiduciary: "Demo Bar Pvt Ltd",
  });
  assert.equal(verifyConsentReceipt(receipt), true);
});

test("tampered consent receipt fails verification", () => {
  const holder = createHolderKey();
  const verifier = createHolderKey();
  const receipt = createConsentReceipt({
    action: "grant",
    holder: holder.did,
    verifier: verifier.did,
    purpose: "Age verification",
    claims: ["age_gte_18"],
    holderSeed: holder.keyPair.secretKey,
  });
  const tampered = { ...receipt, purpose: "Sell my data to brokers" };
  assert.equal(verifyConsentReceipt(tampered), false);
});

test("consent receipt commits into transparency log with provable inclusion", () => {
  const holder = createHolderKey();
  const verifier = createHolderKey();
  const log = new MerkleLog();
  const leaves: Uint8Array[] = [];

  for (let i = 0; i < 5; i++) {
    const r = createConsentReceipt({
      action: "grant",
      holder: holder.did,
      verifier: verifier.did,
      purpose: `purpose-${i}`,
      claims: ["age_gte_18"],
      holderSeed: holder.keyPair.secretKey,
    });
    const leaf = receiptLogLeaf(r);
    leaves.push(leaf);
    log.append(leaf);
  }

  const proof = log.proof(2);
  const root = log.root();
  assert.equal(verifyInclusion(leaves[2]!, proof, root), true);
  assert.equal(verifyInclusion(leaves[3]!, proof, root), false);
});
