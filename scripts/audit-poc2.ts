/**
 * SECURITY AUDIT PoC — finding #5, FIXED (Fix 6).
 * Demonstrates that a fabricated proof no longer verifies, now that
 * verifyInclusion requires the caller's own trusted root instead of
 * trusting the proof's self-reported `root` field.
 */
import { verifyInclusion, hashLeaf, bytesToHex, utf8, MerkleLog } from "@privacylayer/core";

// A consent event that was NEVER logged.
const fabricated = utf8("consent-that-never-happened");
const realLog = new MerkleLog();
realLog.append(utf8("some-other-real-event"));

// Attacker fabricates a proof whose embedded root matches their own leaf.
const selfRoot = bytesToHex(hashLeaf(fabricated));
const fakeProof = { leafIndex: 0, treeSize: 1, steps: [], root: selfRoot };

console.log("real log root          :", realLog.root().slice(0, 24) + "…");
console.log("fabricated proof root  :", selfRoot.slice(0, 24) + "…");
console.log("roots match each other?:", realLog.root() === selfRoot, "(they never will — different data)");

console.log("\n[BEFORE THE FIX] verifyInclusion(fabricated, fakeProof) trusted fakeProof.root itself -> always TRUE");

console.log("\n[AFTER THE FIX] the caller must supply the trusted root explicitly:");
const rejectedAgainstRealRoot = verifyInclusion(fabricated, fakeProof, realLog.root());
console.log(`  verifyInclusion(fabricated, fakeProof, realLog.root()) -> ${rejectedAgainstRealRoot}`);

// For contrast: a GENUINE proof against the log it actually came from still verifies.
const genuineLeaf = utf8("some-other-real-event");
const genuineProof = realLog.proof(0);
const genuineOk = verifyInclusion(genuineLeaf, genuineProof, realLog.root());
console.log(`  verifyInclusion(genuineLeaf, genuineProof, realLog.root()) -> ${genuineOk} (a real inclusion still passes)`);

if (rejectedAgainstRealRoot) {
  console.error("\n✗ FAIL: the forged proof still verified — Fix 6 did not close this hole.");
  process.exit(1);
}
if (!genuineOk) {
  console.error("\n✗ FAIL: a genuine proof was rejected — the fix broke real verification.");
  process.exit(1);
}
console.log("\n✓ Finding #5 is fixed: forged proof rejected, genuine proof still verifies.");
