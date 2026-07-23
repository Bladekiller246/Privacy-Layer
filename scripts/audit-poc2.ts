import { verifyInclusion, hashLeaf, bytesToHex, utf8, MerkleLog } from "@privacylayer/core";

// A consent event that was NEVER logged.
const fabricated = utf8("consent-that-never-happened");
const realLog = new MerkleLog();
realLog.append(utf8("some-other-real-event"));

// Attacker fabricates a proof whose embedded root matches their own leaf.
const selfRoot = bytesToHex(hashLeaf(fabricated));
const fakeProof = { leafIndex: 0, treeSize: 1, steps: [], root: selfRoot };

console.log("real log root         :", realLog.root().slice(0, 24) + "…");
console.log("fabricated proof root :", selfRoot.slice(0, 24) + "…");
console.log("roots match the log?  :", realLog.root() === selfRoot);
console.log("verifyInclusion says  :", verifyInclusion(fabricated, fakeProof));
