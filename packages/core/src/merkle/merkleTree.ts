/**
 * Append-only Merkle tree for the consent transparency log
 * (02_ARCHITECTURE §5.3). Only the ROOT is anchored on-chain — never per-user
 * events — which fixes the deck's on-chain consent-log correlation/erasure
 * backdoor (04_SECURITY_HARDENING V1, gap G5).
 *
 * Domain separation follows RFC 6962: leaves are prefixed 0x00, internal nodes
 * 0x01, preventing second-preimage attacks that plague naive Merkle trees.
 * Odd nodes are promoted unchanged to the next level; each proof step records
 * the sibling AND its side, so verification is robust to promotion.
 */
import { sha256 } from "../crypto/hash.js";
import { concatBytes, bytesToHex, hexToBytes } from "../crypto/encoding.js";

const LEAF_PREFIX = new Uint8Array([0x00]);
const NODE_PREFIX = new Uint8Array([0x01]);

export function hashLeaf(data: Uint8Array): Uint8Array {
  return sha256(concatBytes(LEAF_PREFIX, data));
}

export function hashNode(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(concatBytes(NODE_PREFIX, left, right));
}

export interface ProofStep {
  /** hex sibling hash */
  sibling: string;
  /** true if the sibling is on the right of our running hash */
  siblingRight: boolean;
}

export interface InclusionProof {
  leafIndex: number;
  treeSize: number;
  steps: ProofStep[];
  /**
   * hex root the proof was generated against — informational only, set by
   * `MerkleLog.proof()` from its own trusted state. When a proof travels over
   * an untrusted channel (e.g. an HTTP request body) this field is
   * attacker-controlled and MUST NOT be used as the verification target —
   * see `verifyInclusion`'s `expectedRoot` parameter.
   */
  root: string;
}

export class MerkleLog {
  private leaves: Uint8Array[] = [];

  get size(): number {
    return this.leaves.length;
  }

  /** Append raw leaf data (the bytes to commit) and return its index. */
  append(data: Uint8Array): number {
    this.leaves.push(hashLeaf(data));
    return this.leaves.length - 1;
  }

  private static reduce(level: Uint8Array[]): Uint8Array[] {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) next.push(hashNode(level[i]!, level[i + 1]!));
      else next.push(level[i]!); // promote odd node unchanged
    }
    return next;
  }

  root(): string {
    if (this.leaves.length === 0) return bytesToHex(sha256(new Uint8Array(0)));
    let level = this.leaves.slice();
    while (level.length > 1) level = MerkleLog.reduce(level);
    return bytesToHex(level[0]!);
  }

  proof(leafIndex: number): InclusionProof {
    if (leafIndex < 0 || leafIndex >= this.leaves.length) {
      throw new Error("leaf index out of range");
    }
    const steps: ProofStep[] = [];
    let index = leafIndex;
    let level = this.leaves.slice();
    while (level.length > 1) {
      const isRightNode = index % 2 === 1;
      const siblingIndex = isRightNode ? index - 1 : index + 1;
      if (siblingIndex < level.length) {
        steps.push({
          sibling: bytesToHex(level[siblingIndex]!),
          siblingRight: !isRightNode, // if we are the left node, sibling is on the right
        });
      }
      // else: our node is promoted this level — no step recorded.
      index = Math.floor(index / 2);
      level = MerkleLog.reduce(level);
    }
    return { leafIndex, treeSize: this.leaves.length, steps, root: this.root() };
  }
}

/**
 * Stateless verification of an inclusion proof for given leaf data.
 *
 * SECURITY: `expectedRoot` MUST come from a source the caller independently
 * trusts (their own `MerkleLog` instance, a value fetched from `GET /root`
 * ahead of time, or eventually the on-chain-anchored root) — NEVER from
 * `proof.root`. A proof is just a JSON object; if it travels over the
 * network, an attacker can set `root` to whatever value makes their forged
 * `steps` self-consistent. Checking a proof against its own `root` field
 * proves nothing — it's exactly as meaningful as an ID card that vouches for
 * its own photo.
 */
export function verifyInclusion(leafData: Uint8Array, proof: InclusionProof, expectedRoot: string): boolean {
  let hash = hashLeaf(leafData);
  for (const step of proof.steps) {
    const sibling = hexToBytes(step.sibling);
    hash = step.siblingRight ? hashNode(hash, sibling) : hashNode(sibling, hash);
  }
  return bytesToHex(hash) === expectedRoot;
}
