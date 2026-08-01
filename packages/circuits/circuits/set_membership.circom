pragma circom 2.1.6;

// Resolved through the circom/circomspect/zkFuzz library search path (`-l` /
// `-L`), NOT a relative path: npm hoists circomlib to the workspace root, so
// `../node_modules` only exists on some machines (it does not on a clean CI
// checkout). See scripts/build.sh and .github/workflows/ci.yml.
include "circomlib/circuits/poseidon.circom";
include "circomlib/circuits/comparators.circom";

/*
 * set_membership — prove a private attribute (e.g. nationality, employer id,
 * "is-accredited") is a member of an allow-set, without revealing which member.
 * (02_ARCHITECTURE §4 Rail B: set_membership.)
 *
 * Membership is proven via a Merkle inclusion proof over a Poseidon tree whose
 * `root` is published by the issuer/registry. The leaf and path are private;
 * only the root (public) and a bound `nonce` (public) are revealed.
 *
 * SECURITY: like every circuit here this must pass the CI gate
 * (Circomspect + Picus + zkFuzz) and an external audit before production keys
 * are generated (gap G3 / 04_SECURITY_HARDENING §7). Under-constrained circuits
 * silently allow forged claims, so `pathIndices` are constrained to be bits and
 * the ordering is enforced with a quadratic selector.
 */
template MerkleInclusion(depth) {
    signal input leaf;                  // private
    signal input pathElements[depth];   // private siblings
    signal input pathIndices[depth];    // private direction bits (0 = current is left)
    signal input root;                  // public
    signal input nonce;                 // public binding
    signal output valid;

    component hashers[depth];
    signal cur[depth + 1];
    signal left[depth];
    signal right[depth];
    cur[0] <== leaf;

    for (var i = 0; i < depth; i++) {
        // Enforce the direction is a bit (0 or 1) — prevents malleable paths.
        pathIndices[i] * (pathIndices[i] - 1) === 0;

        // If bit == 0: (left, right) = (cur, sibling); else (sibling, cur).
        // Quadratic selector, fully constrained:
        left[i]  <== cur[i] + pathIndices[i] * (pathElements[i] - cur[i]);
        right[i] <== pathElements[i] + pathIndices[i] * (cur[i] - pathElements[i]);

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== left[i];
        hashers[i].inputs[1] <== right[i];
        cur[i + 1] <== hashers[i].out;
    }

    // valid == 1 iff the recomputed root equals the public root.
    component eq = IsZero();
    eq.in <== cur[depth] - root;
    valid <== eq.out;

    // Bind the presentation context.
    signal nonceSq;
    nonceSq <== nonce * nonce;
}

// depth 20 => up to ~1,048,576 members per allow-set.
component main {public [root, nonce]} = MerkleInclusion(20);
