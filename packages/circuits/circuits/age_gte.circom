pragma circom 2.1.6;

// Resolved through the circom/circomspect/zkFuzz library search path (`-l` /
// `-L`), NOT a relative path: npm hoists circomlib to the workspace root, so
// `../node_modules` only exists on some machines (it does not on a clean CI
// checkout). See scripts/build.sh and .github/workflows/ci.yml.
include "circomlib/circuits/comparators.circom";
include "circomlib/circuits/bitify.circom";

/*
 * age_gte — prove "holder is at least `threshold` years old" WITHOUT revealing
 * the date of birth. (Solution Overview slide 2; 02_ARCHITECTURE §4 Rail B.)
 *
 * The heavy calendar math (leap years etc.) is done by the verifier in trusted
 * JS, which derives `cutoffDays` = the latest date-of-birth that still
 * qualifies. The circuit then only has to prove a single integer inequality,
 * which keeps proving fast on low-end phones (gap G8) and the circuit small
 * enough to audit fully (gap G3).
 *
 *   dobDays <= cutoffDays  <=>  age >= threshold
 *
 * `nonce` and `audienceHash` are PUBLIC inputs bound into the proof so a
 * generated proof is single-use and cannot be replayed to a different verifier
 * (04_SECURITY_HARDENING V4, gap G4). They are constrained (squared) so the
 * optimiser cannot strip them from the statement.
 */
template AgeGte() {
    // Private witness
    signal input dobDays;        // days since Unix epoch of the holder's DOB

    // Public inputs
    signal input cutoffDays;     // verifier-set qualifying cutoff
    signal input nonce;          // verifier presentation nonce
    signal input audienceHash;   // hash of verifier audience / client_id

    // Public output: 1 iff the holder qualifies
    signal output valid;

    // RANGE CHECK — mandatory, not defensive. LessEqThan(32) is only sound when
    // BOTH comparands are < 2^32: internally it evaluates
    // `in[0] + 2^32 - in[1]` in the field and reads bit 32 of the result. A
    // prover who passes a field element near the modulus (dobDays = p-1) wraps
    // that subtraction and gets `valid = 1` for a "date of birth" that is not a
    // day count at all — a forged age proof that verifies against the real
    // vkey. Constraining both inputs to 32 bits removes the wrap.
    //
    // Found by zkFuzz in CI run #17 (UnderConstrained / Unexpected-Input on
    // `main.le.lt`); see 07_SECURITY_FIXES.md Fix 8 for the reproduction.
    component dobBits = Num2Bits(32);
    dobBits.in <== dobDays;
    component cutoffBits = Num2Bits(32);
    cutoffBits.in <== cutoffDays;

    // 32 bits comfortably covers any realistic day count.
    component le = LessEqThan(32);
    le.in[0] <== dobDays;
    le.in[1] <== cutoffDays;
    valid <== le.out;

    // Anchor the transaction context into the constraint system.
    signal nonceSq;
    signal audSq;
    nonceSq <== nonce * nonce;
    audSq   <== audienceHash * audienceHash;
}

component main {public [cutoffDays, nonce, audienceHash]} = AgeGte();
