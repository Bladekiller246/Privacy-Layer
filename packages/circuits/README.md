# @privacylayer/circuits

Zero-knowledge **predicate** circuits (Groth16 / BN254) — Rail B of the dual-rail
design ([02_ARCHITECTURE §4](../../docs/02_ARCHITECTURE.md)). These prove a fact
(age ≥ 18, set membership) without revealing the underlying data.

| Circuit | Proves | Private | Public |
|---|---|---|---|
| `age_gte.circom` | holder is ≥ N years old | `dobDays` | `cutoffDays`, `nonce`, `audienceHash`, output `valid` |
| `set_membership.circom` | private attribute ∈ allow-set | `leaf`, Merkle path | `root`, `nonce`, output `valid` |

## Why these are small and nonce-bound

- **Small on purpose** — the calendar math lives in trusted JS ([`src/ageReference.ts`](src/ageReference.ts)); the circuit only proves one integer inequality. This keeps mobile proving fast (gap G8) and the circuit fully auditable (gap G3). 99 constraints for `age_gte`, 4863 for `set_membership`.
- **Both comparands are range-checked** (`Num2Bits(32)`) before `LessEqThan`. Not defensive coding: without it a prover passes a field element near the modulus as the private `dobDays`, wraps the comparator's internal `in[0] + 2^32 - in[1]`, and forges `valid = 1`. zkFuzz found exactly that in CI run #17 — see [07_SECURITY_FIXES Fix 8](../../docs/07_SECURITY_FIXES.md).
- **`nonce` + `audienceHash` are public inputs** so a proof is single-use and cannot be replayed to another verifier ([04_SECURITY_HARDENING V4](../../docs/04_SECURITY_HARDENING.md)). They are squared inside the circuit so the optimiser can't strip them — an unstripped public input is what makes it part of the Groth16 verification equation. Circomspect flags exactly that pattern as `CS0017` ("intermediate signals should occur in at least two constraints"); it is a known false positive for a deliberate binding signal, and it is the **only** pass the CI gate suppresses.

## Build & ceremony (production pipeline)

```bash
npm i                                   # circomlib + snarkjs
cargo install --git https://github.com/iden3/circom   # circom 2.x compiler
npm run build    -w @privacylayer/circuits   # -> build/*.r1cs, *.wasm
# fetch + verify the pinned Powers-of-Tau (>= 2^13 needed: set_membership is
# 4863 constraints; scripts/ptau.sh pins _14 and checks it against the blake2b
# hash iden3 publishes, so an altered download fails loudly):
source scripts/ptau.sh && ptau_fetch build/pot.ptau
npm run ceremony -w @privacylayer/circuits   # phase-2 MPC -> *_final.zkey, *_vkey.json
npm run prove    -w @privacylayer/circuits   # live proof + verify
```

Phase 1 is **reused** from a public perpetual Powers-of-Tau; phase 2 is an open,
transcript-verifiable MPC (≥20 contributors + drand beacon in production). This
eliminates the trusted-setup backdoor (V2 / gap G2). See
[`scripts/ceremony.sh`](scripts/ceremony.sh).

## Mandatory CI gate before production keys

```
Circomspect  →  Picus (determinism/uniqueness)  →  zkFuzz  →  external audit
```

No single tool is sufficient ([03_RESEARCH_SURVEY §4](../../docs/03_RESEARCH_SURVEY.md), papers 38–42).
`npm run audit:circuits` runs the Circomspect step locally if it's installed.

**CI status** (`.github/workflows/ci.yml`, `circuits` job):

| Tool | Status |
|---|---|
| Circomspect (static under-constraint lint) | ✅ Wired — `cargo install circomspect`, fails the build on any finding except the documented `CS0017` binding-signal false positive. Findings are filtered to the files passed on the command line, so circomlib's own templates cannot break (or weaken) the gate |
| Real compile → phase-2 ceremony → prove → verify round trip | ✅ Wired — a genuine end-to-end Groth16 regression test, not just a lint |
| zkFuzz (mutation fuzzing) | ✅ Wired — `cargo install` from source (no published crate). **Caught a real forgeable-age-proof bug in run #17** (Fix 8). Gated on the report text, because zkFuzz exits 0 even when it finds a counterexample; budget bounded by [`zkfuzz.ci.json`](zkfuzz.ci.json), so this is a smoke fuzz — a deep campaign is still owed on `set_membership` |
| Picus (formal uniqueness/determinism verification) | ⛔ **Not wired.** Veridise ships it as a Docker image and its own docs advise against building from source ("system specific... not recommended"). Add a `docker run veridise/picus` step once a Docker-capable runner is available. |

Circomspect and zkFuzz install via plain `cargo install` on the `ubuntu-latest`
runner CI actually uses — the standard, documented method for both, and the only
one available (neither publishes prebuilt binaries). `circom` does publish a
Linux binary per release, so CI installs the pinned `v2.2.3` binary directly
instead of spending ~2 minutes rebuilding the compiler; the two source builds
are cached in `~/.cargo/bin`, keyed on their versions.

The first real from-scratch CI run (#16) confirmed all three installs work, and
turned up three environment-only problems in the steps after them, all since
fixed:

1. **Include resolution** — the circuits used `include "../node_modules/circomlib/…"`,
   which only resolves when npm happens *not* to hoist `circomlib` out of
   `packages/circuits/`. On a clean CI checkout it does hoist, and circomspect
   could not open the includes. The includes are now plain
   `circomlib/circuits/…` resolved through the library search path (`circom -l`
   / `circomspect -L` / `zkfuzz -l`), which is hoisting-independent.
2. **`snarkjs` not on `PATH`** — CI invokes `bash scripts/build.sh` directly, which
   (unlike `npm run build -w …`) does not add the workspace `node_modules/.bin`.
   Both `build.sh` and `ceremony.sh` now put it on `PATH` themselves.
3. **Powers-of-Tau too small** — `set_membership` is 4863 constraints, so the
   `_10` (1024) file could never have completed phase 2. CI now fetches `_14`.

Run #17 then got the whole gate running for the first time — Circomspect clean,
compile, ceremony, and a live proof all green — and immediately earned its
keep: **zkFuzz found a forgeable age proof** (missing range checks on the
comparator, [Fix 8](../../docs/07_SECURITY_FIXES.md)), plus two problems with
the gate itself:

4. **zkFuzz's finding did not fail the build.** It exits 0 unless the circuit fails to parse, so the counterexample was reported and stepped straight over; the job went red on an unrelated timeout. The step now greps the report for `Counter Example` / `NOT SAFE`.
5. **The default search never terminates in CI** — ~48s/generation × 500 generations on `set_membership`. Bounded via [`zkfuzz.ci.json`](zkfuzz.ci.json).

What that means for how much this gate is worth: `age_gte` is fuzzed to a real
verdict in milliseconds, and the bug that mattered was found in generation 0.
`set_membership` gets a **bounded smoke fuzz only** — it has never been fuzzed
to completion, and a deep campaign against it is owed before any production
key.

## What runs without the toolchain

`npm test -w @privacylayer/circuits` runs the JS reference tests
([`test/ageReference.test.ts`](test/ageReference.test.ts)) — the same cutoff
logic the circuit witness uses — so the predicate logic is verified even before
circom is installed.
