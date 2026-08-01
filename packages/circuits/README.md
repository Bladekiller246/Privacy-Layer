# @privacylayer/circuits

Zero-knowledge **predicate** circuits (Groth16 / BN254) — Rail B of the dual-rail
design ([02_ARCHITECTURE §4](../../docs/02_ARCHITECTURE.md)). These prove a fact
(age ≥ 18, set membership) without revealing the underlying data.

| Circuit | Proves | Private | Public |
|---|---|---|---|
| `age_gte.circom` | holder is ≥ N years old | `dobDays` | `cutoffDays`, `nonce`, `audienceHash`, output `valid` |
| `set_membership.circom` | private attribute ∈ allow-set | `leaf`, Merkle path | `root`, `nonce`, output `valid` |

## Why these are small and nonce-bound

- **Small on purpose** — the calendar math lives in trusted JS ([`src/ageReference.ts`](src/ageReference.ts)); the circuit only proves one integer inequality. This keeps mobile proving fast (gap G8) and the circuit fully auditable (gap G3).
- **`nonce` + `audienceHash` are public inputs** so a proof is single-use and cannot be replayed to another verifier ([04_SECURITY_HARDENING V4](../../docs/04_SECURITY_HARDENING.md)). They are squared inside the circuit so the optimiser can't strip them.

## Build & ceremony (production pipeline)

```bash
npm i                                   # circomlib + snarkjs
cargo install --git https://github.com/iden3/circom   # circom 2.x compiler
npm run build    -w @privacylayer/circuits   # -> build/*.r1cs, *.wasm
# drop a public Powers-of-Tau at build/pot.ptau, then:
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
| Circomspect (static under-constraint lint) | ✅ Wired — `cargo install circomspect`, fails the build on any finding |
| Real compile → phase-2 ceremony → prove → verify round trip | ✅ Wired — a genuine end-to-end Groth16 regression test, not just a lint |
| zkFuzz (mutation fuzzing) | ✅ Wired — `cargo install` from source (no published crate) |
| Picus (formal uniqueness/determinism verification) | ⛔ **Not wired.** Veridise ships it as a Docker image and its own docs advise against building from source ("system specific... not recommended"). Add a `docker run veridise/picus` step once a Docker-capable runner is available. |

Circomspect and zkFuzz install via plain `cargo install` on the `ubuntu-latest`
runner CI actually uses — the standard, documented method for both. That
install step itself was not exercised end-to-end in a from-scratch CI run as
part of adding this gate (a local Windows dev machine hit an unrelated
GNU-toolchain linker failure compiling *any* fresh crate, not specific to
these tools); everything downstream of a successful install — the
Circomspect invocation, the ptau URL, and the full
compile/ceremony/prove/verify round trip — **was** verified against the real
circuits. Confirm the `circuits` job goes green on its first real CI run.

## What runs without the toolchain

`npm test -w @privacylayer/circuits` runs the JS reference tests
([`test/ageReference.test.ts`](test/ageReference.test.ts)) — the same cutoff
logic the circuit witness uses — so the predicate logic is verified even before
circom is installed.
