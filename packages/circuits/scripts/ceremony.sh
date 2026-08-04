#!/usr/bin/env bash
# Phase-2 Groth16 ceremony (04_SECURITY_HARDENING §3.1 — eliminates the V2
# trusted-setup backdoor).
#
# Phase 1 (Powers of Tau) is REUSED from a public perpetual ceremony — we never
# run our own. Download a `.ptau` sized for the circuit and drop it at
# build/pot.ptau (e.g. Hermez powersOfTau28_hez_final_16.ptau for ~65k constraints).
#
# Phase 2 below is per-circuit. In production this is an OPEN, permissionless
# contribution window with >=20 independent contributors and a public drand
# beacon; every contribution transcript is published and machine-verified with
# `snarkjs zkey verify`. The loop here is the LOCAL DEV form (single machine).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/build"
PTAU="${PTAU:-$OUT/pot.ptau}"

# Same reason as build.sh: `bash scripts/ceremony.sh` (CI) does not get the npm
# workspace bin dirs on PATH the way `npm run ceremony` does.
export PATH="$ROOT/node_modules/.bin:$ROOT/../../node_modules/.bin:$PATH"

# Pinned URL + published hash live in one place, shared with CI.
# shellcheck source=./ptau.sh
source "$(dirname "$0")/ptau.sh"

if [[ ! -f "$PTAU" ]]; then
  echo "ERROR: $PTAU not found. Download a public Powers-of-Tau file first." >&2
  echo "  bash $(dirname "$0")/ptau.sh is sourced, not run — use:" >&2
  echo "  source $(dirname "$0")/ptau.sh && ptau_fetch \"$PTAU\"" >&2
  echo "See https://github.com/iden3/snarkjs#7-prepare-phase-2" >&2
  exit 1
fi

# Verify BEFORE any setup runs. A custom file (PTAU=… for a bigger circuit) is
# allowed, but must declare its own published hash — silently accepting
# unverified parameters is exactly the hole this closes.
echo "==> verifying Powers-of-Tau"
ptau_verify "$PTAU" "${PTAU_BLAKE2B_EXPECTED:-$PTAU_BLAKE2B}"

for name in age_gte set_membership; do
  echo "==> phase-2 for $name"
  snarkjs groth16 setup "$OUT/$name.r1cs" "$PTAU" "$OUT/${name}_0000.zkey"

  # DEV contribution. PRODUCTION: replace with published multi-party contributions.
  snarkjs zkey contribute "$OUT/${name}_0000.zkey" "$OUT/${name}_0001.zkey" \
    --name="dev-contribution-1" -e="$(head -c 64 /dev/urandom | base64)"

  # Apply a public random beacon (drand round hash goes here in production).
  snarkjs zkey beacon "$OUT/${name}_0001.zkey" "$OUT/${name}_final.zkey" \
    0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20 10 \
    --name="final beacon"

  # Verify the full transcript — MUST pass, third parties re-run this.
  snarkjs zkey verify "$OUT/$name.r1cs" "$PTAU" "$OUT/${name}_final.zkey"

  # Export the verification key. Its hash is pinned in the wallet/SDK and
  # anchored on-chain (a swapped vkey fails closed).
  snarkjs zkey export verificationkey "$OUT/${name}_final.zkey" "$OUT/${name}_vkey.json"
  echo "    vkey: $OUT/${name}_vkey.json"
done

echo "Ceremony complete. Pin the vkey hashes in the trust registry + anchor contract."
