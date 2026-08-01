#!/usr/bin/env bash
# Compile PrivacyLayer circuits to R1CS + WASM. Requires the circom 2.x binary
# (https://docs.circom.io/getting-started/installation/) and snarkjs.
#
#   npm i            # installs circomlib + snarkjs
#   cargo install --git https://github.com/iden3/circom  # circom compiler
#   npm run build -w @privacylayer/circuits
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/build"
mkdir -p "$OUT"

# `npm run build -w @privacylayer/circuits` puts the workspace bin dirs on PATH;
# a direct `bash scripts/build.sh` (what CI does) does not. Add them so snarkjs
# resolves either way. npm hoists to the workspace root, hence both paths.
export PATH="$ROOT/node_modules/.bin:$ROOT/../../node_modules/.bin:$PATH"

for name in age_gte set_membership; do
  echo "==> compiling $name"
  circom "$ROOT/circuits/$name.circom" \
    --r1cs --wasm --sym --O2 \
    -l "$ROOT/node_modules" \
    -l "$ROOT/../../node_modules" \
    -o "$OUT"
  echo "    r1cs: $OUT/$name.r1cs"
  snarkjs r1cs info "$OUT/$name.r1cs"
done

echo "Done. Next: run scripts/ceremony.sh to produce proving/verification keys."
