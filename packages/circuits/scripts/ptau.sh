#!/usr/bin/env bash
# Powers-of-Tau: one pinned file, one published hash, one place to change them.
#
# WHY THIS EXISTS. Phase 1 is REUSED from a public ceremony — we never run our
# own (04_SECURITY_HARDENING §3.1). That reuse is only as good as the file we
# actually get: HTTPS authenticates storage.googleapis.com, not the bytes it
# serves, so a project whose headline claim is "we eliminated the trusted-setup
# backdoor" cannot pipe an unverified 19 MB blob into phase 2.
#
# The hash below is NOT one we computed from our own download — that would be
# trust-on-first-use and would prove nothing. It is the value iden3 publishes
# for this file in the snarkjs README's Powers-of-Tau table, which is also where
# the URL comes from. Verified equal to a real download of the URL.
#
#   https://github.com/iden3/snarkjs#7-prepare-phase-2
#
# Sourced by ceremony.sh and by CI. Not executable on its own.

PTAU_NAME="powersOfTau28_hez_final_14.ptau"
PTAU_URL="https://storage.googleapis.com/zkevm/ptau/${PTAU_NAME}"

# blake2b-512, as published by iden3. 2^14 = 16384 constraints, which covers
# set_membership (4863) with headroom; age_gte is 99.
PTAU_BLAKE2B="eeefbcf7c3803b523c94112023c7ff89558f9b8e0cf5d6cdcba3ade60f168af4a181c9c21774b94fbae6c90411995f7d854d02ebd93fb66043dbb06f17a831c1"

# Node rather than b2sum: b2sum is coreutils-only (absent on macOS by default
# and on Git Bash), and this repo already requires Node everywhere.
ptau_hash() {
  node -e "
    const {createHash}=require('crypto');
    const s=createHash('blake2b512');
    require('fs').createReadStream(process.argv[1])
      .on('data',(c)=>s.update(c))
      .on('end',()=>console.log(s.digest('hex')));
  " "$1"
}

# ptau_verify <file> [expected]
# Fails loudly. A ceremony built on the wrong parameters is not a smaller
# problem than a failed download; it is a much larger one, discovered later.
ptau_verify() {
  local file="$1"
  local expected="${2:-${PTAU_BLAKE2B}}"
  local actual
  actual="$(ptau_hash "$file")"
  if [[ "$actual" != "$expected" ]]; then
    echo "ERROR: Powers-of-Tau hash mismatch for $file" >&2
    echo "  expected (published by iden3): $expected" >&2
    echo "  actual                       : $actual" >&2
    echo "Refusing to run a ceremony against unverified parameters." >&2
    return 1
  fi
  echo "    ptau blake2b verified against the published value"
}

# ptau_fetch <dest>
# Idempotent: a correct file already in place (e.g. restored from the CI cache)
# is kept, and a corrupt one is re-downloaded rather than trusted.
ptau_fetch() {
  local dest="$1"
  mkdir -p "$(dirname "$dest")"
  if [[ -f "$dest" ]] && [[ "$(ptau_hash "$dest")" == "$PTAU_BLAKE2B" ]]; then
    echo "==> ptau already present and verified: $dest"
    return 0
  fi
  echo "==> fetching $PTAU_NAME"
  curl -sL --fail -o "$dest" "$PTAU_URL"
  ptau_verify "$dest"
}
