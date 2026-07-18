# Security Policy

PrivacyLayer is a privacy/identity system; we take security reports seriously.

## Reporting a vulnerability

Please report privately — **do not** open a public issue for a security bug.
Email the maintainers or use GitHub's private "Report a vulnerability" advisory
flow. Include reproduction steps and impact. We aim to acknowledge within 72 hours.

A public bug-bounty scope and `security.txt` are established at launch
([docs/01_IMPLEMENTATION_PLAN.md](docs/01_IMPLEMENTATION_PLAN.md) Phase 4).

## Design-level security

The threat model, the 18 exploit/backdoor classes we designed against, the
trusted-setup ceremony, and the secure-SDLC gates are documented in
[docs/04_SECURITY_HARDENING.md](docs/04_SECURITY_HARDENING.md). Notable
protections implemented in this repo:

- Presentations are **nonce + audience bound** → captured proofs can't be replayed (see the replay test in `packages/core/test/presentation.test.ts`).
- **Zero server-side PII**: nothing per-user is ever placed on-chain; the consent log is an off-chain Merkle tree, only its root is anchored.
- Circuits bind the transaction context and constrain path bits; the CI **circuit gate** (Circomspect + Picus + zkFuzz) must pass before production keys.
- The security-critical `@privacylayer/core` has **zero runtime dependencies** (Node built-ins only), minimizing supply-chain surface.

## Known advisories

### Dev-only: `underscore` / `jsonpath` / `bfj` (transitive via `snarkjs`)

`npm audit` reports 3 high advisories (a ReDoS/DoS in `underscore._.flatten` /
`_.isEqual`) reachable only through `jsonpath` → `bfj` → **`snarkjs`**, which is a
`devDependency` of `@privacylayer/circuits` used by the offline circuit
build/proving pipeline.

- **Not in the production runtime path.** No PrivacyLayer service, the wallet
  core, or `@privacylayer/core` depends on any of these packages.
- **No fixed upstream version exists yet** (the advisory range includes
  `underscore`'s latest release), so `npm audit fix` cannot resolve it without a
  breaking `snarkjs` change.
- **Exposure is bounded**: the DoS requires attacker-controlled input to reach
  `jsonpath`, which does not happen in our build (inputs are our own circuit
  artifacts). Production proving uses native **mopro/rapidsnark**, not this JS path.

Tracked; we will bump `snarkjs` when an unaffected release ships. This is
recorded here rather than silently suppressed, per our transparency stance.
