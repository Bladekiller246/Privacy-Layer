# @privacylayer/contracts

The **only** on-chain component: [`PrivacyLayerAnchor.sol`](src/PrivacyLayerAnchor.sol).
It stores 32-byte commitments and nothing else — no per-user, per-credential, or
per-presentation data ever touches the chain
([02_ARCHITECTURE §2](../../docs/02_ARCHITECTURE.md); fixes the deck's on-chain
consent log — [04_SECURITY_HARDENING V1](../../docs/04_SECURITY_HARDENING.md)).

Stores three commitment kinds:
1. **Consent roots** — hourly Merkle root of the off-chain consent transparency log.
2. **Trust registry hash** — version-hash of the signed issuer/verifier registry (rollback-protected).
3. **Circuit vkey hashes** — pinned Groth16 verification keys so a swapped key fails closed.

## Networks

| Env | Chain | Note |
|---|---|---|
| test | **Polygon Amoy** | Mumbai was shut down April 2024 |
| prod | **Polygon PoS mainnet** | single anchor contract; chain-swappable |

## Build & test (Foundry)

```bash
curl -L https://foundry.paradigm.xyz | bash && foundryup
forge install foundry-rs/forge-std        # provides forge-std used by tests
forge build
forge test -vvv
slither .                                  # static analysis gate
```

## Deploy

```bash
export DEPLOYER_PRIVATE_KEY=0x...          # a deployer key held in KMS in prod
export AMOY_RPC_URL=https://rpc-amoy.polygon.technology
forge script script/Deploy.s.sol --rpc-url amoy --broadcast
```
