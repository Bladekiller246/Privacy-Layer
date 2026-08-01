/**
 * Real on-chain integration test: a real local EVM (ganache), the REAL
 * compiled PrivacyLayerAnchor.sol bytecode (via solc-js), deployed and
 * called through ethers — no mocked chain, no mocked contract.
 *
 * ganache stands in for a testnet/mainnet RPC endpoint here; AnchorClient
 * itself is chain-agnostic (only rpcUrl/privateKey/contractAddress differ
 * between "local devnet" and "Polygon Amoy").
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
// ganache ships generic-heavy, awkward-to-satisfy TS types for this simple
// usage; the runtime API (server/provider.getInitialAccounts/close) is
// confirmed directly against its source rather than fought through generics.
// eslint-disable-next-line @typescript-eslint/no-var-requires
import GanacheImport from "ganache";
const Ganache = GanacheImport as unknown as {
  server: (options?: unknown) => {
    listen: (port: number) => Promise<void>;
    close: () => Promise<void>;
    address: () => { port: number } | string | null;
    provider: { getInitialAccounts: () => Record<string, { secretKey: string }> };
  };
};
import { AnchorClient, deployLocalAnchor, anchorClientOptionsFromEnv } from "../src/index.js";
import { ageGteVkeyHash } from "@privacylayer/circuits/age-prover";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

let server: ReturnType<typeof Ganache.server>;
let rpcUrl: string;
let deployerKey: string;
let anchorAddress: string;
let client: AnchorClient;

before(async () => {
  server = Ganache.server({ logging: { quiet: true } });
  await server.listen(0);
  const address = server.address();
  const port = typeof address === "object" && address ? address.port : 0;
  rpcUrl = `http://127.0.0.1:${port}`;

  const accounts = server.provider.getInitialAccounts();
  deployerKey = Object.values(accounts)[0]!.secretKey;

  anchorAddress = await deployLocalAnchor(rpcUrl, deployerKey);
  client = new AnchorClient({ rpcUrl, privateKey: deployerKey, contractAddress: anchorAddress });
});

after(async () => {
  await server.close();
});

function sha256Hex(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

test("deployLocalAnchor produces a real, addressable contract", () => {
  assert.match(anchorAddress, /^0x[0-9a-fA-F]{40}$/);
});

test("updateTrustRegistry: writes version + hash, readable back from chain state", async () => {
  const hash = sha256Hex("registry-snapshot-v1");
  const { txHash } = await client.updateTrustRegistry(1, hash);
  assert.match(txHash, /^0x[0-9a-fA-F]{64}$/);

  assert.equal(await client.trustRegistryVersion(), 1n);
  assert.equal((await client.trustRegistryHash()).toLowerCase(), `0x${hash}`);
});

test("updateTrustRegistry: a non-increasing version REVERTS on-chain (StaleVersion) — real rollback protection", async () => {
  // A static call (dry-run, no transaction broadcast) is the correct way to
  // test a revert condition: it doesn't spend gas, doesn't mine a block, and
  // — unlike sending and reverting a real tx — doesn't consume a nonce that
  // would desync AnchorClient's shared signer from the chain's own counter.
  const { Contract, JsonRpcProvider, Wallet } = await import("ethers");
  const provider = new JsonRpcProvider(rpcUrl);
  const signer = new Wallet(deployerKey, provider);
  const raw = new Contract(anchorAddress, ["function updateTrustRegistry(uint256,bytes32) external"], signer);

  // current version is 1 from the previous test; 1 again must revert.
  await assert.rejects(
    () => raw.updateTrustRegistry!.staticCall(1, `0x${sha256Hex("attempted-rollback")}`),
    /StaleVersion|revert/i,
    "the contract itself must reject a rolled-back registry version, not just the client",
  );
  // state must be UNCHANGED — the call never actually executed on-chain.
  assert.equal(await client.trustRegistryVersion(), 1n);
});

test("updateTrustRegistry: version 2 succeeds after version 1", async () => {
  const hash = sha256Hex("registry-snapshot-v2");
  await client.updateTrustRegistry(2, hash);
  assert.equal(await client.trustRegistryVersion(), 2n);
});

test("anchorConsentRoot: epochs are monotonic and append-only", async () => {
  const rootA = sha256Hex("consent-log-root-epoch-1");
  const { epoch: epochA } = await client.anchorConsentRoot(rootA);
  assert.equal(epochA, 1n);
  assert.equal((await client.consentRootAt(1)).toLowerCase(), `0x${rootA}`);

  const rootB = sha256Hex("consent-log-root-epoch-2");
  const { epoch: epochB } = await client.anchorConsentRoot(rootB);
  assert.equal(epochB, 2n);
  // epoch 1's root must be UNCHANGED — anchoring is append-only, never overwritten.
  assert.equal((await client.consentRootAt(1)).toLowerCase(), `0x${rootA}`);
  assert.equal((await client.consentRootAt(2)).toLowerCase(), `0x${rootB}`);
});

const circuitsBuilt = existsSync(
  join(dirname(fileURLToPath(import.meta.url)), "..", "..", "circuits", "build", "age_gte_vkey.json"),
);

test(
  "pinCircuitVkey: the REAL age_gte verification-key hash pins on-chain and reads back exactly",
  { skip: !circuitsBuilt },
  async () => {
    const vkeyHash = ageGteVkeyHash(); // the actual hash from packages/circuits' ceremony output
    await client.pinCircuitVkey("age_gte", vkeyHash);
    const onChain = await client.circuitVkeyHashFor("age_gte");
    assert.equal(onChain.toLowerCase(), `0x${vkeyHash}`, "a swapped/wrong vkey must be distinguishable from the pinned one");
  },
);

test("anchorClientOptionsFromEnv: fully unset -> undefined (anchoring disabled, not an error)", () => {
  assert.equal(anchorClientOptionsFromEnv({}), undefined);
});

test("anchorClientOptionsFromEnv: partially configured -> throws rather than silently misbehaving later", () => {
  assert.throws(
    () => anchorClientOptionsFromEnv({ ANCHOR_RPC_URL: "http://x" }),
    /must all be set together/,
  );
});

test("anchorClientOptionsFromEnv: fully configured -> returns the options", () => {
  const opts = anchorClientOptionsFromEnv({
    ANCHOR_RPC_URL: "http://127.0.0.1:9999",
    ANCHOR_DEPLOYER_PRIVATE_KEY: "0xabc",
    ANCHOR_CONTRACT_ADDRESS: "0xdef",
  });
  assert.deepEqual(opts, { rpcUrl: "http://127.0.0.1:9999", privateKey: "0xabc", contractAddress: "0xdef" });
});
