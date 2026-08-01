/**
 * On-chain anchor wiring for the consent manager. Cheap test covers the
 * disabled (unconfigured) path; one real test spins up ganache, deploys the
 * REAL compiled PrivacyLayerAnchor, and proves POST /anchor actually
 * publishes the current consent-log root on-chain and it reads back
 * correctly — no mocked chain.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import type { Server } from "node:http";
import type express from "express";
import { AnchorClient, deployLocalAnchor } from "@privacylayer/anchor-client";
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

process.env.NODE_ENV = "test";

async function startConsentServer(env: Record<string, string | undefined>, cacheBust: string) {
  for (const [k, v] of Object.entries(env)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  const mod = (await import(`../src/server.js?case=${cacheBust}`)) as { app: express.Express };
  const server: Server = await new Promise((resolve) => {
    const s = mod.app.listen(0, () => resolve(s));
  });
  const { port } = server.address() as { port: number };
  return { server, base: `http://127.0.0.1:${port}` };
}

test("no ANCHOR_* configured: POST /anchor is disabled, but /consent still works normally", async () => {
  const { server, base } = await startConsentServer(
    { ANCHOR_RPC_URL: undefined, ANCHOR_DEPLOYER_PRIVATE_KEY: undefined, ANCHOR_CONTRACT_ADDRESS: undefined },
    "no-anchor",
  );
  try {
    const anchorRes = await fetch(`${base}/anchor`, { method: "POST" });
    assert.equal(anchorRes.status, 503);

    const consentRes = await fetch(`${base}/consent`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ leafHex: "a".repeat(64) }),
    });
    assert.equal(consentRes.status, 200, "the core consent log is completely unaffected by anchoring being off");
  } finally {
    server.close();
  }
});

test("POST /anchor with an empty log is rejected — nothing to anchor", async () => {
  const chain = Ganache.server({ logging: { quiet: true } });
  await chain.listen(0);
  try {
    const address = chain.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const rpcUrl = `http://127.0.0.1:${port}`;
    const deployerKey = Object.values(chain.provider.getInitialAccounts())[0]!.secretKey;
    const anchorAddress = await deployLocalAnchor(rpcUrl, deployerKey);

    const { server, base } = await startConsentServer(
      { ANCHOR_RPC_URL: rpcUrl, ANCHOR_DEPLOYER_PRIVATE_KEY: deployerKey, ANCHOR_CONTRACT_ADDRESS: anchorAddress },
      "empty-log",
    );
    try {
      const res = await fetch(`${base}/anchor`, { method: "POST" });
      assert.equal(res.status, 400);
    } finally {
      server.close();
    }
  } finally {
    await chain.close();
  }
});

test("with a real chain configured: POST /anchor publishes the current consent root on-chain for real", async () => {
  const chain = Ganache.server({ logging: { quiet: true } });
  await chain.listen(0);
  try {
    const address = chain.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const rpcUrl = `http://127.0.0.1:${port}`;
    const deployerKey = Object.values(chain.provider.getInitialAccounts())[0]!.secretKey;
    const anchorAddress = await deployLocalAnchor(rpcUrl, deployerKey);

    const { server, base } = await startConsentServer(
      { ANCHOR_RPC_URL: rpcUrl, ANCHOR_DEPLOYER_PRIVATE_KEY: deployerKey, ANCHOR_CONTRACT_ADDRESS: anchorAddress },
      "with-anchor",
    );
    try {
      const consentRes = await fetch(`${base}/consent`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ leafHex: "b".repeat(64) }),
      });
      const { root: expectedRoot } = (await consentRes.json()) as { root: string };

      const anchorRes = await fetch(`${base}/anchor`, { method: "POST" });
      assert.equal(anchorRes.status, 200);
      const body = (await anchorRes.json()) as { ok: boolean; root: string; epoch: string; txHash: string };
      assert.equal(body.ok, true);
      assert.equal(body.root, expectedRoot);
      assert.equal(body.epoch, "1");
      assert.match(body.txHash, /^0x[0-9a-fA-F]{64}$/);

      // Read the SAME fact directly from the chain, independent of the server's own report.
      const readClient = new AnchorClient({ rpcUrl, privateKey: deployerKey, contractAddress: anchorAddress });
      assert.equal((await readClient.consentRootAt(1)).toLowerCase(), `0x${expectedRoot}`);
    } finally {
      server.close();
    }
  } finally {
    await chain.close();
  }
});
