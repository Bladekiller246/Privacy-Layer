/**
 * On-chain anchor wiring for the trust registry (Fix: "wire the anchor").
 * Cheap tests cover the disabled (unconfigured) path; one real test spins up
 * ganache, deploys the REAL compiled PrivacyLayerAnchor, and proves
 * POST /admin/anchor actually publishes the registry's version hash on-chain
 * and it reads back correctly — no mocked chain.
 */
import { test, after } from "node:test";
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

async function startRegistryServer(env: Record<string, string | undefined>, cacheBust: string) {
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

test("no ANCHOR_* configured: /admin/anchor is disabled, but /admin/entry still works normally", async () => {
  const { server, base } = await startRegistryServer(
    {
      REGISTRY_ADMIN_TOKEN: "test-token",
      ANCHOR_RPC_URL: undefined,
      ANCHOR_DEPLOYER_PRIVATE_KEY: undefined,
      ANCHOR_CONTRACT_ADDRESS: undefined,
    },
    "no-anchor",
  );
  try {
    const anchorRes = await fetch(`${base}/admin/anchor`, {
      method: "POST",
      headers: { authorization: "Bearer test-token" },
    });
    assert.equal(anchorRes.status, 503);

    // The core registry function is completely unaffected by anchoring being off.
    const entryRes = await fetch(`${base}/admin/entry`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer test-token" },
      body: JSON.stringify({ did: "did:key:zTest", name: "Test Issuer", role: "issuer" }),
    });
    assert.equal(entryRes.status, 200);
  } finally {
    server.close();
  }
});

test("with a real chain configured: POST /admin/anchor publishes the version hash on-chain for real", async () => {
  const chain = Ganache.server({ logging: { quiet: true } });
  await chain.listen(0);
  try {
    const address = chain.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const rpcUrl = `http://127.0.0.1:${port}`;
    const deployerKey = Object.values(chain.provider.getInitialAccounts())[0]!.secretKey;
    const anchorAddress = await deployLocalAnchor(rpcUrl, deployerKey);

    const { server, base } = await startRegistryServer(
      {
        REGISTRY_ADMIN_TOKEN: "test-token",
        ANCHOR_RPC_URL: rpcUrl,
        ANCHOR_DEPLOYER_PRIVATE_KEY: deployerKey,
        ANCHOR_CONTRACT_ADDRESS: anchorAddress,
      },
      "with-anchor",
    );
    try {
      // Deliberately do NOT call /admin/entry first: that endpoint ALSO
      // auto-anchors in the background (see below), so calling it here
      // would race this explicit anchor for the SAME version — the
      // contract's own StaleVersion guard would then correctly reject
      // whichever call loses the race, which is a different (and separately
      // tested) behavior, not what this test is isolating. Anchor the
      // server's still-untouched initial snapshot (version 1) directly.
      const anchorRes = await fetch(`${base}/admin/anchor`, {
        method: "POST",
        headers: { authorization: "Bearer test-token" },
      });
      assert.equal(anchorRes.status, 200);
      const body = (await anchorRes.json()) as { ok: boolean; version: number; versionHash: string; txHash: string };
      assert.equal(body.ok, true);
      assert.match(body.txHash, /^0x[0-9a-fA-F]{64}$/);

      // Read the SAME fact directly from the chain, independent of the server's own report.
      const readClient = new AnchorClient({ rpcUrl, privateKey: deployerKey, contractAddress: anchorAddress });
      assert.equal(await readClient.trustRegistryVersion(), BigInt(body.version));
      assert.equal((await readClient.trustRegistryHash()).toLowerCase(), `0x${body.versionHash}`);
    } finally {
      server.close();
    }
  } finally {
    await chain.close();
  }
});

test("POST /admin/entry's background auto-anchor and a manual /admin/anchor retry cannot double-anchor the same version", async () => {
  // /admin/entry fires an anchor of the new version in the background;
  // calling /admin/anchor for that SAME version afterward must not silently
  // succeed twice — the contract's StaleVersion guard is what actually
  // prevents it, and the explicit endpoint must surface that as a clean
  // error rather than a misleading success.
  const chain = Ganache.server({ logging: { quiet: true } });
  await chain.listen(0);
  try {
    const address = chain.address();
    const port = typeof address === "object" && address ? address.port : 0;
    const rpcUrl = `http://127.0.0.1:${port}`;
    const deployerKey = Object.values(chain.provider.getInitialAccounts())[0]!.secretKey;
    const anchorAddress = await deployLocalAnchor(rpcUrl, deployerKey);

    const { server, base } = await startRegistryServer(
      {
        REGISTRY_ADMIN_TOKEN: "test-token",
        ANCHOR_RPC_URL: rpcUrl,
        ANCHOR_DEPLOYER_PRIVATE_KEY: deployerKey,
        ANCHOR_CONTRACT_ADDRESS: anchorAddress,
      },
      "race",
    );
    try {
      await fetch(`${base}/admin/entry`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer test-token" },
        body: JSON.stringify({ did: "did:key:zTest", name: "Test Issuer", role: "issuer" }),
      });
      // Give the fire-and-forget background anchor time to land.
      await new Promise((resolve) => setTimeout(resolve, 100));

      const retryRes = await fetch(`${base}/admin/anchor`, {
        method: "POST",
        headers: { authorization: "Bearer test-token" },
      });
      assert.equal(retryRes.status, 502, "re-anchoring an already-anchored version must fail, not silently succeed");
      const body = (await retryRes.json()) as { ok: boolean; error: string };
      assert.equal(body.ok, false);
      assert.match(body.error, /revert|StaleVersion|CALL_EXCEPTION/i);
    } finally {
      server.close();
    }
  } finally {
    await chain.close();
  }
});
