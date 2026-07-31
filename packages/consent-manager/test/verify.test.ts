/**
 * Consent-manager /verify endpoint (audit finding #5, Fix 6).
 *
 * The endpoint used to trust a client-supplied `proof.root` — meaning any
 * self-consistent fabricated proof "verified". It now requires the caller to
 * state `expectedRoot` explicitly, and checks the recomputed hash chain
 * against exactly that, never against anything inside `proof` itself.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import type { Server } from "node:http";
import type express from "express";
import { hashLeaf, bytesToHex, utf8, sha256Hex } from "@privacylayer/core";

process.env.NODE_ENV = "test"; // stop the module from calling listen() itself

/** Each test gets a fresh module instance (fresh in-memory log) via cache-busting import. */
async function startServer(cacheBust: string) {
  const mod = (await import(`../src/server.js?case=${cacheBust}`)) as { app: express.Express };
  const server: Server = await new Promise((resolve) => {
    const s = mod.app.listen(0, () => resolve(s));
  });
  const { port } = server.address() as { port: number };
  return { server, base: `http://127.0.0.1:${port}` };
}

function leafHexOf(text: string): string {
  return sha256Hex(utf8(text)); // any 32-byte hex; POST /consent only validates shape
}

test("POST /consent appends a leaf; GET /root and the returned root agree", async () => {
  const { server, base } = await startServer("append");
  try {
    const res = await fetch(`${base}/consent`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ leafHex: leafHexOf("consent-event-1") }),
    });
    assert.equal(res.status, 200);
    const body = (await res.json()) as { index: number; root: string };
    assert.equal(body.index, 0);

    const rootRes = await fetch(`${base}/root`);
    const rootBody = (await rootRes.json()) as { root: string; size: number };
    assert.equal(rootBody.root, body.root);
    assert.equal(rootBody.size, 1);
  } finally {
    server.close();
  }
});

test("POST /verify: a genuine proof verifies against the true current root", async () => {
  const { server, base } = await startServer("genuine");
  try {
    const leafHex = leafHexOf("real-consent-event");
    const consentRes = await fetch(`${base}/consent`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ leafHex }),
    });
    const { proof, root } = (await consentRes.json()) as { proof: unknown; root: string };

    const verifyRes = await fetch(`${base}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ leafHex, proof, expectedRoot: root }),
    });
    assert.equal(verifyRes.status, 200);
    const { verified } = (await verifyRes.json()) as { verified: boolean };
    assert.equal(verified, true);
  } finally {
    server.close();
  }
});

test("POST /verify: missing expectedRoot is rejected (400), not silently defaulted", async () => {
  const { server, base } = await startServer("missing-root");
  try {
    const leafHex = leafHexOf("event");
    const consentRes = await fetch(`${base}/consent`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ leafHex }),
    });
    const { proof } = (await consentRes.json()) as { proof: unknown };

    const res = await fetch(`${base}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ leafHex, proof }), // no expectedRoot
    });
    assert.equal(res.status, 400, "the endpoint must require the caller to state which root they trust");
  } finally {
    server.close();
  }
});

test("POST /verify: a fabricated proof.root does NOT make a forged proof verify", async () => {
  const { server, base } = await startServer("forged");
  try {
    // Seed the log with one real, unrelated event.
    await fetch(`${base}/consent`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ leafHex: leafHexOf("some-other-real-event") }),
    });
    const rootRes = await fetch(`${base}/root`);
    const { root: realRoot } = (await rootRes.json()) as { root: string };

    // Attacker fabricates a leaf that was NEVER submitted, with a proof whose
    // own `root` field is self-consistent (matches the fabricated leaf) —
    // exactly the shape audit-poc2.ts demonstrates.
    const fabricated = utf8("consent-that-never-happened");
    const selfRoot = bytesToHex(hashLeaf(fabricated));
    const fakeProof = { leafIndex: 0, treeSize: 1, steps: [], root: selfRoot };

    // Checked against the REAL root the caller actually trusts:
    const res = await fetch(`${base}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        leafHex: bytesToHex(fabricated),
        proof: fakeProof,
        expectedRoot: realRoot,
      }),
    });
    const { verified } = (await res.json()) as { verified: boolean };
    assert.equal(verified, false, "a proof must never verify merely because it agrees with its own root field");
  } finally {
    server.close();
  }
});

test("POST /verify: correct proof rejected against the wrong expectedRoot", async () => {
  const { server, base } = await startServer("wrong-root");
  try {
    const leafHex = leafHexOf("event-x");
    const consentRes = await fetch(`${base}/consent`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ leafHex }),
    });
    const { proof } = (await consentRes.json()) as { proof: unknown };

    const res = await fetch(`${base}/verify`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ leafHex, proof, expectedRoot: "00".repeat(32) }),
    });
    const { verified } = (await res.json()) as { verified: boolean };
    assert.equal(verified, false, "the caller's stated root is authoritative, even for an otherwise-genuine proof");
  } finally {
    server.close();
  }
});

test("GET /proof/:index for an out-of-range index returns 404", async () => {
  const { server, base } = await startServer("out-of-range");
  try {
    const res = await fetch(`${base}/proof/0`);
    assert.equal(res.status, 404);
  } finally {
    server.close();
  }
});
