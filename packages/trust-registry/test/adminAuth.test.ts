/**
 * Registry write authentication (audit finding #4).
 *
 * POST /admin/entry decides which DID is "KJ Somaiya". Because verifiers never
 * contact an issuer directly, a forged entry here is undetectable downstream —
 * so an unauthenticated write path must fail closed, not merely be discouraged.
 *
 * The server reads REGISTRY_ADMIN_TOKEN once at module load, so each case sets
 * the env var and then imports a fresh copy of the module.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import type { Server } from "node:http";
import type express from "express";

process.env.NODE_ENV = "test"; // stop the module from calling listen() itself

const EVIL = JSON.stringify({ did: "did:key:zEVIL", name: "KJ Somaiya", role: "issuer" });

/** Import a fresh server module and listen on an ephemeral port. */
async function startServer(token: string | undefined, cacheBust: string) {
  if (token === undefined) delete process.env.REGISTRY_ADMIN_TOKEN;
  else process.env.REGISTRY_ADMIN_TOKEN = token;

  const mod = (await import(`../src/server.js?case=${cacheBust}`)) as { app: express.Express };
  const server: Server = await new Promise((resolve) => {
    const s = mod.app.listen(0, () => resolve(s));
  });
  const { port } = server.address() as { port: number };
  return { server, base: `http://127.0.0.1:${port}` };
}

async function entryCount(base: string): Promise<number> {
  const res = await fetch(`${base}/registry`);
  const body = (await res.json()) as { snapshot: { entries: unknown[] } };
  return body.snapshot.entries.length;
}

test("no REGISTRY_ADMIN_TOKEN configured: writes are disabled entirely", async () => {
  const { server, base } = await startServer(undefined, "no-token");
  try {
    const res = await fetch(`${base}/admin/entry`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: EVIL,
    });
    assert.equal(res.status, 503, "an unconfigured admin API must not accept writes");
    assert.equal(await entryCount(base), 0, "no entry may be created");
  } finally {
    server.close();
  }
});

test("token configured: unauthenticated and wrong-token writes are rejected", async () => {
  const { server, base } = await startServer("correct-horse-battery-staple", "with-token");
  try {
    const noAuth = await fetch(`${base}/admin/entry`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: EVIL,
    });
    assert.equal(noAuth.status, 401, "missing bearer token must be rejected");

    const wrong = await fetch(`${base}/admin/entry`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer not-the-token" },
      body: EVIL,
    });
    assert.equal(wrong.status, 401, "wrong bearer token must be rejected");

    assert.equal(await entryCount(base), 0, "a rejected write must not mutate the registry");

    // ...and the correct token still works, so the control is not just an outage.
    const ok = await fetch(`${base}/admin/entry`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer correct-horse-battery-staple",
      },
      body: JSON.stringify({ did: "did:key:zLEGIT", name: "KJ Somaiya", role: "issuer" }),
    });
    assert.equal(ok.status, 200, "the authorised operator must still be able to write");
    assert.equal(await entryCount(base), 1);
  } finally {
    server.close();
  }
});
