/**
 * Issuer admin-action authentication (audit finding #3).
 *
 * POST /credential-offer decides what claims get signed under the real
 * issuer key; POST /admin/revoke can cancel anyone's credential. Both are
 * issuer/admin authority and must fail closed without a token, mirroring the
 * trust registry's admin auth (packages/trust-registry/test/adminAuth.test.ts).
 *
 * POST /credential (holder redemption) is deliberately NOT gated by the same
 * token — that would break the OpenID4VCI pre-authorized-code flow, since
 * holders aren't issuer staff. Its security is the unguessable, single-use
 * offerId. These tests prove that distinction holds: the admin endpoints
 * reject without the token, and the holder endpoint keeps working without it.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import type { Server } from "node:http";
import type express from "express";

process.env.NODE_ENV = "test"; // stop the module from calling listen() itself

/** Import a fresh server module (env-config-sensitive) and listen on an ephemeral port. */
async function startServer(adminToken: string | undefined, cacheBust: string) {
  if (adminToken === undefined) delete process.env.ISSUER_ADMIN_TOKEN;
  else process.env.ISSUER_ADMIN_TOKEN = adminToken;

  const mod = (await import(`../src/server.js?case=${cacheBust}`)) as { app: express.Express };
  const server: Server = await new Promise((resolve) => {
    const s = mod.app.listen(0, () => resolve(s));
  });
  const { port } = server.address() as { port: number };
  return { server, base: `http://127.0.0.1:${port}` };
}

const OFFER_BODY = JSON.stringify({ types: ["UniversityDegreeCredential"], claims: { degree: "B.Tech" } });

test("no ISSUER_ADMIN_TOKEN configured: /credential-offer and /admin/revoke are disabled entirely", async () => {
  const { server, base } = await startServer(undefined, "no-token");
  try {
    const offerRes = await fetch(`${base}/credential-offer`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: OFFER_BODY,
    });
    assert.equal(offerRes.status, 503, "an unconfigured admin token must disable credential offers");

    const revokeRes = await fetch(`${base}/admin/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ index: 0 }),
    });
    assert.equal(revokeRes.status, 503, "an unconfigured admin token must disable revocation");
  } finally {
    server.close();
  }
});

test("token configured: unauthenticated and wrong-token admin calls are rejected", async () => {
  const { server, base } = await startServer("correct-issuer-token", "with-token");
  try {
    const noAuth = await fetch(`${base}/credential-offer`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: OFFER_BODY,
    });
    assert.equal(noAuth.status, 401, "missing bearer token must be rejected");

    const wrong = await fetch(`${base}/credential-offer`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer not-the-token" },
      body: OFFER_BODY,
    });
    assert.equal(wrong.status, 401, "wrong bearer token must be rejected");

    // ...and the correct token still works, so this is a gate, not an outage.
    const ok = await fetch(`${base}/credential-offer`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer correct-issuer-token" },
      body: OFFER_BODY,
    });
    assert.equal(ok.status, 200, "the authorised issuer/admin must still be able to create offers");
    const body = (await ok.json()) as { offerId: string };
    assert.match(body.offerId, /^offer_/);
  } finally {
    server.close();
  }
});

test("POST /credential (holder redemption) works WITHOUT the admin token — offerId is the authorization", async () => {
  const { server, base } = await startServer("correct-issuer-token", "holder-flow");
  try {
    // Admin creates the offer (requires the token).
    const offerRes = await fetch(`${base}/credential-offer`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer correct-issuer-token" },
      body: OFFER_BODY,
    });
    assert.equal(offerRes.status, 200);
    const { offerId } = (await offerRes.json()) as { offerId: string };

    // Holder redeems it — no Authorization header at all.
    const credRes = await fetch(`${base}/credential`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ holderDid: "did:key:zTestHolder", offerId }),
    });
    assert.equal(credRes.status, 200, "the holder-facing redemption endpoint must not require the admin token");
    const issued = (await credRes.json()) as { credential: unknown };
    assert.ok(issued.credential, "redemption must return a signed credential");

    // A second redemption of the SAME offer must fail — that's the offer's
    // own single-use protection, unrelated to admin auth.
    const replay = await fetch(`${base}/credential`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ holderDid: "did:key:zTestHolder", offerId }),
    });
    assert.equal(replay.status, 409, "a claimed offer must not be redeemable twice");
  } finally {
    server.close();
  }
});

test("token configured: /admin/revoke round-trips correctly with auth", async () => {
  const { server, base } = await startServer("correct-issuer-token", "revoke-flow");
  try {
    const offerRes = await fetch(`${base}/credential-offer`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer correct-issuer-token" },
      body: OFFER_BODY,
    });
    const { offerId } = (await offerRes.json()) as { offerId: string };
    await fetch(`${base}/credential`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ holderDid: "did:key:zTestHolder", offerId }),
    });

    const revokeRes = await fetch(`${base}/admin/revoke`, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: "Bearer correct-issuer-token" },
      body: JSON.stringify({ index: 0, revoke: true }),
    });
    assert.equal(revokeRes.status, 200);
    const body = (await revokeRes.json()) as { revoked: boolean };
    assert.equal(body.revoked, true);
  } finally {
    server.close();
  }
});
