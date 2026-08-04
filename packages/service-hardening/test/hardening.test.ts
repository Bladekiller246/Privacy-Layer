/**
 * Hardening middleware — tested against a real Express app over a real socket,
 * because middleware that works in a mocked `req`/`res` and not behind an
 * actual HTTP server is worth nothing.
 *
 * The rate-limiter tests are the important ones: they are the difference
 * between an admin token an attacker can guess at line speed and one they
 * cannot (09_IMPROVEMENT_BACKLOG 2.4).
 */
import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import express from "express";
import type { AddressInfo } from "node:net";
import {
  securityHeaders,
  rateLimit,
  adminRateLimit,
  cors,
  auditLog,
  notFound,
  errorHandler,
  hardenApp,
} from "../src/index.js";

/**
 * Start an app on an ephemeral port, bound to the test's lifetime.
 *
 * Cleanup is registered with `t.after` rather than called at the end of each
 * test: a failing assertion throws, an explicit `await close()` after it never
 * runs, and the leaked listener keeps the whole test process alive until the
 * runner is killed. `closeAllConnections()` is likewise required, because
 * Node's `fetch` holds keep-alive sockets that `server.close()` waits on
 * forever.
 */
async function serve(t: TestContext, app: express.Express) {
  const server = app.listen(0);
  await new Promise((r) => server.once("listening", r));
  const { port } = server.address() as AddressInfo;
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((r) => server.close(r));
  });
  return {
    get: (path: string, init?: RequestInit) => fetch(`http://127.0.0.1:${port}${path}`, init),
  };
}

test("security headers are set, and the framework banner is removed", async (t) => {
  const app = express();
  app.use(securityHeaders());
  app.get("/x", (_req, res) => void res.json({ ok: true }));
  const s = await serve(t, app);

  const res = await s.get("/x");
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  assert.match(res.headers.get("content-security-policy") ?? "", /frame-ancestors 'none'/);
  assert.equal(res.headers.get("x-powered-by"), null, "must not advertise Express");
  assert.equal(res.headers.get("strict-transport-security"), null, "HSTS is opt-in (dev is plain HTTP)");
});

test("HSTS is emitted when explicitly enabled", async (t) => {
  const app = express();
  app.use(securityHeaders({ hsts: true, hstsMaxAgeSeconds: 100 }));
  app.get("/x", (_req, res) => void res.json({ ok: true }));
  const s = await serve(t, app);
  assert.equal((await s.get("/x")).headers.get("strict-transport-security"), "max-age=100; includeSubDomains");
});

test("the limiter allows up to the limit, then answers 429 with Retry-After", async (t) => {
  const app = express();
  app.use(rateLimit({ limit: 3, windowMs: 60_000 }));
  app.get("/x", (_req, res) => void res.json({ ok: true }));
  const s = await serve(t, app);

  for (let i = 0; i < 3; i++) assert.equal((await s.get("/x")).status, 200, `request ${i + 1} should pass`);
  const blocked = await s.get("/x");
  assert.equal(blocked.status, 429);
  assert.ok(Number(blocked.headers.get("retry-after")) > 0, "client must be told when to come back");
  assert.deepEqual(await blocked.json(), { error: "too many requests" }, "no detail about the policy");
});

test("the window resets, so a legitimate client is never locked out permanently", async (t) => {
  let clock = 1_000_000;
  const app = express();
  app.use(rateLimit({ limit: 2, windowMs: 1_000, now: () => clock }));
  app.get("/x", (_req, res) => void res.json({ ok: true }));
  const s = await serve(t, app);

  assert.equal((await s.get("/x")).status, 200);
  assert.equal((await s.get("/x")).status, 200);
  assert.equal((await s.get("/x")).status, 429);

  clock += 1_001;
  assert.equal((await s.get("/x")).status, 200, "a new window starts clean");
});

test("limits are per key, so one abuser cannot lock everyone else out", async (t) => {
  const app = express();
  let caller = "a";
  app.use(rateLimit({ limit: 1, windowMs: 60_000, key: () => caller }));
  app.get("/x", (_req, res) => void res.json({ ok: true }));
  const s = await serve(t, app);

  assert.equal((await s.get("/x")).status, 200);
  assert.equal((await s.get("/x")).status, 429, "same key is now limited");
  caller = "b";
  assert.equal((await s.get("/x")).status, 200, "a different key is unaffected");
});

test("the limiter is bounded: tracking cannot grow without limit", async (t) => {
  let n = 0;
  const limiter = rateLimit({ limit: 5, windowMs: 60_000, maxKeys: 50, key: () => `k${n++}` });
  const app = express();
  app.use(limiter);
  app.get("/x", (_req, res) => void res.json({ ok: true }));
  const s = await serve(t, app);

  for (let i = 0; i < 200; i++) await s.get("/x");
  assert.ok(
    limiter.size() <= 50,
    `bounded to maxKeys, got ${limiter.size()} — an unbounded limiter is itself a DoS vector`,
  );
});

test("expired windows are swept rather than accumulating", async (t) => {
  let clock = 0;
  let n = 0;
  const limiter = rateLimit({ limit: 5, windowMs: 100, key: () => `k${n++}`, now: () => clock });
  const app = express();
  app.use(limiter);
  app.get("/x", (_req, res) => void res.json({ ok: true }));
  const s = await serve(t, app);

  for (let i = 0; i < 20; i++) await s.get("/x");
  assert.equal(limiter.size(), 20);
  clock += 1_000; // every window has expired
  await s.get("/x");
  assert.equal(limiter.size(), 1, "stale buckets are dropped");
});

test("admin routes get a far stricter budget than the global one", async (t) => {
  const limiter = adminRateLimit();
  const app = express();
  app.post("/admin/x", limiter, (_req, res) => void res.json({ ok: true }));
  const s = await serve(t, app);

  let allowed = 0;
  for (let i = 0; i < 15; i++) {
    const res = await s.get("/admin/x", { method: "POST" });
    if (res.status === 200) allowed++;
  }
  assert.equal(allowed, 10, "10 guesses per 15 minutes, not unlimited");
});

test("CORS denies by default and allows only exact configured origins", async (t) => {
  const app = express();
  app.use(cors({ allowOrigins: ["https://wallet.example"] }));
  app.get("/status", (_req, res) => void res.json({ ok: true }));
  const s = await serve(t, app);

  const allowed = await s.get("/status", { headers: { origin: "https://wallet.example" } });
  assert.equal(allowed.headers.get("access-control-allow-origin"), "https://wallet.example");

  const denied = await s.get("/status", { headers: { origin: "https://evil.example" } });
  assert.equal(denied.headers.get("access-control-allow-origin"), null, "unknown origins get no CORS headers");

  const none = await s.get("/status");
  assert.equal(none.headers.get("access-control-allow-origin"), null);
  assert.notEqual(allowed.headers.get("access-control-allow-origin"), "*", "never a wildcard");
});

test("audit lines carry no IP, no token and no body", async (t) => {
  const lines: string[] = [];
  const app = express();
  app.use(express.json());
  app.use(auditLog({ service: "issuer", log: (l) => lines.push(l) }));
  app.post("/admin/revoke", (_req, res) => void res.status(401).json({ error: "unauthorized" }));
  const s = await serve(t, app);

  await s.get("/admin/revoke", {
    method: "POST",
    headers: { "content-type": "application/json", authorization: "Bearer super-secret-token" },
    body: JSON.stringify({ holderDid: "did:key:z6MkSensitive", index: 7 }),
  });

  assert.equal(lines.length, 1);
  const line = lines[0]!;
  assert.match(line, /issuer POST \/admin\/revoke -> 401/);
  assert.ok(!line.includes("super-secret-token"), "the token must never reach a log");
  assert.ok(!line.includes("z6MkSensitive"), "no request body — an audit log is not a PII store");
  assert.ok(!line.includes("127.0.0.1"), "the raw IP is pseudonymized");
  assert.match(line, /client=[0-9a-f]{12}/);
});

test("errors return an opaque body instead of a stack trace", async (t) => {
  const app = express();
  app.get("/boom", () => {
    throw new Error("connection string postgres://user:password@db.internal");
  });
  app.use(errorHandler(() => {})); // silence the server-side log in tests
  const s = await serve(t, app);

  const res = await s.get("/boom");
  assert.equal(res.status, 500);
  const body = await res.text();
  assert.deepEqual(JSON.parse(body), { error: "internal error" });
  assert.ok(!body.includes("postgres://"), "internals must not leak to the client");
  assert.ok(!body.includes("at "), "no stack frames");
});

test("malformed JSON becomes a clean 400, not a 500", async (t) => {
  const app = express();
  app.use(express.json({ limit: "1kb" }));
  app.post("/x", (_req, res) => void res.json({ ok: true }));
  app.use(errorHandler(() => {}));
  const s = await serve(t, app);

  const res = await s.get("/x", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{not json",
  });
  assert.equal(res.status, 400);
  assert.deepEqual(await res.json(), { error: "bad request" });
});

test("an oversized body is rejected", async (t) => {
  const app = express();
  app.use(express.json({ limit: "1kb" }));
  app.post("/x", (_req, res) => void res.json({ ok: true }));
  app.use(errorHandler(() => {}));
  const s = await serve(t, app);

  const res = await s.get("/x", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ padding: "x".repeat(5000) }),
  });
  assert.equal(res.status, 413);
});

test("unknown routes answer JSON 404, still carrying the security headers", async (t) => {
  const app = express();
  hardenApp(app, { service: "registry" });
  app.get("/known", (_req, res) => void res.json({ ok: true }));
  app.use(notFound());
  const s = await serve(t, app);

  const res = await s.get("/nope");
  assert.equal(res.status, 404);
  assert.deepEqual(await res.json(), { error: "not found" });
  assert.equal(res.headers.get("x-content-type-options"), "nosniff", "headers apply to error paths too");
});

test("hardenApp applies headers and a global limit in one call", async (t) => {
  const app = express();
  hardenApp(app, { service: "consent", globalLimit: { limit: 2, windowMs: 60_000 } });
  app.get("/x", (_req, res) => void res.json({ ok: true }));
  const s = await serve(t, app);

  assert.equal((await s.get("/x")).status, 200);
  assert.equal((await s.get("/x")).status, 200);
  const limited = await s.get("/x");
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get("x-frame-options"), "DENY", "a 429 is still a hardened response");
});
