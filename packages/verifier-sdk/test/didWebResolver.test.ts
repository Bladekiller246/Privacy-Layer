/**
 * Fix 3 — the hybrid did:web resolver. Every network case here uses a REAL
 * local HTTP server (no mocked fetch for the network path itself), so these
 * tests exercise the exact code path a real deployment would run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import { randomBytes, didWebKeyFromSeed, buildDidWebDocument, encodeMultikeyEd25519 } from "@privacylayer/core";
import { TrustRegistryClient, type TrustRegistrySnapshot } from "../src/trustRegistry.js";
import { DidWebResolver, refreshRegistrySnapshot } from "../src/didWebResolver.js";

interface DidServerHandle {
  server: Server;
  did: string;
  requestCount: () => number;
  /** Change what the (single, already-registered) handler serves. */
  setBody: (body: unknown, status?: number) => void;
  close: () => Promise<void>;
}

/** One did.json server whose response body can be changed after it's already listening. */
async function startDidServer(): Promise<DidServerHandle> {
  let body: unknown = { error: "body not set yet" };
  let status = 200;
  let count = 0;

  const server = createServer((req, res) => {
    if (req.url === "/.well-known/did.json") {
      count++;
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    } else {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;

  return {
    server,
    did: `did:web:localhost%3A${port}`,
    requestCount: () => count,
    setBody: (b, s = 200) => {
      body = b;
      status = s;
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

/** A did:web target whose port is closed (ECONNREFUSED) — a reliable "unreachable" fixture. */
async function unreachableTarget(): Promise<string> {
  const handle = await startDidServer();
  await handle.close();
  return handle.did;
}

test("policy 'cached': never performs network I/O, uses the pinned key", async () => {
  const key = didWebKeyFromSeed(randomBytes(32), "kjsomaiya.ac.in");
  let fetchCalls = 0;
  const resolver = new DidWebResolver({
    policy: "cached",
    fetchImpl: (async (...args: Parameters<typeof fetch>) => {
      fetchCalls++;
      return fetch(...args);
    }) as typeof fetch,
  });

  const result = await resolver.resolve(key.did, key.keyPair.publicKey);
  assert.equal(fetchCalls, 0, "cached policy must never fetch");
  assert.equal(result.source, "registry-pinned");
  assert.deepEqual([...result.key!], [...key.keyPair.publicKey]);
});

test("policy 'cached' with no pinned key: unavailable, not a guess", async () => {
  const resolver = new DidWebResolver({ policy: "cached" });
  const result = await resolver.resolve("did:web:kjsomaiya.ac.in", undefined);
  assert.equal(result.key, undefined);
  assert.equal(result.source, "unavailable");
});

test("policy 'liveWithFallback': server up and key matches pinned -> resolves live, no mismatch", async () => {
  const handle = await startDidServer();
  try {
    const key = didWebKeyFromSeed(randomBytes(32), handle.did.slice("did:web:".length));
    handle.setBody(buildDidWebDocument(key));

    const resolver = new DidWebResolver({ policy: "liveWithFallback" });
    const result = await resolver.resolve(handle.did, key.keyPair.publicKey);
    assert.equal(result.source, "live");
    assert.equal(result.mismatch, false);
    assert.deepEqual([...result.key!], [...key.keyPair.publicKey]);
  } finally {
    await handle.close();
  }
});

test("policy 'liveWithFallback': server unreachable -> falls back to the pinned key", async () => {
  const did = await unreachableTarget();
  const key = didWebKeyFromSeed(randomBytes(32), did.slice("did:web:".length));

  const resolver = new DidWebResolver({ policy: "liveWithFallback", timeoutMs: 500 });
  const result = await resolver.resolve(did, key.keyPair.publicKey);
  assert.equal(result.source, "registry-pinned");
  assert.match(result.reason ?? "", /live fetch failed/);
  assert.deepEqual([...result.key!], [...key.keyPair.publicKey]);
});

test("policy 'liveRequired': server unreachable -> fails closed even though a pinned key exists", async () => {
  const did = await unreachableTarget();
  const key = didWebKeyFromSeed(randomBytes(32), did.slice("did:web:".length));

  const resolver = new DidWebResolver({ policy: "liveRequired", timeoutMs: 500 });
  const result = await resolver.resolve(did, key.keyPair.publicKey);
  assert.equal(result.key, undefined, "liveRequired must not silently use the pinned key as a fallback");
  assert.equal(result.source, "unavailable");
  assert.match(result.reason ?? "", /live resolution required but failed/);
});

test("mismatch: live-fetched key disagrees with the pinned key -> fails closed, never guesses", async () => {
  const handle = await startDidServer();
  try {
    const authority = handle.did.slice("did:web:".length);
    const pinnedKey = didWebKeyFromSeed(randomBytes(32), authority);
    const servedKey = didWebKeyFromSeed(randomBytes(32), authority); // different seed -> different key
    handle.setBody(buildDidWebDocument(servedKey)); // server disagrees with what's pinned

    const resolver = new DidWebResolver({ policy: "liveWithFallback" });
    const result = await resolver.resolve(handle.did, pinnedKey.keyPair.publicKey);
    assert.equal(result.key, undefined, "a mismatch must never be resolved by picking one key");
    assert.equal(result.mismatch, true);
    assert.match(result.reason ?? "", /does not match the registry-pinned key/);
  } finally {
    await handle.close();
  }
});

test("TTL cache: a second resolve within the TTL does not re-fetch", async () => {
  const handle = await startDidServer();
  try {
    const key = didWebKeyFromSeed(randomBytes(32), handle.did.slice("did:web:".length));
    handle.setBody(buildDidWebDocument(key));

    const resolver = new DidWebResolver({ policy: "liveWithFallback", ttlMs: 60_000 });
    await resolver.resolve(handle.did, key.keyPair.publicKey);
    await resolver.resolve(handle.did, key.keyPair.publicKey);
    assert.equal(handle.requestCount(), 1, "the second resolve within the TTL must be served from cache");
  } finally {
    await handle.close();
  }
});

test("refreshRegistrySnapshot: did:key entries pass through untouched", async () => {
  const snapshot: TrustRegistrySnapshot = {
    version: 1,
    updated: new Date().toISOString(),
    entries: [{ did: "did:key:z6MkSomeIssuer", name: "Some Issuer", role: "issuer" }],
  };
  const resolver = new DidWebResolver({ policy: "cached" });
  const { snapshot: refreshed, diagnostics } = await refreshRegistrySnapshot(snapshot, resolver);
  assert.deepEqual(refreshed.entries, snapshot.entries);
  assert.equal(diagnostics.length, 0);
});

test("refreshRegistrySnapshot: a mismatched did:web entry loses its key end-to-end (verification then rejects)", async () => {
  const handle = await startDidServer();
  try {
    const authority = handle.did.slice("did:web:".length);
    const pinned = didWebKeyFromSeed(randomBytes(32), authority);
    const attacker = didWebKeyFromSeed(randomBytes(32), authority);
    handle.setBody(buildDidWebDocument(attacker)); // server disagrees with the pin

    const snapshot: TrustRegistrySnapshot = {
      version: 1,
      updated: new Date().toISOString(),
      entries: [
        {
          did: handle.did,
          name: "KJ Somaiya",
          role: "issuer",
          publicKeyMultibase: encodeMultikeyEd25519(pinned.keyPair.publicKey),
        },
      ],
    };

    const resolver = new DidWebResolver({ policy: "liveWithFallback" });
    const { snapshot: refreshed, diagnostics } = await refreshRegistrySnapshot(snapshot, resolver);

    assert.equal(diagnostics[0]!.mismatch, true);
    assert.equal(refreshed.entries[0]!.publicKeyMultibase, undefined, "the key must be stripped, not silently kept");

    // End-to-end: the client built from the refreshed snapshot can no longer
    // resolve a key for this issuer at all — exactly the fail-closed effect
    // that makes verifyPresentation reject the credential.
    const client = new TrustRegistryClient(refreshed);
    assert.equal(client.resolveIssuerKey(handle.did), undefined);
    assert.equal(client.isTrustedIssuer(handle.did), true, "registry MEMBERSHIP is unaffected by a key mismatch");
  } finally {
    await handle.close();
  }
});
