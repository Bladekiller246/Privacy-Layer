/**
 * HTTP-level tests: the real Express app, over a real socket.
 *
 * bridge.test.ts covers the domain logic. This file exists because the wiring
 * is where services actually break — a missing hardening middleware, a wrong
 * status code, a cache header that lets an intermediary store a token. None of
 * that is visible from the domain layer.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import type { Server } from "node:http";
import {
  createHolderKey,
  generateEd25519,
  issueCredential,
  buildPresentation,
  selectDisclosures,
  BitstringStatusList,
  type CredentialStatusRef,
} from "@privacylayer/core";
import {
  TrustRegistryClient,
  type DisclosedPresentation,
  type TrustRegistrySnapshot,
} from "@privacylayer/verifier-sdk";
import { OidcBridge, type BridgeConfig } from "../src/bridge.js";
import { createBridgeApp } from "../src/server.js";
import { verifyJwt } from "../src/jwt.js";

const STATUS_URL = "https://issuer.example/status/1";
const REDIRECT = "https://one.example/cb";

const issuer = createHolderKey();
const holder = createHolderKey();
const verifier = createHolderKey();
const signing = generateEd25519();

const status: CredentialStatusRef = {
  id: `${STATUS_URL}#7`,
  type: "BitstringStatusListEntry",
  statusPurpose: "revocation",
  statusListIndex: "7",
  statusListCredential: STATUS_URL,
};

const issued = issueCredential({
  issuerDid: issuer.did,
  issuerSeed: issuer.keyPair.secretKey,
  issuerVerificationMethod: issuer.verificationMethod,
  holderDid: holder.did,
  types: ["UniversityDegreeCredential"],
  claims: { degree: "B.Tech Computer Engineering", gpa: 8.7 },
  status,
});

const registry: TrustRegistrySnapshot = {
  version: 1,
  updated: new Date().toISOString(),
  entries: [
    { did: issuer.did, name: "KJ Somaiya", role: "issuer" },
    { did: verifier.did, name: "Bridge", role: "verifier" },
  ],
};

let server: Server;
let base: string;
let bridge: OidcBridge;

before(async () => {
  const config: BridgeConfig = {
    issuerUrl: "http://127.0.0.1",
    bridgeSecret: "c".repeat(64),
    signingSeed: signing.secretKey,
    signingPublicKey: signing.publicKey,
    clients: [{ clientId: "app-one", redirectUris: [REDIRECT] }],
    scopes: { degree: { claim: "degree", purpose: "Role eligibility" } },
    verifierDid: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    trustRegistry: new TrustRegistryClient(registry),
    verifyOptions: {
      statusLists: new Map([[STATUS_URL, new BitstringStatusList()]]),
      requireStatus: true,
    },
  };
  bridge = new OidcBridge(config);
  const app = createBridgeApp(bridge);
  server = await new Promise<Server>((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("no address");
  base = `http://127.0.0.1:${addr.port}`;
});

after(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

test("health and discovery are served", async () => {
  const health = await fetch(`${base}/health`);
  assert.equal(health.status, 200);

  const res = await fetch(`${base}/.well-known/openid-configuration`);
  assert.equal(res.status, 200);
  const doc = (await res.json()) as Record<string, unknown>;
  assert.deepEqual(doc.subject_types_supported, ["pairwise"]);
  assert.deepEqual(doc.response_types_supported, ["code"]);
});

test("security headers from service-hardening are applied", async () => {
  // docs/13 §3: the bridge must inherit the same baseline as the other three
  // services rather than being the one unhardened door.
  const res = await fetch(`${base}/health`);
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  assert.equal(res.headers.get("x-powered-by"), null, "express fingerprint must be off");
});

test("jwks.json serves the signing key", async () => {
  const res = await fetch(`${base}/jwks.json`);
  const body = (await res.json()) as { keys: Record<string, string>[] };
  assert.equal(body.keys.length, 1);
  assert.equal(body.keys[0]!.kty, "OKP");
  assert.equal(body.keys[0]!.crv, "Ed25519");
});

test("full HTTP flow: authorize -> present -> token", async () => {
  const authUrl =
    `${base}/authorize?client_id=app-one&redirect_uri=${encodeURIComponent(REDIRECT)}` +
    `&scope=${encodeURIComponent("openid degree")}&state=st-1&nonce=nc-1&response_type=code`;
  const authRes = await fetch(authUrl);
  assert.equal(authRes.status, 200);
  const auth = (await authRes.json()) as { request_id: string; presentation_request: never };

  const vp = buildPresentation({
    holderDid: holder.did,
    holderSeed: holder.keyPair.secretKey,
    holderVerificationMethod: holder.verificationMethod,
    credentials: [issued.credential],
    request: auth.presentation_request,
  });
  const disclosed: DisclosedPresentation = {
    presentation: vp,
    disclosures: [selectDisclosures(issued.disclosures, ["degree"])],
  };

  const presRes = await fetch(`${base}/present`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      request_id: auth.request_id,
      disclosed,
      request: auth.presentation_request,
    }),
  });
  assert.equal(presRes.status, 200);
  const { redirect_to } = (await presRes.json()) as { redirect_to: string };

  const redirect = new URL(redirect_to);
  assert.equal(redirect.origin + redirect.pathname, REDIRECT);
  assert.equal(redirect.searchParams.get("state"), "st-1");
  const code = redirect.searchParams.get("code")!;
  assert.ok(code);

  const tokenRes = await fetch(`${base}/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ grant_type: "authorization_code", code, client_id: "app-one" }),
  });
  assert.equal(tokenRes.status, 200);
  // A token must never be cached by a proxy or the browser.
  assert.equal(tokenRes.headers.get("cache-control"), "no-store");

  const tokens = (await tokenRes.json()) as { id_token: string };
  const claims = verifyJwt(tokens.id_token, signing.publicKey).claims!;
  assert.equal(claims.aud, "app-one");
  assert.equal(claims.nonce, "nc-1");
  assert.equal(claims.degree, "B.Tech Computer Engineering");
  assert.equal(claims.gpa, undefined, "an unrequested claim must not leak");
  assert.notEqual(claims.sub, holder.did);

  // And nothing is left behind.
  assert.equal(bridge.store.size, 0);
});

test("errors are returned as OAuth error codes with correct statuses", async () => {
  const unknown = await fetch(
    `${base}/authorize?client_id=ghost&redirect_uri=${encodeURIComponent(REDIRECT)}&scope=openid+degree`,
  );
  assert.equal(unknown.status, 401);
  assert.equal(((await unknown.json()) as { error: string }).error, "unauthorized_client");

  const badRedirect = await fetch(
    `${base}/authorize?client_id=app-one&redirect_uri=${encodeURIComponent("https://evil.example/cb")}&scope=openid+degree`,
  );
  assert.equal(badRedirect.status, 400);
  assert.equal(((await badRedirect.json()) as { error: string }).error, "invalid_request");

  const badCode = await fetch(`${base}/token`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ grant_type: "authorization_code", code: "nope", client_id: "app-one" }),
  });
  assert.equal(badCode.status, 400);
  assert.equal(((await badCode.json()) as { error: string }).error, "invalid_grant");
});

test("userinfo refuses rather than pretending to hold a profile", async () => {
  const res = await fetch(`${base}/userinfo`);
  assert.equal(res.status, 403);
  const body = (await res.json()) as { error_description: string };
  assert.match(body.error_description, /stores no profile/);
});

test("unknown routes return a JSON 404 without leaking a stack", async () => {
  const res = await fetch(`${base}/admin`);
  assert.equal(res.status, 404);
  const text = await res.text();
  assert.ok(!text.includes("at "), "no stack trace in the response body");
});
