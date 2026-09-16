/**
 * The bridge is the component that sits between every user and every relying
 * party, so these tests are written around the ways it could quietly become a
 * surveillance point rather than around its happy path. The five rules in
 * docs/13 §3.3 each have a test below, and "the bridge stores nothing" is the
 * one that matters most.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  createHolderKey,
  generateEd25519,
  issueCredential,
  buildPresentation,
  selectDisclosures,
  BitstringStatusList,
  bytesToB64u,
  type CredentialStatusRef,
} from "@privacylayer/core";
import {
  buildPresentationRequest,
  TrustRegistryClient,
  type DisclosedPresentation,
  type TrustRegistrySnapshot,
} from "@privacylayer/verifier-sdk";
import { OidcBridge, OidcError, type BridgeConfig } from "../src/bridge.js";
import { derivePpid } from "../src/ppid.js";
import { verifyJwt } from "../src/jwt.js";
import { PendingStore } from "../src/store.js";

const STATUS_URL = "https://issuer.example/status/1";
const ISSUER_URL = "https://bridge.example";
const SECRET = "a".repeat(64);

function world(overrides: Partial<BridgeConfig> = {}) {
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
    claims: { degree: "B.Tech Computer Engineering", gpa: 8.7, name: "Asha" },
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

  const statusLists = new Map([[STATUS_URL, new BitstringStatusList()]]);

  const config: BridgeConfig = {
    issuerUrl: ISSUER_URL,
    bridgeSecret: SECRET,
    signingSeed: signing.secretKey,
    signingPublicKey: signing.publicKey,
    clients: [
      { clientId: "app-one", redirectUris: ["https://one.example/cb"] },
      { clientId: "app-two", redirectUris: ["https://two.example/cb"] },
      {
        clientId: "confidential",
        redirectUris: ["https://c.example/cb"],
        clientSecret: "s3cret",
      },
    ],
    scopes: {
      degree: { claim: "degree", purpose: "Role eligibility" },
    },
    verifierDid: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    trustRegistry: new TrustRegistryClient(registry),
    verifyOptions: { statusLists, requireStatus: true },
    ...overrides,
  };

  return { bridge: new OidcBridge(config), config, issuer, holder, verifier, issued, signing };
}

/** Drive a wallet through one authorization, returning the code. */
function walletCompletes(
  w: ReturnType<typeof world>,
  clientId = "app-one",
  redirectUri = "https://one.example/cb",
  extra: { state?: string; nonce?: string } = {},
) {
  const auth = w.bridge.authorize({
    clientId,
    redirectUri,
    scope: "openid degree",
    ...extra,
  });
  const vp = buildPresentation({
    holderDid: w.holder.did,
    holderSeed: w.holder.keyPair.secretKey,
    holderVerificationMethod: w.holder.verificationMethod,
    credentials: [w.issued.credential],
    request: auth.presentationRequest,
  });
  const disclosed: DisclosedPresentation = {
    presentation: vp,
    disclosures: [selectDisclosures(w.issued.disclosures, ["degree"])],
  };
  const out = w.bridge.present(auth.requestId, disclosed, auth.presentationRequest);
  return { auth, disclosed, out };
}

// ── Happy path ──────────────────────────────────────────────────────────────

test("full flow: authorize -> present -> token yields a verifiable id_token", () => {
  const w = world();
  const { out } = walletCompletes(w, "app-one", "https://one.example/cb", { nonce: "rp-nonce" });
  assert.equal(out.redirectUri, "https://one.example/cb");

  const tokens = w.bridge.token({ code: out.code, clientId: "app-one" });
  assert.equal(tokens.token_type, "Bearer");

  const verified = verifyJwt(tokens.id_token, w.signing.publicKey);
  assert.equal(verified.valid, true, verified.reason ?? "");
  const claims = verified.claims!;
  assert.equal(claims.iss, ISSUER_URL);
  assert.equal(claims.aud, "app-one");
  assert.equal(claims.nonce, "rp-nonce", "the RP's nonce must be echoed back");
  assert.equal(claims.degree, "B.Tech Computer Engineering");
  assert.ok(typeof claims.sub === "string" && claims.sub.length > 0);
});

test("discovery advertises pairwise subjects only", () => {
  const d = world().bridge.discovery();
  assert.deepEqual(d.subject_types_supported, ["pairwise"]);
  assert.deepEqual(d.id_token_signing_alg_values_supported, ["EdDSA"]);
  assert.equal(d.issuer, ISSUER_URL);
});

// ── Rule 1: the subject identifier is pairwise ──────────────────────────────

test("the same user gets DIFFERENT subs at different relying parties", () => {
  const w = world();

  const a = walletCompletes(w, "app-one", "https://one.example/cb");
  const subA = verifyJwt(
    w.bridge.token({ code: a.out.code, clientId: "app-one" }).id_token,
    w.signing.publicKey,
  ).claims!.sub;

  const b = walletCompletes(w, "app-two", "https://two.example/cb");
  const subB = verifyJwt(
    w.bridge.token({ code: b.out.code, clientId: "app-two" }).id_token,
    w.signing.publicKey,
  ).claims!.sub;

  assert.notEqual(subA, subB, "two RPs must not be able to correlate the same user");
});

test("the same user gets the SAME sub at one relying party, across logins", () => {
  const w = world();
  const first = walletCompletes(w);
  const subA = verifyJwt(
    w.bridge.token({ code: first.out.code, clientId: "app-one" }).id_token,
    w.signing.publicKey,
  ).claims!.sub;

  const second = walletCompletes(w);
  const subB = verifyJwt(
    w.bridge.token({ code: second.out.code, clientId: "app-one" }).id_token,
    w.signing.publicKey,
  ).claims!.sub;

  assert.equal(subA, subB, "the RP's own account model must keep working");
});

test("the raw holder DID never appears in the id_token", () => {
  const w = world();
  const { out } = walletCompletes(w);
  const token = w.bridge.token({ code: out.code, clientId: "app-one" }).id_token;

  assert.ok(!token.includes(w.holder.did), "DID must not appear anywhere in the token");
  const claims = verifyJwt(token, w.signing.publicKey).claims!;
  assert.notEqual(claims.sub, w.holder.did);
  for (const value of Object.values(claims)) {
    assert.notEqual(value, w.holder.did);
  }
});

test("PPIDs depend on the bridge secret, so two deployments do not correlate", () => {
  const a = derivePpid(SECRET, "did:key:zAlice", "app-one");
  const b = derivePpid("b".repeat(64), "did:key:zAlice", "app-one");
  assert.notEqual(a, b);
});

test("PPID input separation is unambiguous", () => {
  // Without a separator, ("a","bc") and ("ab","c") would collide.
  assert.notEqual(derivePpid(SECRET, "a", "bc"), derivePpid(SECRET, "ab", "c"));
});

test("a weak or missing bridge secret is refused at construction", () => {
  assert.throws(() => world({ bridgeSecret: "short" }), /at least 64 characters/);
  assert.throws(() => world({ bridgeSecret: "" }), /at least 64 characters/);
});

// ── Rule 2: the bridge stores nothing ───────────────────────────────────────

test("THE BRIDGE STORES NOTHING: 100 logins leave no residue", () => {
  const w = world();
  for (let i = 0; i < 100; i += 1) {
    const { out } = walletCompletes(w);
    const tokens = w.bridge.token({ code: out.code, clientId: "app-one" });
    assert.ok(tokens.id_token);
  }
  assert.equal(
    w.bridge.store.size,
    0,
    "after completed logins the store must be empty — anything left is a record of who signed in",
  );
});

test("abandoned authorizations expire rather than accumulating", () => {
  let now = 1_000_000;
  const store = new PendingStore({ ttlMs: 60_000, now: () => now });
  const w = world({ store });

  for (let i = 0; i < 10; i += 1) {
    w.bridge.authorize({
      clientId: "app-one",
      redirectUri: "https://one.example/cb",
      scope: "openid degree",
    });
  }
  assert.equal(store.size, 10, "in flight");

  now += 61_000;
  assert.equal(store.size, 0, "expired entries must be swept, not retained");
});

test("the in-flight store is capped so it cannot be used to exhaust memory", () => {
  const store = new PendingStore({ maxEntries: 3 });
  const w = world({ store });
  const authorize = () =>
    w.bridge.authorize({
      clientId: "app-one",
      redirectUri: "https://one.example/cb",
      scope: "openid degree",
    });
  authorize();
  authorize();
  authorize();
  assert.throws(authorize, /too many in-flight authorizations/);
});

// ── Rule 3: attributes pass through, are never stored ───────────────────────

test("only the claims mapped to requested scopes cross the boundary", () => {
  // The credential also carries gpa and name. Neither was asked for.
  const w = world();
  const { out } = walletCompletes(w);
  const token = w.bridge.token({ code: out.code, clientId: "app-one" }).id_token;
  const claims = verifyJwt(token, w.signing.publicKey).claims!;

  assert.equal(claims.degree, "B.Tech Computer Engineering");
  assert.equal(claims.gpa, undefined, "gpa was never requested");
  assert.equal(claims.name, undefined, "name was never requested");
  assert.ok(!token.includes("Asha"));
});

test("an unknown scope is refused rather than silently dropped", () => {
  const w = world();
  assert.throws(
    () =>
      w.bridge.authorize({
        clientId: "app-one",
        redirectUri: "https://one.example/cb",
        scope: "openid degree salary",
      }),
    /unknown scope salary/,
  );
});

test("the openid scope is required", () => {
  const w = world();
  assert.throws(
    () =>
      w.bridge.authorize({
        clientId: "app-one",
        redirectUri: "https://one.example/cb",
        scope: "degree",
      }),
    /'openid' scope is required/,
  );
});

// ── Rule 5: fail closed ─────────────────────────────────────────────────────

test("an unknown client_id is rejected", () => {
  const w = world();
  assert.throws(
    () => w.bridge.authorize({ clientId: "nope", redirectUri: "https://one.example/cb" }),
    /unknown client_id/,
  );
});

test("redirect_uri is matched exactly, not by prefix", () => {
  const w = world();
  const bad = [
    "https://one.example/cb.evil.com",
    "https://one.example/cb/../../steal",
    "https://one.example/cb?x=1",
    "https://evil.example/cb",
    "https://one.example/CB",
  ];
  for (const redirectUri of bad) {
    assert.throws(
      () => w.bridge.authorize({ clientId: "app-one", redirectUri, scope: "openid degree" }),
      /redirect_uri is not registered/,
      `must reject ${redirectUri}`,
    );
  }
});

test("an authorization code is single-use", () => {
  const w = world();
  const { out } = walletCompletes(w);
  assert.ok(w.bridge.token({ code: out.code, clientId: "app-one" }).id_token);
  assert.throws(
    () => w.bridge.token({ code: out.code, clientId: "app-one" }),
    /unknown, expired, or already used/,
  );
});

test("one client cannot redeem another client's code", () => {
  const w = world();
  const { out } = walletCompletes(w, "app-one", "https://one.example/cb");
  assert.throws(
    () => w.bridge.token({ code: out.code, clientId: "app-two" }),
    /not issued to this client/,
  );
});

test("a confidential client must present its secret", () => {
  const w = world();
  const { out } = walletCompletes(w, "confidential", "https://c.example/cb");
  assert.throws(
    () => w.bridge.token({ code: out.code, clientId: "confidential" }),
    /client authentication failed/,
  );
  assert.throws(
    () => w.bridge.token({ code: out.code, clientId: "confidential", clientSecret: "wrong" }),
    /client authentication failed/,
  );
  assert.ok(
    w.bridge.token({ code: out.code, clientId: "confidential", clientSecret: "s3cret" }).id_token,
  );
});

test("a code cannot be minted without a completed presentation", () => {
  const w = world();
  const auth = w.bridge.authorize({
    clientId: "app-one",
    redirectUri: "https://one.example/cb",
    scope: "openid degree",
  });
  // The requestId IS the code; redeeming before presenting must fail.
  assert.throws(
    () => w.bridge.token({ code: auth.requestId, clientId: "app-one" }),
    /never completed by a wallet/,
  );
});

test("a presentation for a DIFFERENT authorization is rejected", () => {
  const w = world();
  const a = w.bridge.authorize({
    clientId: "app-one",
    redirectUri: "https://one.example/cb",
    scope: "openid degree",
  });
  const b = w.bridge.authorize({
    clientId: "app-one",
    redirectUri: "https://one.example/cb",
    scope: "openid degree",
  });
  // Build a presentation answering b, then submit it against a.
  const vp = buildPresentation({
    holderDid: w.holder.did,
    holderSeed: w.holder.keyPair.secretKey,
    holderVerificationMethod: w.holder.verificationMethod,
    credentials: [w.issued.credential],
    request: b.presentationRequest,
  });
  const disclosed: DisclosedPresentation = {
    presentation: vp,
    disclosures: [selectDisclosures(w.issued.disclosures, ["degree"])],
  };
  assert.throws(
    () => w.bridge.present(a.requestId, disclosed, b.presentationRequest),
    /does not match this authorization/,
  );
});

test("a revoked credential cannot produce a token", () => {
  const revoked = new BitstringStatusList();
  revoked.set(7, true);
  const w = world({ verifyOptions: { statusLists: new Map([[STATUS_URL, revoked]]), requireStatus: true } });
  assert.throws(() => walletCompletes(w), OidcError);
});

test("an untrusted issuer cannot produce a token", () => {
  const empty: TrustRegistrySnapshot = { version: 1, updated: new Date().toISOString(), entries: [] };
  const w = world({ trustRegistry: new TrustRegistryClient(empty) });
  assert.throws(() => walletCompletes(w), OidcError);
});

test("state is echoed back unchanged for CSRF protection", () => {
  const w = world();
  const { out } = walletCompletes(w, "app-one", "https://one.example/cb", { state: "xyz-123" });
  assert.equal(out.state, "xyz-123");
});

test("only the 'code' response type is supported", () => {
  const w = world();
  assert.throws(
    () =>
      w.bridge.authorize({
        clientId: "app-one",
        redirectUri: "https://one.example/cb",
        scope: "openid degree",
        responseType: "token",
      }),
    /only 'code' is supported/,
  );
});

// ── id_token integrity ──────────────────────────────────────────────────────

test("a tampered id_token does not verify", () => {
  const w = world();
  const { out } = walletCompletes(w);
  const token = w.bridge.token({ code: out.code, clientId: "app-one" }).id_token;

  const [h, p, s] = token.split(".") as [string, string, string];
  const payload = JSON.parse(Buffer.from(p, "base64url").toString("utf8")) as Record<string, unknown>;
  payload.degree = "PhD Astrophysics";
  const forged = `${h}.${bytesToB64u(Buffer.from(JSON.stringify(payload)))}.${s}`;

  assert.equal(verifyJwt(forged, w.signing.publicKey).valid, false);
});

test("alg is pinned, so 'none' and algorithm substitution are refused", () => {
  const w = world();
  const { out } = walletCompletes(w);
  const token = w.bridge.token({ code: out.code, clientId: "app-one" }).id_token;
  const [, p, s] = token.split(".") as [string, string, string];

  for (const alg of ["none", "HS256", "RS256"]) {
    const header = bytesToB64u(Buffer.from(JSON.stringify({ alg, typ: "JWT" })));
    const res = verifyJwt(`${header}.${p}.${s}`, w.signing.publicKey);
    assert.equal(res.valid, false, `alg=${alg} must be refused`);
    assert.match(res.reason ?? "", /unexpected alg/);
  }
});

test("a token signed by a different key does not verify", () => {
  const w = world();
  const other = generateEd25519();
  const { out } = walletCompletes(w);
  const token = w.bridge.token({ code: out.code, clientId: "app-one" }).id_token;
  assert.equal(verifyJwt(token, other.publicKey).valid, false);
});

test("jwks publishes the signing key in a usable form", () => {
  const w = world();
  const jwks = w.bridge.jwks();
  assert.equal(jwks.keys.length, 1);
  const jwk = jwks.keys[0]!;
  assert.equal(jwk.kty, "OKP");
  assert.equal(jwk.crv, "Ed25519");
  assert.equal(jwk.alg, "EdDSA");
  assert.equal(jwk.x, bytesToB64u(w.signing.publicKey));
});

test("the bridge refuses to start with no clients or no scopes", () => {
  assert.throws(() => world({ clients: [] }), /at least one registered client/);
  assert.throws(() => world({ scopes: {} }), /at least one scope mapping/);
});

// ── Data minimization is inherited from the SDK ─────────────────────────────

test("a scope mapping without a purpose is rejected by the SDK", () => {
  const w = world({ scopes: { degree: { claim: "degree", purpose: "" } } });
  assert.throws(
    () =>
      w.bridge.authorize({
        clientId: "app-one",
        redirectUri: "https://one.example/cb",
        scope: "openid degree",
      }),
    /missing a purpose/,
  );
});
