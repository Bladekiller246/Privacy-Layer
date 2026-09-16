/**
 * Live end-to-end demo of the OIDC bridge (`npm run demo:bridge`).
 *
 * Starts a real HTTP server, drives a complete OpenID Connect authorization
 * code flow over the network, and prints what each party learns. The point it
 * is making: **the relying party integrates this as an ordinary OIDC provider
 * and never learns the user's DID** — see docs/13 §3.
 *
 * Nothing here is mocked. Real Ed25519 keys, a real signed credential, real
 * selective disclosure, the real five-stage verification pipeline, real JWTs.
 */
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
import { OidcBridge, type BridgeConfig } from "@privacylayer/oidc-bridge";
import { createBridgeApp } from "@privacylayer/oidc-bridge/server";
import { verifyJwt } from "@privacylayer/oidc-bridge";

const line = (s = "") => console.log(s);
const step = (n: number, s: string) => console.log(`\n\x1b[36m${n}.\x1b[0m ${s}`);
const info = (s: string) => console.log(`   ${s}`);
const good = (s: string) => console.log(`   \x1b[32m✓\x1b[0m ${s}`);

const STATUS_URL = "https://issuer.example/status/1";
const REDIRECT = "https://jobs.example/callback";

async function main(): Promise<void> {
  line("\n=== OIDC bridge demo — PrivacyLayer as an ordinary identity provider ===");

  // ── Actors ────────────────────────────────────────────────────────────────
  const issuer = createHolderKey(); // KJ Somaiya
  const holder = createHolderKey(); // the student
  const verifier = createHolderKey(); // the bridge, acting as verifier
  const signing = generateEd25519(); // the bridge's id_token signing key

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

  step(1, "A university issues a degree credential to the student's wallet.");
  info(`issuer  : ${issuer.did.slice(0, 40)}…`);
  info(`holder  : ${holder.did.slice(0, 40)}…`);
  info("claims  : degree, gpa, name  (all three are in the credential)");

  // ── The bridge ────────────────────────────────────────────────────────────
  const config: BridgeConfig = {
    issuerUrl: "http://127.0.0.1",
    bridgeSecret: "d".repeat(64),
    signingSeed: signing.secretKey,
    signingPublicKey: signing.publicKey,
    clients: [
      { clientId: "jobs-portal", redirectUris: [REDIRECT] },
      { clientId: "other-site", redirectUris: ["https://other.example/cb"] },
    ],
    scopes: { degree: { claim: "degree", purpose: "Confirm the candidate's degree" } },
    verifierDid: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    trustRegistry: new TrustRegistryClient(registry),
    verifyOptions: {
      statusLists: new Map([[STATUS_URL, new BitstringStatusList()]]),
      requireStatus: true,
    },
  };
  const bridge = new OidcBridge(config);
  const app = createBridgeApp(bridge);
  const server: Server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("no address");
  const base = `http://127.0.0.1:${addr.port}`;

  step(2, `Bridge is listening on ${base}`);
  const disco = (await (await fetch(`${base}/.well-known/openid-configuration`)).json()) as Record<
    string,
    unknown
  >;
  good(`discovery served — subject_types_supported = ${JSON.stringify(disco.subject_types_supported)}`);
  info("An RP adds this URL as an identity provider. That is the whole integration.");

  // ── The login ─────────────────────────────────────────────────────────────
  async function login(clientId: string, redirectUri: string): Promise<string> {
    const url =
      `${base}/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}` +
      `&scope=${encodeURIComponent("openid degree")}&state=st-1&nonce=nc-1&response_type=code`;
    const auth = (await (await fetch(url)).json()) as {
      request_id: string;
      presentation_request: never;
    };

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

    const pres = (await (
      await fetch(`${base}/present`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          request_id: auth.request_id,
          disclosed,
          request: auth.presentation_request,
        }),
      })
    ).json()) as { redirect_to: string };

    const code = new URL(pres.redirect_to).searchParams.get("code")!;
    const tok = (await (
      await fetch(`${base}/token`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ grant_type: "authorization_code", code, client_id: clientId }),
      })
    ).json()) as { id_token: string };
    return tok.id_token;
  }

  step(3, "The job portal redirects the user to the bridge (standard OIDC).");
  info("scope = 'openid degree'  ->  the bridge asks the wallet for ONE claim,");
  info("with a stated purpose. The SDK refuses a request without one.");

  step(4, "The wallet discloses only `degree` and signs the response.");
  const idToken = await login("jobs-portal", REDIRECT);
  good("presentation verified: binding → issuer signature → trust registry → revocation → disclosure");

  step(5, "The portal receives a standard id_token.");
  const claims = verifyJwt(idToken, signing.publicKey).claims!;
  line();
  line(`   ${JSON.stringify(claims, null, 2).split("\n").join("\n   ")}`);
  line();
  good(`degree disclosed: ${String(claims.degree)}`);
  good(`gpa  NOT present: ${claims.gpa === undefined}   (it was in the credential)`);
  good(`name NOT present: ${claims.name === undefined}   (it was in the credential)`);
  good(`the raw DID never appears: ${!idToken.includes(holder.did)}`);
  info(`sub = ${String(claims.sub).slice(0, 32)}…  (a pairwise pseudonym, not the DID)`);

  step(6, "The SAME user logs in to a DIFFERENT site.");
  const otherToken = await login("other-site", "https://other.example/cb");
  const otherClaims = verifyJwt(otherToken, signing.publicKey).claims!;
  info(`sub at jobs-portal : ${String(claims.sub).slice(0, 32)}…`);
  info(`sub at other-site  : ${String(otherClaims.sub).slice(0, 32)}…`);
  if (claims.sub === otherClaims.sub) throw new Error("PPIDs collided — this must never happen");
  good("different subjects — the two sites CANNOT discover they share a user");

  step(7, "What the bridge itself remembers afterwards.");
  info(`in-flight entries still held: ${bridge.store.size}`);
  if (bridge.store.size !== 0) throw new Error("bridge retained state — invariant violated");
  good("zero. There is no record of who signed in, or where.");

  await new Promise<void>((resolve) => server.close(() => resolve()));
  line("\n=== bridge demo complete — RP integrated via plain OIDC, learned one claim ===\n");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
