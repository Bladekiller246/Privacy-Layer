/**
 * OpenID4VCI-style issuer HTTP surface (Express).
 *
 * Endpoints:
 *   POST /credential-offer     -> create an offer (admin/issuer authority)
 *                                  REQUIRES `Authorization: Bearer $ISSUER_ADMIN_TOKEN`
 *   POST /credential           -> holder redeems an offer, receives VC + disclosures
 *                                  (unauthenticated by design — see note below)
 *   GET  /status/:id           -> herd-privacy status list (served via CDN in prod)
 *   POST /admin/revoke         -> flip a credential's status bit
 *                                  REQUIRES `Authorization: Bearer $ISSUER_ADMIN_TOKEN`
 *   GET  /.well-known/did.json -> issuer DID document (did:key or did:web form,
 *                                  per ISSUER_DID_METHOD — Fix 3)
 *   GET  /health
 *
 * NOTE on /credential: this is the holder-facing OpenID4VCI redemption step
 * (the `pre-authorized_code` grant). It is deliberately NOT gated by
 * ISSUER_ADMIN_TOKEN — that token belongs to issuer/admin staff, not holders,
 * and requiring it here would break the actual redemption flow. Its security
 * instead comes from the offerId itself: 96 bits of randomness
 * (`randomSalt(12)`, unguessable) and single-use (`issuer.ts` rejects a
 * second redemption). What ISSUER_ADMIN_TOKEN protects is the step BEFORE
 * this one — deciding what claims an offer may contain in the first place.
 * In production this sits behind OAuth2.1 + DPoP and the signing key is
 * HSM/KMS-backed (04_SECURITY_HARDENING §4/V10).
 */
import express from "express";
import { hardenApp, adminRateLimit, notFound, errorHandler, applyServerTimeouts } from "@privacylayer/service-hardening";
import { openStorage } from "@privacylayer/storage";
import { secretsMatch } from "@privacylayer/core";
import { IssuerService, resolveIssuerSeed } from "./issuer.js";

const PORT = Number(process.env.PORT ?? 4001);
const BASE_URL = process.env.BASE_URL ?? `http://localhost:${PORT}`;

// Persistent signing identity. Throws in production if ISSUER_SEED is unset.
const storage = openStorage({ service: "issuer" });
const issuerSeed = resolveIssuerSeed(process.env);
if (!issuerSeed) {
  console.warn(
    "[issuer] WARNING: no ISSUER_SEED set — using an EPHEMERAL key. The issuer DID will change on restart and every credential issued this run will stop verifying. Set ISSUER_SEED for a stable identity.",
  );
}

// did:web identity (Fix 3): the issuer proves control of a real domain instead
// of self-asserting a did:key. Requires a persistent seed — see issuer.ts.
const didMethod = process.env.ISSUER_DID_METHOD === "web" ? "web" : "key";
const didWebAuthority = process.env.ISSUER_DID_WEB_AUTHORITY;
if (didMethod === "web" && !didWebAuthority) {
  throw new Error("ISSUER_DID_METHOD=web requires ISSUER_DID_WEB_AUTHORITY (e.g. 'kjsomaiya.ac.in')");
}

const issuer = new IssuerService({
  name: process.env.ISSUER_NAME ?? "KJ Somaiya (dev)",
  // Revocations and the issuance counter must outlive the process.
  store: storage.kv("issuer"),
  baseUrl: BASE_URL,
  ...(issuerSeed ? { issuerSeed } : {}),
  ...(didMethod === "web" ? { didMethod: "web" as const, didWebAuthority: didWebAuthority! } : {}),
});

/**
 * POST /credential-offer decides WHAT gets signed — arbitrary claims under an
 * arbitrary credential type — and POST /admin/revoke can cancel anyone's
 * credential. Both are issuer/admin authority, so both require this token.
 * Unconfigured = disabled (fail closed), same pattern as the trust registry.
 */
const ISSUER_ADMIN_TOKEN = process.env.ISSUER_ADMIN_TOKEN ?? "";

function requireIssuerAdmin(req: express.Request, res: express.Response, next: express.NextFunction): void {
  if (!ISSUER_ADMIN_TOKEN) {
    res.status(503).json({
      error: "issuer admin actions are disabled: set ISSUER_ADMIN_TOKEN to enable /credential-offer and /admin/revoke",
    });
    return;
  }
  const header = req.get("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";
  if (!token || !secretsMatch(token, ISSUER_ADMIN_TOKEN)) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }
  next();
}

const app = express();

// Baseline hardening before any route. The status list is meant to be fetched
// by browser wallets, so ISSUER_ALLOWED_ORIGINS (comma-separated) opts specific
// origins in; unset means no cross-origin reads at all.
const allowOrigins = (process.env.ISSUER_ALLOWED_ORIGINS ?? "")
  .split(",")
  .map((o) => o.trim())
  .filter(Boolean);
hardenApp(app, {
  service: "issuer",
  ...(allowOrigins.length ? { cors: { allowOrigins } } : {}),
});
app.use(express.json({ limit: "256kb" }));

/**
 * ISSUER_ADMIN_TOKEN mints credentials and revokes them. `secretsMatch` closed
 * the timing channel (Fix 5); this closes the volume one — 10 attempts per 15
 * minutes per client, rather than unlimited guessing.
 */
const adminLimiter = adminRateLimit();

app.get("/health", (_req, res) => {
  res.json({ ok: true, issuer: issuer.name, did: issuer.did });
});

app.get("/.well-known/did.json", (_req, res) => {
  if (issuer.didWebDocument) {
    // did:web mode: this response IS the proof of identity — a verifier that
    // resolves did:web:<this-domain> fetches exactly this document.
    return res.json(issuer.didWebDocument);
  }
  // did:key mode: the DID already encodes the key; this document is a
  // convenience mirror, not a trust anchor (unlike the did:web branch above).
  const body = issuer.did.slice("did:key:".length);
  return res.json({
    id: issuer.did,
    verificationMethod: [
      {
        id: issuer.key.verificationMethod,
        type: "Ed25519VerificationKey2020",
        controller: issuer.did,
        publicKeyMultibase: body,
      },
    ],
    assertionMethod: [issuer.key.verificationMethod],
  });
});

app.post("/credential-offer", adminLimiter, requireIssuerAdmin, (req, res) => {
  const { types, claims, validUntil } = req.body ?? {};
  if (!Array.isArray(types) || typeof claims !== "object" || claims === null) {
    return res.status(400).json({ error: "types[] and claims{} required" });
  }
  const offer = issuer.createOffer(types, claims, validUntil);
  return res.json({
    offerId: offer.offerId,
    credentialIssuer: BASE_URL,
    grants: { "urn:ietf:params:oauth:grant-type:pre-authorized_code": { "pre-authorized_code": offer.offerId } },
  });
});

app.post("/credential", (req, res) => {
  const { holderDid, offerId } = req.body ?? {};
  if (typeof holderDid !== "string" || typeof offerId !== "string") {
    return res.status(400).json({ error: "holderDid and offerId required" });
  }
  try {
    const issued = issuer.issue(holderDid, offerId);
    return res.json(issued);
  } catch (e) {
    return res.status(409).json({ error: (e as Error).message });
  }
});

app.get("/status/:id", (_req, res) => {
  res.json({
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    id: issuer.statusListUrl,
    type: ["VerifiableCredential", "BitstringStatusListCredential"],
    issuer: issuer.did,
    credentialSubject: {
      type: "BitstringStatusList",
      statusPurpose: "revocation",
      encodedList: issuer.encodedStatusList(),
    },
  });
});

app.post("/admin/revoke", adminLimiter, requireIssuerAdmin, (req, res) => {
  const { index, revoke } = req.body ?? {};
  if (typeof index !== "number") return res.status(400).json({ error: "index (number) required" });
  if (revoke === false) issuer.unrevoke(index);
  else issuer.revoke(index);
  return res.json({ ok: true, index, revoked: revoke !== false });
});

// Terminal middleware — must come after every route.
app.use(notFound());
app.use(errorHandler());

if (process.env.NODE_ENV !== "test") {
  // Bound how long one connection may hold the process: Node's defaults let a
  // handful of slow-header connections (slowloris) occupy sockets indefinitely.
  applyServerTimeouts(app.listen(PORT, () => {
    console.log(`[issuer] ${issuer.name}`);
    console.log(`[issuer] DID: ${issuer.did}`);
    console.log(`[issuer] listening on ${BASE_URL}`);
    console.log(
      ISSUER_ADMIN_TOKEN
        ? "[issuer] admin actions ENABLED (bearer token required for /credential-offer, /admin/revoke)"
        : "[issuer] admin actions DISABLED — set ISSUER_ADMIN_TOKEN to enable /credential-offer and /admin/revoke",
    );
  }));
}

export { app, issuer };
