/**
 * OpenID4VCI-style issuer HTTP surface (Express).
 *
 * Endpoints:
 *   POST /credential-offer     -> create an offer (admin/issuer authority)
 *   POST /credential           -> holder redeems an offer, receives VC + disclosures
 *   GET  /status/:id           -> herd-privacy status list (served via CDN in prod)
 *   POST /admin/revoke         -> flip a credential's status bit
 *   GET  /.well-known/did.json -> issuer DID document (did:key or did:web form,
 *                                  per ISSUER_DID_METHOD — Fix 3)
 *   GET  /health
 *
 * NOTE: admin endpoints are open in this dev server; in production they sit
 * behind OAuth2.1 + DPoP and the signing key is HSM/KMS-backed
 * (04_SECURITY_HARDENING §4/V10).
 */
import express from "express";
import { IssuerService, resolveIssuerSeed } from "./issuer.js";

const PORT = Number(process.env.PORT ?? 4001);
const BASE_URL = process.env.BASE_URL ?? `http://localhost:${PORT}`;

// Persistent signing identity. Throws in production if ISSUER_SEED is unset.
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
  baseUrl: BASE_URL,
  ...(issuerSeed ? { issuerSeed } : {}),
  ...(didMethod === "web" ? { didMethod: "web" as const, didWebAuthority: didWebAuthority! } : {}),
});

const app = express();
app.use(express.json({ limit: "256kb" }));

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

app.post("/credential-offer", (req, res) => {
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

app.post("/admin/revoke", (req, res) => {
  const { index, revoke } = req.body ?? {};
  if (typeof index !== "number") return res.status(400).json({ error: "index (number) required" });
  if (revoke === false) issuer.unrevoke(index);
  else issuer.revoke(index);
  return res.json({ ok: true, index, revoked: revoke !== false });
});

if (process.env.NODE_ENV !== "test") {
  app.listen(PORT, () => {
    console.log(`[issuer] ${issuer.name}`);
    console.log(`[issuer] DID: ${issuer.did}`);
    console.log(`[issuer] listening on ${BASE_URL}`);
  });
}

export { app, issuer };
