/**
 * Trust Registry service (gap G11 / 04_SECURITY_HARDENING V18).
 *
 * Publishes a SIGNED, versioned snapshot of trusted issuers/verifiers. Verifiers
 * cache it and check signatures against the registry's did:key; the version
 * hash is anchored on-chain so a swapped registry is detectable.
 *
 * Endpoints:
 *   GET  /registry              -> signed snapshot { snapshot, proofValue, registryDid, versionHash }
 *   GET  /registry/:did         -> single entry
 *   POST /admin/entry           -> add/replace an entry, bump version, re-sign
 *                                  REQUIRES `Authorization: Bearer $REGISTRY_ADMIN_TOKEN`
 *   GET  /health
 */
import express from "express";
import { timingSafeEqual } from "node:crypto";
import {
  createHolderKey,
  canonicalize,
  utf8,
  sha256Hex,
  ed25519Sign,
  base58btcEncode,
  type Json,
} from "@privacylayer/core";

interface Entry {
  did: string;
  name: string;
  role: "issuer" | "verifier";
  publicKeyMultibase?: string;
  schemas?: string[];
  revoked?: boolean;
}
interface Snapshot {
  version: number;
  updated: string;
  entries: Entry[];
}

const PORT = Number(process.env.PORT ?? 4003);
const registryKey = createHolderKey(); // in prod: did:webvh domain key in KMS

/**
 * Registry writes are the trust root of the whole system: whoever can call
 * POST /admin/entry decides which DID is "IIT Bombay". Verifiers never contact
 * an issuer directly, so a bad entry here is undetectable downstream.
 *
 * The token is read from the environment and the endpoint is DISABLED when it
 * is unset — an unauthenticated write path must never be the default.
 * Production replaces this with OAuth2.1 + DPoP and dual-control approval.
 */
const ADMIN_TOKEN = process.env.REGISTRY_ADMIN_TOKEN ?? "";

/** Constant-time secret comparison; hashing first keeps lengths equal. */
function secretsMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(sha256Hex(utf8(provided)), "hex");
  const b = Buffer.from(sha256Hex(utf8(expected)), "hex");
  return timingSafeEqual(a, b);
}

function requireAdmin(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction,
): void {
  if (!ADMIN_TOKEN) {
    res.status(503).json({
      error: "registry writes are disabled: set REGISTRY_ADMIN_TOKEN to enable /admin endpoints",
    });
    return;
  }
  const header = req.get("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice("Bearer ".length) : "";
  if (!token || !secretsMatch(token, ADMIN_TOKEN)) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }
  next();
}

const snapshot: Snapshot = {
  version: 1,
  updated: new Date().toISOString(),
  entries: [],
};

function signSnapshot(): { snapshot: Snapshot; proofValue: string; registryDid: string; versionHash: string } {
  const bytes = utf8(canonicalize(snapshot as unknown as Json));
  const sig = ed25519Sign(registryKey.keyPair.secretKey, bytes);
  return {
    snapshot,
    proofValue: `z${base58btcEncode(sig)}`,
    registryDid: registryKey.did,
    versionHash: sha256Hex(bytes),
  };
}

const app = express();
app.use(express.json({ limit: "256kb" }));

app.get("/health", (_req, res) => res.json({ ok: true, version: snapshot.version, entries: snapshot.entries.length }));

app.get("/registry", (_req, res) => res.json(signSnapshot()));

app.get("/registry/:did", (req, res) => {
  const entry = snapshot.entries.find((e) => e.did === decodeURIComponent(req.params.did));
  if (!entry) return res.status(404).json({ error: "not found" });
  return res.json(entry);
});

app.post("/admin/entry", requireAdmin, (req, res) => {
  const { did, name, role, publicKeyMultibase, schemas, revoked } = req.body ?? {};
  if (typeof did !== "string" || typeof name !== "string" || (role !== "issuer" && role !== "verifier")) {
    return res.status(400).json({ error: "did, name, role('issuer'|'verifier') required" });
  }
  const entry: Entry = { did, name, role };
  if (publicKeyMultibase) entry.publicKeyMultibase = publicKeyMultibase;
  if (Array.isArray(schemas)) entry.schemas = schemas;
  if (typeof revoked === "boolean") entry.revoked = revoked;

  const idx = snapshot.entries.findIndex((e) => e.did === did);
  if (idx >= 0) snapshot.entries[idx] = entry;
  else snapshot.entries.push(entry);

  snapshot.version += 1; // monotonic — anchor contract rejects rollbacks
  snapshot.updated = new Date().toISOString();
  return res.json(signSnapshot());
});

if (process.env.NODE_ENV !== "test") {
  app.listen(PORT, () => {
    console.log(`[trust-registry] DID: ${registryKey.did}`);
    console.log(`[trust-registry] listening on http://localhost:${PORT}`);
    console.log(
      ADMIN_TOKEN
        ? "[trust-registry] admin writes ENABLED (bearer token required)"
        : "[trust-registry] admin writes DISABLED — set REGISTRY_ADMIN_TOKEN to enable",
    );
  });
}

export { app, snapshot, registryKey };
