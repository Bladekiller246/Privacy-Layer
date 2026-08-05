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
 *                                  Fires an on-chain anchor of the new version
 *                                  in the background if ANCHOR_* env is set
 *                                  (never blocks the HTTP response on chain latency).
 *   POST /admin/anchor          -> explicitly (re)anchor the CURRENT version —
 *                                  for retry, or an external scheduler to call
 *                                  periodically instead of per-write.
 *                                  REQUIRES the same bearer token.
 *   GET  /health
 */
import express from "express";
import { hardenApp, adminRateLimit, notFound, errorHandler, applyServerTimeouts } from "@privacylayer/service-hardening";
import { openStorage } from "@privacylayer/storage";
import {
  createHolderKey,
  holderKeyFromSeed,
  hexToBytes,
  canonicalize,
  utf8,
  sha256Hex,
  ed25519Sign,
  base58btcEncode,
  secretsMatch,
  type Json,
} from "@privacylayer/core";
import { AnchorClient, anchorClientOptionsFromEnv } from "@privacylayer/anchor-client";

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
const storage = openStorage({ service: "registry" });
const store = storage.kv("registry");

/**
 * PERSISTENT REGISTRY IDENTITY.
 *
 * This used to be `createHolderKey()` — a fresh key on every boot. Persisting
 * the snapshot without persisting the key would have been pointless: the
 * registry's DID would change on restart, every cached snapshot signature
 * verifiers hold would stop verifying, and the version hash anchored on-chain
 * would no longer correspond to anything checkable. Exactly the bug Fix 4
 * closed for the issuer, in the component whose entire job is being the thing
 * everyone else trusts.
 *
 * Same shape as ISSUER_SEED: a valid seed is used, a malformed one throws, and
 * production without one throws rather than silently regenerating.
 */
function resolveRegistrySeed(env: NodeJS.ProcessEnv = process.env): Uint8Array | undefined {
  const hex = (env.REGISTRY_SEED ?? "").trim();
  if (hex) {
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
      throw new Error("REGISTRY_SEED must be exactly 64 hex characters (a 32-byte seed)");
    }
    return hexToBytes(hex);
  }
  if (env.NODE_ENV === "production") {
    throw new Error(
      "REGISTRY_SEED is required in production: an ephemeral key changes the registry DID on every restart, " +
        "invalidating every snapshot signature verifiers have cached and orphaning the on-chain version hash",
    );
  }
  return undefined;
}

const registrySeed = resolveRegistrySeed();
if (!registrySeed) {
  console.warn(
    "[trust-registry] WARNING: no REGISTRY_SEED set — using an EPHEMERAL key. " +
      "The registry DID will change on restart and every cached snapshot signature will stop verifying.",
  );
}
const registryKey = registrySeed ? holderKeyFromSeed(registrySeed) : createHolderKey();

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

/**
 * On-chain anchoring is OPT-IN: unset ANCHOR_* env and this is exactly the
 * off-chain-only behavior the registry had before. When configured, a
 * successful admin write triggers a background attempt to publish the new
 * version hash via PrivacyLayerAnchor.updateTrustRegistry — never awaited
 * inline, since blocking an admin HTTP call on live chain confirmation would
 * make the registry's availability depend on the chain's.
 */
const anchorOptions = anchorClientOptionsFromEnv(process.env);
const anchorClient = anchorOptions ? new AnchorClient(anchorOptions) : undefined;

function anchorInBackground(version: number, versionHashHex: string): void {
  if (!anchorClient) return;
  anchorClient.updateTrustRegistry(version, versionHashHex).then(
    ({ txHash }) => console.log(`[trust-registry] anchored version ${version} on-chain: ${txHash}`),
    (err: unknown) => console.error(`[trust-registry] on-chain anchor FAILED for version ${version}:`, err),
  );
}

const snapshot: Snapshot = restoreSnapshot();

function restoreSnapshot(): Snapshot {
  const raw = store.get("snapshot");
  if (!raw) return { version: 1, updated: new Date().toISOString(), entries: [] };
  const parsed = JSON.parse(raw) as Snapshot;
  console.log(`[trust-registry] recovered version ${parsed.version} with ${parsed.entries.length} entries from ${storage.description}`);
  return parsed;
}

/**
 * Persist before responding. The version number is monotonic and the anchor
 * contract rejects rollbacks, so a version that exists on-chain but not on
 * disk would leave the registry unable to ever publish that version again.
 */
function persistSnapshot(): void {
  store.set("snapshot", JSON.stringify(snapshot));
}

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

// Baseline hardening BEFORE any route: headers, audit log, global rate limit.
// CORS is opt-in per deployment — browser wallets fetching /registry need their
// origin listed in REGISTRY_ALLOWED_ORIGINS (comma-separated); everything else
// is denied, and a wildcard is never emitted.
const allowOrigins = (process.env.REGISTRY_ALLOWED_ORIGINS ?? "")
  .split(",")
  .map((o) => o.trim())
  .filter(Boolean);
hardenApp(app, {
  service: "trust-registry",
  ...(allowOrigins.length ? { cors: { allowOrigins } } : {}),
});
app.use(express.json({ limit: "256kb" }));

/**
 * Admin writes decide which DID is "IIT Bombay", so they get their own, far
 * tighter budget: 10 attempts per 15 minutes per client. `secretsMatch` already
 * removes the timing side channel on REGISTRY_ADMIN_TOKEN — this removes the
 * volume one.
 */
const adminLimiter = adminRateLimit();

app.get("/health", (_req, res) => res.json({ ok: true, version: snapshot.version, entries: snapshot.entries.length }));

app.get("/registry", (_req, res) => res.json(signSnapshot()));

app.get("/registry/:did", (req, res) => {
  const entry = snapshot.entries.find((e) => e.did === decodeURIComponent(req.params.did));
  if (!entry) return res.status(404).json({ error: "not found" });
  return res.json(entry);
});

app.post("/admin/entry", adminLimiter, requireAdmin, (req, res) => {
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
  persistSnapshot();
  const signed = signSnapshot();
  anchorInBackground(snapshot.version, signed.versionHash);
  return res.json(signed);
});

app.post("/admin/anchor", adminLimiter, requireAdmin, (_req, res) => {
  if (!anchorClient) {
    return res.status(503).json({
      error: "on-chain anchoring is not configured: set ANCHOR_RPC_URL, ANCHOR_DEPLOYER_PRIVATE_KEY, ANCHOR_CONTRACT_ADDRESS",
    });
  }
  const signed = signSnapshot();
  anchorClient.updateTrustRegistry(snapshot.version, signed.versionHash).then(
    ({ txHash }) => res.json({ ok: true, version: snapshot.version, versionHash: signed.versionHash, txHash }),
    (err: unknown) => res.status(502).json({ ok: false, error: `on-chain anchor failed: ${(err as Error).message}` }),
  );
});

// Terminal middleware — must come after every route.
app.use(notFound());
app.use(errorHandler());

if (process.env.NODE_ENV !== "test") {
  // Bound how long one connection may hold the process: Node's defaults let a
  // handful of slow-header connections (slowloris) occupy sockets indefinitely.
  applyServerTimeouts(app.listen(PORT, () => {
    console.log(`[trust-registry] DID: ${registryKey.did}`);
    console.log(`[trust-registry] listening on http://localhost:${PORT}`);
    console.log(
      ADMIN_TOKEN
        ? "[trust-registry] admin writes ENABLED (bearer token required)"
        : "[trust-registry] admin writes DISABLED — set REGISTRY_ADMIN_TOKEN to enable",
    );
    console.log(
      anchorClient
        ? "[trust-registry] on-chain anchoring ENABLED"
        : "[trust-registry] on-chain anchoring DISABLED — set ANCHOR_RPC_URL/ANCHOR_DEPLOYER_PRIVATE_KEY/ANCHOR_CONTRACT_ADDRESS to enable",
    );
  }));
}

export { app, snapshot, registryKey };
