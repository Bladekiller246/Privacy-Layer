/**
 * Consent Manager — the off-chain append-only Merkle transparency log that
 * replaces the deck's on-chain consent log (04_SECURITY_HARDENING V1, gap G5).
 *
 * The wallet submits the BLINDED hash of a signed consent receipt (no
 * identities in the clear). The service appends it and returns an inclusion
 * proof. A batching job anchors the current root to the chain hourly. Disputes
 * are resolved by the holder revealing the receipt and proving inclusion.
 *
 * Endpoints:
 *   POST /consent   { leafHex }                    -> { index, root, proof }
 *   GET  /root                                     -> { size, root }   (fed to the anchor contract)
 *   GET  /proof/:index                             -> inclusion proof
 *   POST /verify     { leafHex, proof, expectedRoot } -> { verified }
 *   POST /anchor                                   -> anchor the CURRENT root
 *                                                      on-chain (only if ANCHOR_*
 *                                                      env is set) — an on-demand
 *                                                      stand-in for the "batching
 *                                                      job" described above; call
 *                                                      it from an external
 *                                                      scheduler for the real
 *                                                      hourly-batch behavior.
 *   GET  /health
 *
 * NOTE on this MerkleLog: `.proof()` always recomputes against the CURRENT
 * leaf set, so a proof cached from an earlier POST /consent response becomes
 * STALE once more entries are appended (the tree structure above the leaf
 * shifts) — this implementation has no consistency-proof support for a
 * growing log. Fetch a fresh proof from GET /proof/:index if verification
 * against a current root unexpectedly fails.
 */
import express from "express";
import { hardenApp, notFound, errorHandler, applyServerTimeouts } from "@privacylayer/service-hardening";
import { MerkleLog, hexToBytes, verifyInclusion, type InclusionProof } from "@privacylayer/core";
import { AnchorClient, anchorClientOptionsFromEnv } from "@privacylayer/anchor-client";

const PORT = Number(process.env.PORT ?? 4002);
const log = new MerkleLog();
const leaves: Uint8Array[] = [];

const anchorOptions = anchorClientOptionsFromEnv(process.env);
const anchorClient = anchorOptions ? new AnchorClient(anchorOptions) : undefined;

const app = express();

// The consent log takes writes from every wallet, so it gets the same baseline
// as the others. CONSENT_ALLOWED_ORIGINS opts browser wallets in explicitly.
const allowOrigins = (process.env.CONSENT_ALLOWED_ORIGINS ?? "")
  .split(",")
  .map((o) => o.trim())
  .filter(Boolean);
hardenApp(app, {
  service: "consent",
  ...(allowOrigins.length ? { cors: { allowOrigins, allowMethods: ["GET", "POST", "OPTIONS"] } } : {}),
});
app.use(express.json({ limit: "64kb" }));

app.get("/health", (_req, res) => res.json({ ok: true, size: log.size }));

app.post("/consent", (req, res) => {
  const { leafHex } = req.body ?? {};
  if (typeof leafHex !== "string" || !/^[0-9a-f]{64}$/i.test(leafHex)) {
    return res.status(400).json({ error: "leafHex must be a 32-byte hex string (blinded receipt hash)" });
  }
  const leaf = hexToBytes(leafHex);
  const index = log.append(leaf);
  leaves.push(leaf);
  return res.json({ index, root: log.root(), proof: log.proof(index) });
});

app.get("/root", (_req, res) => res.json({ size: log.size, root: log.root() }));

app.get("/proof/:index", (req, res) => {
  const index = Number(req.params.index);
  if (!Number.isInteger(index) || index < 0 || index >= log.size) {
    return res.status(404).json({ error: "no such leaf" });
  }
  return res.json(log.proof(index));
});

/**
 * Optional convenience: verify a proof server-side (holders can also do this
 * offline). `expectedRoot` is REQUIRED from the caller — this endpoint never
 * substitutes its own current `log.root()` on the caller's behalf. Silently
 * doing so would (a) reintroduce an implicit trust decision the caller never
 * made, and (b) be outright wrong once the log has grown past the proof's
 * original tree size (see the file-level note above): the caller should
 * supply whichever root they actually trust — a value fetched from GET
 * /root earlier, or eventually an on-chain-anchored root.
 */
app.post("/verify", (req, res) => {
  const { leafHex, proof, expectedRoot } = req.body ?? {};
  if (typeof leafHex !== "string" || typeof proof !== "object" || proof === null || typeof expectedRoot !== "string") {
    return res.status(400).json({ error: "leafHex, proof, and expectedRoot are all required" });
  }
  return res.json({ verified: verifyInclusion(hexToBytes(leafHex), proof as InclusionProof, expectedRoot) });
});

app.post("/anchor", (_req, res) => {
  if (!anchorClient) {
    return res.status(503).json({
      error: "on-chain anchoring is not configured: set ANCHOR_RPC_URL, ANCHOR_DEPLOYER_PRIVATE_KEY, ANCHOR_CONTRACT_ADDRESS",
    });
  }
  if (log.size === 0) {
    return res.status(400).json({ error: "nothing to anchor: the log is empty" });
  }
  const root = log.root();
  anchorClient.anchorConsentRoot(root).then(
    ({ epoch, txHash }) => res.json({ ok: true, root, epoch: epoch.toString(), txHash }),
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
    console.log(`[consent-manager] listening on http://localhost:${PORT}`);
    console.log(
      anchorClient
        ? "[consent-manager] on-chain anchoring ENABLED"
        : "[consent-manager] on-chain anchoring DISABLED — set ANCHOR_RPC_URL/ANCHOR_DEPLOYER_PRIVATE_KEY/ANCHOR_CONTRACT_ADDRESS to enable",
    );
  }));
}

export { app, log };
