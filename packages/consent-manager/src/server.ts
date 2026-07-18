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
 *   POST /consent   { leafHex }   -> { index, root, proof }
 *   GET  /root                    -> { size, root }   (fed to the anchor contract)
 *   GET  /proof/:index            -> inclusion proof
 *   GET  /health
 */
import express from "express";
import { MerkleLog, hexToBytes, verifyInclusion } from "@privacylayer/core";

const PORT = Number(process.env.PORT ?? 4002);
const log = new MerkleLog();
const leaves: Uint8Array[] = [];

const app = express();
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

// Optional convenience: verify a proof server-side (holders can also do this offline).
app.post("/verify", (req, res) => {
  const { leafHex, proof } = req.body ?? {};
  if (typeof leafHex !== "string" || typeof proof !== "object") {
    return res.status(400).json({ error: "leafHex and proof required" });
  }
  return res.json({ verified: verifyInclusion(hexToBytes(leafHex), proof) });
});

if (process.env.NODE_ENV !== "test") {
  app.listen(PORT, () => console.log(`[consent-manager] listening on http://localhost:${PORT}`));
}

export { app, log };
