/**
 * Local web demo server (laptop only — no Android/iOS tooling).
 *
 *   npm run demo:web   ->   http://localhost:4000
 *
 * Serves the vanilla front-end in ./public and exposes a small JSON API over a
 * single in-memory DemoSession. Every mutating call returns the fresh snapshot
 * so the browser re-renders from one payload. All crypto runs here in Node via
 * the real @privacylayer/* packages — the browser only visualizes it.
 */
import express from "express";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { DemoSession, DemoError } from "./demo.js";

const PORT = Number(process.env.PORT ?? 4000);
const here = dirname(fileURLToPath(import.meta.url));
const publicDir = join(here, "..", "public");

const session = new DemoSession();
const app = express();
app.use(express.json({ limit: "256kb" }));
app.use(express.static(publicDir));

/** Run an action, then always return the fresh snapshot (+ optional extra data). */
function step(action: (req: express.Request) => unknown) {
  return (req: express.Request, res: express.Response) => {
    try {
      const data = action(req);
      res.json({ ok: true, state: session.snapshot(), data: data ?? null });
    } catch (e) {
      const status = e instanceof DemoError ? 400 : 500;
      res.status(status).json({ ok: false, error: (e as Error).message });
    }
  };
}

app.get("/api/state", step(() => null));
app.post("/api/reset", step(() => session.reset()));
app.post("/api/issue", step(() => session.issue()));
app.post("/api/present", step((req: express.Request) => session.present(asStringArray(req.body?.ask))));
app.post("/api/verify", step(() => session.verify()));
app.post("/api/revoke", step((req: express.Request) => session.setRevoked(req.body?.revoke !== false)));
app.post("/api/anchor-consent", step(() => session.anchorConsent()));
app.post("/api/age-proof", step((req: express.Request) => session.ageProof(String(req.body?.dob ?? ""))));
app.post("/api/attack", step((req: express.Request) => session.attack(String(req.body?.kind ?? ""))));

function asStringArray(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

if (process.env.NODE_ENV !== "test") {
  app.listen(PORT, () => {
    console.log(`\n  PrivacyLayer web demo  →  http://localhost:${PORT}\n`);
    console.log("  Open it in a browser. All crypto runs locally in Node; nothing leaves your laptop.\n");
  });
}

export { app, session };
