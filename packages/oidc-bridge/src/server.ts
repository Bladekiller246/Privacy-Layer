/**
 * Express wiring for the OIDC bridge.
 *
 * Mirrors the other three services: transport here, domain logic in bridge.ts,
 * `hardenApp` for the baseline, `notFound` + `errorHandler` after the routes.
 *
 * ON LOGGING (rule 4, docs/13 §3.3): `auditLog` from service-hardening already
 * does the right thing — a per-process salted IP pseudonym, so logs answer
 * "were we attacked?" and never "who connected?". Nothing in this file adds a
 * claim value, a DID, or a PPID to a log line. Resist the urge; a debug log
 * that prints the id_token payload would undo the whole design.
 */
import express, { type Express, type Request, type Response } from "express";
import {
  hardenApp,
  notFound,
  errorHandler,
  applyServerTimeouts,
} from "@privacylayer/service-hardening";
import { OidcBridge, OidcError, type BridgeConfig } from "./bridge.js";
import type { DisclosedPresentation, PresentationRequest } from "@privacylayer/verifier-sdk";

export interface BridgeServerOptions {
  allowedOrigins?: string[];
}

function fail(res: Response, e: unknown): void {
  if (e instanceof OidcError) {
    res.status(e.status).json({ error: e.code, error_description: e.message });
    return;
  }
  throw e;
}

export function createBridgeApp(
  bridge: OidcBridge,
  options: BridgeServerOptions = {},
): Express {
  const app = express();
  hardenApp(app, {
    service: "oidc-bridge",
    ...(options.allowedOrigins ? { cors: { allowOrigins: options.allowedOrigins } } : {}),
  });
  app.use(express.json({ limit: "256kb" }));

  app.get("/health", (_req, res) => {
    res.json({ ok: true, service: "oidc-bridge" });
  });

  app.get("/.well-known/openid-configuration", (_req, res) => {
    res.json(bridge.discovery());
  });

  app.get("/jwks.json", (_req, res) => {
    res.json(bridge.jwks());
  });

  /**
   * The RP lands here. Returns the signed presentation request rather than
   * rendering a page: how it reaches the wallet — QR, deep link, or the browser
   * Digital Credentials API — is the deployment's choice, not the bridge's.
   */
  app.get("/authorize", (req: Request, res: Response) => {
    try {
      const q = req.query as Record<string, string | undefined>;
      const result = bridge.authorize({
        clientId: q.client_id ?? "",
        redirectUri: q.redirect_uri ?? "",
        ...(q.scope ? { scope: q.scope } : {}),
        ...(q.state ? { state: q.state } : {}),
        ...(q.nonce ? { nonce: q.nonce } : {}),
        ...(q.response_type ? { responseType: q.response_type } : {}),
      });
      res.json({
        request_id: result.requestId,
        presentation_request: result.presentationRequest,
      });
    } catch (e) {
      fail(res, e);
    }
  });

  /** The wallet posts its presentation here. */
  app.post("/present", (req: Request, res: Response) => {
    try {
      const body = req.body as {
        request_id?: string;
        disclosed?: DisclosedPresentation;
        request?: PresentationRequest;
      };
      if (!body?.request_id || !body.disclosed || !body.request) {
        throw new OidcError("invalid_request", "request_id, disclosed and request are required");
      }
      const out = bridge.present(body.request_id, body.disclosed, body.request);
      const url = new URL(out.redirectUri);
      url.searchParams.set("code", out.code);
      if (out.state) url.searchParams.set("state", out.state);
      res.json({ redirect_to: url.toString() });
    } catch (e) {
      fail(res, e);
    }
  });

  app.post("/token", (req: Request, res: Response) => {
    try {
      const body = (req.body ?? {}) as Record<string, string | undefined>;
      // Confidential clients may authenticate with HTTP Basic instead of body
      // parameters; both are permitted by OAuth 2.0.
      let clientId = body.client_id;
      let clientSecret = body.client_secret;
      const auth = req.get("authorization");
      if (auth?.startsWith("Basic ")) {
        const decoded = Buffer.from(auth.slice(6), "base64").toString("utf8");
        const sep = decoded.indexOf(":");
        if (sep > 0) {
          clientId = decodeURIComponent(decoded.slice(0, sep));
          clientSecret = decodeURIComponent(decoded.slice(sep + 1));
        }
      }
      if (body.grant_type && body.grant_type !== "authorization_code") {
        throw new OidcError("unsupported_grant_type", `unsupported grant_type ${body.grant_type}`);
      }
      if (!body.code || !clientId) {
        throw new OidcError("invalid_request", "code and client_id are required");
      }
      const out = bridge.token({
        code: body.code,
        clientId,
        ...(clientSecret ? { clientSecret } : {}),
        ...(body.redirect_uri ? { redirectUri: body.redirect_uri } : {}),
      });
      // Tokens must never be cached by an intermediary.
      res.set("Cache-Control", "no-store");
      res.json(out);
    } catch (e) {
      fail(res, e);
    }
  });

  /**
   * /userinfo exists because OIDC clients expect it, and returns only what the
   * id_token already carried. There is no profile store behind it — by the time
   * a token exists, the in-flight entry has been consumed and deleted.
   */
  app.get("/userinfo", (_req: Request, res: Response) => {
    res
      .status(403)
      .json({
        error: "not_supported",
        error_description:
          "this bridge stores no profile; all claims are delivered in the id_token",
      });
  });

  app.use(notFound());
  app.use(errorHandler());
  return app;
}

export function startBridge(
  config: BridgeConfig,
  port: number,
  options: BridgeServerOptions = {},
): ReturnType<Express["listen"]> {
  const app = createBridgeApp(new OidcBridge(config), options);
  return applyServerTimeouts(app.listen(port));
}
