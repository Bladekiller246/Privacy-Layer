/**
 * @privacylayer/service-hardening — the Express hardening the three services
 * share (04_SECURITY_HARDENING §4 "Platform & API hardening",
 * 09_IMPROVEMENT_BACKLOG 2.4).
 *
 * The gap this closes: admin endpoints on the issuer and the trust registry are
 * bearer-token gated (Fix 2 / Fix 5) but were UNTHROTTLED, so an attacker got
 * unlimited guesses at the token that decides which DID is "IIT Bombay".
 * Constant-time comparison stops a timing side channel; it does nothing about
 * volume.
 *
 * Zero runtime dependencies, matching the rest of this codebase: a bounded
 * token-bucket limiter and a header middleware are a few dozen lines each, and
 * a dependency in the request path of a trust root is its own risk.
 */
import type { Request, Response, NextFunction, RequestHandler, Express } from "express";
import type { Server } from "node:http";
import { createHash, randomBytes } from "node:crypto";

// ── Security headers ──────────────────────────────────────────────────────

export interface SecurityHeaderOptions {
  /** Send HSTS. Only meaningful over TLS; off by default because the dev services are plain HTTP. */
  hsts?: boolean;
  hstsMaxAgeSeconds?: number;
}

/**
 * Conservative defaults for a JSON API. These services return no HTML and no
 * scripts, so the policy can be maximally restrictive: nothing may be framed,
 * nothing may be sniffed into a different content type, no referrer leaks the
 * URL of an issuer or registry endpoint to a third party.
 *
 * `x-powered-by` is removed: naming the framework and version only helps an
 * attacker pick an exploit.
 */
export function securityHeaders(options: SecurityHeaderOptions = {}): RequestHandler {
  const hstsValue = `max-age=${options.hstsMaxAgeSeconds ?? 15552000}; includeSubDomains`;
  return (_req: Request, res: Response, next: NextFunction): void => {
    res.removeHeader("x-powered-by");
    res.setHeader("x-content-type-options", "nosniff");
    res.setHeader("x-frame-options", "DENY");
    res.setHeader("referrer-policy", "no-referrer");
    res.setHeader("cross-origin-resource-policy", "same-origin");
    res.setHeader("content-security-policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'");
    res.setHeader("permissions-policy", "geolocation=(), camera=(), microphone=()");
    if (options.hsts) res.setHeader("strict-transport-security", hstsValue);
    next();
  };
}

// ── Rate limiting ─────────────────────────────────────────────────────────

export interface RateLimitOptions {
  /** requests allowed per window */
  limit: number;
  windowMs: number;
  /** defaults to the client IP */
  key?: (req: Request) => string;
  /** cap on tracked keys, so the limiter cannot itself be a memory-exhaustion vector */
  maxKeys?: number;
  /** injectable clock for tests */
  now?: () => number;
}

interface Bucket {
  count: number;
  resetAt: number;
}

export interface RateLimiter extends RequestHandler {
  /** number of keys currently tracked — exposed for tests and health checks */
  size(): number;
  reset(): void;
}

/**
 * Fixed-window limiter, bounded in memory.
 *
 * The bound matters: a limiter keyed on client IP that grows without limit
 * hands an attacker a memory-exhaustion attack via spoofed/rotating sources —
 * a denial of service built out of the denial-of-service defence. Expired
 * windows are swept on write, and if the map still exceeds `maxKeys` the
 * oldest entries are dropped.
 *
 * Per-process, therefore per-instance: behind multiple replicas the effective
 * limit multiplies by replica count. That is acceptable for slowing credential
 * stuffing and unacceptable as a hard quota — a shared store is the production
 * answer, and this is deliberately not pretending otherwise.
 */
export function rateLimit(options: RateLimitOptions): RateLimiter {
  const buckets = new Map<string, Bucket>();
  const now = options.now ?? Date.now;
  const maxKeys = options.maxKeys ?? 10_000;
  const keyOf = options.key ?? ((req: Request) => req.ip ?? req.socket.remoteAddress ?? "unknown");

  function sweep(at: number): void {
    for (const [k, b] of buckets) if (b.resetAt <= at) buckets.delete(k);
    // Strictly less than: this runs BEFORE the caller's key is inserted, so
    // leaving exactly `maxKeys` entries would overshoot to maxKeys + 1.
    if (buckets.size < maxKeys) return;
    // Still over budget: drop oldest-resetting entries first (Map preserves
    // insertion order, which for fixed windows tracks age closely enough).
    const excess = buckets.size - maxKeys + 1;
    let dropped = 0;
    for (const k of buckets.keys()) {
      buckets.delete(k);
      if (++dropped >= excess) break;
    }
  }

  const handler = ((req: Request, res: Response, next: NextFunction): void => {
    const at = now();
    sweep(at);

    const key = keyOf(req);
    const bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= at) {
      buckets.set(key, { count: 1, resetAt: at + options.windowMs });
      next();
      return;
    }

    bucket.count += 1;
    if (bucket.count > options.limit) {
      const retryAfter = Math.max(1, Math.ceil((bucket.resetAt - at) / 1000));
      res.setHeader("retry-after", String(retryAfter));
      // No detail about which limit was hit or how far over: an attacker
      // should not be able to map the policy by probing it.
      res.status(429).json({ error: "too many requests" });
      return;
    }
    next();
  }) as RateLimiter;

  handler.size = () => buckets.size;
  handler.reset = () => buckets.clear();
  return handler;
}

// ── CORS ──────────────────────────────────────────────────────────────────

export interface CorsOptions {
  /** exact origins allowed to read this response; everything else gets no CORS headers */
  allowOrigins?: string[];
  allowMethods?: string[];
  maxAgeSeconds?: number;
}

/**
 * Deny by default.
 *
 * Express sends no CORS headers unless told to, which already blocks
 * cross-origin reads — but "it happens to be safe" is not a policy. Some
 * endpoints (a published status list, the signed registry snapshot) are meant
 * to be fetched by browser wallets and must opt in EXPLICITLY, per origin.
 * `*` is never emitted: a wildcard on a service that also serves authenticated
 * admin routes is the classic way to turn a public read into a credentialed
 * one.
 */
export function cors(options: CorsOptions = {}): RequestHandler {
  const allowed = new Set(options.allowOrigins ?? []);
  const methods = (options.allowMethods ?? ["GET", "OPTIONS"]).join(", ");
  const maxAge = String(options.maxAgeSeconds ?? 600);
  return (req: Request, res: Response, next: NextFunction): void => {
    const origin = req.get("origin");
    if (origin && allowed.has(origin)) {
      res.setHeader("access-control-allow-origin", origin);
      res.setHeader("vary", "origin");
      res.setHeader("access-control-allow-methods", methods);
      res.setHeader("access-control-max-age", maxAge);
      if (req.method === "OPTIONS") {
        res.status(204).end();
        return;
      }
    }
    next();
  };
}

// ── Audit logging ─────────────────────────────────────────────────────────

/**
 * Per-process salt: client IPs are personal data under DPDP/GDPR, and this is a
 * project whose entire claim is that it stores none. Hashing with a salt that
 * dies with the process keeps logs useful for correlating one attacker's
 * attempts within a run, while making them useless as a record of who
 * connected.
 */
const IP_SALT = randomBytes(16);

function pseudonymize(ip: string): string {
  return createHash("sha256").update(IP_SALT).update(ip).digest("hex").slice(0, 12);
}

export interface AuditOptions {
  /** service name in the log line */
  service: string;
  /** only log these path prefixes (default: everything) */
  paths?: string[];
  log?: (line: string) => void;
}

/**
 * Structured audit line for privileged routes.
 *
 * Deliberately logs NO request body, NO Authorization header and NO raw IP:
 * an audit log of a credential service that records what was issued to whom is
 * the same PII honeypot the architecture exists to avoid. Method, path,
 * status, duration and a per-run pseudonym answer "was this endpoint attacked"
 * without answering "who used it".
 */
export function auditLog(options: AuditOptions): RequestHandler {
  const write = options.log ?? ((line: string) => console.log(line));
  return (req: Request, res: Response, next: NextFunction): void => {
    if (options.paths && !options.paths.some((p) => req.path.startsWith(p))) {
      next();
      return;
    }
    const started = Date.now();
    res.on("finish", () => {
      const client = pseudonymize(req.ip ?? req.socket.remoteAddress ?? "unknown");
      write(
        `[audit] ${options.service} ${req.method} ${req.path} -> ${res.statusCode} ${Date.now() - started}ms client=${client}`,
      );
    });
    next();
  };
}

// ── Errors ────────────────────────────────────────────────────────────────

/** 404 as JSON, so a wrong path never falls through to Express's HTML page. */
export function notFound(): RequestHandler {
  return (_req: Request, res: Response): void => {
    res.status(404).json({ error: "not found" });
  };
}

/**
 * Terminal error handler.
 *
 * Express's default handler renders the stack trace in development, which
 * leaks absolute paths, dependency versions and internal structure. This one
 * logs server-side and returns an opaque body. `express.json()` rejects
 * malformed or oversized payloads through here too, so those become a clean
 * 400 rather than a 500.
 */
export function errorHandler(log: (e: unknown) => void = console.error): (
  err: unknown,
  req: Request,
  res: Response,
  next: NextFunction,
) => void {
  return (err: unknown, _req: Request, res: Response, next: NextFunction): void => {
    if (res.headersSent) {
      next(err);
      return;
    }
    const status = (err as { status?: number; statusCode?: number })?.status ??
      (err as { statusCode?: number })?.statusCode ?? 500;
    if (status >= 500) log(err);
    res.status(status).json({ error: status >= 500 ? "internal error" : "bad request" });
  };
}

// ── Server-level timeouts ─────────────────────────────────────────────────

export interface TimeoutOptions {
  requestTimeoutMs?: number;
  headersTimeoutMs?: number;
  keepAliveTimeoutMs?: number;
}

/**
 * Bound how long a single connection may occupy the process. Node's defaults
 * are generous enough that a handful of slow-header connections (slowloris)
 * can hold sockets open indefinitely.
 */
export function applyServerTimeouts(server: Server, options: TimeoutOptions = {}): Server {
  server.requestTimeout = options.requestTimeoutMs ?? 30_000;
  server.headersTimeout = options.headersTimeoutMs ?? 10_000;
  server.keepAliveTimeout = options.keepAliveTimeoutMs ?? 5_000;
  return server;
}

// ── One-call baseline ─────────────────────────────────────────────────────

export interface HardenOptions {
  service: string;
  /** global limiter (default 300 requests / minute / IP) */
  globalLimit?: { limit: number; windowMs: number };
  cors?: CorsOptions;
  hsts?: boolean;
}

/**
 * Apply the baseline every service wants, in the order it must run: headers
 * first (so even a 429 or a 404 carries them), then audit, then the global
 * limiter.
 *
 * Mount BEFORE routes. `notFound()` and `errorHandler()` mount after them —
 * they are exported separately because Express requires that ordering and
 * hiding it inside a helper would be a trap.
 */
export function hardenApp(app: Express, options: HardenOptions): RateLimiter {
  const limiter = rateLimit({
    limit: options.globalLimit?.limit ?? 300,
    windowMs: options.globalLimit?.windowMs ?? 60_000,
  });
  app.disable("x-powered-by");
  app.use(securityHeaders({ ...(options.hsts !== undefined ? { hsts: options.hsts } : {}) }));
  app.use(auditLog({ service: options.service }));
  if (options.cors) app.use(cors(options.cors));
  app.use(limiter);
  return limiter;
}

/**
 * Stricter limiter for routes guarded by a shared secret.
 *
 * 10 attempts per 15 minutes per IP turns an offline-speed guessing attack on
 * `ISSUER_ADMIN_TOKEN` / `REGISTRY_ADMIN_TOKEN` into something that would take
 * geological time, which is the entire point: the token is the trust root, and
 * constant-time comparison protects only against timing, never volume.
 */
export function adminRateLimit(overrides: Partial<RateLimitOptions> = {}): RateLimiter {
  return rateLimit({ limit: 10, windowMs: 15 * 60_000, ...overrides });
}
