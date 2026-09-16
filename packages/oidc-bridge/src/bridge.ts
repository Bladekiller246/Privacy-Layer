/**
 * The OIDC bridge — transport-agnostic core.
 *
 * WHAT THIS IS FOR (docs/13 §1): a relying party that wants to accept
 * PrivacyLayer credentials today must choose a wallet ecosystem, learn
 * OpenID4VP, handle credential formats it has never seen, and migrate its user
 * model from email-keyed to DID-keyed. Four changes, one of them a schema
 * migration. That is why nobody adopts it.
 *
 * This bridge reduces the ask to "add an identity provider" — a configuration
 * screen every stack already has. To the RP it is an ordinary OIDC provider; to
 * the wallet it is an ordinary verifier. Everything novel happens in between.
 *
 * WHAT IT MUST NEVER BECOME: a record of who logged in where. The five rules
 * from docs/13 §3.3 are enforced here and in store.ts:
 *   1. `sub` is PAIRWISE, never the raw DID              -> ppid.ts
 *   2. stateless beyond in-flight authorizations         -> store.ts
 *   3. attributes pass through, are never stored         -> this file
 *   4. logs record that verification happened, not what  -> server.ts (auditLog)
 *   5. fail closed                                        -> throughout
 *
 * Deployment topology is part of the security argument: this is meant to run
 * AS A CONTAINER THE RP OPERATES, next to their app. A shared multi-tenant
 * instance would see every login by every user at every RP — a super-IdP, which
 * is the thing being replaced. docs/12 §7 lists that as an explicit anti-goal.
 */
import {
  buildPresentationRequest,
  verifyPresentation,
  type DisclosedPresentation,
  type PresentationRequest,
  type TrustRegistryClient,
  type VerifyOptions,
} from "@privacylayer/verifier-sdk";
import { randomBytes, bytesToB64u, type Json } from "@privacylayer/core";
import { derivePpid, assertUsableSecret } from "./ppid.js";
import { signJwt, publicJwk } from "./jwt.js";
import { PendingStore } from "./store.js";

/** A relying party registered with this bridge. */
export interface ClientConfig {
  clientId: string;
  /** Exact-match allow-list. Never prefix or wildcard matched — see resolveRedirectUri. */
  redirectUris: string[];
  /** Optional shared secret for the token endpoint (confidential clients). */
  clientSecret?: string;
}

/**
 * Maps an OIDC scope to the credential claim it requires, plus the purpose
 * string the wallet shows the user.
 *
 * The purpose is mandatory: `buildPresentationRequest` throws without one, so
 * data minimization is enforced by the SDK rather than by convention here.
 */
export interface ScopeMapping {
  claim: string;
  purpose: string;
  /** true for predicate claims like `ageOver18` that are proved, not revealed. */
  predicate?: boolean;
}

export interface BridgeConfig {
  issuerUrl: string;
  bridgeSecret: string;
  /** Ed25519 seed for signing id_tokens. */
  signingSeed: Uint8Array;
  signingPublicKey: Uint8Array;
  kid?: string;
  clients: ClientConfig[];
  scopes: Record<string, ScopeMapping>;
  verifierDid: string;
  verifierSeed: Uint8Array;
  trustRegistry: TrustRegistryClient;
  verifyOptions?: Omit<VerifyOptions, "trustRegistry">;
  idTokenTtlSeconds?: number;
  store?: PendingStore;
  now?: () => number;
}

export interface AuthorizeParams {
  clientId: string;
  redirectUri: string;
  scope?: string;
  state?: string;
  nonce?: string;
  responseType?: string;
}

export interface AuthorizeResult {
  /** Opaque handle for this in-flight authorization; becomes the auth code. */
  requestId: string;
  /** Signed presentation request to hand to the wallet (QR / deep link / DC API). */
  presentationRequest: PresentationRequest;
}

export class OidcError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status = 400,
  ) {
    super(message);
    this.name = "OidcError";
  }
}

export class OidcBridge {
  readonly #config: BridgeConfig;
  readonly #store: PendingStore;
  readonly #kid: string;
  readonly #now: () => number;

  constructor(config: BridgeConfig) {
    // Fail fast and loudly: a weak or missing secret silently destroys the
    // unlinkability of every `sub` this bridge will ever emit.
    assertUsableSecret(config.bridgeSecret);
    if (config.clients.length === 0) {
      throw new Error("bridge requires at least one registered client");
    }
    if (Object.keys(config.scopes).length === 0) {
      throw new Error("bridge requires at least one scope mapping");
    }
    this.#config = config;
    this.#store = config.store ?? new PendingStore();
    this.#kid = config.kid ?? "bridge-1";
    this.#now = config.now ?? (() => Date.now());
  }

  get store(): PendingStore {
    return this.#store;
  }

  /** OIDC discovery document. */
  discovery(): Record<string, unknown> {
    const base = this.#config.issuerUrl.replace(/\/$/, "");
    return {
      issuer: base,
      authorization_endpoint: `${base}/authorize`,
      token_endpoint: `${base}/token`,
      jwks_uri: `${base}/jwks.json`,
      userinfo_endpoint: `${base}/userinfo`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code"],
      // PAIRWISE ONLY. Advertising "public" would invite an RP to expect a
      // globally stable identifier, which is the thing we refuse to emit.
      subject_types_supported: ["pairwise"],
      id_token_signing_alg_values_supported: ["EdDSA"],
      scopes_supported: ["openid", ...Object.keys(this.#config.scopes)],
      claims_supported: ["sub", "iss", "aud", "exp", "iat", "nonce"],
    };
  }

  jwks(): { keys: Record<string, string>[] } {
    return { keys: [publicJwk(this.#config.signingPublicKey, this.#kid)] };
  }

  #client(clientId: string): ClientConfig {
    const client = this.#config.clients.find((c) => c.clientId === clientId);
    // Unknown client -> refuse. Never "allow and log".
    if (!client) throw new OidcError("unauthorized_client", `unknown client_id ${clientId}`, 401);
    return client;
  }

  /**
   * Validate the redirect URI by EXACT match against the registered list.
   *
   * Not a prefix match, not a hostname match. Prefix matching on redirect URIs
   * is a well-worn way to turn an open redirect into account takeover: an
   * attacker registers `https://rp.example/cb` and redeems at
   * `https://rp.example/cb.evil.com` or `https://rp.example/cb/../../steal`.
   */
  #resolveRedirectUri(client: ClientConfig, requested: string | undefined): string {
    if (!requested) {
      throw new OidcError("invalid_request", "redirect_uri is required");
    }
    if (!client.redirectUris.includes(requested)) {
      throw new OidcError("invalid_request", "redirect_uri is not registered for this client");
    }
    return requested;
  }

  /** Step 1: the RP redirects here. Produces a presentation request for the wallet. */
  authorize(params: AuthorizeParams): AuthorizeResult {
    const client = this.#client(params.clientId);
    const redirectUri = this.#resolveRedirectUri(client, params.redirectUri);

    const responseType = params.responseType ?? "code";
    if (responseType !== "code") {
      throw new OidcError("unsupported_response_type", `only 'code' is supported, got ${responseType}`);
    }

    const requested = (params.scope ?? "openid").split(/\s+/).filter(Boolean);
    if (!requested.includes("openid")) {
      throw new OidcError("invalid_scope", "the 'openid' scope is required");
    }
    const attributeScopes = requested.filter((s) => s !== "openid");
    for (const scope of attributeScopes) {
      if (!this.#config.scopes[scope]) {
        throw new OidcError("invalid_scope", `unknown scope ${scope}`);
      }
    }

    // An authentication-only login (scope=openid) still needs something to
    // prove. Every mapped scope becomes one claim, each with its purpose.
    const claims = attributeScopes.map((scope) => {
      const mapping = this.#config.scopes[scope]!;
      return {
        claim: mapping.claim,
        purpose: mapping.purpose,
        ...(mapping.predicate ? { predicate: true } : {}),
      };
    });
    if (claims.length === 0) {
      throw new OidcError(
        "invalid_scope",
        "at least one attribute scope is required alongside 'openid'; " +
          "pure DID-Auth login is served by @privacylayer/login-sdk",
      );
    }

    const presentationRequest = buildPresentationRequest({
      verifierDid: this.#config.verifierDid,
      verifierSeed: this.#config.verifierSeed,
      audience: this.#config.issuerUrl,
      purpose: `sign-in to ${client.clientId}`,
      claims,
      ttlSeconds: Math.floor(this.#store.ttlMs / 1000),
    });

    const requestId = bytesToB64u(randomBytes(32));
    this.#store.put(requestId, {
      clientId: client.clientId,
      redirectUri,
      requestNonce: presentationRequest.nonce,
      scopes: attributeScopes,
      ...(params.nonce ? { nonce: params.nonce } : {}),
      ...(params.state ? { state: params.state } : {}),
    });

    return { requestId, presentationRequest };
  }

  /** Look up the presentation request for an in-flight authorization. */
  pending(requestId: string): { clientId: string; scopes: string[] } | undefined {
    const entry = this.#store.peek(requestId);
    if (!entry) return undefined;
    return { clientId: entry.clientId, scopes: entry.scopes };
  }

  /**
   * Step 2: the wallet presents. Runs the FULL five-stage verification pipeline
   * from verifier-sdk — binding, issuer signature, trust registry, revocation,
   * disclosure reconstruction. None of it is reimplemented here.
   */
  present(
    requestId: string,
    disclosed: DisclosedPresentation,
    request: PresentationRequest,
  ): { redirectUri: string; code: string; state?: string } {
    const entry = this.#store.peek(requestId);
    if (!entry) throw new OidcError("invalid_request", "unknown or expired authorization", 404);

    // The presentation must answer THIS request, not a replayed earlier one.
    if (request.nonce !== entry.requestNonce) {
      throw new OidcError("access_denied", "presentation does not match this authorization");
    }

    const result = verifyPresentation(disclosed, request, {
      ...this.#config.verifyOptions,
      trustRegistry: this.#config.trustRegistry,
    });
    if (!result.verified) {
      // Reason is returned to the RP's flow, but never written to a log with
      // claim values attached — see server.ts.
      throw new OidcError("access_denied", result.reason ?? "presentation verification failed");
    }

    const holderDid = disclosed.presentation.holder;
    if (!holderDid) {
      throw new OidcError("access_denied", "presentation has no holder");
    }

    // PAIRWISE. The raw DID stops here and never reaches the RP.
    const ppid = derivePpid(this.#config.bridgeSecret, holderDid, entry.clientId);

    // Only the claims the RP actually asked for cross the boundary.
    const claims: Record<string, unknown> = {};
    for (const scope of entry.scopes) {
      const mapping = this.#config.scopes[scope]!;
      if (mapping.claim in result.claims) {
        claims[scope] = result.claims[mapping.claim] as Json;
      }
    }

    this.#store.update(requestId, { result: { ppid, claims } });
    return {
      redirectUri: entry.redirectUri,
      code: requestId,
      ...(entry.state ? { state: entry.state } : {}),
    };
  }

  /**
   * Step 3: the RP exchanges the code for an id_token.
   *
   * `take` is deliberate — the code is consumed here, so a replayed exchange
   * finds nothing.
   */
  token(params: {
    code: string;
    clientId: string;
    clientSecret?: string;
    redirectUri?: string;
  }): { id_token: string; token_type: "Bearer"; expires_in: number } {
    const client = this.#client(params.clientId);
    if (client.clientSecret && client.clientSecret !== params.clientSecret) {
      throw new OidcError("invalid_client", "client authentication failed", 401);
    }

    const entry = this.#store.take(params.code);
    if (!entry) {
      throw new OidcError("invalid_grant", "authorization code is unknown, expired, or already used");
    }
    // A code issued for one client must not be redeemable by another.
    if (entry.clientId !== params.clientId) {
      throw new OidcError("invalid_grant", "authorization code was not issued to this client");
    }
    if (params.redirectUri && params.redirectUri !== entry.redirectUri) {
      throw new OidcError("invalid_grant", "redirect_uri does not match the authorization");
    }
    if (!entry.result) {
      throw new OidcError("invalid_grant", "authorization was never completed by a wallet");
    }

    const ttl = this.#config.idTokenTtlSeconds ?? 300;
    const iat = Math.floor(this.#now() / 1000);
    const id_token = signJwt({
      seed: this.#config.signingSeed,
      kid: this.#kid,
      claims: {
        iss: this.#config.issuerUrl.replace(/\/$/, ""),
        sub: entry.result.ppid,
        aud: entry.clientId,
        iat,
        exp: iat + ttl,
        ...(entry.nonce ? { nonce: entry.nonce } : {}),
        ...entry.result.claims,
      },
    });

    // NOTE: the entry is now gone from the store. There is no profile left
    // behind, which is why /userinfo re-derives from the token instead of
    // reading a database — there is no database to read.
    return { id_token, token_type: "Bearer", expires_in: ttl };
  }
}
