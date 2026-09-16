/**
 * Minimal JWS/JWT for the id_token, signed with EdDSA (Ed25519).
 *
 * Written rather than imported deliberately. A JWT is three base64url segments
 * and a signature; the existing Ed25519 primitive in @privacylayer/core already
 * does the hard part. Pulling in a general-purpose JOSE library to emit one
 * fixed token shape would add a dependency whose main feature — supporting
 * every algorithm in the registry, including several that are footguns — is
 * precisely what we do not want on a token-issuing path.
 *
 * ALGORITHM CONFUSION: `verifyJwt` takes the expected algorithm from the
 * CALLER and refuses anything else in the header. It does not read `alg` from
 * the token and then trust it. That inversion is the classic JWT vulnerability
 * class ("alg": "none", or an RS256 public key replayed as an HS256 secret),
 * and it is avoided here by never letting attacker-controlled bytes choose the
 * verification routine.
 */
import { ed25519Sign, ed25519Verify, bytesToB64u, b64uToBytes, utf8 } from "@privacylayer/core";

export const JWT_ALG = "EdDSA";

export interface JwtHeader {
  alg: string;
  typ: string;
  kid?: string;
}

export type JwtClaims = Record<string, unknown>;

function encodeSegment(value: unknown): string {
  return bytesToB64u(utf8(JSON.stringify(value)));
}

export interface SignJwtParams {
  claims: JwtClaims;
  seed: Uint8Array;
  kid: string;
}

export function signJwt(params: SignJwtParams): string {
  const header: JwtHeader = { alg: JWT_ALG, typ: "JWT", kid: params.kid };
  const signingInput = `${encodeSegment(header)}.${encodeSegment(params.claims)}`;
  const signature = ed25519Sign(params.seed, utf8(signingInput));
  return `${signingInput}.${bytesToB64u(signature)}`;
}

export interface VerifyJwtResult {
  valid: boolean;
  reason?: string;
  claims?: JwtClaims;
}

/**
 * Verify a compact JWS.
 *
 * `publicKey` is supplied by the caller from a source it independently trusts
 * (the bridge's published JWKS), never resolved from the token itself.
 */
export function verifyJwt(token: string, publicKey: Uint8Array): VerifyJwtResult {
  const parts = token.split(".");
  if (parts.length !== 3) return { valid: false, reason: "malformed JWT" };
  const [headerB64, payloadB64, sigB64] = parts as [string, string, string];

  let header: JwtHeader;
  try {
    header = JSON.parse(Buffer.from(b64uToBytes(headerB64)).toString("utf8")) as JwtHeader;
  } catch {
    return { valid: false, reason: "malformed JWT header" };
  }
  // Pinned, not negotiated. See the module header.
  if (header.alg !== JWT_ALG) {
    return { valid: false, reason: `unexpected alg ${header.alg} (only ${JWT_ALG} is accepted)` };
  }
  if (header.typ !== "JWT") {
    return { valid: false, reason: `unexpected typ ${header.typ}` };
  }

  const ok = ed25519Verify(publicKey, utf8(`${headerB64}.${payloadB64}`), b64uToBytes(sigB64));
  if (!ok) return { valid: false, reason: "signature check failed" };

  try {
    return { valid: true, claims: JSON.parse(Buffer.from(b64uToBytes(payloadB64)).toString("utf8")) };
  } catch {
    return { valid: false, reason: "malformed JWT payload" };
  }
}

/** The bridge's Ed25519 public key as a JWKS entry (RFC 8037 OKP). */
export function publicJwk(publicKey: Uint8Array, kid: string): Record<string, string> {
  return {
    kty: "OKP",
    crv: "Ed25519",
    x: bytesToB64u(publicKey),
    alg: JWT_ALG,
    use: "sig",
    kid,
  };
}
