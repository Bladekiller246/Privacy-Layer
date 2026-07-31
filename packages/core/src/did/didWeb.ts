/**
 * did:web (Ed25519) — the issuer DID method that proves DOMAIN CONTROL rather
 * than merely asserting a self-generated key.
 *
 * Unlike did:key (where the key IS the identifier — anyone can mint one),
 * did:web:<authority> resolves by fetching a DID Document from that domain's
 * own web server:
 *
 *   did:web:kjsomaiya.ac.in            -> https://kjsomaiya.ac.in/.well-known/did.json
 *   did:web:kjsomaiya.ac.in:issuer      -> https://kjsomaiya.ac.in/issuer/did.json
 *   did:web:localhost%3A4001            -> http://localhost:4001/.well-known/did.json  (dev only)
 *
 * To impersonate an issuer under this method, an attacker must control the
 * named domain — not just type a name into a registry form. This module is
 * pure and offline: it builds/parses documents and DIDs, but never performs
 * network I/O (that lives in the verifier-sdk resolver, which is the only
 * place untrusted network data enters the system).
 */
import { ed25519PublicFromSeed, type Ed25519KeyPair } from "../crypto/ed25519.js";
import { encodeMultikeyEd25519, decodeMultikeyEd25519 } from "./multikey.js";

export interface DidWebKey {
  did: string;
  /** DID URL of the verification method, e.g. did:web:example.com#key-1 */
  verificationMethod: string;
  keyPair: Ed25519KeyPair;
}

/**
 * Encode a host (optionally "host:port") into a did:web identifier.
 * A literal ':' before the port is percent-encoded to '%3A' per the spec,
 * since ':' is the did:web path separator.
 */
export function authorityToDidWeb(authority: string): string {
  if (!authority || /[/\s#?]/.test(authority)) {
    throw new Error(`invalid did:web authority: ${authority}`);
  }
  return `did:web:${authority.replace(":", "%3A")}`;
}

/**
 * Resolve a did:web identifier to the URL that serves its DID Document.
 * localhost / 127.0.0.1 use http (dev convenience); every other host uses
 * https, per the spec's security requirement.
 */
export function didWebToUrl(did: string): string {
  if (!did.startsWith("did:web:")) {
    throw new Error(`not a valid did:web: ${did}`);
  }
  const body = did.slice("did:web:".length).split("#")[0]!;
  if (!body) throw new Error(`not a valid did:web: ${did}`);
  const segments = body.split(":").map((s) => decodeURIComponent(s));
  const authority = segments[0]!; // already percent-decoded, so any port colon is now literal
  const pathSegments = segments.slice(1);
  const isLocal = authority === "localhost" || authority.startsWith("localhost:") || authority.startsWith("127.0.0.1");
  const scheme = isLocal ? "http" : "https";
  return pathSegments.length === 0
    ? `${scheme}://${authority}/.well-known/did.json`
    : `${scheme}://${authority}/${pathSegments.join("/")}/did.json`;
}

/** Derive a did:web identity from a persistent 32-byte seed. did:web REQUIRES a
 * stable key: the identifier is meaningless if the served document's key
 * changes on every restart (see Fix 4 — this is why it was a prerequisite). */
export function didWebKeyFromSeed(seed: Uint8Array, authority: string): DidWebKey {
  const publicKey = ed25519PublicFromSeed(seed);
  const did = authorityToDidWeb(authority);
  return { did, verificationMethod: `${did}#key-1`, keyPair: { publicKey, secretKey: seed } };
}

export interface DidWebDocument {
  "@context"?: string[];
  id: string;
  verificationMethod: Array<{
    id: string;
    type: "Ed25519VerificationKey2020";
    controller: string;
    publicKeyMultibase: string;
  }>;
  assertionMethod: string[];
}

/** Build the DID Document an issuer serves at its did:web URL. */
export function buildDidWebDocument(key: DidWebKey): DidWebDocument {
  return {
    id: key.did,
    verificationMethod: [
      {
        id: key.verificationMethod,
        type: "Ed25519VerificationKey2020",
        controller: key.did,
        publicKeyMultibase: encodeMultikeyEd25519(key.keyPair.publicKey),
      },
    ],
    assertionMethod: [key.verificationMethod],
  };
}

/**
 * Extract the Ed25519 public key for `did` out of a FETCHED (untrusted) DID
 * Document. Validates shape defensively — this is the boundary where an
 * attacker-controlled server's response first gets parsed.
 */
export function extractKeyFromDidWebDocument(doc: unknown, did: string): Uint8Array {
  if (typeof doc !== "object" || doc === null) {
    throw new Error("DID document is not an object");
  }
  const d = doc as { id?: unknown; verificationMethod?: unknown };
  if (d.id !== did) {
    throw new Error(`DID document id ('${String(d.id)}') does not match requested DID ('${did}')`);
  }
  if (!Array.isArray(d.verificationMethod)) {
    throw new Error("DID document has no verificationMethod array");
  }
  const vm = d.verificationMethod.find(
    (m): m is { controller?: unknown; id?: unknown; publicKeyMultibase?: unknown } =>
      typeof m === "object" && m !== null && ((m as { controller?: unknown }).controller === did || (m as { id?: unknown }).id === did),
  );
  if (!vm || typeof vm.publicKeyMultibase !== "string") {
    throw new Error("no matching verificationMethod with publicKeyMultibase found");
  }
  return decodeMultikeyEd25519(vm.publicKeyMultibase);
}
