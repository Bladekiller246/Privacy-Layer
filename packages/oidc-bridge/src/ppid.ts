/**
 * Pairwise pseudonymous subject identifiers (PPIDs).
 *
 * THE PROBLEM: OpenID Connect requires a stable `sub` claim so the relying
 * party can recognise a returning user. The obvious implementation is to put
 * the holder's DID in `sub` — and that would quietly undo the central privacy
 * property of this project. Every RP would receive the SAME identifier, so any
 * two RPs comparing logs could link their accounts. That is a global
 * correlation handle, i.e. exactly the harm that makes "log in with your
 * national ID number" a bad idea.
 *
 * THE FIX: derive a different, unlinkable identifier per RP:
 *
 *     sub = base64url( HMAC-SHA256( bridgeSecret, holderDid ‖ 0x00 ‖ clientId ) )
 *
 *   - same holder + same RP  -> same sub forever  (the RP's account model works)
 *   - same holder + other RP -> unrelated value   (the RPs cannot correlate)
 *
 * This composes with, rather than replaces, the wallet's own defence: the
 * wallet already issues a PAIRWISE DID per counterparty (walletCore
 * `relationshipFor`), so in the normal case the bridge never sees one
 * identifier across two RPs at all. The HMAC is defence in depth for the cases
 * where it does — a shared wallet, a re-used DID, a misconfigured client.
 *
 * OPERATIONAL CONSEQUENCES, because they are easy to get wrong later:
 *   - `bridgeSecret` must be STABLE. Rotating it changes every `sub` at every
 *     RP, which logs every user out of every account permanently. It is not a
 *     key you rotate on a schedule.
 *   - `bridgeSecret` must be PER-DEPLOYMENT. Two deployments sharing a secret
 *     produce identical PPIDs, which re-introduces cross-RP correlation between
 *     them.
 *   - The separator matters: without it, (did "a", client "bc") and
 *     (did "ab", client "c") would hash identically. 0x00 cannot occur in
 *     either input, so the split is unambiguous.
 */
import { createHmac, timingSafeEqual } from "node:crypto";

/** Minimum secret length. 32 bytes of entropy, hex-encoded. */
export const MIN_SECRET_LENGTH = 64;

export function assertUsableSecret(secret: string): void {
  if (secret.length < MIN_SECRET_LENGTH) {
    throw new Error(
      `bridge secret must be at least ${MIN_SECRET_LENGTH} characters ` +
        `(got ${secret.length}) — it is the key that makes subject identifiers unlinkable`,
    );
  }
}

/**
 * Derive the pairwise subject identifier for one (holder, client) pair.
 *
 * Returns base64url with no padding, which is what a JWT `sub` wants.
 */
export function derivePpid(bridgeSecret: string, holderDid: string, clientId: string): string {
  assertUsableSecret(bridgeSecret);
  if (!holderDid) throw new Error("holderDid is required to derive a PPID");
  if (!clientId) throw new Error("clientId is required to derive a PPID");

  const mac = createHmac("sha256", bridgeSecret);
  mac.update(Buffer.from(holderDid, "utf8"));
  mac.update(Buffer.from([0x00])); // unambiguous separator — see module header
  mac.update(Buffer.from(clientId, "utf8"));
  return mac.digest("base64url");
}

/** Constant-time comparison of two PPIDs. */
export function ppidMatches(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}
