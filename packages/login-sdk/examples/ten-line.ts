/**
 * "Sign in with your own key" instead of "Sign in with Google" — real code.
 *
 * A relying party (RP) challenges a wallet to prove control of its DID.
 * No Google, no OAuth provider, no shared secret — and the RP learns only a
 * self-owned identifier, never a credential.
 */
import { generateEd25519, encodeDidKey } from "@privacylayer/core";
import { buildAuthChallenge, verifyDidAuth, type VerifiablePresentation } from "../src/index.js";

// 1. RP identity (registered relying party — a long-lived server key, not per-user).
const kp = generateEd25519();
const rpDid = encodeDidKey(kp.publicKey);

// 2. Issue a signed, single-use login challenge.
const challenge = buildAuthChallenge({
  verifierDid: rpDid,
  verifierSeed: kp.secretKey,
  audience: "https://app.example/login",
});

// 3. ...send `challenge` to the wallet; it responds via Wallet.didAuthRespond()...
declare const assertion: VerifiablePresentation;

// 4. Verify. `result.did` is the session identity — no Google in the loop.
const result = verifyDidAuth(assertion, challenge);
if (result.verified) console.log("logged in as:", result.did);
else console.error("login rejected:", result.reason);
