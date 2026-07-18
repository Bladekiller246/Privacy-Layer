/**
 * The "10-line verifier integration" from the pitch deck — real code.
 *
 * A verifier (e.g. a placement company) asks a candidate to prove they hold a
 * degree, verifies the presentation, and learns ONLY the degree — nothing else.
 */
import { generateEd25519, encodeDidKey } from "@privacylayer/core";
import { buildPresentationRequest, verifyPresentation, type DisclosedPresentation } from "../src/index.js";

// 1. Verifier identity (registered relying party).
const kp = generateEd25519();
const verifierDid = encodeDidKey(kp.publicKey);

// 2. Build a data-minimized request (purpose required per claim).
const request = buildPresentationRequest({
  verifierDid,
  verifierSeed: kp.secretKey,
  audience: "https://careers.example/verify",
  purpose: "Confirm the candidate holds the claimed degree",
  claims: [{ claim: "degree", purpose: "Eligibility for the role" }],
});

// 3. ...send `request` to the wallet, receive `disclosed` back...
declare const disclosed: DisclosedPresentation;

// 4. Verify. `result.claims.degree` is all the verifier ever learns.
const result = verifyPresentation(disclosed, request);
if (result.verified) console.log("degree:", result.claims.degree);
else console.error("rejected:", result.reason);
