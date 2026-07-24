/**
 * The "10-line verifier integration" from the pitch deck — real code.
 *
 * A verifier (e.g. a placement company) asks a candidate to prove they hold a
 * degree, verifies the presentation, and learns ONLY the degree — nothing else.
 *
 * Note what is NOT optional: the trust registry. Verifying a signature only
 * proves someone controls a key; the registry is what says that key belongs to
 * an accredited institution rather than to the candidate themselves.
 */
import { generateEd25519, encodeDidKey, BitstringStatusList } from "@privacylayer/core";
import {
  buildPresentationRequest,
  verifyPresentation,
  TrustRegistryClient,
  type DisclosedPresentation,
  type TrustRegistrySnapshot,
} from "../src/index.js";

// 1. Verifier identity (registered relying party).
const kp = generateEd25519();
const verifierDid = encodeDidKey(kp.publicKey);

// 2. The signed allow-list of issuers you trust — fetched from the registry
//    service and cached; works offline thereafter.
declare const snapshot: TrustRegistrySnapshot;
const trustRegistry = new TrustRegistryClient(snapshot);

// 3. Issuers' status lists (herd privacy: one list covers a whole cohort).
declare const statusLists: Map<string, BitstringStatusList>;

// 4. Build a data-minimized request (purpose required per claim).
const request = buildPresentationRequest({
  verifierDid,
  verifierSeed: kp.secretKey,
  audience: "https://careers.example/verify",
  purpose: "Confirm the candidate holds the claimed degree",
  claims: [{ claim: "degree", purpose: "Eligibility for the role" }],
});

// 5. ...send `request` to the wallet, receive `disclosed` back...
declare const disclosed: DisclosedPresentation;

// 6. Verify. `result.claims.degree` is all the verifier ever learns.
const result = verifyPresentation(disclosed, request, { trustRegistry, statusLists });
if (result.verified) console.log("degree:", result.claims.degree);
else console.error("rejected:", result.reason);
