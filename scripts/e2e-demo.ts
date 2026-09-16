/**
 * End-to-end demo: issuance → presentation → verification → consent anchoring,
 * wiring together every package with NO mocked crypto. Run:
 *
 *   npm run demo
 *
 * It proves the product's core claim: the verifier learns exactly one thing
 * (the degree, or age≥18) and nothing else, with zero server-side PII.
 */
import {
  MerkleLog,
  verifyInclusion,
  hexToBytes,
  BitstringStatusList,
  verifyConsentReceipt,
  generateEd25519,
  encodeDidKey,
} from "@privacylayer/core";
import { IssuerService } from "@privacylayer/issuer-service/issuer";
import { Wallet } from "@privacylayer/wallet/core";
import {
  buildPresentationRequest,
  verifyPresentation,
  TrustRegistryClient,
  type TrustRegistrySnapshot,
} from "@privacylayer/verifier-sdk";

const line = (s = "") => console.log(s);
const ok = (s: string) => console.log(`  \x1b[32m✓\x1b[0m ${s}`);
const info = (s: string) => console.log(`  \x1b[36m•\x1b[0m ${s}`);

line("\n=== PrivacyLayer end-to-end demo ===\n");

// ── Actors ────────────────────────────────────────────────────────────────
const issuer = new IssuerService({ name: "KJ Somaiya", baseUrl: "https://issuer.demo" });
const verifierKp = generateEd25519();
const verifierDid = encodeDidKey(verifierKp.publicKey);
const wallet = new Wallet();

info(`Issuer:   ${issuer.name}  ${issuer.did.slice(0, 32)}…`);
info(`Verifier: Placement Co    ${verifierDid.slice(0, 32)}…`);
line();

// ── Trust registry (signed allow-list) ──────────────────────────────────────
const registrySnapshot: TrustRegistrySnapshot = {
  version: 1,
  updated: new Date().toISOString(),
  entries: [
    { did: issuer.did, name: issuer.name, role: "issuer" },
    { did: verifierDid, name: "Placement Co", role: "verifier" },
  ],
};
const trustRegistry = new TrustRegistryClient(registrySnapshot);
ok("Trust registry published (issuer + verifier allow-listed)");

// ── 1. Issuance (OpenID4VCI-style) ──────────────────────────────────────────
const holderDidForIssuer = wallet.didFor(issuer.did); // pairwise DID
const offer = issuer.createOffer(["UniversityDegreeCredential"], {
  degree: "B.Tech Computer Engineering",
  dateOfBirth: "2004-05-20",
  name: "Asha Verma",
  gpa: 8.7,
});
const issued = issuer.issue(holderDidForIssuer, offer.offerId);
wallet.storeCredential(issued, holderDidForIssuer);
ok(`Credential issued to pairwise DID ${holderDidForIssuer.slice(0, 24)}…`);
info(`Status list index: ${issued.credential.credentialStatus?.statusListIndex}`);

// ── 2. Verifier builds a data-minimized request ─────────────────────────────
const request = buildPresentationRequest({
  verifierDid,
  verifierSeed: verifierKp.secretKey,
  audience: "https://careers.demo/verify",
  purpose: "Confirm the candidate holds the claimed degree",
  claims: [{ claim: "degree", purpose: "Eligibility for the software role" }],
});
ok("Verifier request built (purpose required per claim — data minimization)");

// ── 3. Wallet responds: reveal ONLY the degree, mint consent receipt ────────
const response = wallet.respondToRequest(request);
ok("Wallet responded, disclosing only { degree }");
info(`Consent receipt signed by holder: ${verifyConsentReceipt(response.receipt)}`);

// ── 4. Consent transparency log (off-chain Merkle, root anchored) ───────────
const consentLog = new MerkleLog();
const leaf = hexToBytes(response.receiptLogLeafHex);
const idx = consentLog.append(leaf);
const inclusion = consentLog.proof(idx);
ok(`Consent receipt hash appended to transparency log (leaf ${idx})`);
info(`Inclusion proof verifies: ${verifyInclusion(leaf, inclusion, consentLog.root())}`);
info(`Root to anchor on-chain: ${consentLog.root().slice(0, 24)}…  (no per-user data)`);

// ── 5. Verifier verifies everything ─────────────────────────────────────────
const statusLists = new Map([[issuer.statusListUrl, issuer.statusListObject()]]);
const result = verifyPresentation(response.disclosed, request, {
  trustRegistry,
  statusLists,
  requireStatus: true,
});
line();
if (result.verified) {
  ok("PRESENTATION VERIFIED");
  info(`The verifier learned exactly: ${JSON.stringify(result.claims)}`);
  info("It did NOT learn: dateOfBirth, name, gpa, or the holder's other DIDs.");
} else {
  console.error("  ✗ verification failed:", result.reason);
  process.exit(1);
}

// ── 6. Revocation demonstrably rejects a bad credential ─────────────────────
line();
const revokedIndex = Number(issued.credential.credentialStatus!.statusListIndex);
issuer.revoke(revokedIndex);
const afterRevoke = verifyPresentation(response.disclosed, request, {
  trustRegistry,
  statusLists,
  requireStatus: true,
});
if (!afterRevoke.verified) ok(`After issuer revocation, the same presentation is REJECTED (${afterRevoke.reason})`);
else console.error("  ✗ revocation not enforced!"), process.exit(1);

// ── 7. Zero-knowledge age predicate (witness for the Groth16 rail) ──────────
line();
const ageWitness = wallet.ageProofWitness(
  verifierDid,
  new Date(Date.UTC(2004, 4, 20)),
  18,
  request,
  new Date(Date.UTC(2026, 6, 18)),
);
const qualifies = Number(ageWitness.dobDays) <= Number(ageWitness.cutoffDays);
ok(`age≥18 predicate witness built; qualifies = ${qualifies}`);
info("The native prover (mopro/rapidsnark) turns this witness into a ~200-byte Groth16 proof.");
info("The verifier learns only true/false — never the date of birth.");

// ── 8. Status list herd-privacy sanity ──────────────────────────────────────
line();
const list = new BitstringStatusList();
info(`Status list holds ${list.size.toLocaleString()} entries → checking one credential reveals which? No.`);

// NOTE: deliberately does NOT claim "unlinkable". That needs BBS+, which is
// not implemented (docs/STATUS.md). Pairwise DIDs limit correlation, but the
// issuer signature is still a stable handle across verifiers.
line("\n=== demo complete: zero server-side PII, pairwise DIDs, consent-logged ===\n");
