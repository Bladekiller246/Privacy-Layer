/**
 * Demo orchestrator — laptop-only, browser-driven.
 *
 * Holds one in-memory session that wires the REAL packages together (no mocked
 * crypto): issuer-service, wallet core, verifier-SDK, core. The HTTP layer
 * (server.ts) is a thin shell over this; keeping the logic here makes the flow
 * readable and lets each step return a plain JSON snapshot the UI re-renders.
 *
 * The "attacks" run against fresh, isolated actors so they can never corrupt the
 * happy-path session — each one shows a real rejection with the real reason
 * string produced by the verification pipeline.
 */
import {
  createHolderKey,
  generateEd25519,
  encodeDidKey,
  issueCredential,
  packSubject,
  addProof,
  buildPresentation,
  selectDisclosures,
  verifyPresentationBinding,
  verifyConsentReceipt,
  MerkleLog,
  verifyInclusion,
  hexToBytes,
  BitstringStatusList,
  type Json,
  type VerifiableCredential,
  type PresentationRequest,
  type Ed25519KeyPair,
} from "@privacylayer/core";
import {
  buildPresentationRequest,
  verifyPresentation,
  TrustRegistryClient,
  type DisclosedPresentation,
  type TrustRegistrySnapshot,
} from "@privacylayer/verifier-sdk";
import { IssuerService } from "@privacylayer/issuer-service/issuer";
import { Wallet } from "@privacylayer/wallet/core";

const ISSUER_NAME = "KJ Somaiya";
const VERIFIER_NAME = "Placement Co";
const AUDIENCE = "https://careers.demo/verify";
const DEMO_CLAIMS: Record<string, Json> = {
  degree: "B.Tech Computer Engineering",
  dateOfBirth: "2004-05-20",
  name: "Asha Verma",
  gpa: 8.7,
};
const CLAIM_ORDER = ["degree", "dateOfBirth", "name", "gpa"];

const short = (did: string, n = 22): string => (did.length > n ? `${did.slice(0, n)}…` : did);

/**
 * Verification short-circuits at the first failure, so later checks may never
 * run. Reporting those as "failed" would be a lie — the UI must distinguish a
 * check that rejected from one that was never reached.
 */
export type StageState = "pass" | "fail" | "skipped";

export interface PipelineStage {
  key: string;
  label: string;
  state: StageState;
  detail?: string;
}

export interface AttackResult {
  kind: string;
  title: string;
  attempt: string;
  rejected: boolean;
  reason: string;
}

export class DemoSession {
  private issuer!: IssuerService;
  private wallet!: Wallet;
  private verifierKp!: Ed25519KeyPair;
  private verifierDid!: string;
  private trustRegistry!: TrustRegistryClient;
  private registrySnapshot!: TrustRegistrySnapshot;
  private consentLog!: MerkleLog;

  private holderDidForIssuer: string | undefined;
  private fullClaims: Record<string, Json> | undefined; // holder's private plaintext view
  private statusIndex: number | undefined;
  private lastRequest: PresentationRequest | undefined;
  private lastDisclosed: DisclosedPresentation | undefined;
  private lastReceiptLeafHex: string | undefined;
  private lastConsentProofOk: boolean | undefined;

  constructor() {
    this.reset();
  }

  reset(): void {
    this.issuer = new IssuerService({ name: ISSUER_NAME, baseUrl: "https://issuer.demo" });
    this.wallet = new Wallet();
    this.verifierKp = generateEd25519();
    this.verifierDid = encodeDidKey(this.verifierKp.publicKey);
    this.registrySnapshot = {
      version: 1,
      updated: new Date().toISOString(),
      entries: [
        { did: this.issuer.did, name: ISSUER_NAME, role: "issuer" },
        { did: this.verifierDid, name: VERIFIER_NAME, role: "verifier" },
      ],
    };
    this.trustRegistry = new TrustRegistryClient(this.registrySnapshot);
    this.consentLog = new MerkleLog();

    this.holderDidForIssuer = undefined;
    this.fullClaims = undefined;
    this.statusIndex = undefined;
    this.lastRequest = undefined;
    this.lastDisclosed = undefined;
    this.lastReceiptLeafHex = undefined;
    this.lastConsentProofOk = undefined;
  }

  // ── Happy-path steps ──────────────────────────────────────────────────────

  issue(): void {
    const holderDid = this.wallet.didFor(this.issuer.did); // pairwise DID
    const offer = this.issuer.createOffer(["UniversityDegreeCredential"], DEMO_CLAIMS);
    const issued = this.issuer.issue(holderDid, offer.offerId);
    this.wallet.storeCredential(issued, holderDid);

    this.holderDidForIssuer = holderDid;
    this.fullClaims = { ...DEMO_CLAIMS };
    this.statusIndex = Number(issued.credential.credentialStatus?.statusListIndex ?? 0);
    // Presenting/verifying against a stale credential no longer makes sense.
    this.lastRequest = undefined;
    this.lastDisclosed = undefined;
    this.lastReceiptLeafHex = undefined;
    this.lastConsentProofOk = undefined;
  }

  present(ask: string[]): void {
    if (!this.holderDidForIssuer) throw new DemoError("Issue the credential first.");
    const claims = ask.filter((c) => CLAIM_ORDER.includes(c));
    if (claims.length === 0) throw new DemoError("Pick at least one claim for the verifier to request.");

    const request = buildPresentationRequest({
      verifierDid: this.verifierDid,
      verifierSeed: this.verifierKp.secretKey,
      audience: AUDIENCE,
      purpose: "Confirm the candidate's credential",
      claims: claims.map((c) => ({ claim: c, purpose: "Role eligibility" })),
    });
    const response = this.wallet.respondToRequest(request);

    this.lastRequest = request;
    this.lastDisclosed = response.disclosed;
    this.lastReceiptLeafHex = response.receiptLogLeafHex;
    this.lastConsentProofOk = undefined;
    // Sanity: the consent receipt the wallet minted is holder-signed.
    void verifyConsentReceipt(response.receipt);
  }

  verify(): { verified: boolean; reason?: string; learned: Record<string, Json>; stages: PipelineStage[] } {
    if (!this.lastDisclosed || !this.lastRequest) throw new DemoError("Run 'Disclose & respond' first.");
    const at = new Date();
    const statusLists = new Map([[this.issuer.statusListUrl, this.issuer.statusListObject()]]);

    const binding = verifyPresentationBinding(this.lastDisclosed.presentation, this.lastRequest, at);
    const result = verifyPresentation(this.lastDisclosed, this.lastRequest, {
      trustRegistry: this.trustRegistry,
      statusLists,
      requireStatus: true,
      at,
    });
    const pc = result.perCredential[0];

    // Each stage reports pass / fail / skipped. A stage is "skipped" when an
    // earlier one rejected: the SDK returns "unchecked" for checks it never
    // reached, and the credential loop never starts if binding failed.
    const reached = binding.verified && pc !== undefined;
    const tri = (ran: boolean, passed: boolean): StageState =>
      !ran ? "skipped" : passed ? "pass" : "fail";

    // The disclosure stage is last: it ran only if every earlier stage passed.
    const priorAllPassed =
      reached && pc.signatureValid && pc.issuerTrusted === true && pc.statusRevoked === false;

    const stages: PipelineStage[] = [
      {
        key: "binding",
        label: "Presentation binding (nonce + audience + holder signature)",
        state: tri(true, binding.verified),
        ...(binding.reason ? { detail: binding.reason } : {}),
      },
      {
        key: "issuerSig",
        label: "Issuer signature (key bound to issuer DID)",
        state: tri(reached, pc?.signatureValid === true),
      },
      {
        key: "trust",
        label: "Issuer present in signed trust registry",
        // "unchecked" means the signature failed first — never evaluated.
        state: tri(reached && pc.issuerTrusted !== "unchecked", pc?.issuerTrusted === true),
      },
      {
        key: "status",
        label: "Credential not revoked (herd-privacy status list)",
        state: tri(reached && pc.statusRevoked !== "unchecked", pc?.statusRevoked === false),
      },
      {
        key: "disclosure",
        label: "Disclosure reconstructs exactly the requested claims",
        state: tri(priorAllPassed, result.verified),
      },
    ];
    return { verified: result.verified, ...(result.reason ? { reason: result.reason } : {}), learned: result.claims, stages };
  }

  setRevoked(revoke: boolean): void {
    if (this.statusIndex === undefined) throw new DemoError("Issue the credential first.");
    if (revoke) this.issuer.revoke(this.statusIndex);
    else this.issuer.unrevoke(this.statusIndex);
  }

  anchorConsent(): { index: number; root: string; verified: boolean } {
    if (!this.lastReceiptLeafHex) throw new DemoError("Disclose & respond first (that mints the consent receipt).");
    const leaf = hexToBytes(this.lastReceiptLeafHex);
    const index = this.consentLog.append(leaf);
    const proof = this.consentLog.proof(index);
    const root = this.consentLog.root();
    // expectedRoot comes from OUR OWN log instance, not from `proof` — this is
    // the trusted-source distinction the security fix requires.
    const verified = verifyInclusion(leaf, proof, root);
    this.lastConsentProofOk = verified;
    return { index, root, verified };
  }

  ageProof(dobISO: string): { qualifies: boolean; threshold: number; publicInputs: Record<string, string> } {
    const dob = new Date(dobISO);
    if (Number.isNaN(dob.getTime())) throw new DemoError("Enter a valid date of birth (YYYY-MM-DD).");
    const request = buildPresentationRequest({
      verifierDid: this.verifierDid,
      verifierSeed: this.verifierKp.secretKey,
      audience: AUDIENCE,
      purpose: "Confirm the candidate is 18+",
      claims: [{ claim: "age_gte_18", purpose: "Age gate", predicate: true }],
    });
    const witness = this.wallet.ageProofWitness(this.verifierDid, dob, 18, request);
    const qualifies = Number(witness.dobDays) <= Number(witness.cutoffDays);
    // Only the PUBLIC inputs + the boolean leave the prover. dobDays stays private.
    return {
      qualifies,
      threshold: 18,
      publicInputs: { cutoffDays: witness.cutoffDays, nonce: witness.nonce, audienceHash: witness.audienceHash },
    };
  }

  // ── Snapshot for the UI ───────────────────────────────────────────────────

  snapshot() {
    const revokedIndices: number[] = [];
    if (this.statusIndex !== undefined && this.issuer.statusListObject().get(this.statusIndex)) {
      revokedIndices.push(this.statusIndex);
    }
    const heldCredential = this.fullClaims
      ? {
          types: ["VerifiableCredential", "UniversityDegreeCredential"],
          holderDid: this.holderDidForIssuer!,
          holderDidShort: short(this.holderDidForIssuer!),
          statusIndex: this.statusIndex ?? null,
          revoked: this.statusIndex !== undefined ? this.issuer.statusListObject().get(this.statusIndex) : false,
          claims: CLAIM_ORDER.filter((c) => c in this.fullClaims!).map((c) => ({ name: c, value: this.fullClaims![c] })),
        }
      : null;

    return {
      claimOrder: CLAIM_ORDER,
      issuer: { name: ISSUER_NAME, did: this.issuer.did, didShort: short(this.issuer.did) },
      verifier: { name: VERIFIER_NAME, did: this.verifierDid, didShort: short(this.verifierDid) },
      trustRegistry: {
        version: this.registrySnapshot.version,
        entries: this.registrySnapshot.entries.map((e) => ({ name: e.name, role: e.role, didShort: short(e.did) })),
      },
      wallet: { credential: heldCredential },
      consentLog: { size: this.consentLog.size, root: this.consentLog.root(), lastProofOk: this.lastConsentProofOk ?? null },
      statusList: { size: this.issuer.statusListObject().size, revoked: revokedIndices },
      flags: {
        hasIssued: this.holderDidForIssuer !== undefined,
        hasPresented: this.lastDisclosed !== undefined,
        request: this.lastRequest
          ? { requested: this.lastRequest.requested.map((r) => r.claim), audience: this.lastRequest.audience, nonceShort: short(this.lastRequest.nonce, 12) }
          : null,
        disclosed: this.lastDisclosed ? this.disclosedClaimNames() : null,
        receiptLeafShort: this.lastReceiptLeafHex ? short(this.lastReceiptLeafHex, 20) : null,
      },
    };
  }

  private disclosedClaimNames(): string[] {
    const encoded = this.lastDisclosed?.disclosures[0] ?? [];
    const names: string[] = [];
    for (const enc of encoded) {
      try {
        const arr = JSON.parse(Buffer.from(enc, "base64url").toString("utf8")) as [string, string, unknown];
        if (Array.isArray(arr) && typeof arr[1] === "string") names.push(arr[1]);
      } catch {
        /* ignore */
      }
    }
    return names;
  }

  // ── Attacks (isolated actors; never touch the happy-path session) ─────────

  attack(kind: string): AttackResult {
    switch (kind) {
      case "forge":
        return this.attackForge();
      case "tamper":
        return this.attackTamper();
      case "replay":
        return this.attackReplay();
      case "revoked":
        return this.attackRevoked();
      case "expired":
        return this.attackExpired();
      case "forgeRequest":
        return this.attackForgeRequest();
      default:
        throw new DemoError(`unknown attack '${kind}'`);
    }
  }

  private attackForge(): AttackResult {
    const s = freshScenario(["degree"]);
    // Forge: claim the trusted issuer's DID, but sign with the ATTACKER's key.
    const attacker = createHolderKey();
    const packed = packSubject({ id: s.holder.did, degree: "PhD (forged)", clearance: "TOP SECRET" });
    const unsigned: VerifiableCredential = {
      "@context": ["https://www.w3.org/ns/credentials/v2"],
      type: ["VerifiableCredential", "UniversityDegreeCredential"],
      issuer: s.issuer.did,
      validFrom: new Date().toISOString(),
      credentialSubject: packed.subject,
      _sd_alg: packed.subject._sd_alg,
    };
    const proof = addProof(unsigned as unknown as Record<string, Json>, {
      seed: attacker.keyPair.secretKey,
      verificationMethod: attacker.verificationMethod,
      proofPurpose: "assertionMethod",
    });
    const forged: VerifiableCredential = { ...unsigned, proof };
    const vp = buildPresentation({
      holderDid: s.holder.did,
      holderSeed: s.holder.keyPair.secretKey,
      holderVerificationMethod: s.holder.verificationMethod,
      credentials: [forged],
      request: s.request,
    });
    const disclosed: DisclosedPresentation = { presentation: vp, disclosures: [packed.disclosures.map((d) => d.encoded)] };
    const res = verifyPresentation(disclosed, s.request, { trustRegistry: s.registry });
    return {
      kind: "forge",
      title: "Forge a credential from a trusted issuer",
      attempt: "Attacker sets issuer = trusted issuer DID, invents claims, signs with their OWN key.",
      rejected: !res.verified,
      reason: res.reason ?? "(unexpectedly accepted!)",
    };
  }

  private attackTamper(): AttackResult {
    const s = freshScenario(["degree"]);
    // Swap the disclosed value for a forged one the issuer never signed.
    const forgedDisclosure = packSubject({ id: s.holder.did, degree: "M.Tech (tampered)" }).disclosures[0]!.encoded;
    const disclosed: DisclosedPresentation = { presentation: s.disclosed.presentation, disclosures: [[forgedDisclosure]] };
    // requireStatus:false so the pipeline reaches the disclosure stage — this
    // attack is about digest checking, not revocation.
    const res = verifyPresentation(disclosed, s.request, { trustRegistry: s.registry, requireStatus: false });
    return {
      kind: "tamper",
      title: "Tamper with a disclosed claim",
      attempt: "Holder swaps the signed 'degree' disclosure for a made-up value.",
      rejected: !res.verified,
      reason: res.reason ?? "(unexpectedly accepted!)",
    };
  }

  private attackReplay(): AttackResult {
    const s = freshScenario(["degree"]);
    // A different verifier (different audience + nonce) receives the captured VP.
    const otherVerifier = createHolderKey();
    const otherRequest = buildPresentationRequest({
      verifierDid: otherVerifier.did,
      verifierSeed: otherVerifier.keyPair.secretKey,
      audience: "https://evil.example/steal",
      purpose: "replay",
      claims: [{ claim: "degree", purpose: "replay" }],
    });
    const res = verifyPresentation(s.disclosed, otherRequest, { trustRegistry: s.registry });
    return {
      kind: "replay",
      title: "Replay a presentation to a different verifier",
      attempt: "Capture a VP meant for verifier A, submit it to verifier B.",
      rejected: !res.verified,
      reason: res.reason ?? "(unexpectedly accepted!)",
    };
  }

  private attackRevoked(): AttackResult {
    const s = freshScenario(["degree"]);
    const statusList = new BitstringStatusList();
    statusList.set(s.statusIndex, true); // issuer revokes it
    const statusLists = new Map([[s.statusUrl, statusList]]);
    const res = verifyPresentation(s.disclosed, s.request, { trustRegistry: s.registry, statusLists, requireStatus: true });
    return {
      kind: "revoked",
      title: "Present a revoked credential",
      attempt: "Issuer flips the status bit; holder presents the same credential anyway.",
      rejected: !res.verified,
      reason: res.reason ?? "(unexpectedly accepted!)",
    };
  }

  private attackExpired(): AttackResult {
    const s = freshScenario(["degree"], -1); // request already expired
    const res = verifyPresentation(s.disclosed, s.request, { trustRegistry: s.registry });
    return {
      kind: "expired",
      title: "Use an expired presentation request",
      attempt: "Present against a request whose TTL has already passed.",
      rejected: !res.verified,
      reason: res.reason ?? "(unexpectedly accepted!)",
    };
  }

  private attackForgeRequest(): AttackResult {
    const verifier = createHolderKey();
    const wallet = new Wallet();
    const issuer = createHolderKey();
    const holderDid = wallet.didFor(issuer.did);
    const issued = issueCredential({
      issuerDid: issuer.did,
      issuerSeed: issuer.keyPair.secretKey,
      issuerVerificationMethod: issuer.verificationMethod,
      holderDid,
      types: ["UniversityDegreeCredential"],
      claims: { degree: "B.Tech" },
    });
    wallet.storeCredential(issued, holderDid);

    const request = buildPresentationRequest({
      verifierDid: verifier.did,
      verifierSeed: verifier.keyPair.secretKey,
      audience: "https://careers.demo/verify",
      purpose: "p",
      claims: [{ claim: "degree", purpose: "p" }],
    });
    // Attacker tampers the signed request in transit (redirect the audience).
    const tampered: PresentationRequest = { ...request, audience: "https://evil.example/callback" };

    let rejected = false;
    let reason = "(wallet responded to a forged request!)";
    try {
      wallet.respondToRequest(tampered);
    } catch (e) {
      rejected = true;
      reason = (e as Error).message;
    }
    return {
      kind: "forgeRequest",
      title: "Send the wallet a tampered request",
      attempt: "Man-in-the-middle rewrites the request's audience after it was signed.",
      rejected,
      reason,
    };
  }
}

interface Scenario {
  issuer: ReturnType<typeof createHolderKey>;
  holder: ReturnType<typeof createHolderKey>;
  verifier: ReturnType<typeof createHolderKey>;
  registry: TrustRegistryClient;
  request: PresentationRequest;
  disclosed: DisclosedPresentation;
  statusIndex: number;
  statusUrl: string;
}

/** A genuine, verifiable issuance→presentation over fresh actors, for attacks to perturb. */
function freshScenario(reveal: string[], ttlSeconds?: number): Scenario {
  const issuer = createHolderKey();
  const holder = createHolderKey();
  const verifier = createHolderKey();
  const statusUrl = "https://issuer.demo/status/1";
  const statusIndex = 0;

  const issued = issueCredential({
    issuerDid: issuer.did,
    issuerSeed: issuer.keyPair.secretKey,
    issuerVerificationMethod: issuer.verificationMethod,
    holderDid: holder.did,
    types: ["UniversityDegreeCredential"],
    claims: { degree: "B.Tech Computer Engineering", dateOfBirth: "2004-05-20", name: "Asha Verma", gpa: 8.7 },
    status: {
      id: `${statusUrl}#${statusIndex}`,
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: String(statusIndex),
      statusListCredential: statusUrl,
    },
  });

  const registry = new TrustRegistryClient({
    version: 1,
    updated: new Date().toISOString(),
    entries: [
      { did: issuer.did, name: ISSUER_NAME, role: "issuer" },
      { did: verifier.did, name: VERIFIER_NAME, role: "verifier" },
    ],
  });

  const request = buildPresentationRequest({
    verifierDid: verifier.did,
    verifierSeed: verifier.keyPair.secretKey,
    audience: AUDIENCE,
    purpose: "Confirm the candidate's credential",
    claims: reveal.map((c) => ({ claim: c, purpose: "Role eligibility" })),
    ...(ttlSeconds !== undefined ? { ttlSeconds } : {}),
  });

  const disclosed: DisclosedPresentation = {
    presentation: buildPresentation({
      holderDid: holder.did,
      holderSeed: holder.keyPair.secretKey,
      holderVerificationMethod: holder.verificationMethod,
      credentials: [issued.credential],
      request,
    }),
    disclosures: [selectDisclosures(issued.disclosures, reveal)],
  };

  return { issuer, holder, verifier, registry, request, disclosed, statusIndex, statusUrl };
}

/** A user-facing error whose message is safe to show in the UI (maps to HTTP 400). */
export class DemoError extends Error {}
