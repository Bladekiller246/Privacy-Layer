/**
 * Wallet core — the wallet's protocol logic, kept UI-agnostic so it is unit
 * testable in Node and reused by the React Native app and the e2e demo.
 *
 * Design points that mirror the docs:
 *  - PAIRWISE holder DID per relationship (02_ARCHITECTURE §3, anti-correlation).
 *  - Selective disclosure: reveal only the claims the (data-minimized) request
 *    asks for.
 *  - Every response mints a holder-signed consent receipt whose BLINDED hash is
 *    what gets logged (gap G5/G10).
 *  - Keys here are raw for testability; in the RN app they live in the Secure
 *    Enclave / StrongBox and are non-exportable (04_SECURITY_HARDENING V12/V15).
 */
import {
  createHolderKey,
  selectDisclosures,
  buildPresentation,
  createConsentReceipt,
  receiptLogLeafHex,
  verifyPresentationRequest,
  type HolderKey,
  type IssuedCredential,
  type VerifiableCredential,
  type Disclosure,
  type PresentationRequest,
  type ConsentReceipt,
  type VerifiablePresentation,
} from "@privacylayer/core";
import { buildAgeGteWitness, fieldFromString, type AgeGteWitness } from "@privacylayer/circuits/age-reference";
import { proveAgeGte, type AgeGteProof } from "@privacylayer/circuits/age-prover";

interface StoredCredential {
  credential: VerifiableCredential;
  disclosures: Disclosure[];
  /** the pairwise relationship this credential's holder DID belongs to */
  relationshipId: string;
}

export interface Relationship {
  id: string;
  counterpartyDid: string;
  holderKey: HolderKey;
}

export interface PresentationResponse {
  disclosed: {
    presentation: ReturnType<typeof buildPresentation>;
    disclosures: string[][];
  };
  receipt: ConsentReceipt;
  /** blinded hash to POST to the consent manager */
  receiptLogLeafHex: string;
}

export class Wallet {
  private readonly relationships = new Map<string, Relationship>();
  private readonly credentials: StoredCredential[] = [];

  /** Create (or fetch) the pairwise relationship for a given counterparty DID. */
  relationshipFor(counterpartyDid: string): Relationship {
    for (const r of this.relationships.values()) {
      if (r.counterpartyDid === counterpartyDid) return r;
    }
    const holderKey = createHolderKey();
    const rel: Relationship = { id: holderKey.did, counterpartyDid, holderKey };
    this.relationships.set(rel.id, rel);
    return rel;
  }

  /** The DID to hand an issuer/verifier — pairwise, never reused across parties. */
  didFor(counterpartyDid: string): string {
    return this.relationshipFor(counterpartyDid).holderKey.did;
  }

  storeCredential(issued: IssuedCredential, relationshipId: string): void {
    this.credentials.push({
      credential: issued.credential,
      disclosures: issued.disclosures,
      relationshipId,
    });
  }

  listCredentials(): VerifiableCredential[] {
    return this.credentials.map((c) => c.credential);
  }

  /**
   * Respond to a verifier's presentation request: choose a credential that can
   * satisfy the requested (non-predicate) claims, disclose ONLY those claims,
   * bind to the request nonce+audience, and mint a consent receipt.
   */
  respondToRequest(request: PresentationRequest, purpose = request.purpose): PresentationResponse {
    // Authenticate the request BEFORE disclosing anything: its Ed25519 proof
    // must verify against the verifier DID it claims. This rejects tampered
    // requests (swapped claims/audience/purpose) and impersonated verifiers, so
    // the wallet never leaks claims or signs a consent receipt off a forgery.
    const authentic = verifyPresentationRequest(request);
    if (!authentic.verified) {
      throw new Error(`refusing to respond to an unauthenticated presentation request: ${authentic.reason}`);
    }

    const rel = this.relationshipFor(request.verifier);
    const wantedClaims = request.requested.filter((r) => !r.predicate).map((r) => r.claim);

    const chosen = this.credentials.find((c) =>
      wantedClaims.every((claim) => c.disclosures.some((d) => d.claim === claim)),
    );
    if (!chosen) throw new Error("no credential satisfies the requested claims");

    const disclosures = selectDisclosures(chosen.disclosures, wantedClaims);
    const presentation = buildPresentation({
      holderDid: rel.holderKey.did,
      holderSeed: rel.holderKey.keyPair.secretKey,
      holderVerificationMethod: rel.holderKey.verificationMethod,
      credentials: [chosen.credential],
      request,
    });

    const receipt = createConsentReceipt({
      action: "grant",
      holder: rel.holderKey.did,
      verifier: request.verifier,
      purpose,
      claims: request.requested.map((r) => r.claim),
      holderSeed: rel.holderKey.keyPair.secretKey,
    });

    return {
      disclosed: { presentation, disclosures: [disclosures] },
      receipt,
      receiptLogLeafHex: receiptLogLeafHex(receipt),
    };
  }

  /**
   * DID Auth login response (@privacylayer/login-sdk's counterpart): prove
   * control of the DID for this relationship by signing the RP's challenge,
   * with NO credential disclosure. Authentication is deliberately separate
   * from authorization — this proves "I control this key," not "I hold
   * attribute X"; the latter is respondToRequest()'s job, as a distinct,
   * later request if the RP actually needs one.
   *
   * Same discipline as respondToRequest(): the challenge is authenticated
   * BEFORE the wallet signs anything, so a tampered or forged challenge is
   * refused rather than silently answered.
   */
  didAuthRespond(request: PresentationRequest): VerifiablePresentation {
    const authentic = verifyPresentationRequest(request);
    if (!authentic.verified) {
      throw new Error(`refusing to respond to an unauthenticated login challenge: ${authentic.reason}`);
    }
    const rel = this.relationshipFor(request.verifier);
    return buildPresentation({
      holderDid: rel.holderKey.did,
      holderSeed: rel.holderKey.keyPair.secretKey,
      holderVerificationMethod: rel.holderKey.verificationMethod,
      credentials: [],
      request,
    });
  }

  /**
   * Build the witness for the age_gte ZK proof (Rail B). The actual Groth16
   * proof is generated by the native prover (mopro/rapidsnark) from this
   * witness; here we produce the exact inputs it consumes.
   */
  ageProofWitness(
    counterpartyDid: string,
    dob: Date,
    thresholdYears: number,
    request: PresentationRequest,
    today = new Date(),
  ): AgeGteWitness {
    void counterpartyDid;
    // Derive nonce/audience field elements from the request (decimal strings).
    // fieldFromString lives in @privacylayer/circuits, not here, because the
    // VERIFIER must independently recompute the exact same mapping to check
    // the proof's public signals are bound to ITS OWN request — two separate
    // implementations of this function could silently drift apart.
    const nonce = fieldFromString(request.nonce);
    const audienceHash = fieldFromString(request.audience);
    return buildAgeGteWitness(dob, today, thresholdYears, nonce, audienceHash);
  }

  /**
   * Generate a real Groth16 age>=threshold proof (Node/reference prover —
   * see @privacylayer/circuits/age-prover; production mobile wallets use a
   * native prover instead, but must agree with this exact witness/output
   * shape). The hidden DOB never leaves this call; only the proof and public
   * signals (cutoffDays, nonce, audienceHash, and the boolean result) do.
   */
  async proveAgeGte(
    counterpartyDid: string,
    dob: Date,
    thresholdYears: number,
    request: PresentationRequest,
    today = new Date(),
  ): Promise<AgeGteProof> {
    const witness = this.ageProofWitness(counterpartyDid, dob, thresholdYears, request, today);
    return proveAgeGte(witness);
  }
}
