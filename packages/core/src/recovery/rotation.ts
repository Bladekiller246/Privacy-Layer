/**
 * DID rotation — moving an account to a new device key without ever moving the
 * old one (10_DEVICE_LOSS_AND_RECOVERY §3.3).
 *
 * The device key is generated inside secure hardware and is non-exportable, so
 * "transfer the key to the new phone" is not merely unimplemented, it is
 * impossible by design. What moves instead is AUTHORITY: a statement, signed by
 * an authority the counterparty already stored, saying "this account's key is
 * now X".
 *
 * Who may sign, and what it costs:
 *   - an authorised device  -> effective IMMEDIATELY. Holding a working device
 *     is already authentication; this is a phone upgrade, not a recovery.
 *   - the offline recovery key, or >= threshold guardians -> effective after
 *     the policy's `delayHours`, during which every registered device is
 *     notified and any of them can veto. That window is what stops a thief who
 *     has gathered guardian approvals.
 */
import { canonicalize, type Json } from "../crypto/canonicalize.js";
import { utf8, base58btcEncode, base58btcDecode } from "../crypto/encoding.js";
import { ed25519Sign, ed25519Verify } from "../crypto/ed25519.js";
import { decodeDidKey } from "../did/didKey.js";
import { isAuthorisedDevice, type RecoveryPolicy } from "./policy.js";

export const ROTATION_VERSION = "PL-Rotation-1.0";

export interface RotationProof {
  /** DID of the signer — a device, the recovery key, or a guardian */
  signer: string;
  /** z-base58btc Ed25519 signature over the canonicalized statement (proofs excluded) */
  proofValue: string;
}

export interface RotationStatement {
  version: typeof ROTATION_VERSION;
  type: "DidRotation";
  /** the account being recovered — must equal the stored policy's `subject` */
  oldDid: string;
  /** the new device's DID */
  newDid: string;
  /** pins the policy this statement was built against */
  policyVersion: number;
  /** counterparty-issued, single-use */
  nonce: string;
  /** the counterparty this statement may be presented to */
  audience: string;
  issuedAt: string;
  proofs: RotationProof[];
}

export interface NewRotationStatementParams {
  oldDid: string;
  newDid: string;
  policyVersion: number;
  nonce: string;
  audience: string;
  issuedAt?: string;
}

/** Build the unsigned statement. Signatures are added one signer at a time. */
export function createRotationStatement(params: NewRotationStatementParams): RotationStatement {
  return {
    version: ROTATION_VERSION,
    type: "DidRotation",
    oldDid: params.oldDid,
    newDid: params.newDid,
    policyVersion: params.policyVersion,
    nonce: params.nonce,
    audience: params.audience,
    issuedAt: params.issuedAt ?? new Date().toISOString(),
    proofs: [],
  };
}

function rotationSigningBytes(s: RotationStatement): Uint8Array {
  const { proofs, ...rest } = s;
  void proofs;
  return utf8(canonicalize(rest as unknown as Json));
}

/**
 * Append one signature. Guardians sign independently and out of band — each
 * signs the same bytes, so no guardian needs to see another's signature and no
 * coordinator is required to collect them in order.
 */
export function signRotationStatement(
  statement: RotationStatement,
  signer: string,
  signerSeed: Uint8Array,
): RotationStatement {
  const proofValue = `z${base58btcEncode(ed25519Sign(signerSeed, rotationSigningBytes(statement)))}`;
  return { ...statement, proofs: [...statement.proofs, { signer, proofValue }] };
}

export type RotationAuthority = "device" | "recoveryKey" | "guardians";

export interface VerifyRotationOptions {
  /** the nonce this counterparty issued for this attempt (single-use — the caller tracks that) */
  nonce: string;
  /** this counterparty's audience identifier */
  audience: string;
  at?: Date;
  /** reject statements older than this (default 900s) */
  maxAgeSeconds?: number;
}

export interface VerifyRotationResult {
  verified: boolean;
  reason?: string;
  /** which authority satisfied the policy */
  authority?: RotationAuthority;
  /** when the counterparty may switch the account over to `newDid` */
  effectiveAt?: string;
  /** signers whose signatures verified and who are named by the policy */
  acceptedSigners?: string[];
}

/**
 * Verify a rotation statement against the policy the counterparty has STORED.
 *
 * Every check below exists for a specific attack:
 *   - `policyVersion` pinning: a statement built against a superseded policy
 *     (e.g. one that still lists a guardian since removed) is stale, not merely
 *     suspicious.
 *   - nonce + audience: a rotation collected for one counterparty cannot be
 *     replayed at another, exactly as with presentations.
 *   - de-duplication by signer: one guardian signing twice must not reach a
 *     threshold of two.
 *   - signers not named in the policy are ignored entirely, so padding a
 *     statement with unknown signatures cannot help.
 */
export function verifyRotationStatement(
  statement: RotationStatement,
  policy: RecoveryPolicy,
  options: VerifyRotationOptions,
): VerifyRotationResult {
  const at = options.at ?? new Date();

  if (statement.version !== ROTATION_VERSION || statement.type !== "DidRotation") {
    return { verified: false, reason: "unsupported rotation statement type" };
  }
  if (statement.policyVersion !== policy.policyVersion) {
    return {
      verified: false,
      reason: `stale policyVersion: statement pins ${statement.policyVersion}, stored policy is ${policy.policyVersion}`,
    };
  }
  if (statement.nonce !== options.nonce) {
    return { verified: false, reason: "nonce mismatch (possible replay)" };
  }
  if (statement.audience !== options.audience) {
    return { verified: false, reason: "audience mismatch (statement was collected for another party)" };
  }
  if (statement.oldDid !== policy.subject) {
    return { verified: false, reason: "oldDid is not the subject of this policy" };
  }
  if (statement.newDid === statement.oldDid) {
    return { verified: false, reason: "newDid must differ from oldDid" };
  }
  try {
    decodeDidKey(statement.newDid);
  } catch (e) {
    return { verified: false, reason: `newDid is not a resolvable did:key: ${(e as Error).message}` };
  }

  const ageSeconds = (at.getTime() - new Date(statement.issuedAt).getTime()) / 1000;
  if (Number.isNaN(ageSeconds)) return { verified: false, reason: "issuedAt is not a valid timestamp" };
  if (ageSeconds > (options.maxAgeSeconds ?? 900)) {
    return { verified: false, reason: "rotation statement has expired" };
  }

  const bytes = rotationSigningBytes(statement);
  const valid = new Set<string>();
  for (const proof of statement.proofs) {
    if (valid.has(proof.signer)) continue; // one signer, one vote
    if (!proof.proofValue?.startsWith("z")) continue;
    let key: Uint8Array;
    try {
      key = decodeDidKey(proof.signer);
    } catch {
      continue;
    }
    if (ed25519Verify(key, bytes, base58btcDecode(proof.proofValue.slice(1)))) valid.add(proof.signer);
  }
  if (!valid.size) return { verified: false, reason: "no valid signatures on the rotation statement" };

  const devices = [...valid].filter((s) => isAuthorisedDevice(policy, s));
  if (devices.length) {
    // An authorised device is already authenticated: this is an upgrade, not a
    // recovery, so there is nothing to wait for.
    return { verified: true, authority: "device", effectiveAt: at.toISOString(), acceptedSigners: devices };
  }

  const delayed = new Date(at.getTime() + policy.delayHours * 3600_000).toISOString();

  if (policy.recoveryKey && valid.has(policy.recoveryKey)) {
    return { verified: true, authority: "recoveryKey", effectiveAt: delayed, acceptedSigners: [policy.recoveryKey] };
  }

  const guardians = [...valid].filter((s) => policy.guardians?.includes(s));
  const threshold = policy.threshold ?? Infinity;
  if (guardians.length >= threshold) {
    return { verified: true, authority: "guardians", effectiveAt: delayed, acceptedSigners: guardians.sort() };
  }

  return {
    verified: false,
    reason: policy.guardians?.length
      ? `insufficient authority: ${guardians.length} of ${policy.threshold} required guardian signatures, and no device or recovery key signed`
      : "insufficient authority: no authorised device, recovery key, or guardian signed",
  };
}

/**
 * The policy a counterparty stores once a rotation takes effect: the account
 * keeps its identity, the lost device loses its authority.
 *
 * The old DID is REMOVED rather than kept alongside the new one — a thief who
 * still holds the phone must lose access at the moment recovery completes,
 * which is the entire point of the exercise.
 */
export function applyRotation(policy: RecoveryPolicy, statement: RotationStatement): RecoveryPolicy {
  const devices = [
    ...new Set([...policy.devices.filter((d) => d !== statement.oldDid), statement.newDid]),
  ].sort();
  return {
    ...policy,
    subject: statement.newDid,
    devices,
    policyVersion: policy.policyVersion + 1,
    issuedAt: statement.issuedAt,
    // The rotated policy is no longer device-signed; the counterparty holds it
    // as the outcome of a verified rotation, so any stale signature must go.
    signer: undefined,
    proofValue: undefined,
  };
}
