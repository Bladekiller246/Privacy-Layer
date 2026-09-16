/**
 * Recovery policy — what a counterparty (relying party or issuer) stores so a
 * holder can survive losing a device (10_DEVICE_LOSS_AND_RECOVERY §3.1–3.2).
 *
 * The problem this solves is NOT credential recovery — an issuer can always
 * re-issue a degree. It is DID-Auth accounts, where the holder's key IS the
 * account: there is no issuer, so a lost key means a permanently lost login
 * unless some OTHER authority was registered in advance.
 *
 * A policy names up to three such authorities, deliberately independent so
 * they cover each other's failure modes:
 *   - `devices`     — every device the holder controls (the cheapest answer:
 *                     with a second device, loss is a non-event)
 *   - `recoveryKey` — an offline key (written mnemonic / hardware token)
 *   - `guardians`   — m-of-n contacts
 *
 * The account identifier is `subject`, NOT whichever device DID happens to be
 * signing. That indirection is the whole point: devices come and go, the
 * account does not.
 */
import { canonicalize, type Json } from "../crypto/canonicalize.js";
import { utf8, base58btcEncode, base58btcDecode } from "../crypto/encoding.js";
import { ed25519Sign, ed25519Verify } from "../crypto/ed25519.js";
import { decodeDidKey } from "../did/didKey.js";

export const RECOVERY_POLICY_VERSION = "PL-Recovery-1.0";

export interface RecoveryPolicy {
  version: typeof RECOVERY_POLICY_VERSION;
  /** stable account identifier — what the counterparty keys the account on */
  subject: string;
  /** every authorised device DID; MUST be non-empty and contain `subject` */
  devices: string[];
  /** offline recovery public key, as a did:key */
  recoveryKey?: string;
  /** guardian DIDs (did:key) */
  guardians?: string[];
  /** how many guardian signatures a recovery needs */
  threshold?: number;
  /** veto window for anything that weakens the policy, or recovers without a device */
  delayHours: number;
  /** monotonic; a rotation statement pins this so a stale one cannot be replayed */
  policyVersion: number;
  issuedAt: string;
  /** the authorised device DID that signed this policy */
  signer?: string;
  /** z-base58btc Ed25519 signature by `signer` */
  proofValue?: string;
}

export interface NewRecoveryPolicyParams {
  subject: string;
  devices?: string[];
  recoveryKey?: string;
  guardians?: string[];
  threshold?: number;
  delayHours?: number;
  policyVersion?: number;
  issuedAt?: string;
  /** must be a device listed in `devices` (defaults to `subject`) */
  signer?: string;
  signerSeed: Uint8Array;
}

function policySigningBytes(p: RecoveryPolicy): Uint8Array {
  const { proofValue, ...rest } = p;
  void proofValue;
  return utf8(canonicalize(rest as unknown as Json));
}

/** Sort + de-duplicate so canonicalization is order-independent. */
function normalized(list: readonly string[]): string[] {
  return [...new Set(list)].sort();
}

export function createRecoveryPolicy(params: NewRecoveryPolicyParams): RecoveryPolicy {
  const devices = normalized(params.devices ?? [params.subject]);
  if (!devices.includes(params.subject)) {
    throw new Error("recovery policy: `devices` must include `subject`");
  }
  const signer = params.signer ?? params.subject;
  if (!devices.includes(signer)) {
    throw new Error("recovery policy: signer must be one of `devices`");
  }
  if (params.guardians && params.threshold === undefined) {
    throw new Error("recovery policy: `guardians` requires a `threshold`");
  }
  if (params.threshold !== undefined) {
    const n = params.guardians?.length ?? 0;
    if (params.threshold < 1 || params.threshold > n) {
      throw new Error(`recovery policy: threshold ${params.threshold} is not satisfiable by ${n} guardian(s)`);
    }
  }

  const policy: RecoveryPolicy = {
    version: RECOVERY_POLICY_VERSION,
    subject: params.subject,
    devices,
    delayHours: params.delayHours ?? 48,
    policyVersion: params.policyVersion ?? 1,
    issuedAt: params.issuedAt ?? new Date().toISOString(),
    signer,
    ...(params.recoveryKey ? { recoveryKey: params.recoveryKey } : {}),
    ...(params.guardians ? { guardians: normalized(params.guardians) } : {}),
    ...(params.threshold !== undefined ? { threshold: params.threshold } : {}),
  };
  policy.proofValue = `z${base58btcEncode(ed25519Sign(params.signerSeed, policySigningBytes(policy)))}`;
  return policy;
}

export interface VerifyResult {
  verified: boolean;
  reason?: string;
}

/**
 * Structural + signature check on a policy taken at face value.
 *
 * SECURITY: the signature must come from a device the policy ITSELF lists.
 * That is trust-on-first-use, and it is only meaningful for the FIRST policy a
 * counterparty sees — a self-signed policy proves nothing about later ones,
 * which is why every subsequent version must go through `verifyPolicyUpdate`
 * against the stored copy.
 */
export function verifyRecoveryPolicy(policy: RecoveryPolicy): VerifyResult {
  if (policy.version !== RECOVERY_POLICY_VERSION) {
    return { verified: false, reason: `unsupported policy version ${policy.version}` };
  }
  if (!Number.isInteger(policy.policyVersion) || policy.policyVersion < 1) {
    return { verified: false, reason: "policyVersion must be a positive integer" };
  }
  if (!policy.devices.length) return { verified: false, reason: "policy authorises no devices" };
  if (!policy.devices.includes(policy.subject)) {
    return { verified: false, reason: "`devices` must include `subject`" };
  }
  if (policy.threshold !== undefined) {
    const n = policy.guardians?.length ?? 0;
    if (policy.threshold < 1 || policy.threshold > n) {
      return { verified: false, reason: `threshold ${policy.threshold} is not satisfiable by ${n} guardian(s)` };
    }
  }
  if (policy.guardians?.length && policy.threshold === undefined) {
    return { verified: false, reason: "`guardians` requires a `threshold`" };
  }
  if (!(policy.delayHours >= 0)) return { verified: false, reason: "delayHours must be >= 0" };
  if (!policy.signer || !policy.proofValue?.startsWith("z")) {
    return { verified: false, reason: "policy is unsigned" };
  }
  if (!policy.devices.includes(policy.signer)) {
    return { verified: false, reason: "policy signer is not one of its own `devices`" };
  }

  let signerKey: Uint8Array;
  try {
    signerKey = decodeDidKey(policy.signer);
  } catch (e) {
    return { verified: false, reason: `cannot resolve signer DID: ${(e as Error).message}` };
  }
  const ok = ed25519Verify(signerKey, policySigningBytes(policy), base58btcDecode(policy.proofValue.slice(1)));
  return ok ? { verified: true } : { verified: false, reason: "policy signature invalid" };
}

/** Is `did` currently authorised to act as this account? */
export function isAuthorisedDevice(policy: RecoveryPolicy, did: string): boolean {
  return policy.devices.includes(did);
}

export interface PolicyUpdateResult extends VerifyResult {
  /**
   * When the update may be applied. Immediate for purely additive changes;
   * `delayHours` in the future for anything that removes an authority, so the
   * holder can veto from a device that still works.
   */
  effectiveAt?: string;
  /** true when the change removes a device or alters the recovery anchors */
  sensitive?: boolean;
  /**
   * true when the change only REMOVES recovery authority (revoking a lost
   * recovery key or guardian). Such updates apply immediately — see
   * `strictlyReducesRecoveryAuthority`.
   */
  strengthening?: boolean;
}

/**
 * Verify a proposed replacement for a stored policy.
 *
 * THE ATTACK THIS EXISTS FOR: a thief holding an unlocked phone rewrites the
 * policy — swapping in their own guardians, dropping the owner's other devices,
 * or setting `delayHours` to 0 — and every other control in the recovery design
 * becomes bypassable. So a "sensitive" update is delayed and notified exactly
 * like a recovery, and the delay applied is the one in the CURRENT stored
 * policy, never the one proposed by the update. An attacker cannot shorten
 * their own veto window.
 */
export function verifyPolicyUpdate(
  next: RecoveryPolicy,
  current: RecoveryPolicy,
  at: Date = new Date(),
): PolicyUpdateResult {
  const shape = verifyRecoveryPolicy(next);
  if (!shape.verified) return shape;

  if (next.subject !== current.subject) {
    return { verified: false, reason: "a policy update cannot change `subject` (that is a rotation)" };
  }
  if (next.policyVersion !== current.policyVersion + 1) {
    return {
      verified: false,
      reason: `policyVersion must be exactly ${current.policyVersion + 1}, got ${next.policyVersion}`,
    };
  }
  // Authority to update comes from the STORED policy — otherwise an update
  // could authorise itself by listing the attacker's device.
  if (!next.signer || !isAuthorisedDevice(current, next.signer)) {
    return { verified: false, reason: "update is not signed by a device authorised in the current policy" };
  }

  const removedDevice = current.devices.some((d) => !next.devices.includes(d));
  const anchorsChanged =
    next.recoveryKey !== current.recoveryKey ||
    next.threshold !== current.threshold ||
    JSON.stringify(next.guardians ?? []) !== JSON.stringify(current.guardians ?? []) ||
    next.delayHours !== current.delayHours;

  // A change that only ever REMOVES ways to recover this account is applied
  // immediately, even though it touches the anchors. See
  // `strictlyReducesRecoveryAuthority` for why that is safe.
  const strengthening = strictlyReducesRecoveryAuthority(next, current);
  const sensitive = removedDevice || (anchorsChanged && !strengthening);

  const effectiveAt = sensitive
    ? new Date(at.getTime() + current.delayHours * 3600_000).toISOString()
    : at.toISOString();
  return { verified: true, sensitive, strengthening, effectiveAt };
}

/**
 * Does this update do nothing but take recovery authority AWAY?
 *
 * THE PROBLEM THIS SOLVES: the offline recovery key is meant to live on
 * something physical — a card in a drawer, a second phone (docs/14 §6). When
 * that object is lost or stolen, the owner needs to revoke it. But removing it
 * changes the recovery anchors, so under a naive rule the removal is
 * "sensitive" and waits out `delayHours` — during which the thief holding the
 * card can start their own recovery. Victim and thief end up in a race, which
 * is precisely the situation the delay was supposed to prevent.
 *
 * WHY IMMEDIATE IS SAFE HERE: `verifyPolicyUpdate` has already established that
 * this update is signed by a device listed in the CURRENT stored policy. A
 * thief who holds only the recovery key holds no device key, so they cannot
 * produce such an update at all. The only party who can is one who already
 * holds device-level authority — and shrinking the set of things that can
 * recover the account cannot be used to seize it.
 *
 * The asymmetry, stated plainly: **weakening waits, strengthening does not.**
 *
 * Every condition below is required, and each one is a way the change could be
 * an escalation wearing a removal's clothes:
 *  - no device removed        — removing the owner's other phone is how a thief
 *                               takes away the ability to veto
 *  - recoveryKey not SWAPPED  — substituting the attacker's own key is an
 *                               escalation; only present -> absent counts
 *  - no guardian added        — adding a confederate is an escalation
 *  - threshold not lowered    — lowering it makes the remaining guardians
 *                               easier to use
 *  - delayHours not lowered   — that is the veto window itself
 *  - something actually removed — otherwise this is a no-op, not a reduction
 */
function strictlyReducesRecoveryAuthority(next: RecoveryPolicy, current: RecoveryPolicy): boolean {
  // No device may be removed by a fast-path update.
  if (current.devices.some((d) => !next.devices.includes(d))) return false;

  // The recovery key may be dropped, but never exchanged for a different one.
  const recoveryKeyRemoved = !!current.recoveryKey && !next.recoveryKey;
  const recoveryKeyUnchanged = next.recoveryKey === current.recoveryKey;
  if (!recoveryKeyRemoved && !recoveryKeyUnchanged) return false;

  const currentGuardians = current.guardians ?? [];
  const nextGuardians = next.guardians ?? [];
  // No guardian may be added.
  if (nextGuardians.some((g) => !currentGuardians.includes(g))) return false;
  const guardiansRemoved = currentGuardians.some((g) => !nextGuardians.includes(g));

  // The bar for guardian recovery may rise, never fall. Dropping guardians
  // entirely takes `threshold` with them, which is a removal, not a lowering.
  if (nextGuardians.length > 0) {
    const currentThreshold = current.threshold ?? Number.POSITIVE_INFINITY;
    const nextThreshold = next.threshold ?? Number.POSITIVE_INFINITY;
    if (nextThreshold < currentThreshold) return false;
  }

  // The veto window may grow, never shrink.
  if (next.delayHours < current.delayHours) return false;

  // Finally: something must actually have been given up.
  return recoveryKeyRemoved || guardiansRemoved;
}
