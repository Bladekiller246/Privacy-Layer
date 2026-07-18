/**
 * Native secure-keystore bridge (interface).
 *
 * The real implementation is a native module (Kotlin/Swift) that generates keys
 * inside Android StrongBox / iOS Secure Enclave with
 * `setUserAuthenticationRequired(true)` — the OS enforces the biometric gate at
 * the KEY level, not the UI (04_SECURITY_HARDENING V12/V15). Keys are
 * non-exportable: the app can request signatures but never sees private bytes.
 */
export interface SecureKeystore {
  /** Create a non-exportable key; returns the raw public key + an opaque handle. */
  generateKey(alias: string): Promise<{ publicKey: Uint8Array; handle: string }>;
  /** Sign `message`; the OS prompts for biometrics before releasing the signature. */
  sign(handle: string, message: Uint8Array): Promise<Uint8Array>;
  /** Hardware attestation proving the key lives in StrongBox/Secure Enclave. */
  attest(handle: string, challenge: Uint8Array): Promise<Uint8Array>;
  /** Whether this device offers hardware-backed key storage. */
  isHardwareBacked(): Promise<boolean>;
}

/**
 * A software fallback is intentionally NOT provided for high-assurance
 * credentials — issuers refuse software-only keystores at issuance time
 * (attestation check). Low-assurance credentials may use an Askar-encrypted
 * store gated by device biometrics.
 */
export const KEYSTORE_NOTE =
  "Wire this to react-native-keychain / expo-secure-store + a custom StrongBox/Enclave module.";
