/**
 * @privacylayer/core — protocol + crypto primitives for PrivacyLayer.
 *
 * Zero runtime dependencies: everything is built on Node's built-in `crypto`
 * and `zlib`. The BBS+ unlinkable rail (production default, gap G1) plugs into
 * the same DataIntegrity / presentation interfaces exposed here.
 */

// Crypto primitives
export * from "./crypto/encoding.js";
export * from "./crypto/hash.js";
export * from "./crypto/entropy.js";
export * from "./crypto/ed25519.js";
export * from "./crypto/p256.js";
export * from "./crypto/aead.js";
export * from "./crypto/constantTime.js";
export { canonicalize } from "./crypto/canonicalize.js";
export type { Json } from "./crypto/canonicalize.js";

// DID
export * from "./did/didKey.js";
export * from "./did/didWeb.js";
export * from "./did/multikey.js";

// Verifiable Credentials
export * from "./vc/types.js";
export * from "./vc/dataIntegrity.js";
export * from "./vc/selectiveDisclosure.js";
export * from "./vc/issue.js";
export * from "./vc/verify.js";

// Merkle transparency log
export * from "./merkle/merkleTree.js";

// Status list (revocation)
export * from "./status/statusList.js";

// Consent
export * from "./consent/receipt.js";

// Presentation exchange
export * from "./presentation/openid4vp.js";

// Device loss & recovery (10_DEVICE_LOSS_AND_RECOVERY)
export * from "./recovery/policy.js";
export * from "./recovery/rotation.js";

export const CORE_VERSION = "0.1.0";
