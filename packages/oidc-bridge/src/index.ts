/**
 * @privacylayer/oidc-bridge
 *
 * Makes PrivacyLayer consumable by software that has never heard of it: to a
 * relying party this is an ordinary OpenID Connect provider, so integrating is
 * "add an identity provider" rather than "adopt decentralized identity".
 *
 * See docs/13_INTEGRATION_ARCHITECTURE.md §3 for the design, and in particular
 * §3.3 for the five rules that stop the bridge becoming a surveillance point.
 */
export * from "./bridge.js";
export * from "./ppid.js";
export * from "./jwt.js";
export * from "./store.js";
