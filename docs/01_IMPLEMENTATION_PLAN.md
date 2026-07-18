# PrivacyLayer — Implementation Plan (Production Track)

> Extends the deck's 12-week prototype roadmap into a **24-week production plan** with security gates.
> Architecture: [02_ARCHITECTURE.md](02_ARCHITECTURE.md) · Stack: [05_TECH_STACK.md](05_TECH_STACK.md) ·
> Security gates: [04_SECURITY_HARDENING.md §7](04_SECURITY_HARDENING.md) · Research basis: [03_RESEARCH_SURVEY.md](03_RESEARCH_SURVEY.md)

---

## 0. Objectives & success criteria

| Objective | Measurable criterion |
|---|---|
| O1 Unlinkable credential presentation | Two presentations of the same VC to two verifiers share zero correlatable cryptographic material (BBS+ rail, pairwise DIDs) |
| O2 Predicate proof (age ≥ 18) | End-to-end < 5 s on a ≥3 GB-RAM Android device; verifier learns only `true/false` |
| O3 Zero server-side PII | Independent audit confirms no PII in platform DB/logs/chain |
| O4 DPDP Act 2023 alignment | Consent artifact + revocation + audit surface mapped clause-by-clause; DPIA complete |
| O5 Issuer/verifier integration cost | New credential schema in < 1 day; verifier SDK integration ≤ 10 lines + config |
| O6 Recovery without custody | Lost-device drill: guardian-approved re-issuance completes < 48 h, no key reconstruction anywhere |
| O7 Pilot | 50 students, 2 issuers (KJ Somaiya + RAIT), 2 placement companies; ≥ 90% task-success rate in instrumented UX tests |

## 1. Workstreams

- **WS-A Crypto & Circuits** — BBS+ rail, circom circuits, ceremony, key pinning
- **WS-B Wallet** — RN app on Bifold/Credo, native keystore modules, mopro proving, consent UX
- **WS-C Issuer/Verifier** — NestJS issuer, OpenID4VCI/VP endpoints, verifier SDK, status lists
- **WS-D Platform** — trust registry, consent manager + transparency log, anchor contract, infra/IaC
- **WS-E Security & Compliance** — threat modeling, CI gates, audits, DPDP/DPIA, incident runbooks
- **WS-F Pilot & GTM** — issuer onboarding, pilot ops, metrics

## 2. Phase plan (24 weeks)

### Phase 0 — Foundations & Security Groundwork (W1–W4)
| # | Task | WS | Exit criteria |
|---|---|---|---|
| 0.1 | Monorepo, CI skeleton, IaC bootstrap (dev cluster, Amoy access) | D | Green pipeline incl. Semgrep/CodeQL/SBOM |
| 0.2 | STRIDE + LINDDUN workshop on v2 architecture; risk register opened | E | Signed-off threat model (04 §1–§2 as baseline) |
| 0.3 | Credo-TS spike: did:key/did:webvh, VC 2.0 issue/verify happy path | A/C | CLI demo: issue + verify BBS+ VC |
| 0.4 | circom `age_gte` circuit v0 + Circomspect/Picus/zkFuzz wired into CI | A | Circuit CI gate blocking on findings |
| 0.5 | Native keystore spike (StrongBox/Enclave, key-level biometrics) | B | Signed challenge from non-exportable key on real devices |
| 0.6 | DPDP clause mapping + DPIA draft; data-residency decision (India region) | E | Compliance matrix v1 |
| **M0** | **Gate:** threat model approved, circuit CI live, enclave keys proven | | |

### Phase 1 — Core Protocol (W5–W10)
| # | Task | WS | Exit criteria |
|---|---|---|---|
| 1.1 | Issuer service: OpenID4VCI, HSM/KMS signing, status-list allocation | C | VC issued to wallet over OpenID4VCI |
| 1.2 | Wallet: Askar storage, pairwise DID management, credential UI | B | Credential lifecycle on device |
| 1.3 | BBS+ derived-proof presentation over OpenID4VP (nonce/aud bound) | A/B/C | Unlinkability test: two presentations, zero shared identifiers |
| 1.4 | Groth16 rail: mopro/rapidsnark integration; nonce+aud as public inputs | A/B | age≥18 proof < 5 s on mid-tier device; replay test fails closed |
| 1.5 | Bitstring Status List publish + CDN mirror + wallet prefetch | C/D | Revoked VC rejected offline within list TTL |
| 1.6 | Trust registry v1 (signed JSON, did:webvh) + SDK check | D | Unknown-issuer presentation rejected |
| **M1** | **Gate:** E2E issue → present (both rails) → verify, all offline-capable | | |

### Phase 2 — Consent, Anchoring, Recovery (W11–W16)
| # | Task | WS | Exit criteria |
|---|---|---|---|
| 2.1 | Consent manager + Merkle transparency log; receipts in wallet | D/B | Inclusion proof verifiable against local root |
| 2.2 | Anchor contract (Foundry, Slither, audit) on Amoy; hourly root anchoring | D | On-chain data = roots/version hashes only (O3 check) |
| 2.3 | Guardian recovery: FROST threshold approval, 48 h delay, revoke + re-issue flow | A/B/C | Lost-device drill passes (O6) |
| 2.4 | Verifier SDK v1 to npm (private): request builder w/ purpose-per-claim, verify, registry+status | C | 10-line integration in sample app |
| 2.5 | Phase-2 MPC ceremony dry-run (internal) + transcript verification tooling | A/E | `zkey verify` reproducible by third party |
| 2.6 | SD-JWT VC interop export (flagged linkable in UX) | A/B | EUDI-style verifier accepts export |
| **M2** | **Gate:** consent/audit/recovery complete; zero-PII audit (internal) passes | | |

### Phase 3 — Hardening & External Audits (W17–W20)
| # | Task | WS | Exit criteria |
|---|---|---|---|
| 3.1 | Public phase-2 ceremony (≥20 contributors, drand beacon); vkey pinning in wallet/SDK/registry | A/E | Published, verifiable transcripts |
| 3.2 | External audits: crypto protocol, circuits, mobile pentest, anchor contract | E | All criticals/highs fixed & retested |
| 3.3 | Mobile hardening: Play Integrity/App Attest, root-detection policy, repro builds | B/E | MobSF/Frida test suite green |
| 3.4 | Incident runbooks + tabletop: issuer-key compromise, mass revocation, wallet CVE | E | Tabletop completed with issuers |
| 3.5 | Performance: proving benchmarks across device tiers; low-RAM fallback to Rail A | A/B | Documented device floor + graceful degradation |
| **M3** | **Gate:** audit sign-offs; production keys generated in HSM ceremony | | |

### Phase 4 — Pilot & Production (W21–W24)
| # | Task | WS | Exit criteria |
|---|---|---|---|
| 4.1 | Issuer onboarding: KJ Somaiya + RAIT degree credentials (warm-intro GTM kept from deck) | F/C | 2 live issuers |
| 4.2 | Pilot: 50 students, 2 placement companies; instrumented UX metrics (G12) | F | O7 metrics collected |
| 4.3 | Production cutover: Polygon PoS anchoring, India-region prod cluster, monitoring/SLOs | D | SLO dashboard; DR restore drill |
| 4.4 | DPDP compliance package: DPIA final, consent-manager docs, breach-notification procedure | E | Legal review sign-off |
| 4.5 | Public launch prep: bug bounty scope, responsible-disclosure policy, docs site | E/F | security.txt + program live |
| **M4** | **Gate:** pilot report; go/no-go for commercial launch (B2B SaaS per deck) | | |

## 3. Dependencies & critical path
`0.3 → 1.1 → 1.3 → 2.1 → 2.3 → 3.2 → 4.2` is the critical path (protocol → consent → recovery → audit → pilot).
The ceremony (2.5 → 3.1) and audits (3.2) are the long-lead items — book auditors by W8.

## 4. Risk register (deck risks, re-scored for the v2 design)
| Risk | Deck severity | v2 severity | Change reason |
|---|---|---|---|
| Key recovery UX | Critical | **Medium** | Revoke-and-reissue removes cryptographic risk; remaining risk is UX/ops (guardian availability) |
| Issuer adoption lag | Medium | **High (now #1)** | Honest re-rank: it's the true bottleneck (Kuperberg 2020); mitigations: warm-intro pilots, ACA-Py profile, white-label issuance |
| Regulatory equivalence (DPDP/eIDAS) | Medium | Medium | DPDP Rules 2025 + eIDAS 2.0 precedent; consent-manager alignment is our asset |
| ZKP compute on low-end devices | Low | **Low** | mopro native proving + Rail A fallback (FibRace: ≥3GB RAM proves <5 s) |
| **New:** ceremony integrity | — | Medium | Public MPC + transcript verification (04 §3.1) |
| **New:** supply chain (npm/mobile) | — | Medium | Provenance, SBOM, minimal deps, signed releases |
| **New:** PQ migration | — | Low (tracked) | Crypto-agility layer; suite versioning |

## 5. Team & effort (minimum viable production team)
| Role | Count | Focus |
|---|---|---|
| Full-stack TS engineers | 2 | Wallet + issuer/verifier + SDK |
| Cryptography engineer | 1 | BBS+/circuits/ceremony (may be part-time advisor + 1 implementer) |
| Mobile/native engineer | 1 | Keystore, biometrics, mopro bindings |
| DevOps/SRE | 1 (shared) | IaC, K8s, CI gates |
| Security lead | 1 (shared) | Threat model, audits, compliance |
| Pilot/GTM owner | 1 | Issuers, pilot ops |

## 6. Definition of Done (applies to every feature)
1. Unit + integration tests; adversarial tests for crypto paths (replay, tamper, wrong-audience).
2. Threat-model delta reviewed if the feature touches a trust boundary.
3. No new PII on server or chain (checked by data-flow review + log audit).
4. Docs updated (OpenAPI/schema/registry) and SDK examples still ≤ 10 lines.
5. Verified end-to-end on device, not only in emulator/tests.
