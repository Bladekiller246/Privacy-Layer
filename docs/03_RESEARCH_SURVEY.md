# PrivacyLayer — Research Survey & Gap Analysis

> **Scope:** 42 research papers, SoKs, standards, and formally published analyses that directly inform PrivacyLayer's design.
> Each entry states what it contributes and what gap it exposes. Section 8 consolidates the gaps and maps each one to a
> concrete design decision in [02_ARCHITECTURE.md](02_ARCHITECTURE.md) and [04_SECURITY_HARDENING.md](04_SECURITY_HARDENING.md).

---

## 1. Self-Sovereign Identity — Foundations & Surveys

| # | Paper / Source | Venue, Year | Contribution | Gap it exposes |
|---|---|---|---|---|
| 1 | Cameron, K. — *The Laws of Identity* | Microsoft whitepaper, 2005 | The 7 laws (user control, minimal disclosure, justifiable parties…) that SSI systems are graded against | Most deployed identity systems still violate laws 1–3 |
| 2 | Allen, C. — *The Path to Self-Sovereign Identity* | lifewithalacrity.com, 2016 | The 10 SSI principles (existence, control, portability, consent…) | No reference architecture; principles ≠ protocol |
| 3 | Zyskind, G., Nathan, O., Pentland, A. — *Decentralizing Privacy: Using Blockchain to Protect Personal Data* | IEEE S&P Workshops, 2015 | First widely-cited blockchain personal-data-store design; access-control transactions on-chain | Stores access policy on-chain → linkable metadata trail (the exact flaw in the original PrivacyLayer consent-log design) |
| 4 | Mühle, A., Grüner, A., Gayvoronskaya, T., Meinel, C. — *A Survey on Essential Components of a Self-Sovereign Identity* | Computer Science Review, 2018 | Decomposes SSI into identification, authentication, verifiable claims, attribute storage | Identifies key recovery as unsolved — still true |
| 5 | Dunphy, P., Petitcolas, F. — *A First Look at Identity Management Schemes on the Blockchain* | IEEE Security & Privacy Magazine, 2018 | Evaluates uPort, Sovrin, ShoCard against the Laws of Identity | Shows ledger-anchored PII and correlatable identifiers as recurring design faults |
| 6 | Ferdous, M.S., Chowdhury, F., Alassafi, M. — *In Search of Self-Sovereign Identity Leveraging Blockchain Technology* | IEEE Access, 2019 | Formal definition of SSI properties; taxonomy | Property set lacks unlinkability as a first-class requirement |
| 7 | Kuperberg, M. — *Blockchain-Based Identity Management: A Survey From the Enterprise and Ecosystem Perspective* | IEEE Trans. on Engineering Management, 2020 | 75-criterion evaluation grid; enterprise-readiness view | Documents issuer-onboarding cost as the #1 adoption blocker (matches the PDF's "Issuer Adoption Lag" risk) |
| 8 | Soltani, R., Nguyen, U.T., An, A. — *A Survey of Self-Sovereign Identity Ecosystem* | Security and Communication Networks, 2021 | End-to-end ecosystem survey: agents, hubs, ledgers, governance | Governance frameworks are informal; trust-registry problem open |
| 9 | Čučko, Š., Turkanović, M. — *Decentralized and Self-Sovereign Identity: Systematic Mapping Study* | IEEE Access, 2021 | Maps 100+ primary studies; shows research skew toward architecture, away from UX/security validation | Almost no usability studies of SSI wallets exist |
| 10 | Schardong, F., Custódio, R. — *Self-Sovereign Identity: A Systematic Review, Mapping and Taxonomy* | Sensors, 2022 | Consolidated taxonomy of SSI solutions and threats | Confirms absence of standard evaluation benchmarks |
| 11 | Sedlmeir, J., Smethurst, R., Rieger, A., Fridgen, G. — *Digital Identities and Verifiable Credentials* | Business & Information Systems Engineering, 2021 | Positions VCs as the interoperability layer for digital identity; economic analysis | Verifier incentives to over-ask remain unaddressed (needs policy + data-minimization enforcement) |
| 12 | Mazzocca, C., et al. — *A Survey on Decentralized Identifiers and Verifiable Credentials* — [arXiv:2402.02455](https://arxiv.org/abs/2402.02455) | arXiv, 2024 (rev. 2025) | Most current DID/VC survey: formats, protocols (OID4VC vs DIDComm), security properties | Fragmentation across credential formats (AnonCreds vs SD-JWT vs JWT-VC vs mdoc) is the top interop problem |
| 13 | Krul, E., et al. — *SoK: Trusting Self-Sovereign Identity* — [arXiv:2404.06729](https://arxiv.org/abs/2404.06729) | arXiv / PoPETs, 2024 | Systematizes trust assumptions of every SSI component; threat catalogue with mitigations | Users must trust wallet *software* blindly — motivates reproducible builds & wallet attestation |
| 14 | Ernstberger, J., et al. — *SoK: Data Sovereignty* | IEEE EuroS&P, 2023 | Systematizes decentralized identity, access control, and policy-compliant computation | Consent artifacts are rarely cryptographically bound to the data access they authorize |

## 2. Anonymous Credentials & ZKP-Based Identity

| # | Paper | Venue, Year | Contribution | Gap it exposes |
|---|---|---|---|---|
| 15 | Camenisch, J., Lysyanskaya, A. — *An Efficient System for Non-transferable Anonymous Credentials* | EUROCRYPT, 2001 | The CL-signature anonymous credential system (basis of Idemix & AnonCreds) | RSA-era proof sizes; no predicate flexibility |
| 16 | Camenisch, J., Van Herreweghen, E. — *Design and Implementation of the Idemix Anonymous Credential System* | ACM CCS, 2002 | First real implementation of multi-show unlinkable credentials | Pre-dates mobile hardware; no holder binding to secure elements |
| 17 | Brands, S. — *Rethinking Public Key Infrastructures and Digital Certificates* (U-Prove) | MIT Press, 2000 | Single-show credentials with selective disclosure | Single-show ⇒ linkable on reuse; batch issuance workaround is costly |
| 18 | Boneh, D., Boyen, X., Shacham, H. — *Short Group Signatures* | CRYPTO, 2004 | The BBS signature core | — (foundation for #19, #20) |
| 19 | Au, M.H., Susilo, W., Mu, Y. — *Constant-Size Dynamic k-TAA* (BBS+) | SCN, 2006 | BBS+ multi-message signatures → efficient selective disclosure | Needed standardization (now IETF CFRG BBS draft) |
| 20 | Tessaro, S., Zhu, C. — *Revisiting BBS Signatures* | EUROCRYPT, 2023 | Tighter security proofs; shorter BBS proofs; underpins the IETF draft | Predicate proofs (age ≥ 18) still need a SNARK on top of BBS |
| 21 | Sonnino, A., et al. — *Coconut: Threshold Issuance Selective Disclosure Credentials* | NDSS, 2019 | Threshold (t-of-n) issuance — no single issuer key to steal | Complexity of distributed issuer deployment |
| 22 | Delignat-Lavaud, A., et al. — *Cinderella: Turning Shabby X.509 Certificates into Elegant Anonymous Credentials* | IEEE S&P, 2016 | Reuses **existing** PKI as issuance infrastructure via zk-SNARKs | Proving time over full X.509 chains is heavy on mobile |
| 23 | Maram, D., et al. — *CanDID: Can-Do Decentralized Identity with Legacy Compatibility, Sybil-Resistance, and Accountability* | IEEE S&P, 2021 | Bootstraps DIDs from legacy web accounts (oracles); MPC key recovery; Sybil resistance | Depends on committee honesty; India has no deployed oracle committee |
| 24 | Rosenberg, M., White, J., Garman, C., Miers, I. — *zk-creds: Flexible Anonymous Credentials from zkSNARKs and Existing Identity Infrastructure* | IEEE S&P, 2023 | Credentials without issuer cooperation; Merkle-tree credential lists; passport-based demo | Groth16 trusted setup per circuit; mobile proving cost |
| 25 | Babel, M., Sedlmeir, J., et al. — *Bringing Data Minimization to Digital Wallets at Scale with General-Purpose Zero-Knowledge Proofs* — [arXiv:2301.00823](https://arxiv.org/abs/2301.00823) | arXiv, 2023 | Shows general-purpose ZKPs (incl. over SD-JWT/mdoc) can hit wallet-scale performance | Standardized ZKP presentation profile still missing from OID4VP at the time |
| 26 | Yildiz, H., et al. — *Compact and Selective Disclosure for Verifiable Credentials* — [arXiv:2506.00262](https://arxiv.org/abs/2506.00262) | arXiv, 2025 | Compares SD mechanisms (hash-based vs BBS vs SNARK) on size/compute | Hash-based SD (SD-JWT) leaks via signature correlation — verifier collusion breaks unlinkability |
| 27 | ETSI — *TR 119 476: Analysis of selective disclosure and zero-knowledge proofs applied to Electronic Attestation of Attributes* — [v1.3.1, 2025](https://www.etsi.org/deliver/etsi_tr/119400_119499/11947601/01.03.01_60/tr_11947601v010301p.pdf) | ETSI, 2024–2025 | Official EU technical analysis of every SD/ZKP scheme (BBS+, SD-JWT, mdoc, Cinderella, zk-creds, zk-mdoc) | Concludes hash-based SD alone cannot deliver full unlinkability — ZKP layer required |

## 3. Proof Systems & Trusted Setup (the "backdoor" literature)

| # | Paper | Venue, Year | Contribution | Gap it exposes |
|---|---|---|---|---|
| 28 | Groth, J. — *On the Size of Pairing-Based Non-Interactive Arguments* (Groth16) | EUROCRYPT, 2016 | Smallest, fastest-verifying SNARK; the scheme in the PDF | **Per-circuit trusted setup**: toxic waste = universal forgery backdoor |
| 29 | Ben-Sasson, E., Chiesa, A., Green, M., Tromer, E., Virza, M. — *Secure Sampling of Public Parameters for Succinct Zero Knowledge Proofs* | IEEE S&P, 2015 | First MPC ceremony for SNARK parameters | Ceremony compromise = undetectable counterfeit proofs (Zcash BCTV14 bug proved this class is real) |
| 30 | Bowe, S., Gabizon, A., Miers, I. — *Scalable Multi-party Computation for zk-SNARK Parameters in the Random Beacon Model* | IACR ePrint 2017/1050 | The Powers-of-Tau ceremony model: secure if **one** participant is honest | Phase-2 (circuit-specific) ceremonies still needed for Groth16 |
| 31 | Bellare, M., Fuchsbauer, G., Scafuro, A. — *NIZKs with an Untrusted CRS: Security in the Face of Parameter Subversion* | ASIACRYPT, 2016 | Formalizes CRS **subversion** (deliberate backdoor) and which properties survive it | Groth16 keeps zero-knowledge but loses soundness under a subverted CRS |
| 32 | Kohlweiss, M., Maller, M., Siim, J., Volkhov, M. — *Snarky Ceremonies* | ASIACRYPT, 2021 | Security proof for the full Groth16 ceremony incl. update proofs | Ceremony tooling must verify contribution transcripts — most projects skip this |
| 33 | Nikolaenko, V., Ragsdale, S., Bonneau, J., Boneh, D. — *Powers-of-Tau to the People: Decentralizing Setup Ceremonies* | IACR ePrint / ACNS, 2022–2024 | Permissionless, on-chain-verifiable ceremonies | — (this is the mitigation we adopt) |
| 34 | Gabizon, A., Williamson, Z., Ciobotaru, O. — *PLONK: Permutations over Lagrange-bases for Oecumenical Noninteractive arguments of Knowledge* | IACR ePrint 2019/953 | **Universal** (circuit-independent) trusted setup | Larger proofs / slower verify than Groth16 |
| 35 | Ben-Sasson, E., Bentov, I., Horesh, Y., Riabzev, M. — *Scalable, Transparent, and Post-Quantum Secure Computational Integrity* (STARKs) | IACR ePrint 2018/046 | **No trusted setup at all**, plausibly post-quantum | Proof size (~100KB+) too large for QR-code presentment |
| 36 | Bünz, B., et al. — *Bulletproofs: Short Proofs for Confidential Transactions and More* | IEEE S&P, 2018 | Transparent range proofs (perfect for age ≥ 18) | Linear verify time; slower than Groth16 verification |
| 37 | Dao, Q., Miller, J., Wright, O., Grubbs, P. — *Weak Fiat-Shamir Attacks on Modern Proof Systems* | IEEE S&P, 2023 | Shows 36+ real implementations broken by not hashing the full statement in Fiat-Shamir | Any hand-rolled verifier (e.g., a custom Solidity verifier) is at risk — must hash all public inputs |

## 4. Circuit & Implementation Security

| # | Paper / Tool | Venue, Year | Contribution | Gap it exposes |
|---|---|---|---|---|
| 38 | Pailoor, S., et al. — *Automated Detection of Under-constrained Circuits in Zero-Knowledge Proofs* (Picus) — [docs](https://docs.veridise.com/picus/) | PLDI, 2023 | SMT-based verification that a circom circuit is deterministic (not under-constrained) | Under-constrained circuits = silent forgery: prover can output *any* value for "age" |
| 39 | Wen, H., et al. — *Practical Security Analysis of Zero-Knowledge Proof Circuits* (ZKAP) | USENIX Security, 2024 | Static-analysis vulnerability patterns for circom; found dozens of real CVEs | `--inspect` alone catches almost none of these classes |
| 40 | Chaliasos, S., et al. — *SoK: What Don't We Know? Understanding Security Vulnerabilities in SNARKs* | USENIX Security, 2024 | Taxonomy of 141 real SNARK bugs: circuit layer dominates; frontend/backend mismatches | Audits must cover circuit **and** integration glue (witness generation, public-input handling) |
| 41 | Takahashi, H., et al. — *zkFuzz: Foundation and Framework for Effective Fuzzing of Zero-Knowledge Circuits* — [arXiv:2504.11961](https://arxiv.org/abs/2504.11961) | IEEE S&P, 2026 | TCCT-guided fuzzing; found bugs missed by Circomspect/Picus/ZKAP/ConsCS | No single tool suffices — layered tooling is mandatory |
| 42 | Trail of Bits — *Circomspect* + "Frozen Heart" disclosures — [tool](https://blog.zksecurity.xyz/posts/zksecurity-tools/) | 2022 | Static analyzer for circom; Frozen Heart = weak Fiat-Shamir in production libs | Confirms #37 at ecosystem scale |

## 5. Revocation & Status

| # | Paper / Spec | Venue, Year | Contribution | Gap it exposes |
|---|---|---|---|---|
| 43 | Camenisch, J., Lysyanskaya, A. — *Dynamic Accumulators and Application to Efficient Revocation of Anonymous Credentials* | CRYPTO, 2002 | Revocation without revealing which credential was checked | RSA accumulator witness updates are heavy for holders |
| 44 | Camenisch, J., Kohlweiss, M., Soriente, C. — *An Accumulator Based on Bilinear Maps and Efficient Revocation for Anonymous Credentials* | PKC, 2009 | Pairing-based accumulator (basis of AnonCreds revocation) | Witness update distribution is an availability bottleneck |
| 45 | Vitto, G., Biryukov, A. — *Dynamic Universal Accumulator with Batch Update over Bilinear Groups* | IACR ePrint 2020/777 / CT-RSA | Batch witness updates → practical holder-side cost | Server learns update-request timing unless updates are broadcast |
| 46 | Hölzl, et al. — *A New Privacy-Preserving and Scalable Revocation Method for Self-Sovereign Identity* — [ePrint 2022/1658](https://eprint.iacr.org/2022/1658.pdf) | IACR ePrint, 2022 | SSI-specific scalable revocation with privacy analysis | Trade-off triangle: privacy ↔ scalability ↔ offline verification |
| 47 | W3C — *Bitstring Status List v1.1* — [spec](https://w3c.github.io/vc-bitstring-status-list/) | W3C, 2024–2025 | Herd-privacy status lists (≥131,072 entries per list) | Verifier fetch of the list can leak check-timing to the issuer → cache/mirror required |

## 6. Wallets, Key Recovery & Mobile Proving

| # | Paper | Venue, Year | Contribution | Gap it exposes |
|---|---|---|---|---|
| 48 | Shamir, A. — *How to Share a Secret* | CACM, 1979 | The 3-of-5 social recovery primitive in the PDF | Naive SSS: any quorum of shares reconstructs the key *in one place* — reconstruction is the attack surface |
| 49 | Gennaro, R., Goldfeder, S. — *Fast Multiparty Threshold ECDSA with Fast Trustless Setup* | ACM CCS, 2018 | Threshold signing — key **never** reconstructed anywhere | Protocol complexity; needs careful implementation (several CVEs in ports) |
| 50 | Eyal, I. — *On Cryptocurrency Wallet Design* | Tokenomics / IACR ePrint, 2021 | Formal model for wallet fault tolerance (loss vs theft) | Optimal wallet uses *heterogeneous* factors — pure SSS is sub-optimal |
| 51 | Erinle, Y., et al. — *SoK: Design Choices and Vulnerabilities of Cryptocurrency Wallets* | arXiv, 2023 | Catalogue of real wallet attacks: clipboard, cloud-backup, side-loading, clone apps | Cloud-synced encrypted backups are the most-exploited recovery path |
| 52 | KKRT Labs / Hyli — *FibRace: A Large-Scale Benchmark of Client-Side Proving on Mobile Devices* — [arXiv:2510.14693](https://arxiv.org/pdf/2510.14693) | arXiv, 2025 | 2.19M proofs, 1,420 device models: ≥3GB RAM proves reliably, most phones < 5s | Bottom-tier devices (<3GB RAM) still need pre-computation or delegated proving |

## 7. Regulation, Deployments & the India Context

| # | Paper / Source | Venue, Year | Contribution | Gap it exposes |
|---|---|---|---|---|
| 53 | Agrawal, S., Banerjee, S., Sharma, S. — *Privacy and Security of Aadhaar: A Computer Science Perspective* | Economic & Political Weekly, 2017 | Canonical analysis of Aadhaar's central-database risks: correlation, insider, surveillance | Exactly the honeypot model PrivacyLayer replaces; also shows why *authentication logs* are as sensitive as data |
| 54 | Baum, C., et al. — *Cryptographers' Feedback on the EU Digital Identity's ARF* — [June 2024](https://files.dyne.org/eudi/cryptographers-feedback-june2024.pdf) | Open letter (Aarhus, ETH, et al.), 2024 | EUDI wallet as specified is **linkable**; recommends BBS+-class anonymous credentials | A government-scale warning: SD-JWT/mdoc without ZKP fails unlinkability — do not repeat this in PrivacyLayer |
| 55 | Korir, M., et al. — *Privacy Evaluation of the EUDI Wallet's Architecture and Reference Framework* — [ScienceDirect](https://www.sciencedirect.com/science/article/pii/S0167404825003967) | Computers & Security, 2025 | LINDDUN-based privacy threat model of a national wallet | Provides the privacy-threat-modeling method we adopt (LINDDUN) |
| 56 | Haque, A.B., et al. — *A Systematic Literature Review of the Tension between the GDPR and Public Blockchain Systems* — [arXiv:2210.04541](https://arxiv.org/pdf/2210.04541) | arXiv / JCSS, 2022 | 53-paper SLR: right-to-erasure vs immutability is the dominant conflict | **On-chain consent logs / PII hashes are a legal liability** (EDPB 2025 guidance concurs) — kills the PDF's Solidity consent log |
| 57 | Sartor, S., et al. — *Governance of Ledger-Anchored Decentralized Identifiers* — [arXiv:2503.16972](https://arxiv.org/pdf/2503.16972) | arXiv, 2025 | Governance requirements for DID registries | Public-permissionless anchoring creates governance/erasure duties most projects ignore |
| 58 | Bandara, E., et al. — *SSI4IoT: Unlocking the Potential of IoT Tailored Self-Sovereign Identity* — [arXiv:2405.02476](https://arxiv.org/pdf/2405.02476) | arXiv, 2024 | Constrained-device SSI patterns | Relevant to future ONDC/IoT integrations |
| 59 | Rannenberg, K., et al. — *SmartphoneDemocracy: Privacy-Preserving E-Voting on Decentralized Infrastructure using Novel European Identity* — [arXiv:2507.09453](https://arxiv.org/pdf/2507.09453) | arXiv, 2025 | Uses EUDI-style wallet + ZKP on smartphones end-to-end | Validates the wallet+ZKP pattern at application layer |
| 60 | Zhang, R., et al. — *Privacy Protection During Issuance and Revocation of Verifiable Credentials in SSI* | Concurrency & Computation: P&E, 2025 | Issuance/revocation phase privacy (often ignored vs presentation phase) | Issuer can correlate issuance metadata — blind issuance needed for sensitive credential types |

*(Standards used normatively, not counted as papers: W3C DID Core 1.0/1.1, W3C VC Data Model 2.0, W3C Data Integrity + BBS Cryptosuite, IETF SD-JWT VC, IETF CFRG BBS Signatures draft, OpenID4VCI / OpenID4VP / SIOPv2, DIDComm v2, Kantara Consent Receipt, India DPDP Act 2023 + DPDP Rules 2025, eIDAS 2.0.)*

---

## 8. Consolidated Gap Analysis → PrivacyLayer Design Decisions

| Gap ID | Gap in the literature / market | Evidence | How PrivacyLayer closes it |
|---|---|---|---|
| **G1** | Hash-based selective disclosure (SD-JWT, mdoc) is **linkable** across verifiers via signature correlation; EUDI itself criticized for this | #26, #27, #54 | Dual-rail credentials: **BBS+ (unlinkable multi-show)** for attribute disclosure + **SNARK predicate proofs** for age/income thresholds. SD-JWT kept only as an interop export format |
| **G2** | Groth16's per-circuit trusted setup is a standing **soundness backdoor** if the ceremony is compromised or subverted | #28–#33 | Reuse the public perpetual Powers-of-Tau; run a public, transcript-verifiable phase-2 MPC per circuit; pin verification keys with reproducible builds; roadmap to transparent/universal schemes for new circuits (see 04, §3.1) |
| **G3** | Under-constrained circuits silently allow forged claims; no single detection tool is sufficient | #38–#42 | CI pipeline runs Circomspect + Picus + zkFuzz on every circuit change; external circuit audit before mainnet keys; circuits kept minimal (age, membership, range) |
| **G4** | Weak Fiat-Shamir in verifiers enables proof forgery in production systems | #37, #42 | Only audited verifier implementations (snarkjs/rapidsnark maintained releases); full-statement hashing enforced; no hand-rolled Solidity verifiers for off-chain flows |
| **G5** | On-chain consent logs / PII hashes conflict with GDPR Art. 17 & DPDP erasure; also create a public correlation oracle | #3, #56, #57 | **Consent log moved off-chain** to an append-only Merkle transparency log; only the Merkle root is anchored; per-user receipts (Kantara-style) stored client-side. Nothing user-correlatable ever on-chain |
| **G6** | Revocation checks leak holder activity to issuers (phone-home problem) | #43–#47 | Bitstring Status List (herd privacy, ≥131k entries) served via CDN cache for MVP-production; pairing-based accumulator (ALLOSAUR/VB20-class) on the roadmap for full unlinkability |
| **G7** | Key recovery: naive Shamir reconstruction recreates the single point of failure at recovery time; cloud backups are the most-attacked path | #48–#51 | Recovery = **re-issuance to a new DID**, not key resurrection: threshold-guardian approval (3-of-5) triggers issuer re-issuance + old-DID revocation. No master key ever reconstructed. Hardware-backed keys are non-exportable by design |
| **G8** | Low-end devices (<3GB RAM) can't prove in acceptable time | #52, #25 | mopro/rapidsnark native proving (3–20× faster than snarkjs-in-JS); witness pre-computation; delegated proving explicitly rejected for privacy — degrade to BBS+ disclosure (no SNARK) on floor devices |
| **G9** | Issuance-phase correlation: issuers can track where credentials get used via issuance metadata + status callbacks | #60, #27 | Blind holder binding at issuance; status list herd privacy; no issuer-callback verification flows |
| **G10** | India-specific: Aadhaar-style central logs are as sensitive as data; DPDP Act 2023 compliance market lacks a DID/VC-native consent artifact | #53, #56 + DPDP Rules 2025 | Consent Manager service aligned with DPDP "Consent Manager" role & DEPA patterns; signed consent artifacts with purpose limitation, revocation, and audit — exactly the compliance surface Indian data fiduciaries must expose |
| **G11** | Trust registry: verifiers can't know which issuers are legitimate; governance of DID registries is unsolved | #8, #57, #12 | Publish a versioned, signed **trust registry** (did:web/did:webvh-based allowlist, TRAIN/ToIP-style) instead of relying on raw ledger presence |
| **G12** | No usability validation in SSI research; wallet UX errors become security failures | #9, #13 | Pilot instrumented with task-success metrics (50 students, 2 companies); consent screens follow "AI-powered consent explainer" roadmap only after baseline UX testing |

## 9. Where PrivacyLayer sits relative to the literature

- **vs Idemix/AnonCreds (#15, #16, #44):** same unlinkability goals, but standards-track primitives (IETF BBS, W3C VC 2.0) instead of legacy CL-signatures, and EVM-agnostic anchoring instead of Indy-only.
- **vs Cinderella/zk-creds/CanDID (#22, #23, #24):** we adopt their SNARK-predicate pattern but with cooperative issuers (universities/banks), which removes the heaviest circuits (X.509 chain validation) from the mobile prover.
- **vs EUDI ARF (#54, #55):** PrivacyLayer takes the cryptographers' recommended path (BBS+-class anonymous credentials) from day one, rather than retrofitting.
- **vs DigiLocker/Aadhaar (#53):** document custody moves from a central store to the device; the state's role reduces to issuer/attester, eliminating both the data honeypot and the authentication-log honeypot.

---
*Sources verified via web search, July 2026:*
[arXiv:2402.02455](https://arxiv.org/abs/2402.02455) · [arXiv:2404.06729](https://arxiv.org/html/2404.06729) · [arXiv:2301.00823](https://arxiv.org/pdf/2301.00823) · [arXiv:2504.11961](https://arxiv.org/html/2504.11961v1) · [arXiv:2210.04541](https://arxiv.org/pdf/2210.04541) · [arXiv:2510.14693](https://arxiv.org/pdf/2510.14693) · [arXiv:2503.16972](https://arxiv.org/pdf/2503.16972) · [arXiv:2405.02476](https://arxiv.org/pdf/2405.02476) · [arXiv:2507.09453](https://arxiv.org/pdf/2507.09453) · [arXiv:2506.00262](https://arxiv.org/pdf/2506.00262) · [ETSI TR 119 476-1](https://www.etsi.org/deliver/etsi_tr/119400_119499/11947601/01.03.01_60/tr_11947601v010301p.pdf) · [Cryptographers' Feedback on EUDI ARF](https://files.dyne.org/eudi/cryptographers-feedback-june2024.pdf) · [EUDI privacy evaluation](https://www.sciencedirect.com/science/article/pii/S0167404825003967) · [IACR ePrint 2022/1658](https://eprint.iacr.org/2022/1658.pdf) · [W3C Bitstring Status List](https://w3c.github.io/vc-bitstring-status-list/) · [Picus](https://docs.veridise.com/picus/) · [zkFuzz repo](https://github.com/Koukyosyumei/zkFuzz) · [ZK security tools overview](https://blog.zksecurity.xyz/posts/zksecurity-tools/) · [DIF privacy-preserving revocation](https://identity.foundation/labs-privacy-preserving-revocation-mechanisms/)
