# Research Grounding & Threat Model

Bhumi Chitra synthesizes peer-reviewed distributed-ledger, off-chain storage, and Zero Trust security research into verifiable runtime invariants.

---

## 1. Research Foundations

| Reference | Core Concept | How Bhumi Chitra Implements It |
|---|---|---|
| **External Anchoring & Elapsed-Time Proofs** (`arXiv:2103.03209v1`) | Permissioned SMR commits must be decoupled from external cryptographic anchors so historical alibi proofs survive signing-key rotation or compromise | Layer 3 `fabric_blocks` are anchored into Layer 5 `merkle_anchors`. `verifyServerAlibiProof` checks `commitMs >= validFrom && commitMs <= anchoredAtMs < compromisedAtMs` |
| **InsureConnect Off-Chain & DID/VC Architecture** (`arXiv:2605.02824v1`) | Encrypt large claims/survey payloads before IPFS/CID addressing; enforce pinning/GC guards; separate DID signing keys from Fabric MSP keys; surface database/pool saturation under concurrent load | Pre-CID AES-256-GCM encryption + AAD, `guardGarbageCollection`, signed `dispute_claims` (`BOUNDARY_DISPUTE`, `LIEN_CLAIM`, `TITLE_CONTEST`, `INSPECTION_DAMAGE_CLAIM`), dual-key separation, and explicit queue/429 backpressure metrics |
| **Zero Trust Architecture** (`arXiv:2509.25566v1`, NIST SP 800-207) | Never trust implicitly by network location; authenticate every interaction via cryptographic challenge-response (`Hash(ID \|\| nonce)`) and least-privilege PDP/PEP checks | `evaluateServerPdp` verifies active sessions, single-use `session_challenges`, `ACTIVE` keys, and role-permitted actions on every state transition |
| **Dynamic Risk & Automated Containment** (`arXiv:2408.16885`) | Continuously score anomalous behavior and automate containment escalation rather than relying solely on static allowlists | `recordThreatAndContain` scores `REPLAY_BURST`, `SHADOW_MUTATION`, `CUSTODY_DESYNC`, and `VELOCITY_ANOMALY` across `40` (`WARN`/step-up + `250ms` throttle), `70` (`FROZEN_CONTAINMENT`), and `90` (`AUTO_REVOKE` + dual-custodian recovery) |

---

## 2. Permissioned Ledger Platform Trade-Offs

| Platform | Consensus / Identity Model | Strengths Considered | Why Bhumi Chitra Uses Fabric Semantics + Custom ZK |
|---|---|---|---|
| **Hyperledger Fabric** | Execute-Order-Validate SMR, `X.509/MSP` endorsers, optional `Idemix` client orgs | Fine-grained MSP governance, channel isolation, MVCC ReadSet/WriteSet checks | Fits multi-authority land registries (`RegistrarOrgMSP` + `SurveyOrgMSP`), while requiring custom parcel commitments/nullifiers to compensate for Idemix endorsement limits |
| **Hyperledger Iroha** | BFT ordering, built-in account/asset/role permissions | Fast mobile-friendly Ed25519 client identity flows | Inspired our clean ledger adapter abstraction and lightweight Ed25519 signature checks for claims and co-signed agreements |
| **Besu / Quorum (Enterprise EVM)** | Account-based EVM smart contracts + private Tessera tx | Mature tooling and Solidity ecosystem | Account-nonce ordering and transparent EVM calldata complicate selective-disclosure attribute masking without extra ZK circuits |
| **Polkadot / Substrate** | Shared relay-chain security + custom parachain runtimes | Strong cross-chain anchoring semantics | Heavy infrastructure footprint for a civic title workbench; inspired our Layer 5 external anchor separation |
| **R3 Corda** | UTXO-like bilateral states + Notary pools | Point-to-point privacy and bilateral contract ratification | Bilateral `parcel_agreements` co-signing (`RATIFIED` / `INVALIDATED_ON_EDIT`) mirrors Corda-style two-party term locking on top of shared SMR |

---

## 3. STRIDE Threat & Mitigation Matrix

| Threat Category | Concrete Attack Vector | Bhumi Chitra Mitigation | Primary Enforcement Point |
|---|---|---|---|
| **Spoofing** | Replaying stale session nonces or forging actor calls | CSPRNG single-use `session_challenges` bound via `Hash(ID \|\| nonce)` + consumed-nonce lock (`FOR UPDATE`) + Ed25519 signatures | `pdpService.ts`, `selectiveDisclosure.ts` |
| **Tampering** | Modifying off-chain survey JSON, historical deeds, or agreement terms post-signature | AES-256-GCM AAD auth-tag verification, `OFFCHAIN_EVIDENCE_TAMPERED` detection, `audit_events` SHA-256 chain, automatic `INVALIDATED_ON_EDIT` clearing both co-signatures when terms change | `evidenceStorageAdapter.ts`, `complianceGuards.ts` |
| **Repudiation** | Disputing when a deed was committed or rolling back claims retroactively | Append-only `VOIDED_BY_COURT_ORDER` events, monotonic claim stages (`PRESENTED -> PROCESSING -> HANDLED \| CANCELED` rejecting regressions with `ERR_MONOTONIC_CLAIM_VIOLATION`), Layer 5 Merkle alibi proofs | `complianceGuards.ts`, `merkleAnchorService.ts` |
| **Information Disclosure** | Unauthorized role reading owner PII, tax TINs, valuations, or plaintext CID payloads | Server-side `/api/state?role=...` attribute filtering (`SERVER_ROLE_MASKS`), `AUDITOR` redaction across deeds/claims/audit payloads, pre-CID AES-256-GCM encryption | `apiRoutes.ts`, `selectiveDisclosure.ts` |
| **Denial of Service** | Burst-load floods, outbox thundering herds, or un-pinned evidence loss | Sliding-window `429` rate limiting (`Retry-After`), `WARN >= 40` `250ms` PDP cooldown throttling, `Idempotency-Key` `409` checks, `SKIP LOCKED` bounded batches + `DEAD_LETTER` isolation | `app.ts`, `idempotency.ts`, `outboxWorker.ts` |
| **Elevation of Privilege** | `IDEMIX_MSP` endorsing chaincode, single-custodian unfreeze, double-pledging encumbered plots | Explicit `ERR_IDEMIX_ENDORSEMENT_FORBIDDEN`, dual-custodian recovery requiring two distinct active custodians, `ERR_ENCUMBRANCE_COLLATERAL_LOCKED` & `ERR_DOUBLE_PLEDGE_FORBIDDEN` guards | `ledgerAdapter.ts`, `containmentService.ts`, `complianceGuards.ts` |
