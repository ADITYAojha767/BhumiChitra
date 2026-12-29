# Architecture & State-Machine Design

Bhumi Chitra enforces clean architectural separation across **five layers** so client privacy, runtime access control, permissioned ledger execution, key custody, and long-lived cryptographic alibi proofs never collapse into an opaque monolith.

---

## 1. End-to-End Topology

```mermaid
flowchart TB
  SPA["Vercel SPA: Vite + EventStore + Leaflet Map"]
  API["Railway Fastify Gateway: CORS + Rate Limit + Zero Trust PDP"]
  OUTBOX["PostgreSQL ACID Outbox + PgOutboxRelayWorker (SKIP LOCKED)"]
  SMR["Layer 3 SMR: X.509/MSP Endorsers + MVCC Version Check"]
  CUST["Layer 4 Key Custody: Ed25519 Keys + M-of-N Revocation"]
  L5["Layer 5 External Anchor: Domain-Separated Merkle Roots"]
  CAS["Evidence Layer: IPFS HTTP Adapter -> Postgres CAS Fallback"]

  SPA -- "HTTPS JSON (cache: no-store)" --> API
  API --> OUTBOX
  OUTBOX --> SMR
  SMR --> L5
  API --> CAS
  CUST -. "Pre-commit key ACTIVE check" .-> SMR
  CUST -. "Commit <= Anchor < Compromise" .-> L5
```

---

## 2. Replicated State-Machine (SMR) Properties

| Property | Implementation in Bhumi Chitra | Key Modules |
|---|---|---|
| **Authentication & Continuous Authorization** | Every mutating HTTP call evaluates a single-use challenge (`Hash(ID \|\| nonce)`), Ed25519/key status, role least-privilege (`ROLE_ACTIONS`), and rolling risk score (`0–100`) before persisting state | `server/src/zerotrust/pdpService.ts`, `src/zerotrust/pdpPep.ts` |
| **Censorship Resistance & Fault Tolerance** | Mutations and `outbox_events` commit atomically in PostgreSQL. `PgOutboxRelayWorker` uses `FOR UPDATE SKIP LOCKED`, lease-expiry recovery for crashed workers, exponential backoff with jitter, and `DEAD_LETTER` quarantine | `server/src/fabric/outboxWorker.ts`, `server/src/fabric/outboxRepository.ts` |
| **Concurrency & MVCC Integrity** | Concurrent transfers on the same parcel version execute `SELECT version ... FOR UPDATE` commit-time validation and fail stale contenders with `MVCC_READ_CONFLICT` rather than overwriting state | `server/src/adapters/ledgerAdapter.ts`, `src/fabric/fabricSmr.ts` |
| **Tamper-Evident Audit & Append-Only History** | Every state mutation appends a SHA-256 hash-linked entry (`prev_event_hash -> event_hash`) in `audit_events` and `EventStore`; court-ordered reversals (`VOIDED_BY_COURT_ORDER`) and dispute stages (`PRESENTED -> PROCESSING -> HANDLED \| CANCELED`) preserve full history | `server/src/fabric/auditRepository.ts`, `server/src/domain/complianceGuards.ts` |
| **Decoupled Long-Lived Alibi Verification** | Layer 3 committed block hashes are periodically summarized into domain-separated Layer 5 `merkle_anchors`, keeping prior deeds provable even after signing keys rotate or become `COMPROMISED_REVOKED` | `server/src/anchoring/merkleAnchorService.ts`, `src/layers/layer5Anchoring.ts` |

---

## 3. Dual-Credential Model (Business Signing Keys vs. Ledger MSP Keys)

Following architectural guidance highlighted in DID/ledger integrations (`arXiv:2605.02824v1`), Bhumi Chitra separates application-level identity credentials from permissioned ledger transport/endorsement credentials:

1. **Business & DID Signing Credentials (`custody_keys` / Ed25519):** Used by `REGISTRAR`, `BUYER` (citizen holder), `LENDER`, `AUDITOR`, and dual custodians to sign off-chain dispute claims (`POST /api/claims`), monotonic claim stage transitions (`POST /api/claims/:claimId/stage`), court-ordered reversals (`VOIDED_BY_COURT_ORDER`), and dual-party `parcel_agreements` (`cosignParcelAgreement`).
2. **Transport & Chaincode Endorsement MSPs (`X509_MSP` vs. `IDEMIX_MSP`):** `RegistrarOrgMSP` and `SurveyOrgMSP` hold `X509_MSP` identities authorized to execute `ENDORSE_CHAINCODE` and `APPROVE_CHAINCODE_DEFINITION`. Client `IDEMIX_MSP` sessions are strictly restricted to unlinkable presentations (`ERR_IDEMIX_ENDORSEMENT_FORBIDDEN`).

---

## 4. Resilient Off-Chain Evidence Storage (`IPFS` + PostgreSQL CAS Fallback)

Large survey geometries, deed attachments (`DEED_ATTACHMENT`), and inspection payloads (`DISASTER_INSPECTION`) are never stored in plaintext inside block payloads:

1. **Pre-CID AES-256-GCM Encryption:** `LocalContentAddressedStore` encrypts JSON payloads with AES-256-GCM using parcel-bound AAD (`bhumi-chitra:parcel:<id>:evidence:v1`) **before** computing `SHA-256` and `CIDv1` (`bafk...`), so knowing a CID never grants plaintext access.
2. **Optional IPFS HTTP Pinning with Cloud Fallback:** When `IPFS_API_URL` is configured (such as `http://ipfs:5001` in `docker-compose.yml`), `IpfsHttpEvidenceAdapter` uploads the encrypted envelope via `POST /api/v0/add?pin=true`. In cloud environments without an IPFS sidecar (such as Railway), `IPFS_STRICT=false` (default) triggers automatic fallback to PostgreSQL-backed `offchain_evidence` (`pin_service='local_pin_guard_fallback'`), keeping startup (`seedBackendGenesis`) and runtime evidence flows operational. Setting `IPFS_STRICT=true` enforces fail-closed behavior if remote IPFS is required.
3. **GC Pinning Guard (`guardGarbageCollection`):** Blocks deletion of any CID flagged `gc_protected=true` or referenced by active `parcels`, `deeds`, `dispute_claims`, or `merkle_anchors`.
