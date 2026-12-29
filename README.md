<p align="center">
  <img src="./public/bhumi-chitra-logo.svg" width="88" height="88" alt="Bhumi Chitra Emblem" />
</p>

<h1 align="center">Bhumi Chitra — Glass-Box Zero Trust Land Deed, Survey &amp; SMR Workbench</h1>

<p align="center">
  <a href="https://bhumi-chitra.vercel.app"><img src="https://img.shields.io/badge/Live%20Demo-bhumi--chitra.vercel.app-0F766E?style=for-the-badge&logo=vercel&logoColor=white" alt="Live Demo on Vercel" /></a>
  <a href="https://bhumichitra-production.up.railway.app/healthz"><img src="https://img.shields.io/badge/Backend%20API-Railway%20Fastify-1B2A4A?style=for-the-badge&logo=railway&logoColor=white" alt="Railway Fastify Backend" /></a>
  <img src="https://img.shields.io/badge/Database-Supabase%20PostgreSQL%2017-3ECF8E?style=for-the-badge&logo=supabase&logoColor=white" alt="Supabase PostgreSQL" />
  <img src="https://img.shields.io/badge/Status-Active%20Prototype-B45309?style=for-the-badge" alt="Status: Active Prototype" />
</p>

<p align="center">
  <a href="https://github.com/ADITYAojha767/BhumiChitra/wiki">Project Wiki</a> ·
  <a href="./SECURITY.md">Security Policy</a> ·
  <a href="./.github/CONTRIBUTING.md">Contributing Guide</a> ·
  <a href="./.github/workflows/ci.yml">CI Workflow</a>
</p>

> [!NOTE]
> **Prototype & Non-Statutory Disclaimer:** Bhumi Chitra is a glass-box engineering prototype demonstrating Zero Trust architecture, selective-disclosure verification, ACID transactional outbox delivery, Hyperledger Fabric State Machine Replication (SMR) semantics, and Layer 5 external Merkle anchoring. All parcels, deeds, claims, cryptographic keys, and metrics are strictly **synthetic demonstration data**—this workbench does not issue statutory land titles or legal encumbrances.

**Bhumi Chitra** is an observable, deterministic, full-stack Zero Trust workbench for land deed registration, survey record integrity, selective-disclosure title verification, transactional outbox delivery, Hyperledger Fabric SMR, and Layer 5 external Merkle anchoring.

Every commitment, spent nullifier, outbox transition, `MVCC_READ_CONFLICT`, Zero Trust risk score, revocation threshold, and architectural layer boundary is inspectable in real time from a single event-sourced store (`EventStore` in the browser UI) and an ACID PostgreSQL + Fastify backend (`server/`).

---

## Key Capabilities & Production Deployment Architecture

| Layer / Surface | Platform / Component | Responsibility |
|---|---|---|
| **Frontend SPA** | **Vercel** (`https://bhumi-chitra.vercel.app`) | Vite + TypeScript workbench (`dist/`), Leaflet/OSM cadastral map, `VITE_API_BASE_URL` client with `cache: 'no-store'` and strict non-eval CSP |
| **Backend API & Worker** | **Railway** (`https://bhumichitra-production.up.railway.app`) | Fastify + Node.js REST API, Zero Trust PDP (`Hash(ID \|\| nonce)`), `PgOutboxRelayWorker` (`FOR UPDATE SKIP LOCKED`), dynamic Vercel CORS allowlist + `no-store` anti-304 headers |
| **Primary Ledger & State DB** | **Supabase PostgreSQL 17** (IPv4 Session Pooler, SSL) | ACID tables for `parcels`, `deeds`, `outbox_events`, `fabric_blocks`, `merkle_anchors`, `dispute_claims`, `parcel_agreements`, and `audit_events` |
| **Off-Chain Evidence Layer** | **IPFS HTTP / PostgreSQL CAS** | `IpfsHttpEvidenceAdapter` encrypts payloads with AES-256-GCM pre-CID and falls back automatically to PostgreSQL-backed `LocalContentAddressedStore` unless `IPFS_STRICT=true` |

- **Interactive Survey Map & Title Cards (`Land Records`):** Bidirectional Leaflet + OpenStreetMap (Light / Dark CartoDB) polygon selection, plain-English title standing, collateral-lock / court-order badges, and collapsible cryptographic proofs.
- **Ownership Transfer Workflow (`Ownership Transfer`):** Role-scoped selective disclosure (`BUYER`, `REGISTRAR`, `LENDER`, `TAX_AUTHORITY`, `AUDITOR`), dual-party co-signing (`parcel_agreements` invalidating prior signatures on edits), and live outbox-to-block settlement tracking.
- **Security & Audit Panel (`Security & Audit`):** Real-time risk scoring (`40` / `70` / `90`), queue backpressure telemetry (`429`, PDP throttles, `Idempotency-Key` conflicts), read-only `AUDITOR` PII-redacted compliance lens (`PRESENTED -> PROCESSING -> HANDLED`), Layer 5 Merkle alibi verification, and an opt-in Simulation Lab.
- **Resilient Cross-Origin & Caching Guarantees:** Railway Fastify enforces `CORS` for `https://bhumi-chitra.vercel.app`, dynamic `https://bhumi-chitra-*.vercel.app` previews, `http://localhost:5173`, and optional `CORS_ORIGIN` / `ALLOWED_ORIGINS`, pairs `Cross-Origin-Resource-Policy: cross-origin` with `Cache-Control: no-store` on `/api/*` to prevent stale `304 Not Modified` responses, and `backendClient.ts` normalizes `VITE_API_BASE_URL` while enforcing `cache: 'no-store'`.

### Quick Start

```bash
# 1. Install dependencies
npm install

# 2. Configure environment variables (keep SEED_DEMO_DATA=false for strict prod)
cp .env.example .env

# 3. Verify strict TypeScript compilation, all test suites, and production bundles
npm run typecheck
npm test
npm run build
```

---

## 1. Five-Layer Architecture

```mermaid
flowchart TB
  L1["Layer 1: Client / Role Edge\nDIDs, VCs, AES-256-GCM Off-Chain CIDs,\nHash(ID || nonce) Responses, Idemix Presentations"]
  L2["Layer 2: Zero-Trust Gateway, ZK Verifier & Outbox\nNIST SP 800-207 PDP/PEP, Risk Containment (40/70/90),\nSelective Disclosure & Nullifiers, Transactional Outbox"]
  L3["Layer 3: Hyperledger Fabric SMR\nX.509/MSP Endorsement Only (Idemix Blocked),\nReadSet/WriteSet Ordering, Commit-Time MVCC Validation"]
  L4["Layer 4: Key Custody, MSP Identity & Revocation\nEd25519 Keys, M-of-N Threshold Custody, Rotation,\nCompromise Revocation & Dual-Custodian Recovery"]
  L5["Layer 5: External Immutable Merkle Anchor\nDomain-Separated Merkle Roots over L3 Block Hashes,\nElapsed-Time & Post-Compromise Alibi Proofs"]

  L1 --> L2 --> L3 --> L5
  L4 -. enforces active keys & revocations .-> L2
  L4 -. enforces endorser MSP status .-> L3
  L4 -. causal key timeline .-> L5
```

| Layer | Responsibility | Key Modules |
|---|---|---|
| **L1 — Client / Role Edge** | DIDs, Verifiable Credentials, AES-256-GCM encrypted off-chain survey/deed CIDs, `Hash(ID \|\| nonce)` challenge responses, Idemix unlinkable presentations | [layer4KeyCustody.ts](src/layers/layer4KeyCustody.ts), [evidenceStorageAdapter.ts](server/src/adapters/evidenceStorageAdapter.ts) |
| **L2 — Zero-Trust Gateway, ZK & Outbox** | Continuous PDP/PEP (`40 WARN`, `70 FROZEN_CONTAINMENT`, `90 AUTO_REVOKE`), role-masked ZK verification, spent-nullifier registry, ACID `outbox_events` (`FOR UPDATE SKIP LOCKED`) | [pdpService.ts](server/src/zerotrust/pdpService.ts), [containmentService.ts](server/src/zerotrust/containmentService.ts), [outboxWorker.ts](server/src/fabric/outboxWorker.ts) |
| **L3 — Hyperledger Fabric SMR** | Permissioned SMR execution, `X509_MSP` endorsement & chaincode lifecycle approval, ordering, commit-time `MVCC_READ_CONFLICT` checks | [fabricSmr.ts](src/fabric/fabricSmr.ts), [ledgerAdapter.ts](server/src/adapters/ledgerAdapter.ts) |
| **L4 — Key Custody, MSP & Revocation** | Ed25519 custody keys, split `M-of-N` threshold approvals, key rotation, compromise revocation, dual-custodian unfreeze | [layer4KeyCustody.ts](src/layers/layer4KeyCustody.ts), [containmentService.ts](server/src/zerotrust/containmentService.ts) |
| **L5 — External Merkle Anchor** | Periodic domain-separated Merkle roots over committed L3 block hashes; verifies elapsed-time & alibi proofs even after L4 keys rotate or are compromised | [layer5Anchoring.ts](src/layers/layer5Anchoring.ts), [merkleAnchorService.ts](server/src/anchoring/merkleAnchorService.ts) |

---

## 2. Hyperledger Fabric Idemix vs. X.509/MSP Boundaries

Bhumi Chitra explicitly separates client privacy from permissioned ledger governance:

- **Idemix (`IDEMIX_MSP`) Capabilities:** Camenisch-Lysyanskaya (CL)-style randomized presentations provide unlinkability and attribute privacy—disclosing `ou` and `role` natively while hiding `Enrollment ID` and `Revocation Handle`.
- **Idemix Endorsement Constraint:** In Hyperledger Fabric, **Idemix organizations cannot endorse chaincode or approve chaincode definitions**. Attempting `ENDORSE_CHAINCODE` or `APPROVE_CHAINCODE_DEFINITION` with an `IDEMIX_MSP` identity is rejected by both the frontend simulator and backend ledger adapter with `ERR_IDEMIX_ENDORSEMENT_FORBIDDEN`.
- **Custom ZK Layer:** Parcel-level commitments, append-only `spent_nullifiers` anti-replay checks, and role-scoped selective-disclosure masks (`BUYER`, `REGISTRAR`, `LENDER`, `TAX_AUTHORITY`, `AUDITOR`) run alongside `X509_MSP` endorsement rules and emit itemized failure codes (`ERR_REPLAY_NULLIFIER_USED`, `ERR_COMMITMENT_MISMATCH`, `ERR_ENCUMBRANCE_PREDICATE_FAILED`, `ERR_UNAUTHORIZED_ATTRIBUTE_LEAK`, `ERR_STALE_SESSION_NONCE`).

---

## 3. Layer 5 Alibi Proofs, Zero Trust Containment & Encrypted Off-Chain CIDs

- **Post-Compromise & Post-Rotation Alibi Proofs (`arXiv:2103.03209v1`):** Layer 5 external Merkle anchoring is decoupled from Layer 3 SMR and Layer 4 key custody. When a deed is committed and anchored prior to compromise or rotation (`commitTick <= anchoredAtTick < compromisedAtTick`, or `commitMs <= anchoredAtMs < compromisedAtMs`), its Merkle inclusion proof remains cryptographically verifiable even after the signing key becomes `COMPROMISED_REVOKED` or `ROTATED`, while new unanchored or post-compromise claims fail.
- **Continuous Zero Trust Containment (`arXiv:2509.25566v1`, NIST SP 800-207, `arXiv:2408.16885`):** Every mutating request evaluates `Hash(ID || nonce)`, active key status, least-privilege role rules, and rolling risk (`0–100`):
  - `>= 40` (**WARN**): requires step-up attestation (`STEP_UP_ATTESTATION`).
  - `>= 70` (**QUARANTINE**): locks parcel to `FROZEN_CONTAINMENT` and blocks pending outbox dispatches for that parcel (`ERR_PARCEL_FROZEN_CONTAINMENT`).
  - `>= 90` (**AUTO_REVOKE**): revokes actor keys (`revocations` + `custody_keys`), invalidates active sessions, appends to the immutable audit log, and requires **two distinct active custodians** (`executeServerDualCustodianRecovery` / `executeDualCustodianRecovery`) to unfreeze.
- **Off-Chain Encryption, Pinning & GC Safeguards (`arXiv:2605.02824v1`):** `LocalContentAddressedStore` and `IpfsHttpEvidenceAdapter` encrypt survey geometries, deed attachments (`DEED_ATTACHMENT`), and inspection records (`DISASTER_INSPECTION`) with AES-256-GCM (`node:crypto`) using parcel-bound AAD **before** computing `SHA-256` and `CIDv1` (`bafy...`). Pinning (`?pin=true` on Kubo IPFS) and `guardGarbageCollection` prevent purging any evidence referenced by active parcels, deeds, signed `dispute_claims`, or committed Layer 5 Merkle anchors.
- **Explicit Property Lifecycle & Signed Dispute Claims:** Every parcel maintains explicit lifecycle progression (`draft` -> `pending_approval` -> `on_sale` -> `contested_hold` / `transferred` / `voided_reversal`) alongside Ed25519-signed `dispute_claims` (`POST /api/claims`, `POST /api/parcels/:parcelId/lifecycle`) appended immutably to `EventStore` and `audit_events`. Transfers are rejected while a parcel is in `contested_hold` or `voided_reversal`.
- **Ledger Adapter Boundaries:** `LocalPostgresLedgerAdapter` and `FabricGatewayLedgerAdapter` keep Hyperledger Fabric `X509_MSP` endorsement policies strictly isolated from `IDEMIX_MSP` client presentations while preserving clean adapter boundaries for optional fast-identity consortium profiles (such as Hyperledger Iroha-style signed identity flows).

---

## 4. Glass-Box Workbench UI Panels

1. **(a) ZK Selective-Disclosure Transfer Simulator:** Raw witness vs. public proof, role mask selector (`BUYER`, `REGISTRAR`, `LENDER`, `TAX_AUTHORITY`, `AUDITOR`), fault toggles, assertion trace, and Idemix endorsement boundary check.
2. **(b) Transactional Outbox & Fabric SMR Pipeline:** Live `outbox_events` inspector (`PENDING`, `DISPATCHING`, `ENDORSED`, `ORDERED`, `COMMITTED`, `RETRY_BACKOFF`, `MVCC_CONFLICT`, `ENDORSEMENT_REJECTED`, `DEAD_LETTER`), relay poll, mid-dispatch crash, concurrent MVCC race, and endorsement fault injectors.
3. **(c) Zero Trust & Containment Console:** `Hash(ID || nonce)` PDP tester, `REPLAY_BURST` / `VELOCITY_ANOMALY` / `SHADOW_MUTATION` / `CUSTODY_DESYNC` injectors, `0–100` risk meter with `40/70/90` threshold markers, step-up attestation, and dual-custodian recovery.
4. **(d) Layer 1–5 Custody & Merkle Alibi Explorer:** Live L1–L5 boundary cards, key rotation/compromise controls, Layer 5 Merkle anchoring, and post-compromise alibi verifier.
5. **(e) Chronological Forensic Audit Log:** Layer-filterable hash-chained event stream with expandable payloads and `Verify Hash Chain & Replay From Genesis` parity check.
- **Guided One-Click Scenarios:** (1) *Happy Path + Post-Compromise Alibi Proof*, (2) *Replay Attack → Quarantine → Auto-Revoke → Recovery*, (3) *Outbox Crash + MVCC Race*, plus **Sync Live Backend API** for live `/api/state` inspection.

---

## 5. Backend REST API Routes (`server/src/routes/apiRoutes.ts`)

| Method & Path | Description |
|---|---|
| `GET /healthz`, `/readyz` | Liveness and DB + audit-chain readiness probes (HTTP `503` if degraded) |
| `GET /metrics` | Telemetry snapshot (JSON default, Prometheus text via `Accept: text/plain`) for outbox depth, blocks, MVCC conflicts, dead letters, and containment holds |
| `GET /api/health` | Backend health, DB engine (`postgres` \| `pglite`), ledger/evidence mode, and audit hash-chain status |
| `GET /api/state` | Full snapshot of `parcels`, `deeds`, `offChainEvidence`, `sessions`, `roleSessions`, `outbox`, `blocks`, `riskStates`, `custodyKeys`, `revocations`, `anchors`, `spentNullifiers`, and `auditEvents` |
| `POST /api/sessions/switch` | Authenticates active workspace role (`REGISTRAR`, `BUYER`, `LENDER`, `AUDITOR`) and issues a single-use challenge nonce |
| `POST /api/evidence` | Encrypts survey/deed evidence via AES-256-GCM prior to CIDv1/SHA-256 derivation (`Idempotency-Key` supported) |
| `POST /api/parcels` | PDP-gated atomic plot registration (`REGISTER_PARCEL` restricted to `REGISTRAR`, `Idempotency-Key` supported) |
| `POST /api/parcels/:parcelId/lifecycle` | PDP-gated parcel lifecycle transition (`draft`, `pending_approval`, `on_sale`, `contested_hold`, `transferred`, `voided_reversal`) |
| `POST /api/claims` | Files an Ed25519-signed dispute/inspection claim (`dispute_claims`) and places parcel on `contested_hold` |
| `GET /api/evidence/:cid/gc-guard` | Evaluates GC safeguard protecting active parcels, deeds, claims, and Merkle-anchored evidence CIDs |
| `POST /api/challenges` | Issues a CSPRNG single-use Zero Trust challenge nonce |
| `POST /api/zerotrust/pdp` | Evaluates continuous PDP (`Hash(ID \|\| nonce)`, Ed25519 signature, key status, least-privilege, containment) |
| `POST /api/zerotrust/threats` | Records a threat signal (`REPLAY_BURST`, `SHADOW_MUTATION`, `CUSTODY_DESYNC`, `VELOCITY_ANOMALY`) and enforces `40/70/90` thresholds |
| `POST /api/zerotrust/step-up` | Verifies step-up attestation to clear `>= 40 WARN` gate |
| `POST /api/zerotrust/recover` | Executes dual-custodian recovery (returns HTTP `403` for single/duplicate custodian attempts) |
| `POST /api/zk/verify` | Verifies signed selective-disclosure presentation and persists `spent_nullifiers` |
| `POST /api/zk/simulate-presentation` | Generates and verifies a signed role-scoped Idemix presentation on the backend |
| `POST /api/zk/idemix-boundary` | Tests `X509_MSP` vs. `IDEMIX_MSP` endorsement/lifecycle policy |
| `POST /api/transfers` | PDP-gated atomic persistence of `deeds`, `outbox_events` (`PENDING`), and `audit_events` (`Idempotency-Key` supported) |
| `POST /api/outbox/poll` | Claims next eligible outbox row(s) via `FOR UPDATE SKIP LOCKED` (`batchSize` supported) and executes L3 endorse/order/commit |
| `GET /api/evidence/:cid/verify` | Verifies off-chain ciphertext `SHA-256`, `CIDv1`, and AES-256-GCM auth tag |
| `POST /api/evidence/tamper` | Simulates off-chain ciphertext tampering for verification testing |
| `POST /api/custody/keys/rotate` | Rotates an active Ed25519 custody key (`ROTATED` -> successor `ACTIVE`) |
| `POST /api/custody/keys/revoke` | Marks a custody key `COMPROMISED_REVOKED`, logs `revocations`, and invalidates sessions |
| `POST /api/anchoring/anchor` | Anchors unanchored `fabric_blocks` into Layer 5 `merkle_anchors` |
| `POST /api/anchoring/alibi` | Generates and verifies a Layer 5 elapsed-time / post-compromise alibi proof |
| `GET /api/audit/verify-chain` | Verifies unbroken `prev_event_hash -> event_hash` chain across `audit_events` |

---

## 6. Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `3001` | Fastify HTTP listen port |
| `HOST` | `127.0.0.1` | Fastify bind address (`0.0.0.0` in Docker) |
| `DATABASE_URL` | *(unset)* | PostgreSQL connection string (`pg.Pool`). When unset, runs disk-persisted PGlite |
| `PGLITE_DATA_DIR` | `.data/bhumi-chitra-pg` | Storage path when running PGlite (`memory://` under Vitest) |
| `SEED_DEMO_DATA` | `false` | Auto-seed 100 synthetic Bengaluru parcels (`PARCEL-KA-101`..`PARCEL-KA-200`), co-signed history, claims & Layer 5 anchor on startup (`false` in prod) |
| `EVIDENCE_ENCRYPTION_KEY_HEX` | *(non-prod dev fallback)* | 64-char hex (256-bit) AES-256-GCM key for pre-CID off-chain evidence encryption (required in production) |
| `OUTBOX_POLL_INTERVAL_MS` | `1500` | Background outbox relay polling interval (`0` disables timer under tests) |
| `OUTBOX_BATCH_SIZE` | `10` | Max outbox rows drained per poll cycle via `FOR UPDATE SKIP LOCKED` |
| `OUTBOX_WORKER_CONCURRENCY` | `4` | Parallel worker slots during batch draining |
| `OUTBOX_JITTER_MS` | `250` | Random retry backoff jitter (`ms`) to prevent thundering herds |
| `RATE_LIMIT_MAX_REQUESTS` | `240` | Per-IP/route rate limit threshold per sliding window |
| `RATE_LIMIT_WINDOW_MS` | `60000` | Rate limit sliding window (`ms`) |
| `CSP_TILE_ORIGINS` | `https://*.tile.openstreetmap.org https://*.basemaps.cartocdn.com` | Strict allowlist for Leaflet tile/attribution imagery (`img-src`, `connect-src`); wildcards (`*`) rejected |
| `CSP_CONNECT_SRC_EXTRA` | *(empty)* | Optional validated API/archive origin(s) appended to `connect-src` |
| `CORS_ORIGIN` / `ALLOWED_ORIGINS` | *(empty)* | Optional comma/space-separated extra origins allowed by Fastify CORS (in addition to `https://bhumi-chitra.vercel.app`, `bhumi-chitra-*.vercel.app`, `localhost:5173`) |
| `ALLOW_ALL_VERCEL_PREVIEWS` | `false` | Set `true` to permit arbitrary `https://*.vercel.app` preview origins via CORS |
| `VITE_API_BASE_URL` | *(empty)* | Hosted Fastify backend base URL baked into the Vercel Vite SPA at build time |
| `SERVE_STATIC_DIR` | `dist` *(if present)* | Serves compiled frontend SPA assets directly from Fastify (`none` to disable) |
| `ADAPTER_TIMEOUT_MS` | `5000` | HTTP timeout for external IPFS / Fabric Gateway calls |
| `FABRIC_GATEWAY_ENABLED` | `false` | Enables `FabricGatewayLedgerAdapter` instead of `LocalPostgresLedgerAdapter` |
| `FABRIC_PEER_ENDPOINT` | `localhost:7051` | Hyperledger Fabric peer/gateway endpoint |
| `FABRIC_CHANNEL_NAME` | `bhumichannel` | Fabric channel name |
| `FABRIC_CHAINCODE_NAME` | `landregistrycc` | Fabric chaincode name |
| `FABRIC_MSP_ID` | `RegistrarOrgMSP` | Endorsing organization MSP ID (`X509_MSP` required; `IDEMIX_MSP` blocked from endorsing) |
| `FABRIC_TLS_CERT_PATH` | *(unset)* | Optional path to Fabric peer TLS certificate (validated on startup if set) |
| `IPFS_API_URL` | *(unset)* | Enables `IpfsHttpEvidenceAdapter` (e.g. `http://ipfs:5001` in Docker Compose; falls back to PostgreSQL CAS if unreachable unless `IPFS_STRICT=true`) |
| `IPFS_STRICT` | `false` | Set `true` to fail hard instead of falling back to Postgres CAS when `IPFS_API_URL` is unreachable |

Optional frontend archive hook (`src/store/persistenceAdapter.ts`): `DisabledArchiveAdapter` is active by default so offline demos and tests require zero external API keys; `SupabaseEventArchiveAdapter` is opt-in only. Static SPA deployment config is provided in `vercel.json`.

---

## 7. Verification & Benchmarking

```bash
# Install dependencies
npm install

# Run unified full-stack dev server (Fastify :3001 + Vite :4173 with /api proxy)
npm run dev

# Strict TypeScript check (frontend + server + tests)
npm run typecheck

# Run all automated unit, concurrency, stress, adapter, and E2E tests
npm test

# Run high-load concurrency & MVCC benchmark suite
npm run bench

# Idempotently seed synthetic demo parcels, claims, agreements & Layer 5 anchor
npm run seed:demo

# Production build (Vite frontend dist/ + TypeScript backend dist-server/)
npm run build
```

---

## 8. Local Docker Compose Launch

`docker-compose.yml` orchestrates three healthchecked services on one bridge network:
- **`postgres`** (`postgres:16-alpine`) with persistent `pgdata` volume.
- **`ipfs`** (`ipfs/kubo:latest`) with persistent `ipfs_data` volume; `IpfsHttpEvidenceAdapter` automatically encrypts survey/deed envelopes with AES-256-GCM before calling `POST /api/v0/add?pin=true`.
- **`bhumi-chitra-app`** (non-root `node:22-alpine` container built by `Dockerfile`, serving both the built Vite SPA from `/app/dist` and the Fastify API + outbox relay worker on port `3001`).

1. Copy and customize environment variables (generate a fresh 32-byte key for non-local use):
   ```bash
   cp .env.example .env
   openssl rand -hex 32   # paste into EVIDENCE_ENCRYPTION_KEY_HEX in .env
   ```
2. Build and start the full stack:
   ```bash
   docker compose up --build -d
   ```
3. Verify health, readiness, and metrics:
   ```bash
   curl -s http://127.0.0.1:3001/healthz
   curl -s http://127.0.0.1:3001/readyz
   curl -s http://127.0.0.1:3001/metrics
   ```
   Open http://127.0.0.1:3001/ in your browser.
4. Gracefully stop containers (`SIGTERM` drains any active `PgOutboxRelayWorker` batch before closing PostgreSQL connections):
   ```bash
   docker compose down
   ```

---

## 9. Cloud / Production Server & Split Supabase + Vercel Deployment

1. **Provision Managed PostgreSQL (Supabase) & Set `DATABASE_URL`:**
   - Provision a PostgreSQL 16/17 project (e.g. Supabase `ap-south-1`), copy the SSL connection string (`postgresql://postgres.<ref>:[YOUR-PASSWORD]@aws-0-<region>.pooler.supabase.com:6543/postgres?sslmode=require` or direct `db.<ref>.supabase.co:5432/postgres?sslmode=require`), and keep `SEED_DEMO_DATA=false` on strict production databases.
   - Migrations (`001_initial_schema.sql`, `002_idempotency_keys.sql`, `003_lifecycle_and_disputes.sql`, `004_compliance_and_cosign.sql`) run automatically at backend startup (or via Supabase SQL/migrations). Run `npm run seed:demo` **only** against non-production staging/demo databases.
2. **Configure Off-Chain AES-256-GCM Key & IPFS Pinning:**
   - Generate and inject a dedicated 64-hex secret `EVIDENCE_ENCRYPTION_KEY_HEX` (never commit real secrets or `.pem`/`.key` files). Plaintext survey geometry is encrypted with AES-256-GCM + parcel-bound AAD prior to `SHA-256` / `CIDv1` derivation.
   - Set `IPFS_API_URL` to your pinned Kubo node or IPFS pinning RPC endpoint (`POST /api/v0/add?pin=true`).
3. **Hyperledger Fabric Endorsement vs. Idemix Boundary:**
   - Set `FABRIC_GATEWAY_ENABLED=true`, `FABRIC_PEER_ENDPOINT`, `FABRIC_CHANNEL_NAME`, `FABRIC_CHAINCODE_NAME`, `FABRIC_MSP_ID`, and `FABRIC_TLS_CERT_PATH`.
   - Ensure `FABRIC_MSP_ID` belongs to a permissioned `X509_MSP` endorser org; `IDEMIX_MSP` identities remain restricted to unlinkable client presentations (`ERR_IDEMIX_ENDORSEMENT_FORBIDDEN` enforces this boundary).
4. **Build & Run Single-Process Server (Node 22+) or Container:**
   ```bash
   npm ci
   npm run build
   NODE_ENV=production SERVE_STATIC_DIR=dist HOST=0.0.0.0 PORT=3001 npm start
   ```
   - Place TLS termination / reverse proxy in front of port `3001`.
   - Preserve or forward Fastify's `Content-Security-Policy` header (also mirrored in `vercel.json` for static CDN deploys), which keeps `script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, and `connect-src 'self'` locked down while strictly allowlisting `https://*.tile.openstreetmap.org` and `https://*.basemaps.cartocdn.com` for Leaflet tiles (`img-src` / `connect-src`).
   - Wire load-balancer probes to `/healthz` (liveness), `/readyz` (PostgreSQL + audit hash-chain readiness), and `/metrics` (JSON or Prometheus exposition).
5. **Split Cloud Deployment (Vercel Frontend SPA + Hosted Fastify API & Supabase PostgreSQL):**
   - Deploy the static Vite SPA (`dist/`) to **Vercel** via [vercel.json](vercel.json), setting `VITE_API_BASE_URL` in Vercel Project Environment Variables to your hosted Fastify backend HTTPS URL (or leaving `VITE_API_BASE_URL` blank when using offline browser fallback / same-origin proxy).
   - Host the compiled Fastify API + `PgOutboxRelayWorker` (`node dist-server/server/src/index.js` or `Dockerfile`) with `DATABASE_URL` pointing to Supabase (`?sslmode=require`), setting `CSP_CONNECT_SRC_EXTRA` on the backend to your Vercel frontend origin and `SERVE_STATIC_DIR=none` if static assets are served exclusively from Vercel.
   - In the Leaflet Survey Map (`src/ui/components/cadastralMapPanel.ts`), Light Mode loads OpenStreetMap tiles (`LIGHT_OSM_TILE_URL`) and Dark Mode renders dark-styled OpenStreetMap tiles (`DARK_OSM_TILE_URL` + `.cadastral-dark-tile-layer`) with automatic offline coordinate-grid fallback if tile hosts are unreachable.

---

## 10. Benchmark & Security Caveats

- **In-Process PGlite vs. Networked PostgreSQL:** Default CI/local benchmarks (`npm run bench`: `24` sustained parallel transfers, `8`-way MVCC race yielding `1` winner + `7` conflicts, `25` rate-limit burst requests yielding `10` accepted + `15` HTTP `429` drop-offs, `0` duplicate block tx IDs) execute against in-process PGlite; networked Supabase/PostgreSQL latency, connection pooling, and TLS handshakes will increase p50/p95 latencies under concurrent load.
- **Zero-PII & Key Hygiene:** `.gitignore` excludes `.env`, `.env.local`, `.data/`, `dist/`, `dist-server/`, and `*.pem`/`*.key`. Synthetic demo fixtures never contain real citizen names, government IDs, or statutory property titles.

---

## 11. Threat Model & Prototype Limitations

| Threat Surface / Domain | Prototype Control & Invariant | Known Limitation / Operational Boundary |
|---|---|---|
| **Off-Chain Survey & Deed Encryption** | AES-256-GCM encryption with parcel-bound AAD (`bhumi-chitra:parcel:<id>:evidence:v1`) runs prior to `SHA-256` & `CIDv1` derivation; GC guard blocks purging active parcel/deed/claim/anchor CIDs | Local dev falls back to `NON_PROD_LOCAL_DEV_EVIDENCE_KEY_HEX` when `EVIDENCE_ENCRYPTION_KEY_HEX` is unset; strict prod requires external KMS/HSM secret injection and key rotation |
| **MSP Endorsement vs. Selective Disclosure** | `IDEMIX_MSP` is blocked from `ENDORSE_CHAINCODE` / `APPROVE_CHAINCODE_DEFINITION` (`ERR_IDEMIX_ENDORSEMENT_FORBIDDEN`); `/api/state?role=AUDITOR` and ZK presentations filter attributes by role mask (`SERVER_ROLE_MASKS`) | Default `REGISTRAR` state view retains registrar-visible parcel attributes for local workbench simulation; Supabase PostgREST requires explicit RLS policies if anon keys are exposed |
| **Key Compromise & Revocation Timing** | Pre-commit `custody_keys` `ACTIVE` verification rejects revoked keys right before SMR write (`ERR_KEY_REVOKED_OR_EXPIRED`); Layer 5 Merkle anchors keep `commitMs <= anchoredAtMs < compromisedAtMs` verifiable | Relies on timely Layer 4 revocation ingestion and periodic Layer 5 anchoring checkpoints; unanchored deeds signed right before compromise detection require forensic review |
| **Concurrency Saturation & Burst Backpressure** | PostgreSQL `FOR UPDATE SKIP LOCKED` outbox worker, `MVCC_READ_CONFLICT` detection, `Idempotency-Key` `409` guards, `>= 40 WARN` `250ms` PDP throttling (`429`), sliding-window HTTP rate limiting, and `DEAD_LETTER` isolation | Single-process PGlite serializes writes in-process; production HA requires managed PostgreSQL connection pooling and horizontal worker supervision |
