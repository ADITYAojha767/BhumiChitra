# Bhumi Chitra Engineering & Research Wiki

**Bhumi Chitra** is a glass-box Zero Trust workbench for land deed registration, survey evidence integrity, role-scoped selective disclosure, transactional outbox settlement, Hyperledger Fabric State Machine Replication (SMR) semantics, and external Layer 5 Merkle anchoring.

Every protocol step—commitment verification, spent nullifier checks, `outbox_events` state transitions, `MVCC_READ_CONFLICT` detection, dynamic risk escalation (`40` / `70` / `90`), and hash-chained `audit_events`—is directly observable through a deterministic event-sourced store (`EventStore`) backed by Fastify and PostgreSQL.

> **Prototype Boundary:** All records (`PARCEL-KA-101`..`PARCEL-KA-200` when demo seeding is opted in) use strictly synthetic identities and survey coordinates. Bhumi Chitra is non-statutory research software.

---

## System Topology & Status Matrix

| Layer / Surface | Platform / Module | Role in Stack | Operational Notes |
|---|---|---|---|
| **Frontend SPA** | **Vercel** (`https://bhumi-chitra.vercel.app`) | Vite + TypeScript UI, Leaflet/OSM cadastral map, `EventStore` projection | Calls hosted Fastify via normalized `VITE_API_BASE_URL` with `cache: 'no-store'` and strict non-eval CSP |
| **Backend API & Worker** | **Railway** (`https://bhumichitra-production.up.railway.app`) | Fastify REST API, Zero Trust PDP (`Hash(ID \|\| nonce)`), `PgOutboxRelayWorker` | Enforces dynamic Vercel CORS allowlist, `Cross-Origin-Resource-Policy: cross-origin`, and `no-store` headers |
| **Primary State Database** | **Supabase PostgreSQL 17** (Session Pooler, SSL) | ACID persistence across `17` tables (migrations `001`–`004`) | IPv4 Session Pooler compatible with container runtimes; `SEED_DEMO_DATA=false` default in prod |
| **Off-Chain Evidence** | **IPFS HTTP / PostgreSQL CAS** (`evidenceStorageAdapter.ts`) | AES-256-GCM encryption + parcel AAD prior to `SHA-256` & `CIDv1` | Automatically falls back to PostgreSQL `offchain_evidence` unless `IPFS_STRICT=true` |

---

## Reading Paths by Persona

```mermaid
flowchart LR
  Eval["Evaluator / Reviewer"] --> P1["Home & Interactive Demo"]
  Eval --> P2["Identity & Privacy Masks"]
  Sec["Security & Protocol Reviewer"] --> P3["Research & Threat Model"]
  Sec --> P4["Architecture & SMR Properties"]
  Ops["Cloud / DevOps Operator"] --> P5["Deployment Guide"]
  Ops --> P6["Troubleshooting Runbook"]
```

- **Evaluator:** Start with [Architecture](Architecture) for the 5-layer flow, then inspect [Identity and Privacy](Identity-and-Privacy) to see how `AUDITOR` and `BUYER` disclosure masks redact PII server-side while keeping cryptographic proofs verifiable.
- **Security Reviewer:** Review [Research and Threat Model](Research-and-Threat-Model) for grounded citations (`arXiv:2103.03209v1`, `arXiv:2605.02824v1`, `arXiv:2509.25566v1`, `arXiv:2408.16885`), STRIDE mitigations, and [Benchmarks and Roadmap](Benchmarks-and-Roadmap) for saturation caveats.
- **Operator:** Follow [Deployment Guide](Deployment-Guide) for Supabase IPv4 Session Pooler, Railway, and Vercel setup, and keep [Troubleshooting](Troubleshooting) handy for TLS, CORS, or IPFS fallback diagnostics.
