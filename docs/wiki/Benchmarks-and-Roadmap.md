# Benchmarks & Roadmap

This page distinguishes **external reference prototype evaluations** from **Bhumi Chitra's local in-process PGlite benchmark** (`npm run bench`), avoiding any misrepresentation of production cloud capacity.

---

## 1. Local Bhumi Chitra Benchmark (`npm run bench`)

Executed in-process via `server/src/bench.ts` against local PGlite (`memory://`) + Fastify `app.inject`:

| Metric | Observed Local Output (`npm run bench`) | Scope & Caveat |
|---|---|---|
| **Sustained Parallel Transfers** | `24` submitted / `24` committed (`100%`), `0` duplicate block tx IDs | Bounded batch `PgOutboxRelayWorker` against local PGlite |
| **Throughput & Latency** | `11.81`–`32.03` tx/s, p50 `88.63–323.56 ms`, p95 `214.25–598.58 ms` | Varies with host CPU contention; networked Supabase PostgreSQL adds TCP/TLS RTT |
| **MVCC Write-Race Resolution** | `8` concurrent contenders -> `1` winner + `7` `MVCC_READ_CONFLICT` | Verifies strict optimistic/row-locked version safety |
| **Rate-Limit Saturation** | `25` burst requests (limit `10`) -> `10` accepted + `15` HTTP `429` rejections | Enforces sliding-window drop-off telemetry (`rateLimitRejectionsTotal`) |
| **Layer 5 Anchoring & Alibi** | `50` committed blocks anchored, `alibiVerified: true` | Verified domain-separated Merkle inclusion proof |

> **Scope Caveat:** In-process PGlite serializes writes in WASM without network RTT. Networked PostgreSQL (`DATABASE_URL` on Supabase Session Pooler) exhibits higher per-query RTT and requires pool tuning under high concurrency.

---

## 2. External Reference Saturation Observations (`arXiv:2605.02824v1`)

The InsureConnect research prototype (`arXiv:2605.02824v1`) evaluated a comparable PostgreSQL + IPFS + Fabric/DID off-chain/on-chain architecture under synthetic HTTP load. **These numbers are external reference data from that study—not Bhumi Chitra production measurements:**

| Reference Request Burst | Reference Observed Error Rate | Reference Bottleneck / Lesson Applied to Bhumi Chitra |
|---|---|---|
| **Up to `2,000` requests** | `0%` errors reported in study | Stable pool + ledger throughput below saturation threshold |
| **`2,500–3,000` concurrent requests** | Elevated connection/latency errors observed | Motivated Bhumi Chitra's observable `backpressureMetrics`, HTTP `429` `Retry-After` shedding, `Idempotency-Key` guards, and `OUTBOX_BATCH_SIZE` bounding |

---

## 3. Phased Engineering Roadmap

| Phase | Milestone | Status |
|---|---|---|
| **Phase 1 — Glass-Box Core** | `EventStore`, ZK selective-disclosure simulator, Idemix vs. X.509/MSP boundary, Layer 1–5 model & alibi proofs | Completed |
| **Phase 2 — ACID Backend & Hardening** | Fastify + PostgreSQL migrations (`001`–`004`), `SKIP LOCKED` outbox worker, AES-256-GCM pre-CID encryption, `40`/`70`/`90` containment | Completed |
| **Phase 3 — Compliance & Cloud Go-Live** | Court reversals, collateral/double-pledge locks, co-sign edit invalidation, monotonic claims, `AUDITOR` PII redaction, CORS/no-304 fixes, IPFS Postgres CAS fallback, GitHub CI & governance | Completed |
| **Phase 4 — Future Production Hardening** | Live Hyperledger Fabric Gateway peer integration (`FABRIC_GATEWAY_ENABLED=true` with mutual TLS), external KMS/HSM key wrapping for `EVIDENCE_ENCRYPTION_KEY_HEX`, distributed k6 load testing against Railway + Supabase | Planned |
