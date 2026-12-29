# Benchmarks & Roadmap

This page keeps **Bhumi Chitra observations** separate from **external prototype reference data**. Neither section is a production capacity guarantee. Record the commit, environment, database, test command, workload, and date when publishing new measurements.

## 1. Bhumi Chitra local benchmark

The repository's `npm run bench` exercises the backend in-process using PGlite and Fastify injection. The following are recorded local observations, not current cloud-service measurements; rerun the benchmark on the target commit before using them for comparisons.

| Metric | Recorded local observation | Scope and limitation |
|---|---|---|
| Parallel transfers | 24 submitted / 24 committed; no duplicate block transaction IDs | Bounded relay worker with local PGlite |
| Throughput and latency | Approximately 11.81–32.03 tx/s; p50 88.63–323.56 ms; p95 214.25–598.58 ms | Host contention affects results; not a Railway/Supabase measurement |
| MVCC write race | 8 contenders: 1 winner and 7 `MVCC_READ_CONFLICT` responses | Verifies modeled concurrent version protection |
| Rate-limit burst | 25 requests against a limit of 10: 10 accepted and 15 HTTP 429 responses | Local injected requests; not a network load test |
| Merkle anchoring | 50 committed blocks anchored; alibi proof verified | Local model and in-process storage |

PGlite runs in-process and does not include network RTT, production PostgreSQL contention, multi-instance worker behavior, or cloud resource limits. Run a separately designed and authorized load test before setting service-level objectives.

## 2. External reference: InsureConnect

The following qualitative saturation summary refers to the **InsureConnect external research prototype**, not Bhumi Chitra. Its PostgreSQL/IPFS/Fabric/DID context is not interchangeable with this repository's local benchmark. See [arXiv:2605.02824v1](https://arxiv.org/abs/2605.02824).

| External test range / load point | Reported observation | Interpretation limit |
|---|---|---|
| 50–3,000 concurrent requests across five functions | Latency generally rises with load; throughput usually rises but can flatten or fall at higher concurrency. | These are external prototype results, not Bhumi Chitra measurements. |
| 2,500–3,000 concurrent requests | Dropped connections appear for operations near saturation; one reported operation reaches 20% dropped connections at 2,500 and 30% at 3,000. The study caps testing at 3,000 because higher load destabilized its host. | Rates vary by operation and test setup; do not generalize one operation's error rate to the whole system. |

The external result is useful as a reminder to measure pool/connection limits and tail latency under increasing load. It does **not** validate Bhumi Chitra's `backpressureMetrics`, rate limiter, or cloud capacity.

## 3. Phased roadmap

| Phase | Scope | Status / exit evidence |
|---|---|---|
| **Phase 1 — Glass-box workflow and threat modeling** | Event/state projections, role-scoped disclosure model, modeled Idemix/X.509 boundary, state-machine semantics, and inspectable audit/integrity flows. | Prototype baseline implemented; keep modeled controls distinct from deployed cryptographic infrastructure. |
| **Phase 2 — Durable backend and failure handling** | PostgreSQL persistence, migrations, transactional outbox and bounded relay, concurrency validation, encrypted evidence storage, key-status handling, and operational error paths. | Core prototype paths implemented; validate recovery, backup/restore, and multi-worker behavior in the target deployment. |
| **Phase 3 — Security and deployment hardening** | Threat-model review, privacy-safe synthetic fixtures, CORS/cache checks, deployment and incident runbooks, observed benchmarks, and explicit storage-fallback policy. | Documentation and current prototype controls are in place; production assurance remains open until independent security review, real-infrastructure testing, and operational acceptance are completed. |

### Beyond Phase 3 (future research, not a current capability)

- Evaluate a live Fabric Gateway/peer/orderer integration and formalize organization/channel governance.
- Add managed KMS/HSM-backed envelope-key lifecycle, audited rotation, and recovery procedures.
- Run controlled distributed load and fault-injection tests against production-like PostgreSQL, IPFS, and worker topologies.
- Establish measurable SLOs, alerting, recovery objectives, and independent privacy/security assessments before any real-data use.

> **Prototype disclaimer:** Bhumi Chitra is non-statutory research software. Benchmarks and fixtures are not evidence of registry-grade performance or legal validity; all sample property and identity data is synthetic.
