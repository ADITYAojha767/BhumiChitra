# Architecture & State-Machine Design

Bhumi Chitra separates browser presentation, API policy enforcement, durable application state, modeled ledger execution, key custody, and evidence storage. The diagrams and terms below describe the prototype's architecture and modeled invariants; they do not imply a deployed Fabric consortium or public-chain consensus.

## End-to-end architecture

```mermaid
flowchart TB
  Browser["Vercel SPA"]
  API["Railway Fastify API"]
  PDP["PDP / PEP policy checks"]
  DB[("PostgreSQL: state, audit, outbox, evidence CAS")]
  Relay["Outbox relay worker"]
  SMR["Fabric-style SMR model: endorse, order, validate"]
  Anchor["Optional Merkle anchor"]
  IPFS["IPFS HTTP evidence adapter"]

  Browser -->|"HTTPS; no-store API requests"| API
  API --> PDP
  PDP --> DB
  API -->|"encrypted evidence envelope"| IPFS
  IPFS -. "fallback unless IPFS_STRICT=true" .-> DB
  DB -->|"atomic state + outbox event"| Relay
  Relay --> SMR
  SMR --> DB
  SMR -. "checkpoint / Merkle root" .-> Anchor
```

**Rendering note:** GitHub Wiki Mermaid support can vary. Spot-check this diagram in a standard desktop browser after publishing; retain the text descriptions below as the authoritative explanation if rendering differs.

## Replicated state-machine framing and guarantees

The prototype applies replicated-state-machine concepts to authenticated commands, deterministic validation, ordered state transitions, and tamper-evident history. These are application-level semantics, not a claim that the current deployment has independent consensus replicas.

| Concern | Prototype control | Boundary / caveat |
|---|---|---|
| **Authentication and authorization** | Mutating requests use session challenges, actor/key status checks, and role/action policy evaluation at the PDP/PEP boundary. | A valid application credential does not make the prototype a trusted identity provider; deployment key and session lifecycle remain operational responsibilities. |
| **Censorship resistance and fault tolerance** | State changes and `outbox_events` are committed atomically. `PgOutboxRelayWorker` leases eligible rows, supports restart recovery, bounded retries, and dead-letter handling. | This improves delivery reliability across worker failures; a single database/operator can still censor or deny service. It is not Byzantine fault tolerance or censorship resistance against the hosting authority. |
| **Deterministic state transition / concurrency** | The ledger adapter validates transaction preconditions and parcel versions; stale concurrent writes fail with `MVCC_READ_CONFLICT` instead of silently overwriting. | Prototype ledger semantics do not substitute for production consensus or a live Fabric ordering service. |
| **Tamper-evident integrity** | Audit events link hashes; checkpoints can be summarized into domain-separated Merkle roots for later inclusion verification. | Hash chains reveal modification only relative to a trusted checkpoint and protected storage; they do not prevent an operator from rewriting an unanchored history. |

### Transactional outbox and ledger flow

1. The API authenticates and authorizes a command, validates its domain rules, and writes the application-state change and outbox event in one PostgreSQL transaction.
2. The relay claims bounded work (using row locking / `SKIP LOCKED`), then submits it to the modeled ledger adapter. Failures are retried with bounded backoff; exhausted or terminal failures are quarantined for operator review.
3. The adapter verifies endorsements and read/write preconditions, applies the state transition, and records the resulting audit/ledger data. Concurrent stale versions fail rather than overwrite.
4. Eligible block/checkpoint hashes can be collected into a Merkle root. This gives a later verifier evidence of inclusion relative to that anchor, not proof that the original real-world event was true.

## Off-chain evidence storage

Evidence payloads are encrypted before content addressing; the ledger stores references and integrity metadata rather than large plaintext attachments.

- `IpfsHttpEvidenceAdapter` submits the encrypted envelope to the configured IPFS HTTP API.
- If IPFS is unavailable, the adapter can store encrypted content in PostgreSQL CAS (`offchain_evidence`) unless `IPFS_STRICT=true`. The fallback preserves application availability and lookup behavior, but it does not provide IPFS replication or independent storage fault domains.
- When strict mode is enabled, IPFS upload failures fail closed rather than silently changing the selected storage backend.
- Garbage-collection guards protect content referenced by live domain records or anchors; operators still need backups, retention policy, and restore drills.

## Credential boundaries

Business/DID signing credentials and ledger organization identities are separate concepts. The prototype models Ed25519 application signing and an X.509-versus-Idemix endorsement boundary; it rejects Idemix endorsement and chaincode-definition approval. See [Identity and Privacy](Identity-and-Privacy) for simulation limits and [Research and Threat Model](Research-and-Threat-Model) for platform trade-offs.

> **Prototype disclaimer:** Bhumi Chitra is non-statutory research software. All records, identities, locations, keys, deeds, and evidence fixtures are synthetic; none represents official title or real personal data.
