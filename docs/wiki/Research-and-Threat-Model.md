# Research, Zero Trust & Threat Model

This page separates research references and design rationale from controls implemented in the prototype. Citations are pointers for further reading; they do not establish that Bhumi Chitra has independently reproduced a paper's results or achieved production assurance.

## Zero-Trust Architecture

NIST SP 800-207 frames Zero Trust as **“never trust, always verify”**: network location is not an implicit trust signal, and access should be decided per resource and request. Bhumi Chitra applies this as a prototype policy pattern, not a NIST certification.

| ZTA element | Control-plane responsibility | Data-plane responsibility in this prototype |
|---|---|---|
| Policy Decision Point (PDP) | Evaluate actor/session state, credential status, role, requested action, challenge freshness, and applicable risk policy. | Produce an allow/deny decision for the request; do not infer trust from Vercel, Railway, or private-network placement. |
| Policy Enforcement Point (PEP) | Supply request context to the PDP and enforce its decision consistently. | Protect API routes and mutation/ledger boundaries; reject denied or stale challenges before state changes. |
| Continuous verification | Re-check authorization and key/session status on sensitive interactions; record risk signals and revocation outcomes. | Require fresh proof/challenge and re-evaluate policy rather than relying on a one-time login. |

This is not a full enterprise ZTA deployment: independent device posture, external policy administration, and cross-service identity federation are outside the current prototype.

### Credential revocation limits

Legacy X.509 PKI commonly distributes revocation through CRLs or online status checks. CRL publication, caching, network reachability, and relying-party refresh intervals can leave a period in which a revoked credential is still accepted; an unreachable status service also creates an availability-versus-fail-closed decision. Short-lived credentials and frequent checks reduce exposure but do not erase those operational limits. The prototype's database key-status checks and revocation records are application controls, not a replacement for a CA, CRL/OCSP infrastructure, or native Fabric MSP revocation.

## Decentralized identity and evidence patterns

- **D-IM / DID / Verifiable Credentials:** Decentralized Identity Management patterns can separate subject identifiers and credentials from the transaction platform. The D-IM paper at [arXiv:2509.25566v1](https://arxiv.org/abs/2509.25566) studies a Zero Trust identity system for autonomous vehicles using Hyperledger Iroha; it is a conceptual comparison, not a land-registry specification. A DID/VC design must still define issuer trust, credential status, recovery, key rotation, and correlation/privacy boundaries; anchoring a hash alone does not validate an issuer or credential.
- **IPFS anchoring:** A common pattern is to encrypt a credential or evidence object, address/pin the ciphertext, then anchor a digest/CID and authorization context on a ledger. This supports integrity and retrieval without placing bulky plaintext on-chain, but requires key custody, pin availability, retention, and revocation controls.
- **References:** [InsureConnect, arXiv:2605.02824v1](https://arxiv.org/abs/2605.02824) is an external property-insurance prototype reference for DID/VC and IPFS/off-chain evidence integration. Bhumi Chitra's local implementation is a prototype and should not be read as a reproduction of either paper.

## Platform and consensus evaluation

These are comparative design notes, not an exhaustive product assessment or claim that the listed platform is deployed here.

| Platform | Identity / consensus sketch | Evaluation notes for this use case |
|---|---|---|
| **Hyperledger Fabric** | Organization MSPs, execute-order-validate, endorsement policies, optional Idemix client identity. | Strong fit for multi-organization governance and explicit endorsement; requires operating peers/orderers, certificate lifecycle, and channel governance. |
| **Hyperledger Iroha** | Permissioned ledger with role/permission-oriented identity and consensus options. | Attractive application-level permissions; compare operational maturity, governance, and required transaction/privacy semantics before selection. |
| **Hyperledger Indy** | Decentralized identity ledger and credential ecosystem. | Relevant to DID/VC issuance and verification; not a direct replacement for a general application transaction ledger. |
| **Ethereum** | Public account-based chain with open participation and economic consensus. | Broad ecosystem and public verifiability, but public metadata, fees, and transaction privacy may conflict with sensitive registry workflows. |
| **Besu / Quorum** | EVM-compatible enterprise networks with permissioning and, in some deployments, private transaction mechanisms. | Familiar Solidity tooling; privacy, membership, validator governance, and operational model depend on configuration. |
| **Polkadot** | Relay-chain / parachain shared-security model. | Interoperability and shared security are useful dimensions, with additional infrastructure and runtime complexity. |
| **Corda** | Permissioned, participant-scoped state sharing with notary services. | Strong bilateral workflow/privacy model; differs from globally replicated state and broad public verifiability. |
| **BBc-1** | Permissioned blockchain platform focused on data control and privacy. | Worth evaluating for data-centric, multi-party applications; benchmark governance, ecosystem support, and integration fit for the target deployment. |

### CAP and ordering trade-offs

CAP is a useful failure-mode lens rather than a menu that lets a system guarantee all three properties during a partition. A Raft-based replicated log typically favors consistency and partition tolerance (CP): a quorum loss can stop progress. Kafka-backed ordering with ZooKeeper/KRaft adds a broker and coordination/operations stack and still requires explicit decisions about quorum, durability, and transaction semantics; it is not automatically “more available” or equivalent to a ledger consensus protocol. Choose based on failure model, governance, recovery objectives, throughput, and operator capacity. Bhumi Chitra currently exercises PostgreSQL transactions and modeled ordering, not a production Raft or Kafka/ZooKeeper deployment.

## Threat and mitigation matrix

| Threat | Example failure / attack | Prototype mitigation and enforcement point | Residual risk / operator action |
|---|---|---|---|
| **Impersonation / replay** | Forged actor attribution or reuse of a captured request/challenge. | Session-bound, single-use challenge checks, active-key validation, role/action authorization, and consumed-challenge persistence at API PDP/PEP boundaries. | Protect signing keys and session channels; test expiry, replay races, and key revocation in deployed infrastructure. |
| **Evidence substitution** | Replace an attachment, CID mapping, or evidence after a deed or dispute references it. | Encrypt before addressing; verify content digest/authentication; keep evidence references in auditable state and guard referenced content from garbage collection. | Hashes prove byte consistency, not truth or chain of custody; PostgreSQL CAS has shared-backend failure risk and needs backup/restore controls. |
| **CA / issuer compromise** | A compromised certificate authority or credential issuer creates apparently valid identities. | Application key status, restricted roles, auditable revocation and key-rotation flows, and separate signing/endorsement duties. | A trusted CA compromise can defeat X.509 identity assumptions; revoke/rotate via MSP/PKI procedures and investigate affected historical decisions. |
| **CORS / caching misconfiguration** | Untrusted origin reads responses, or stale/304 responses expose old role-scoped state. | Explicit origin allowlist, preflight handling, role-scoped server projection, `Vary: Origin`, and no-store API responses. | CORS is not authentication. Verify production headers and preview-origin policy; ensure intermediaries do not cache authenticated responses. |
| **Availability / saturation** | Request bursts, DB pool exhaustion, relay backlog, or unavailable IPFS cause timeouts or dropped work. | Bounded outbox batches, retries/dead-letter handling, rate-limit responses/backpressure, health probes, and non-strict PostgreSQL CAS fallback. | Monitor queue age, pool saturation, storage capacity, and error rates; fallback changes durability/fault-domain properties and should be explicit. |

> **Prototype disclaimer:** Bhumi Chitra is non-statutory research software. All records and identity/evidence fixtures are synthetic and are not official land records or real personal data.
