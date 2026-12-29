# Bhumi Chitra Engineering & Research Wiki

## Executive summary

Bhumi Chitra is a glass-box, non-statutory engineering prototype for exploring land-record workflows, privacy-preserving disclosure, evidence integrity, and resilient state transitions. It combines a browser client, a Fastify API, PostgreSQL-backed event and outbox flows, modeled Hyperledger Fabric state-machine semantics, and encrypted off-chain evidence. It is a research workbench—not a government registry, production title system, or legal source of truth.

The implementation makes security and consistency decisions inspectable: role-scoped API projections, single-use challenge checks, mutation/outbox transactions, MVCC conflict handling, hash-linked audit events, key-status checks, and optional Merkle anchoring. Fabric and Idemix behavior in this repository is modeled by the prototype; this is not a live Fabric network integration.

> **Synthetic-data boundary:** Demo records, identities, coordinates, keys, deeds, and audit events are synthetic fixtures only. Do not enter real citizen, cadastral, or confidential data.

## Deployment topology

This is the documented deployment pattern, not a live health attestation. Confirm current service health from the linked endpoints before operational use.

| Surface | Service / connection | Responsibility | Deployment notes |
|---|---|---|---|
| Web client | [Vercel](https://bhumi-chitra.vercel.app) | Vite SPA, map and event projections | `VITE_API_BASE_URL` should be an HTTPS Railway origin; Vite embeds it at build time. |
| API and worker | Railway (`https://bhumichitra-production.up.railway.app`) | Fastify API, policy checks, PostgreSQL outbox relay | Bind `HOST=0.0.0.0`; restrict CORS to intended web origins. |
| Transactional state | Supabase PostgreSQL via IPv4 Session Pooler | Durable application state and outbox | Use the Session Pooler for IPv4-only runtimes; configure TLS deliberately. |
| Evidence objects | IPFS HTTP adapter plus PostgreSQL content-addressed fallback | Encrypted evidence envelopes and CID lookup | `IpfsHttpEvidenceAdapter` uses PostgreSQL CAS fallback when IPFS is unavailable unless `IPFS_STRICT=true`; fallback is not distributed IPFS durability. |

## Reading paths by persona

| Persona | Start here | Then review |
|---|---|---|
| **Evaluator** | [Architecture](Architecture) | [Identity and Privacy](Identity-and-Privacy), then [Benchmarks and Roadmap](Benchmarks-and-Roadmap) for scope and measurement limits. |
| **Security Reviewer** | [Research and Threat Model](Research-and-Threat-Model) | [Architecture](Architecture) and [Identity and Privacy](Identity-and-Privacy) to distinguish implemented controls from modeled properties. |
| **Operator** | [Deployment Guide](Deployment-Guide) | [Troubleshooting](Troubleshooting), especially database connectivity, TLS, CORS, and evidence fallback. |

## Reference links

- [Live demo](https://bhumi-chitra.vercel.app)
- [Security policy](https://github.com/ADITYAojha767/BhumiChitra/blob/main/SECURITY.md)
- [Contributing guide](https://github.com/ADITYAojha767/BhumiChitra/blob/main/.github/CONTRIBUTING.md)
