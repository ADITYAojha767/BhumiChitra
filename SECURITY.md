# Security Policy

## Supported Versions

| Version / Branch | Supported | Notes |
|---|---|---|
| `main` | Yes | Active prototype branch receiving security and dependency updates |
| Older commits / tags | No | Upgrade to the latest commit on `main` |

---

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Instead, report suspected vulnerabilities privately using **GitHub Security Advisories**:

- Open a private advisory at: https://github.com/ADITYAojha767/BhumiChitra/security/advisories/new
- Include a clear description of the affected file/endpoint, reproduction steps or proof-of-concept, potential impact (e.g., CORS bypass, PII exposure under `AUDITOR`, outbox/MVCC race, or cryptographic check bypass), and any suggested mitigation.

We aim to acknowledge private reports within **72 hours** and coordinate a fix before public disclosure.

---

## Security & Operational Notes

1. **Non-Statutory Prototype Scope:** Bhumi Chitra is an architectural Zero Trust demonstration workbench. Synthetic demo plots (`PARCEL-KA-101`..`PARCEL-KA-200`) and generated identities must never be treated as legal titles or used with real citizen PII.
2. **Database & Secret Hygiene:**
   - Never commit `.env`, `.env.local`, `.data/`, `*.pem`, or `*.key` files.
   - Always supply a strong, unique 64-hex `EVIDENCE_ENCRYPTION_KEY_HEX` in deployed environments (`NON_PROD_LOCAL_DEV_EVIDENCE_KEY_HEX` is strictly for local development).
   - Store `DATABASE_URL` solely in encrypted platform environment variables (Railway / Docker secrets).
3. **TLS & Supabase PostgreSQL Connectivity:**
   - Always enforce SSL (`?sslmode=require`) when connecting to Supabase Session Pooler (`*.pooler.supabase.com`) or direct PostgreSQL endpoints.
   - Keep Row Level Security (`RLS`) enabled in Supabase on `public.*` tables when `anon` / `authenticated` PostgREST keys exist so client keys cannot query backend registry tables directly.
4. **Evidence Pinning Strictness (`IPFS_STRICT`):**
   - By default (`IPFS_STRICT=false`), `IpfsHttpEvidenceAdapter` encrypts payloads with AES-256-GCM before upload and automatically falls back to Postgres-backed `LocalContentAddressedStore` if `IPFS_API_URL` is unreachable.
   - Set `IPFS_STRICT=true` in deployments where failing closed without a live Kubo/IPFS node is required.
5. **Production Demo Seed Guardrail:** Keep `SEED_DEMO_DATA=false` on production databases so startup never injects synthetic demo plots.
