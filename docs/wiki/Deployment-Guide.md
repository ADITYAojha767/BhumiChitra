# Deployment Guide: Vercel, Railway & Supabase

This guide documents the repository's split-hosting pattern: Vercel serves the Vite SPA, Railway runs the Fastify API and outbox worker, Supabase PostgreSQL stores transactional state, and evidence uses IPFS when configured with PostgreSQL CAS fallback by default. It is not a production-readiness certification.

## 1. Supabase PostgreSQL: IPv4 Session Pooler

1. Provision a Supabase project and copy its **IPv4 Session Pooler** connection string from Project Settings → Database. The pooler is the recommended path for runtimes without reliable IPv6 routing.
2. Set `DATABASE_URL` in Railway. The documented connection-string form is:

   ```text
   postgresql://postgres.<project_ref>:[YOUR-DB-PASSWORD]@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=no-verify
   ```

   `sslmode=no-verify` may work around pooler certificate-chain issues, but disables server-certificate verification. Prefer a correctly installed CA bundle and verified TLS where supported; never place a real connection string in source control or logs.
3. Confirm migrations `001`–`004` complete and the application reports database readiness.
4. Review database access and RLS for any exposed PostgREST/anon-key surface. The API's server-side database credentials do not make an exposed public API key safe.

## 2. Railway API and worker

Deploy the repository's backend service and configure environment values in Railway's secret/environment settings.

| Variable | Value / guidance |
|---|---|
| `NODE_ENV` | `production` |
| `HOST` | `0.0.0.0` for container ingress |
| `PORT` | Railway-injected port; avoid hard-coding if the platform supplies it |
| `DATABASE_URL` | Supabase IPv4 Session Pooler URI; include the supported `?sslmode=no-verify` option only when required by the TLS environment. Prefer verified TLS with a CA bundle. |
| `EVIDENCE_ENCRYPTION_KEY_HEX` | 64-character random hex key; store as a Railway secret and plan rotation/backup securely. |
| `SEED_DEMO_DATA` | `false` outside an isolated demo environment |
| `IPFS_STRICT` | `false` to permit PostgreSQL CAS fallback; `true` to fail closed when configured IPFS cannot accept uploads |
| `IPFS_API_URL` | Set only when a reachable IPFS HTTP API is configured; do not leave a Docker-only hostname in a cloud service. |
| `CORS_ORIGIN` / `ALLOWED_ORIGINS` | Add only trusted frontend origins when the built-in allowlist is insufficient. |

Confirm the Railway start command and build settings match the repository's current deployment configuration before rollout.

## 3. Vercel frontend

1. Configure the repository as a Vite application with `dist` as the output directory.
2. Set the following in Vercel for each relevant environment:

   ```text
   VITE_API_BASE_URL=https://bhumichitra-production.up.railway.app
   ```

   Include `https://`; use the correct API origin for the deployment. `VITE_*` values are embedded at build time, so redeploy after changing them.
3. Verify the deployed SPA uses the intended API base URL and that its content-security policy permits that HTTPS origin.

## 4. Post-deployment runbook checks

- Check `GET /healthz` and `GET /readyz` on the API. Readiness should reflect database connectivity, not merely process startup.
- Check an `OPTIONS` preflight from the actual frontend origin and verify an allowed origin, allowed methods/headers, and credential policy are returned. Do not use wildcard origins with credentials.
- Check API responses for `Cache-Control: no-store` (or equivalent) and `Vary: Origin`; role-scoped responses must not be cached across users or roles.
- Use only synthetic fixtures in the demo; verify `SEED_DEMO_DATA` is disabled for real environments.
- Confirm evidence upload and retrieval under the selected storage mode. If fallback is in use, treat PostgreSQL CAS durability and recovery as an explicit operational dependency.

> **Prototype disclaimer:** Bhumi Chitra is non-statutory engineering/research software. Its sample records, identities, locations, keys, deeds, and evidence are synthetic and are not official land records.
