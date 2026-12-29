# Cloud Deployment Guide (Vercel + Railway + Supabase)

Bhumi Chitra is designed for clean split deployment: static SPA hosting on **Vercel**, Fastify API + `PgOutboxRelayWorker` on **Railway**, and managed PostgreSQL 17 on **Supabase**.

---

## 1. Supabase PostgreSQL Setup (IPv4 Session Pooler)

1. Provision a Supabase project (e.g., `ap-south-1`).
2. Copy the **IPv4 Session Pooler** connection string from **Project Settings -> Database -> Connection String** (recommended for Railway and container environments without IPv6 routing):
   ```text
   postgresql://postgres.<project_ref>:[YOUR-DB-PASSWORD]@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=no-verify
   ```
   *(Use `?sslmode=require` if injecting your CA certificate bundle directly; use `?sslmode=no-verify` if Node TLS encounters Supabase pooler intermediate cert chain issues.)*
3. Confirm migrations (`001_initial_schema.sql` through `004_compliance_and_cosign.sql`) run cleanly at startup (they execute idempotently via `runMigrations(pool)`).
4. **Supabase RLS Hardening:** Because Fastify connects server-side with database credentials, enable Row Level Security (`ENABLE ROW LEVEL SECURITY`) on the `17` `public.*` tables in Supabase SQL Editor if Supabase PostgREST `anon` keys are exposed anywhere, preventing unauthenticated PostgREST access.

---

## 2. Railway Backend Configuration (`server/`)

Deploy `ADITYAojha767/BhumiChitra` on Railway (uses `npm run build` and `npm start` -> `node dist-server/server/src/index.js`), and set these environment variables:

| Variable | Recommended Value on Railway | Notes |
|---|---|---|
| `NODE_ENV` | `production` | Enables production mode |
| `HOST` | `0.0.0.0` | Required for container ingress |
| `PORT` | *(Railway-injected or `3001`)* | Fastify binds cleanly to `process.env.PORT` |
| `DATABASE_URL` | `postgresql://postgres.<ref>:...@aws-0-<region>.pooler.supabase.com:5432/postgres?sslmode=no-verify` | Connects `pg.Pool` to Supabase PostgreSQL |
| `EVIDENCE_ENCRYPTION_KEY_HEX` | *(64-char random hex via `openssl rand -hex 32`)* | Required AES-256-GCM secret for off-chain evidence |
| `SEED_DEMO_DATA` | `false` *(or `true` strictly for demo staging)* | Defaults to `false`; never auto-seed strict production DBs |
| `IPFS_STRICT` | `false` | Allows graceful fallback to PostgreSQL CAS if no Kubo IPFS sidecar exists |
| `SERVE_STATIC_DIR` | `none` | Optional when Vercel serves the SPA exclusively |
| `CORS_ORIGIN` / `ALLOWED_ORIGINS` | *(optional extra comma-separated origins)* | Built-in CORS already permits `https://bhumi-chitra.vercel.app`, `https://bhumi-chitra-*.vercel.app`, and `http://localhost:5173` |
| `CSP_CONNECT_SRC_EXTRA` | `https://bhumi-chitra.vercel.app` | Appends frontend origin to backend CSP `connect-src` |

---

## 3. Vercel Frontend Configuration (`dist/`)

1. Link `ADITYAojha767/BhumiChitra` to Vercel (`framework: vite`, `buildCommand: npm run build`, `outputDirectory: dist`, configured in `vercel.json`).
2. Set `VITE_API_BASE_URL` on **Production** and **Preview**:
   ```text
   VITE_API_BASE_URL=https://bhumichitra-production.up.railway.app
   ```
   *(Ensure the `https://` prefix is present; `normalizeApiBaseUrl` in `src/api/backendClient.ts` also normalizes bare hosts and trailing slashes safely.)*
3. Trigger a fresh Vercel deployment whenever `VITE_API_BASE_URL` changes because Vite inlines `VITE_*` variables at build time.
4. `vercel.json` preserves strict `script-src 'self'` (zero `'unsafe-eval'`), allows Leaflet map tiles (`https://*.tile.openstreetmap.org`, `https://*.basemaps.cartocdn.com`), and permits HTTPS API calls in `connect-src`.

---

## 4. Post-Deploy Verification Checklist

1. **Backend Probes:**
   - `GET https://bhumichitra-production.up.railway.app/healthz` -> HTTP `200`, `{"ok":true,"dbEngine":"postgres",...}`
   - `GET https://bhumichitra-production.up.railway.app/readyz` -> HTTP `200`, `{"ready":true,"dbEngine":"postgres",...}`
   - `GET https://bhumichitra-production.up.railway.app/metrics` -> HTTP `200` JSON (and `Accept: text/plain` Prometheus exposition)
2. **CORS & No-304 Caching Check:**
   - Confirm `OPTIONS /api/state?role=REGISTRAR` with `Origin: https://bhumi-chitra.vercel.app` returns `204` with `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials: true`.
   - Confirm `GET /api/state?role=REGISTRAR` returns `200`, `Cache-Control: no-store, no-cache, must-revalidate, max-age=0`, and `Cross-Origin-Resource-Policy: cross-origin`.
3. **Frontend & Auditor Isolation Check:**
   - Open `https://bhumi-chitra.vercel.app`, verify `0` console/page errors, Leaflet map rendering, visible `PROTOTYPE` banner, and switch to `AUDITOR` in **Security & Audit** to verify `/api/state?role=AUDITOR` masks holder PII and valuation.
