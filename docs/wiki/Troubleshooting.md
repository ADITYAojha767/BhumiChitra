# Troubleshooting & Cloud Ops Runbook

Use this runbook to diagnose common network, TLS, CORS, evidence-storage, and browser-fallback issues across Vercel, Railway, Supabase, and local Docker/PGlite setups.

---

## 1. `ENETUNREACH` Connecting to Supabase (`db.<ref>.supabase.co:5432`)

- **Symptom:** Railway or local Node backend crashes on startup with `connect ENETUNREACH` to an IPv6 address (`2406:...`).
- **Root Cause:** Supabase direct `db.<ref>.supabase.co` hosts resolve primarily over IPv6, whereas many PaaS runtime networks (including default Railway containers) route IPv4 only.
- **Resolution:** Switch `DATABASE_URL` to the **Supabase IPv4 Session Pooler** host (`aws-0-<region>.pooler.supabase.com:5432` or `:6543`) from Supabase Project Settings -> Database.

---

## 2. `SELF_SIGNED_CERT_IN_CHAIN` on PostgreSQL or Local Git Push

- **Symptom A (PostgreSQL / Supabase Pooler):** `pg.Pool` fails TLS handshake with `Error: self-signed certificate in certificate chain`.
  - **Resolution:** Append `?sslmode=no-verify` to the pooled Supabase `DATABASE_URL` (or mount the Supabase root CA certificate via `NODE_EXTRA_CA_CERTS` / `PGSSLROOTCERT` for strict verification).
- **Symptom B (Windows `git push`):** `schannel: SEC_E_UNTRUSTED_ROOT (0x80090325)` during `git push -u origin main`.
  - **Resolution:** Push using Git for Windows' OpenSSL CA bundle (`git -c http.sslBackend=openssl push -u origin main`) rather than disabling SSL verification.

---

## 3. `ERR_IPFS_UPLOAD_FAILED` (`fetch failed` at `http://ipfs:5001`)

- **Symptom:** `IpfsAdapterError: IPFS upload request failed: fetch failed` during `seedBackendGenesis` or `POST /api/evidence` in single-container deployments without a Kubo sidecar.
- **Root Cause:** `IPFS_API_URL=http://ipfs:5001` points to a Docker Compose service hostname that does not exist on Railway.
- **Resolution:**
  1. Remove `IPFS_API_URL` from Railway Variables when running without external IPFS (preferred), **or**
  2. Leave `IPFS_STRICT=false` (default): `IpfsHttpEvidenceAdapter`, `app.ts`, and `seedBackendGenesis` automatically fall back to PostgreSQL-backed `LocalContentAddressedStore` (`pin_service='local_pin_guard_fallback'`), keeping AES-256-GCM encryption and `offchain_evidence` verification intact.

---

## 4. CORS Preflight Errors on Vercel Preview URLs

- **Symptom:** Browser DevTools logs `Access to fetch ... has been blocked by CORS policy: No 'Access-Control-Allow-Origin' header` or `Cross-Origin-Resource-Policy` errors from `https://bhumi-chitra-*.vercel.app`.
- **Checks & Resolution:**
  1. Confirm Railway is running commit `5e65566` or later (which permits `https://bhumi-chitra.vercel.app`, `/^https:\/\/bhumi-chitra(-[a-z0-9-]+)?\.vercel\.app$/i`, `http://localhost:5173`, `CORS_ORIGIN`, `ALLOWED_ORIGINS`, and sends `Cross-Origin-Resource-Policy: cross-origin` on `/api/*`).
  2. If your Vercel preview domain uses a custom team prefix not starting with `bhumi-chitra`, add it to `CORS_ORIGIN` / `ALLOWED_ORIGINS` on Railway or set `ALLOW_ALL_VERCEL_PREVIEWS=true`.
  3. Confirm `VITE_API_BASE_URL` on Vercel includes `https://` and trigger a Vercel rebuild.

---

## 5. `304 Not Modified` / UI Dropping Into `Offline Fallback Mode`

- **Symptom:** Footer pill shows `Offline Fallback Mode` despite a healthy Railway `/healthz`, or `/api/state?role=...` returns `304` with empty body.
- **Resolution:**
  1. Verify backend commit `5e65566+` is deployed (sets `Cache-Control: no-store, no-cache, must-revalidate, max-age=0`, `Pragma: no-cache`, and `Vary: Origin` on `/api/*`).
  2. Verify frontend commit `5e65566+` is built (`BhumiChitraBackendClient` uses `fetch(..., { cache: 'no-store' })` and validates `res.ok` + `Array.isArray(data.parcels)` cleanly).
  3. Hard-refresh the browser (`Ctrl+Shift+R`) to evict any previously cached SPA chunk.
