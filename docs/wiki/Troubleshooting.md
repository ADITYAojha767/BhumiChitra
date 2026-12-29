# Troubleshooting & Cloud Ops Runbook

Use the symptom, check, and recovery steps below to isolate connection, TLS, evidence, CORS, and browser fallback problems. Capture timestamps and sanitized error codes; do not paste credentials, full connection strings, real citizen data, or encryption keys into tickets.

## `ENETUNREACH` connecting to Supabase

**Symptom:** Railway/Node fails to connect to `db.<project>.supabase.co:5432`, often with an IPv6 destination.

**Likely cause:** The runtime has no route to the direct database endpoint over IPv6.

**Runbook:**
1. Confirm which host `DATABASE_URL` resolves to without exposing its password.
2. Switch to the Supabase **IPv4 Session Pooler** hostname and port from Project Settings → Database.
3. Restart/redeploy and confirm the API readiness probe reaches PostgreSQL.
4. If the pooler remains unreachable, check its region, network egress policy, port, and Supabase project status.

## `SELF_SIGNED_CERT_IN_CHAIN` on PostgreSQL

**Symptom:** The `pg` connection fails certificate-chain validation.

**Runbook:**
1. Verify the pooler hostname and system CA bundle, and check whether an intercepting proxy or incomplete CA chain is present.
2. Prefer installing/configuring the correct CA and verified TLS.
3. If the deployment must use `?sslmode=no-verify` as a compatibility workaround, document the trust trade-off and restrict database network access. This disables server certificate verification; it is not the preferred secure configuration.
4. Restart and confirm readiness, then monitor for recurrence.

## `ERR_IPFS_UPLOAD_FAILED`

**Symptom:** Evidence upload fails with a fetch/network error, often to `http://ipfs:5001`.

**Likely cause:** `ipfs` is a Docker Compose service name that is not resolvable from Railway, or the configured IPFS API is unavailable.

**Runbook:**
1. Check whether `IPFS_API_URL` points to an endpoint reachable from the backend runtime. Remove a compose-only URL if no cloud IPFS service is deployed.
2. With `IPFS_STRICT=false` (default), the adapter can fall back to encrypted PostgreSQL CAS. Verify the returned evidence record and fallback storage marker, then check database capacity and backup coverage.
3. With `IPFS_STRICT=true`, upload failure is expected to fail closed. Restore IPFS reachability or explicitly choose the fallback policy; do not hide the failure by retrying indefinitely.
4. Verify retrieval and integrity checks after recovery.

## CORS preflight failure

**Symptom:** Browser reports a missing `Access-Control-Allow-Origin` header or a failed `OPTIONS` request.

**Runbook:**
1. In browser Network tools, record the exact `Origin`, request method, and `Access-Control-Request-Headers`.
2. Add the exact trusted Vercel origin to Railway's `CORS_ORIGIN` / `ALLOWED_ORIGINS` configuration if it is not in the service allowlist. Preview URLs and custom domains may be different origins.
3. Send an `OPTIONS` request with the same origin and requested headers. Confirm a successful preflight, appropriate allow-origin/allow-headers/methods, and credential headers only when required.
4. Confirm the frontend's `VITE_API_BASE_URL` is an HTTPS API origin, redeploy Vercel after changing it, and inspect API responses for `Vary: Origin` and non-cacheable behavior.
5. Remember: CORS is a browser read policy, not authentication or authorization.

## UI enters Offline Fallback Mode

**Symptom:** The UI shows `Offline Fallback Mode` even though the API appears to be running.

**Runbook:**
1. Inspect the browser Network panel for the actual API URL, TLS/DNS failures, CORS rejection, `304`, non-2xx response, or malformed state payload.
2. Check API `/healthz` and `/readyz`; a live process may still be unable to reach PostgreSQL.
3. Verify `VITE_API_BASE_URL` starts with `https://` and points to the currently deployed Railway service. Redeploy Vercel after changing this build-time setting.
4. Check `Cache-Control` and `Vary: Origin` on the API response, then hard-refresh to clear stale frontend assets.
5. If fallback persists, collect sanitized browser/network and backend logs with timestamps; do not assume local fallback state has synchronized to the server.

## Saturation, backlog, and recovery

- Inspect database pool pressure, request latency/error rates, outbox age/retry counts, dead-letter events, and evidence storage capacity together.
- Reduce request pressure and drain/retry bounded batches only after checking idempotency and operator procedures. Avoid unbounded automatic retries.
- A PostgreSQL CAS fallback improves availability when IPFS is down but concentrates storage and backup risk in PostgreSQL.

> **Prototype disclaimer:** Bhumi Chitra is non-statutory engineering/research software. All sample property, identity, location, key, deed, and evidence data is synthetic; it is not real citizen data or legal title.
