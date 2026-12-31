import { afterEach, describe, expect, it } from 'vitest';
import { buildServer, type BuiltServer } from '../../server/src/app.js';
import { loadServerConfig } from '../../server/src/config.js';

describe('Post-Deploy Hardening: Auditor API PII/Valuation Masking, Prod Config & Observability Smoke Checks', () => {
  const servers: BuiltServer[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const s = servers.pop();
      if (s) await s.close();
    }
  });

  it('strips raw holder PII, valuation, and cryptographic secrets on /api/state?role=AUDITOR and readOnly=true while keeping SEED_DEMO_DATA=false by default', async () => {
    const prodCfg = loadServerConfig({
      NODE_ENV: 'production',
      PGLITE_DATA_DIR: 'memory://',
      OUTBOX_POLL_INTERVAL_MS: '0',
      EVIDENCE_ENCRYPTION_KEY_HEX: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
    });
    expect(prodCfg.seedDemoData).toBe(false);
    expect(prodCfg.evidenceEncryptionKeySource).toBe('env');

    const srv = await buildServer({ config: prodCfg });
    servers.push(srv);

    const audStateRes = await srv.app.inject({
      method: 'GET',
      url: '/api/state?role=AUDITOR'
    });
    expect(audStateRes.statusCode).toBe(200);
    const audBodyText = audStateRes.body;
    const audState = audStateRes.json<{
      activeViewRole: string;
      deeds: Array<{
        owner_secret_hash: string;
        blinding_salt: string;
        attributes: Record<string, unknown>;
      }>;
      offChainEvidence: Array<{ deedTitleText: string | null }>;
    }>();

    expect(audState.activeViewRole).toBe('AUDITOR');
    expect(audState.deeds.length).toBeGreaterThanOrEqual(2);
    for (const deed of audState.deeds) {
      expect(deed.owner_secret_hash).toBe('[REDACTED]');
      expect(deed.blinding_salt).toBe('[REDACTED]');
      expect(deed.attributes.ownerLegalName).toBeUndefined();
      expect(deed.attributes.ownerGovId).toBeUndefined();
      expect(deed.attributes.taxPayerTin).toBeUndefined();
      expect(deed.attributes.assessedValuationInr).toBeUndefined();
      expect(deed.attributes.parcelId).toBeTruthy();
      expect(deed.attributes.deedCid).toBeTruthy();
    }
    expect(audState.offChainEvidence.every((e) => e.deedTitleText === null)).toBe(true);
    expect(audBodyText).not.toContain('GOV-ID-');
    expect(audBodyText).not.toContain('TIN-KA-');
    expect(audBodyText).not.toContain('Vikram Hegde');
    expect(audBodyText).not.toContain('Ananya Rao');

    // readOnly=true enforces AUDITOR isolation regardless of missing role query
    const readOnlyRes = await srv.app.inject({
      method: 'GET',
      url: '/api/state?readOnly=true'
    });
    expect(readOnlyRes.statusCode).toBe(200);
    const readOnlyJson = readOnlyRes.json<{
      activeViewRole: string;
      deeds: Array<{ attributes: Record<string, unknown> }>;
    }>();
    expect(readOnlyJson.activeViewRole).toBe('AUDITOR');
    expect(readOnlyJson.deeds.every((d) => d.attributes.assessedValuationInr === undefined)).toBe(true);
    expect(readOnlyRes.body).not.toContain('GOV-ID-');
    expect(readOnlyRes.body).not.toContain('14500000');
    expect(readOnlyRes.body).not.toContain('22000000');

    // BUYER view also strips ownerGovId, ownerLegalName, taxPayerTin, and assessedValuationInr
    const buyerRes = await srv.app.inject({
      method: 'GET',
      url: '/api/state?role=BUYER'
    });
    expect(buyerRes.statusCode).toBe(200);
    const buyerJson = buyerRes.json<{
      activeViewRole: string;
      deeds: Array<{ attributes: Record<string, unknown> }>;
    }>();
    expect(buyerJson.activeViewRole).toBe('BUYER');
    expect(buyerJson.deeds.every((d) => d.attributes.assessedValuationInr === undefined)).toBe(true);
    expect(buyerRes.body).not.toContain('GOV-ID-');
    expect(buyerRes.body).not.toContain('14500000');
    expect(buyerRes.body).not.toContain('22000000');

    // /api/audit/did-vc-lookup also leaks zero raw PII
    const didLookup = await srv.app.inject({
      method: 'GET',
      url: `/api/audit/did-vc-lookup?parcelId=${srv.seed.parcelId}`
    });
    expect(didLookup.statusCode).toBe(200);
    expect(didLookup.body).not.toContain('GOV-ID-');
    expect(didLookup.body).not.toContain('TIN-KA-');
  });

  it('verifies /healthz, /readyz, /metrics (JSON + Prometheus), Idempotency-Key 409 conflict, and 429 rate-limit headers', async () => {
    const srv = await buildServer({
      config: loadServerConfig({
        ...process.env,
        PGLITE_DATA_DIR: 'memory://',
        OUTBOX_POLL_INTERVAL_MS: '0',
        RATE_LIMIT_MAX_REQUESTS: '3',
        RATE_LIMIT_WINDOW_MS: '60000'
      })
    });
    servers.push(srv);

    const [hz, rz, mj, mp] = await Promise.all([
      srv.app.inject({ method: 'GET', url: '/healthz' }),
      srv.app.inject({ method: 'GET', url: '/readyz' }),
      srv.app.inject({ method: 'GET', url: '/metrics' }),
      srv.app.inject({
        method: 'GET',
        url: '/metrics',
        headers: { accept: 'text/plain' }
      })
    ]);

    expect(hz.statusCode).toBe(200);
    expect(rz.statusCode).toBe(200);
    expect(mj.statusCode).toBe(200);
    expect(mp.statusCode).toBe(200);
    expect(mp.headers['content-type']).toContain('text/plain');
    expect(mp.body).toContain('bhumi_chitra_rate_limit_rejections_total');

    const evPayload = {
      parcelId: 'PARCEL-SMOKE-01',
      surveyBoundaryGeoJson: {
        type: 'Polygon',
        coordinates: [
          [77.59, 12.97],
          [77.591, 12.97],
          [77.591, 12.971],
          [77.59, 12.971]
        ]
      },
      parcelAreaSqm: 900,
      deedTitleText: 'Smoke Test Synthetic Survey'
    };

    const first = await srv.app.inject({
      method: 'POST',
      url: '/api/evidence',
      headers: { 'idempotency-key': 'smoke-idem-1' },
      payload: evPayload
    });
    expect(first.statusCode).toBe(200);
    expect(first.headers['x-ratelimit-limit']).toBe('3');
    expect(first.headers['x-ratelimit-remaining']).toBe('2');

    const mismatch = await srv.app.inject({
      method: 'POST',
      url: '/api/evidence',
      headers: { 'idempotency-key': 'smoke-idem-1' },
      payload: { ...evPayload, parcelAreaSqm: 999 }
    });
    expect(mismatch.statusCode).toBe(409);

    const third = await srv.app.inject({
      method: 'POST',
      url: '/api/evidence',
      headers: { 'idempotency-key': 'smoke-idem-2' },
      payload: evPayload
    });
    expect(third.statusCode).toBe(200);
    expect(third.headers['x-ratelimit-remaining']).toBe('0');

    const limited = await srv.app.inject({
      method: 'POST',
      url: '/api/evidence',
      headers: { 'idempotency-key': 'smoke-idem-3' },
      payload: evPayload
    });
    expect(limited.statusCode).toBe(429);
    expect(Number(limited.headers['retry-after'])).toBeGreaterThanOrEqual(1);
    expect(limited.headers['x-ratelimit-limit']).toBe('3');
    expect(limited.headers['x-ratelimit-remaining']).toBe('0');
    expect(limited.json<{ error: string }>().error).toBe('ERR_RATE_LIMIT_EXCEEDED');
  });

  it('enforces @fastify/rate-limit defaults (global max=120 / 1 minute), returns 429 on burst, and isolates /readyz + /metrics via tunable config.rateLimit', async () => {
    const defaultCfg = loadServerConfig({
      NODE_ENV: 'production',
      PGLITE_DATA_DIR: 'memory://',
      OUTBOX_POLL_INTERVAL_MS: '0',
      EVIDENCE_ENCRYPTION_KEY_HEX: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef'
    });
    expect(defaultCfg.rateLimitMaxRequests).toBe(120);
    expect(defaultCfg.rateLimitTimeWindow).toBe('1 minute');
    expect(defaultCfg.probeRateLimitMax).toBe(600);
    expect(defaultCfg.probeRateLimitTimeWindow).toBe('1 minute');

    const srv = await buildServer({ config: defaultCfg });
    servers.push(srv);

    // Burst 125 requests on /api/health: first 120 pass, remaining 5 receive 429
    let okCount = 0;
    let throttledCount = 0;
    for (let i = 0; i < 125; i++) {
      const res = await srv.app.inject({ method: 'GET', url: '/api/health' });
      if (res.statusCode === 200) {
        okCount += 1;
      } else if (res.statusCode === 429) {
        throttledCount += 1;
        expect(res.json<{ error: string }>().error).toBe('ERR_RATE_LIMIT_EXCEEDED');
        expect(Number(res.headers['retry-after'])).toBeGreaterThanOrEqual(1);
      }
    }
    expect(okCount).toBe(120);
    expect(throttledCount).toBe(5);

    // Health and metrics probes stay healthy (200) even after /api/health hits 429
    const [hz, rz, mj] = await Promise.all([
      srv.app.inject({ method: 'GET', url: '/healthz' }),
      srv.app.inject({ method: 'GET', url: '/readyz' }),
      srv.app.inject({ method: 'GET', url: '/metrics' })
    ]);
    expect(hz.statusCode).toBe(200);
    expect(rz.statusCode).toBe(200);
    expect(rz.headers['x-ratelimit-limit']).toBe('600');
    expect(mj.statusCode).toBe(200);
    expect(mj.headers['x-ratelimit-limit']).toBe('600');

    // Verify per-route PROBE_RATE_LIMIT_MAX / PROBE_RATE_LIMIT_TIME_WINDOW tuning
    const tunedSrv = await buildServer({
      config: loadServerConfig({
        NODE_ENV: 'production',
        PGLITE_DATA_DIR: 'memory://',
        OUTBOX_POLL_INTERVAL_MS: '0',
        EVIDENCE_ENCRYPTION_KEY_HEX: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
        RATE_LIMIT_MAX_REQUESTS: '2',
        PROBE_RATE_LIMIT_MAX: '4',
        PROBE_RATE_LIMIT_TIME_WINDOW: '30 seconds'
      })
    });
    servers.push(tunedSrv);

    for (let i = 0; i < 4; i++) {
      const r = await tunedSrv.app.inject({ method: 'GET', url: '/readyz' });
      expect(r.statusCode).toBe(200);
      expect(r.headers['x-ratelimit-limit']).toBe('4');
    }
    const readyzOver = await tunedSrv.app.inject({ method: 'GET', url: '/readyz' });
    expect(readyzOver.statusCode).toBe(429);

    // /metrics has its own child store and still passes up to 4 requests
    const metricsOk = await tunedSrv.app.inject({ method: 'GET', url: '/metrics' });
    expect(metricsOk.statusCode).toBe(200);
    expect(metricsOk.headers['x-ratelimit-limit']).toBe('4');
    expect(metricsOk.headers['x-ratelimit-remaining']).toBe('3');
  });
});
