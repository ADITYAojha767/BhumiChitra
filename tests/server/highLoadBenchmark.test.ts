import { afterEach, describe, expect, it } from 'vitest';
import { buildServer, type BuiltServer } from '../../server/src/app.js';
import { runHighLoadBenchmark } from '../../server/src/bench.js';
import { loadServerConfig } from '../../server/src/config.js';
import { hashIdNonce } from '../../server/src/crypto/realCrypto.js';

describe('Production Limits: High-Load Concurrency Benchmark, Rate Limits, Idempotency-Key & Probes', () => {
  const servers: BuiltServer[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const s = servers.pop();
      if (s) await s.close();
    }
  });

  it('executes sustained parallel transfers, MVCC races, DLQ exhaustion, replay containment & Layer 5 anchoring with zero duplicates', async () => {
    const report = await runHighLoadBenchmark({
      parcelCount: 20,
      mvccContenders: 6,
      workerConcurrency: 4
    });

    expect(report.sustainedCommitted).toBe(20);
    expect(report.transfersPerSec).toBeGreaterThan(0);
    expect(report.latencyMs.p50Ms).toBeGreaterThanOrEqual(0);
    expect(report.latencyMs.p95Ms).toBeGreaterThanOrEqual(report.latencyMs.p50Ms);
    expect(report.latencyMs.maxMs).toBeGreaterThanOrEqual(report.latencyMs.p95Ms);
    expect(report.mvccRaceWinners).toBe(1);
    expect(report.mvccRaceConflicts).toBe(5);
    expect(report.deadLettersVerified).toBe(1);
    expect(report.containmentBlockedOutbox).toBe(true);
    expect(report.rateLimitSaturationRequests).toBe(25);
    expect(report.rateLimitAcceptedCount).toBe(10);
    expect(report.rateLimitDropoffCount).toBe(15);
    expect(report.layer5AnchoredBlocks).toBeGreaterThanOrEqual(20);
    expect(report.alibiVerified).toBe(true);
    expect(report.duplicateBlockTxIds).toBe(0);
  });

  it('enforces /healthz, /readyz, /metrics, security headers, schema validation, Idempotency-Key & rate limiting', async () => {
    const cfg = loadServerConfig({
      ...process.env,
      PGLITE_DATA_DIR: 'memory://',
      OUTBOX_POLL_INTERVAL_MS: '0',
      RATE_LIMIT_MAX_REQUESTS: '8',
      RATE_LIMIT_WINDOW_MS: '60000'
    });
    const srv = await buildServer({ config: cfg });
    servers.push(srv);

    // Health & Readiness & Metrics (both JSON and Prometheus)
    const healthz = await srv.app.inject({ method: 'GET', url: '/healthz' });
    expect(healthz.statusCode).toBe(200);
    expect(healthz.json<{ ok: boolean }>().ok).toBe(true);
    expect(healthz.headers['x-content-type-options']).toBe('nosniff');
    expect(healthz.headers['x-frame-options']).toBe('DENY');
    expect(healthz.headers['x-request-id']).toBeTruthy();

    const readyz = await srv.app.inject({ method: 'GET', url: '/readyz' });
    expect(readyz.statusCode).toBe(200);
    expect(readyz.json<{ ready: boolean }>().ready).toBe(true);

    const metricsJson = await srv.app.inject({ method: 'GET', url: '/metrics' });
    expect(metricsJson.statusCode).toBe(200);
    expect(
      metricsJson.json<{ registeredParcelsTotal: number }>().registeredParcelsTotal
    ).toBeGreaterThanOrEqual(2);

    const metricsProm = await srv.app.inject({
      method: 'GET',
      url: '/metrics',
      headers: { accept: 'text/plain' }
    });
    expect(metricsProm.statusCode).toBe(200);
    expect(metricsProm.payload).toContain('bhumi_chitra_committed_blocks_total');

    // Schema validation rejects malformed request cleanly (HTTP 400)
    const invalidEvidence = await srv.app.inject({
      method: 'POST',
      url: '/api/evidence',
      payload: { parcelId: 'PARCEL-BAD' }
    });
    expect(invalidEvidence.statusCode).toBe(400);

    // Idempotency-Key replays cached response on duplicate request and rejects payload mismatch (HTTP 409)
    const evPayload = {
      parcelId: 'PARCEL-IDEM-900',
      surveyBoundaryGeoJson: {
        type: 'Polygon',
        coordinates: [
          [77.59, 12.97],
          [77.592, 12.97],
          [77.592, 12.972],
          [77.59, 12.972]
        ]
      },
      parcelAreaSqm: 1500,
      deedTitleText: 'Idempotent Survey Deed PARCEL-IDEM-900'
    };

    const r1 = await srv.app.inject({
      method: 'POST',
      url: '/api/evidence',
      headers: { 'idempotency-key': 'idem-ev-key-1' },
      payload: evPayload
    });
    expect(r1.statusCode).toBe(200);

    const r2 = await srv.app.inject({
      method: 'POST',
      url: '/api/evidence',
      headers: { 'idempotency-key': 'idem-ev-key-1' },
      payload: evPayload
    });
    expect(r2.statusCode).toBe(200);
    expect(r2.headers['x-idempotent-replay']).toBe('true');
    expect(r2.json<{ evidenceCid: string }>().evidenceCid).toBe(
      r1.json<{ evidenceCid: string }>().evidenceCid
    );

    const rMismatch = await srv.app.inject({
      method: 'POST',
      url: '/api/evidence',
      headers: { 'idempotency-key': 'idem-ev-key-1' },
      payload: { ...evPayload, parcelAreaSqm: 2222 }
    });
    expect(rMismatch.statusCode).toBe(409);

    // Idempotent transfer submission replays cleanly even with a one-time challenge nonce
    const chalRes = await srv.app.inject({
      method: 'POST',
      url: '/api/challenges',
      payload: { sessionId: srv.seed.actorSessionId, actorId: srv.seed.actorId }
    });
    const chal = chalRes.json<{ challengeId: string; nonce: string }>();
    const txPayload = {
      outboxId: 'outbox-http-idem-01',
      idempotencyKey: 'outbox-http-idem-key-01',
      parcelId: srv.seed.parcelId,
      actorId: srv.seed.actorId,
      sessionId: srv.seed.actorSessionId,
      challengeId: chal.challengeId,
      nonce: chal.nonce,
      sessionBindingHash: hashIdNonce(srv.seed.actorId, chal.nonce),
      signingKeyId: srv.seed.actorKeyId,
      newOwnerSecret: 'secret-http-idem-01'
    };
    const tx1 = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      headers: { 'idempotency-key': 'tx-http-idem-1' },
      payload: txPayload
    });
    expect(tx1.statusCode).toBe(200);

    const txReplay = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      headers: { 'idempotency-key': 'tx-http-idem-1' },
      payload: txPayload
    });
    expect(txReplay.statusCode).toBe(200);
    expect(txReplay.headers['x-idempotent-replay']).toBe('true');

    // Rate limiting returns HTTP 429 after exceeding RATE_LIMIT_MAX_REQUESTS=8 on /api/state
    let hit429 = false;
    for (let i = 0; i < 12; i++) {
      const res = await srv.app.inject({ method: 'GET', url: '/api/state' });
      if (res.statusCode === 429) {
        hit429 = true;
        expect(res.headers['retry-after']).toBeTruthy();
        break;
      }
    }
    expect(hit429).toBe(true);

    // Operational probes bypass rate limiting
    const probeAfterLimit = await srv.app.inject({ method: 'GET', url: '/healthz' });
    expect(probeAfterLimit.statusCode).toBe(200);
  });
});
