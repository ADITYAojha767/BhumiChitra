import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildServer, type BuiltServer } from '../../server/src/app.js';
import { loadServerConfig } from '../../server/src/config.js';
import { hashIdNonce } from '../../server/src/crypto/realCrypto.js';

describe('Persistent Disk PGlite, Parcel Registration, Role Switching & Background Outbox Worker', () => {
  const serversToClose: BuiltServer[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (serversToClose.length > 0) {
      const srv = serversToClose.pop();
      if (srv) {
        await srv.close();
      }
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it(
    'persists newly registered parcels, encrypted off-chain evidence, and role switches across disk PGlite server restarts',
    async () => {
      const tempRoot = mkdtempSync(join(tmpdir(), 'bhumi-chitra-pg-'));
    tempDirs.push(tempRoot);
    const dataDir = join(tempRoot, 'pgdata');

    const cfg1 = loadServerConfig({
      ...process.env,
      PGLITE_DATA_DIR: dataDir,
      OUTBOX_POLL_INTERVAL_MS: '0'
    });
    const srv1 = await buildServer({ config: cfg1 });
    serversToClose.push(srv1);

    // 1. Switch to BUYER and verify BUYER is denied REGISTER_PARCEL by Zero Trust PDP (HTTP 403)
    const evRes = await srv1.app.inject({
      method: 'POST',
      url: '/api/evidence',
      payload: {
        parcelId: 'PARCEL-KA-305',
        surveyBoundaryGeoJson: {
          type: 'Polygon',
          coordinates: [
            [77.597, 12.974],
            [77.599, 12.974],
            [77.599, 12.976],
            [77.597, 12.976]
          ]
        },
        parcelAreaSqm: 1850,
        deedTitleText: 'Bhumi Chitra Clear Freehold Deed PARCEL-KA-305'
      }
    });
    expect(evRes.statusCode).toBe(200);
    const evData = evRes.json<{
      evidenceCid: string;
      sha256: string;
      surveyBoundaryHash: string;
      encrypted: boolean;
    }>();
    expect(evData.encrypted).toBe(true);
    expect(evData.evidenceCid.startsWith('b')).toBe(true);

    const buyerSwitch = await srv1.app.inject({
      method: 'POST',
      url: '/api/sessions/switch',
      payload: { role: 'BUYER' }
    });
    expect(buyerSwitch.statusCode).toBe(200);
    const buyerSess = buyerSwitch.json<{
      role: string;
      actorId: string;
      sessionId: string;
      mspIdentityType: string;
      nonce: string;
      challengeId: string;
    }>();
    expect(buyerSess.mspIdentityType).toBe('IDEMIX_MSP');

    const buyerDeny = await srv1.app.inject({
      method: 'POST',
      url: '/api/parcels',
      payload: {
        parcelId: 'PARCEL-KA-305',
        actorId: buyerSess.actorId,
        sessionId: buyerSess.sessionId,
        challengeId: buyerSess.challengeId,
        nonce: buyerSess.nonce,
        sessionBindingHash: hashIdNonce(buyerSess.actorId, buyerSess.nonce),
        ownerDid: 'did:bhumichitra:owner:kaveri-305',
        ownerLegalName: 'Meenakshi Sundaram',
        surveyAreaSqm: 1850,
        evidenceCid: evData.evidenceCid,
        evidenceSha256: evData.sha256,
        surveyBoundaryHash: evData.surveyBoundaryHash
      }
    });
    expect(buyerDeny.statusCode).toBe(403);
    expect(buyerDeny.json<{ accepted: boolean }>().accepted).toBe(false);

    // 2. Switch to REGISTRAR and register PARCEL-KA-305
    const regSwitch = await srv1.app.inject({
      method: 'POST',
      url: '/api/sessions/switch',
      payload: { role: 'REGISTRAR' }
    });
    expect(regSwitch.statusCode).toBe(200);
    const regSess = regSwitch.json<{
      role: string;
      actorId: string;
      sessionId: string;
      mspIdentityType: string;
      nonce: string;
      challengeId: string;
    }>();
    expect(regSess.mspIdentityType).toBe('X509_MSP');

    const regOk = await srv1.app.inject({
      method: 'POST',
      url: '/api/parcels',
      payload: {
        parcelId: 'PARCEL-KA-305',
        actorId: regSess.actorId,
        sessionId: regSess.sessionId,
        challengeId: regSess.challengeId,
        nonce: regSess.nonce,
        sessionBindingHash: hashIdNonce(regSess.actorId, regSess.nonce),
        ownerDid: 'did:bhumichitra:owner:kaveri-305',
        ownerLegalName: 'Meenakshi Sundaram',
        surveyAreaSqm: 1850,
        evidenceCid: evData.evidenceCid,
        evidenceSha256: evData.sha256,
        surveyBoundaryHash: evData.surveyBoundaryHash
      }
    });
    expect(regOk.statusCode).toBe(200);
    expect(regOk.json<{ accepted: boolean }>().accepted).toBe(true);

    // Close srv1 completely and reboot srv2 against the SAME disk directory
    serversToClose.pop();
    await srv1.close();

    const cfg2 = loadServerConfig({
      ...process.env,
      PGLITE_DATA_DIR: dataDir,
      OUTBOX_POLL_INTERVAL_MS: '0'
    });
    const srv2 = await buildServer({ config: cfg2 });
    serversToClose.push(srv2);

    const stateRes = await srv2.app.inject({ method: 'GET', url: '/api/state' });
    expect(stateRes.statusCode).toBe(200);
    const state = stateRes.json<{
      parcels: readonly Record<string, unknown>[];
      offChainEvidence: readonly Record<string, unknown>[];
      auditChain: { valid: boolean; eventCount: number };
    }>();
    expect(
      state.parcels.some((p) => p.parcel_id === 'PARCEL-KA-305')
    ).toBe(true);
    const persistedEv = state.offChainEvidence.find(
      (e) => e.parcel_id === 'PARCEL-KA-305'
    );
    expect(persistedEv).toBeTruthy();
    expect(persistedEv?.deedTitleText).toBe(
      'Bhumi Chitra Clear Freehold Deed PARCEL-KA-305'
    );
      expect(state.auditChain.valid).toBe(true);
    },
    35_000
  );

  it('runs background PgOutboxRelayWorker interval automatically when OUTBOX_POLL_INTERVAL_MS > 0 and stops cleanly on close', async () => {
    const cfg = loadServerConfig({
      ...process.env,
      PGLITE_DATA_DIR: 'memory://',
      OUTBOX_POLL_INTERVAL_MS: '80'
    });
    const srv = await buildServer({ config: cfg });
    serversToClose.push(srv);

    const chalRes = await srv.app.inject({
      method: 'POST',
      url: '/api/challenges',
      payload: {
        sessionId: srv.seed.actorSessionId,
        actorId: srv.seed.actorId
      }
    });
    const chal = chalRes.json<{ challengeId: string; nonce: string }>();

    const txRes = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-bg-auto-01',
        idempotencyKey: 'idem-bg-auto-01',
        parcelId: srv.seed.parcelId,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chal.challengeId,
        nonce: chal.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chal.nonce),
        signingKeyId: srv.seed.actorKeyId,
        newOwnerSecret: 'bg-auto-owner-secret',
        newOwnerLegalName: 'Arvind Subramanian'
      }
    });
    expect(txRes.statusCode).toBe(200);

    // Wait for background outbox relay worker loop (zero manual /api/outbox/poll call)
    const deadline = Date.now() + 5000;
    let committed = false;
    while (Date.now() < deadline && !committed) {
      await new Promise((r) => setTimeout(r, 80));
      const stateRes = await srv.app.inject({ method: 'GET', url: '/api/state' });
      const state = stateRes.json<{
        outbox: readonly { outbox_id: string; status: string }[];
      }>();
      const row = state.outbox.find((o) => o.outbox_id === 'outbox-bg-auto-01');
      if (row?.status === 'COMMITTED') {
        committed = true;
      }
    }
    expect(committed).toBe(true);
  });
});
