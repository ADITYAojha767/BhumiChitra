import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { buildServer, type BuiltServer } from '../../server/src/app.js';
import { loadServerConfig } from '../../server/src/config.js';
import { runSeedDemoCli, seedDemoData } from '../../server/src/db/seedDemoData.js';
import { resolveDidAndVerifyCredentials } from '../../server/src/domain/complianceGuards.js';

describe('Idempotent Synthetic 100-Parcel Bengaluru Demo Seeder (seedDemoData & SEED_DEMO_DATA gating)', () => {
  const servers: BuiltServer[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const s = servers.pop();
      if (s) await s.close();
    }
    while (tempDirs.length > 0) {
      const d = tempDirs.pop();
      if (d) rmSync(d, { recursive: true, force: true });
    }
  });

  it('defaults SEED_DEMO_DATA to false in prod/tests and auto-seeds PARCEL-KA-101..PARCEL-KA-200 when SEED_DEMO_DATA=true', async () => {
    const defaultCfg = loadServerConfig({
      NODE_ENV: 'production',
      PGLITE_DATA_DIR: 'memory://'
    });
    expect(defaultCfg.seedDemoData).toBe(false);

    const prodSrv = await buildServer({ config: defaultCfg });
    servers.push(prodSrv);
    const prodState = await prodSrv.app.inject({ method: 'GET', url: '/api/state' });
    const prodParcels = prodState.json<{ parcels: Array<{ parcel_id: string }> }>().parcels;
    expect(prodParcels.length).toBe(2);

    const demoSrv = await buildServer({
      config: loadServerConfig({
        ...process.env,
        PGLITE_DATA_DIR: 'memory://',
        OUTBOX_POLL_INTERVAL_MS: '0',
        SEED_DEMO_DATA: 'true'
      })
    });
    servers.push(demoSrv);

    const stateRes = await demoSrv.app.inject({ method: 'GET', url: '/api/state?role=AUDITOR' });
    expect(stateRes.statusCode).toBe(200);
    const state = stateRes.json<{
      parcels: Array<{
        parcel_id: string;
        lifecycle_state: string;
        collateral_locked: boolean;
        court_order_ref: string | null;
      }>;
      disputeClaims: Array<{ claim_id: string; claim_stage: string }>;
      offChainEvidence: Array<{ evidence_cid: string; pinned: boolean; gc_protected: boolean }>;
      anchors: Array<{ anchor_id: string }>;
      auditChain: { valid: boolean };
    }>();

    // All 100 Bengaluru plots PARCEL-KA-101..PARCEL-KA-200 (+ genesis PARCEL-KA-202)
    expect(state.parcels.length).toBe(101);
    const parcelIds = new Set(state.parcels.map((p) => p.parcel_id));
    for (let n = 101; n <= 200; n++) {
      expect(parcelIds.has(`PARCEL-KA-${n}`)).toBe(true);
    }
    expect(parcelIds.has('PARCEL-KA-202')).toBe(true);
    expect(state.auditChain.valid).toBe(true);
    expect(state.anchors.length).toBeGreaterThanOrEqual(1);
    // AUDITOR mode strips raw PII across all 101 parcels
    expect(stateRes.body).not.toContain('SYN-REG-KA-');
    expect(stateRes.body).not.toContain('GOV-ID-');

    const byId = new Map(state.parcels.map((p) => [p.parcel_id, p]));
    expect(byId.get('PARCEL-KA-101')?.lifecycle_state).toBe('on_sale');
    expect(byId.get('PARCEL-KA-117')?.lifecycle_state).toBe('pending_approval');
    expect(byId.get('PARCEL-KA-110')?.lifecycle_state).toBe('contested_hold');
    expect(byId.get('PARCEL-KA-110')?.collateral_locked).toBe(true);
    expect(byId.get('PARCEL-KA-120')?.lifecycle_state).toBe('voided_reversal');
    expect(byId.get('PARCEL-KA-120')?.court_order_ref).toBe('SYN-COURT-ORDER-2026-120');
    expect(byId.get('PARCEL-KA-102')?.lifecycle_state).toBe('transferred');

    const stages = new Set(state.disputeClaims.map((c) => c.claim_stage));
    expect(stages.has('PRESENTED')).toBe(true);
    expect(stages.has('PROCESSING')).toBe(true);
    expect(stages.has('HANDLED')).toBe(true);
    expect(state.offChainEvidence.every((e) => e.pinned && e.gc_protected)).toBe(true);

    // Re-running seedDemoData must be 100% idempotent with zero duplicated rows
    const secondRun = await seedDemoData(demoSrv.pool, demoSrv.evidence, demoSrv.seed);
    expect(secondRun.seededParcels.length).toBe(0);
    expect(secondRun.skippedParcels.length).toBe(99);

    const thirdRun = await seedDemoData(demoSrv.pool, demoSrv.evidence, demoSrv.seed);
    expect(thirdRun.totalParcels).toBe(secondRun.totalParcels);
    expect(thirdRun.totalDeeds).toBe(secondRun.totalDeeds);
    expect(thirdRun.totalBlocks).toBe(secondRun.totalBlocks);
    expect(thirdRun.totalOutboxEvents).toBe(secondRun.totalOutboxEvents);
    expect(thirdRun.totalDisputeClaims).toBe(secondRun.totalDisputeClaims);
    expect(thirdRun.totalAgreements).toBe(secondRun.totalAgreements);
    expect(thirdRun.totalEvidence).toBe(secondRun.totalEvidence);
    expect(thirdRun.totalAnchors).toBe(secondRun.totalAnchors);
    expect(thirdRun.totalAuditEvents).toBe(secondRun.totalAuditEvents);

    // Verify Layer 5 alibi proof passes for seeded transferred block tx and Auditor lookup leaks zero raw PII
    const alibiRes = await demoSrv.app.inject({
      method: 'POST',
      url: '/api/anchoring/alibi',
      payload: { txId: 'tx-demo-parcel-ka-102-v2' }
    });
    expect(alibiRes.statusCode).toBe(200);
    expect(alibiRes.json<{ verification: { valid: boolean } }>().verification.valid).toBe(true);

    const audView = await resolveDidAndVerifyCredentials(demoSrv.pool, {
      parcelId: 'PARCEL-KA-110'
    });
    expect(audView.readOnlyAuditorSafe).toBe(true);
    expect(JSON.stringify(audView)).not.toContain('GOV-ID-');
    expect(JSON.stringify(audView)).not.toContain('SYN-REG-KA-');
  });

  it('runs CLI seeder idempotently across multiple executions against disk PGlite', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'bhumi-seed-cli-'));
    tempDirs.push(dir);
    const dbDir = join(dir, 'pg');

    const run1 = await runSeedDemoCli({
      ...process.env,
      DATABASE_URL: '',
      PGLITE_DATA_DIR: dbDir
    });
    expect(run1.seededParcels.length).toBe(99);
    expect(run1.totalParcels).toBe(101);
    expect(run1.totalBlocks).toBeGreaterThanOrEqual(10);
    expect(run1.totalAnchors).toBe(1);

    const run2 = await runSeedDemoCli({
      ...process.env,
      DATABASE_URL: '',
      PGLITE_DATA_DIR: dbDir
    });
    expect(run2.seededParcels.length).toBe(0);
    expect(run2.skippedParcels.length).toBe(99);
    expect(run2.totalParcels).toBe(run1.totalParcels);
    expect(run2.totalDeeds).toBe(run1.totalDeeds);
    expect(run2.totalBlocks).toBe(run1.totalBlocks);
    expect(run2.totalOutboxEvents).toBe(run1.totalOutboxEvents);
    expect(run2.totalDisputeClaims).toBe(run1.totalDisputeClaims);
    expect(run2.totalAgreements).toBe(run1.totalAgreements);
    expect(run2.totalEvidence).toBe(run1.totalEvidence);
    expect(run2.totalAnchors).toBe(run1.totalAnchors);
    expect(run2.totalAuditEvents).toBe(run1.totalAuditEvents);
  });
});
