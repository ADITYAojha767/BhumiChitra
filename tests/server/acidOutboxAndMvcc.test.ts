import { afterEach, describe, expect, it } from 'vitest';
import { buildServer, type BuiltServer } from '../../server/src/app.js';
import { sha256Hex } from '../../server/src/crypto/realCrypto.js';
import { persistDeedAndOutboxAtomically } from '../../server/src/fabric/outboxRepository.js';
import { PgOutboxRelayWorker } from '../../server/src/fabric/outboxWorker.js';
import {
  computeServerAttrCommitment,
  computeServerDeedCommitment,
  deriveSalt,
  deriveServerNullifier,
  SERVER_ALL_ATTR_KEYS
} from '../../server/src/zk/selectiveDisclosure.js';

describe('PostgreSQL ACID Outbox, FOR UPDATE SKIP LOCKED, Lease Recovery & MVCC', () => {
  let srv: BuiltServer | null = null;

  afterEach(async () => {
    if (srv) {
      await srv.close();
      srv = null;
    }
  });

  function buildDeedPayload(
    parcelId: string,
    ownerSecret: string,
    salt: string,
    evidenceCid: string,
    evidenceSha256: string,
    attrsBase: BuiltServer['seed']['clearAttributes']
  ) {
    const ownerSecretHash = sha256Hex(`OWNER_SECRET:${ownerSecret}`);
    const attrs = { ...attrsBase, parcelId, deedCid: evidenceCid };
    const attrCommitments: Record<string, string> = {};
    for (const k of SERVER_ALL_ATTR_KEYS) {
      attrCommitments[k] = computeServerAttrCommitment(
        k,
        attrs[k],
        deriveSalt(salt, k)
      );
    }
    const attributeRoot = sha256Hex(JSON.stringify(attrCommitments));
    const commitment = computeServerDeedCommitment({
      parcelId,
      ownerSecretHash,
      attributeRoot,
      blindingSalt: salt
    });
    const nullifier = deriveServerNullifier({
      ownerSecret,
      parcelId,
      epoch: 2,
      commitmentHex: commitment
    });
    return {
      ownerSecretHash,
      attributeRoot,
      attrCommitments,
      attrs,
      commitment,
      nullifier,
      evidenceCid,
      evidenceSha256
    };
  }

  it('rolls back deeds insert atomically when outbox insert fails in the same PostgreSQL transaction', async () => {
    srv = await buildServer({ nowMs: 1_700_000_000_000 });
    const { pool, seed } = srv;

    const p = buildDeedPayload(
      seed.parcelId,
      'sec-rollback',
      'salt-rollback',
      seed.clearAttributes.deedCid,
      'a'.repeat(64),
      seed.clearAttributes
    );

    await expect(
      persistDeedAndOutboxAtomically(pool, {
        outboxId: 'outbox-rb',
        idempotencyKey: 'idem-rb',
        parcelId: seed.parcelId,
        newDeedId: 'deed-rb',
        ownerSecretHash: p.ownerSecretHash,
        attributeRoot: p.attributeRoot,
        blindingSalt: 'salt-rollback',
        epoch: 2,
        attributeCommitments: p.attrCommitments,
        attributes: p.attrs,
        evidenceCid: p.evidenceCid,
        evidenceSha256: p.evidenceSha256,
        actorId: seed.actorId,
        signingKeyId: seed.actorKeyId,
        newOwnerCommitment: p.commitment,
        nullifierHex: p.nullifier,
        simulateDbErrorAfterDeedInsert: true
      })
    ).rejects.toThrow(/Simulated ACID failure/);

    const deedCheck = await pool.query(
      'SELECT deed_id FROM deeds WHERE deed_id = $1',
      ['deed-rb']
    );
    const outboxCheck = await pool.query(
      'SELECT outbox_id FROM outbox_events WHERE outbox_id = $1',
      ['outbox-rb']
    );
    expect(deedCheck.rows).toHaveLength(0);
    expect(outboxCheck.rows).toHaveLength(0);
  });

  it('commits via FOR UPDATE SKIP LOCKED, recovers expired leases, handles backoff/DLQ, and catches MVCC_READ_CONFLICT', async () => {
    srv = await buildServer({ nowMs: 1_700_000_000_000 });
    const { pool, ledger, seed } = srv;

    // 1. Mid-dispatch crash + lease-expiry recovery
    const d1 = buildDeedPayload(
      seed.parcelId,
      'sec-1',
      'salt-1',
      seed.clearAttributes.deedCid,
      'b'.repeat(64),
      seed.clearAttributes
    );
    await persistDeedAndOutboxAtomically(pool, {
      outboxId: 'outbox-pg-1',
      idempotencyKey: 'idem-pg-1',
      parcelId: seed.parcelId,
      newDeedId: 'deed-pg-1',
      ownerSecretHash: d1.ownerSecretHash,
      attributeRoot: d1.attributeRoot,
      blindingSalt: 'salt-1',
      epoch: 2,
      attributeCommitments: d1.attrCommitments,
      attributes: d1.attrs,
      evidenceCid: d1.evidenceCid,
      evidenceSha256: d1.evidenceSha256,
      actorId: seed.actorId,
      signingKeyId: seed.actorKeyId,
      newOwnerCommitment: d1.commitment,
      nullifierHex: d1.nullifier,
      nowMs: 1_700_000_001_000
    });

    const workerA = new PgOutboxRelayWorker({
      workerId: 'pg-worker-A',
      leaseDurationMs: 5_000
    });
    const crashed = await workerA.pollNext(pool, ledger, {
      crashAfterPhase: 'DISPATCHING',
      endorsers: seed.endorsers,
      nowMs: 1_700_000_002_000
    });
    expect(crashed.finalStatus).toBe('DISPATCHING');

    // Before lease expires: worker B finds nothing eligible
    const workerB = new PgOutboxRelayWorker({
      workerId: 'pg-worker-B',
      leaseDurationMs: 5_000
    });
    const premature = await workerB.pollNext(pool, ledger, {
      endorsers: seed.endorsers,
      nowMs: 1_700_000_004_000
    });
    expect(premature.processed).toBe(false);

    // After lease expires: worker B reclaims and commits
    const recovered = await workerB.pollNext(pool, ledger, {
      endorsers: seed.endorsers,
      nowMs: 1_700_000_008_000
    });
    expect(recovered.reclaimedExpiredLease).toBe(true);
    expect(recovered.finalStatus).toBe('COMMITTED');
    expect((await ledger.queryParcel(seed.parcelId))?.version).toBe(2);

    // 2. Concurrent MVCC race on version 2
    const dRace1 = buildDeedPayload(
      seed.parcelId,
      'sec-r1',
      'salt-r1',
      seed.clearAttributes.deedCid,
      'c'.repeat(64),
      seed.clearAttributes
    );
    const dRace2 = buildDeedPayload(
      seed.parcelId,
      'sec-r2',
      'salt-r2',
      seed.clearAttributes.deedCid,
      'd'.repeat(64),
      seed.clearAttributes
    );

    await persistDeedAndOutboxAtomically(pool, {
      outboxId: 'outbox-race-a',
      idempotencyKey: 'idem-race-a',
      parcelId: seed.parcelId,
      newDeedId: 'deed-race-a',
      ownerSecretHash: dRace1.ownerSecretHash,
      attributeRoot: dRace1.attributeRoot,
      blindingSalt: 'salt-r1',
      epoch: 3,
      attributeCommitments: dRace1.attrCommitments,
      attributes: dRace1.attrs,
      evidenceCid: dRace1.evidenceCid,
      evidenceSha256: dRace1.evidenceSha256,
      actorId: seed.actorId,
      signingKeyId: seed.actorKeyId,
      newOwnerCommitment: dRace1.commitment,
      nullifierHex: dRace1.nullifier,
      nowMs: 1_700_000_010_000
    });
    await persistDeedAndOutboxAtomically(pool, {
      outboxId: 'outbox-race-b',
      idempotencyKey: 'idem-race-b',
      parcelId: seed.parcelId,
      newDeedId: 'deed-race-b',
      ownerSecretHash: dRace2.ownerSecretHash,
      attributeRoot: dRace2.attributeRoot,
      blindingSalt: 'salt-r2',
      epoch: 3,
      attributeCommitments: dRace2.attrCommitments,
      attributes: dRace2.attrs,
      evidenceCid: dRace2.evidenceCid,
      evidenceSha256: dRace2.evidenceSha256,
      actorId: seed.actorId,
      signingKeyId: seed.actorKeyId,
      newOwnerCommitment: dRace2.commitment,
      nullifierHex: dRace2.nullifier,
      nowMs: 1_700_000_010_100
    });

    await workerB.endorseOnly(pool, ledger, 'outbox-race-a', seed.endorsers, 1_700_000_011_000);
    await workerB.endorseOnly(pool, ledger, 'outbox-race-b', seed.endorsers, 1_700_000_011_100);

    const winCommit = await workerB.commitEndorsed(
      pool,
      ledger,
      'outbox-race-a',
      1_700_000_012_000
    );
    const loseCommit = await workerB.commitEndorsed(
      pool,
      ledger,
      'outbox-race-b',
      1_700_000_012_100
    );
    expect(winCommit.finalStatus).toBe('COMMITTED');
    expect(loseCommit.finalStatus).toBe('MVCC_CONFLICT');
    expect((await ledger.queryParcel(seed.parcelId))?.version).toBe(3);

    // 3. Transient orderer backoff -> DEAD_LETTER
    const dDlq = buildDeedPayload(
      seed.parcelId,
      'sec-dlq',
      'salt-dlq',
      seed.clearAttributes.deedCid,
      'e'.repeat(64),
      seed.clearAttributes
    );
    await persistDeedAndOutboxAtomically(pool, {
      outboxId: 'outbox-pg-dlq',
      idempotencyKey: 'idem-pg-dlq',
      parcelId: seed.parcelId,
      newDeedId: 'deed-pg-dlq',
      ownerSecretHash: dDlq.ownerSecretHash,
      attributeRoot: dDlq.attributeRoot,
      blindingSalt: 'salt-dlq',
      epoch: 4,
      attributeCommitments: dDlq.attrCommitments,
      attributes: dDlq.attrs,
      evidenceCid: dDlq.evidenceCid,
      evidenceSha256: dDlq.evidenceSha256,
      actorId: seed.actorId,
      signingKeyId: seed.actorKeyId,
      newOwnerCommitment: dDlq.commitment,
      nullifierHex: dDlq.nullifier,
      maxAttempts: 2,
      nowMs: 1_700_000_020_000
    });

    const backoffWorker = new PgOutboxRelayWorker({
      workerId: 'pg-worker-dlq',
      baseBackoffMs: 1_000
    });
    const att1 = await backoffWorker.processOutboxById(pool, ledger, 'outbox-pg-dlq', {
      transientOrdererFailure: true,
      endorsers: seed.endorsers,
      nowMs: 1_700_000_021_000
    });
    expect(att1.finalStatus).toBe('RETRY_BACKOFF');

    const att2 = await backoffWorker.processOutboxById(pool, ledger, 'outbox-pg-dlq', {
      transientOrdererFailure: true,
      endorsers: seed.endorsers,
      nowMs: 1_700_000_023_000
    });
    expect(att2.finalStatus).toBe('DEAD_LETTER');
  });
});
