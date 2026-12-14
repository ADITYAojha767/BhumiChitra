import { describe, expect, it } from 'vitest';
import { sha256Canonical, sha256Hex } from '../src/crypto/hash';
import {
  commitOrderedOutboxTransaction,
  endorseOutboxTransaction,
  orderOutboxTransaction
} from '../src/fabric/fabricSmr';
import {
  DEFAULT_X509_ENDORSERS,
  OutboxRelayWorker,
  persistDeedMutationWithOutbox
} from '../src/fabric/outbox';
import { EventStore } from '../src/store/eventStore';
import { initializeGenesisWorkbench } from '../src/store/scenarios';

describe('Transactional Outbox Relay & Hyperledger Fabric SMR Pipeline', () => {
  it('persists deed mutation + outbox atomically, commits normally, and enforces idempotency', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    const payloadHash = await sha256Canonical({ parcelId: ctx.parcelId, transfer: 1 });
    const newOwner = await sha256Hex('OWNER:meera');
    const nullifier = await sha256Hex('NULLIFIER:normal-1');

    const first = await persistDeedMutationWithOutbox(store, {
      outbox_id: 'outbox-1',
      idempotency_key: 'idem-normal-1',
      parcel_id: ctx.parcelId,
      payload_hash: payloadHash,
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: newOwner,
      nullifier_hex: nullifier
    });

    expect(first.created).toBe(true);
    expect(first.record.status).toBe('PENDING');
    expect(store.getProjection().localDeedStaging['outbox-1']).toBeDefined();

    // Duplicate idempotency_key does not create a second outbox record
    const duplicate = await persistDeedMutationWithOutbox(store, {
      outbox_id: 'outbox-dup',
      idempotency_key: 'idem-normal-1',
      parcel_id: ctx.parcelId,
      payload_hash: payloadHash,
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: newOwner,
      nullifier_hex: nullifier
    });
    expect(duplicate.created).toBe(false);
    expect(duplicate.record.outbox_id).toBe('outbox-1');

    const worker = new OutboxRelayWorker({ workerId: 'worker-1' });
    const summary = await worker.processRecord(store, 'outbox-1');
    expect(summary.finalStatus).toBe('COMMITTED');

    const state = store.getProjection();
    expect(state.fabricWorldState[ctx.parcelId]?.version).toBe(2);
    expect(state.fabricWorldState[ctx.parcelId]?.ownerCommitment).toBe(newOwner);
    expect(state.committedIdempotencyKeys['idem-normal-1']).toBeDefined();
  });

  it('recovers from mid-dispatch worker crash via lease expiration without duplicate ledger mutations', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    await persistDeedMutationWithOutbox(store, {
      outbox_id: 'outbox-crash-1',
      idempotency_key: 'idem-crash-1',
      parcel_id: ctx.parcelId,
      payload_hash: await sha256Canonical({ parcelId: ctx.parcelId, crashTest: 1 }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex('OWNER:crash-recovery'),
      nullifier_hex: await sha256Hex('NULLIFIER:crash-1')
    });

    const workerA = new OutboxRelayWorker({ workerId: 'worker-A', leaseDurationTicks: 4 });
    const crashSummary = await workerA.processRecord(store, 'outbox-crash-1', {
      crashAfterPhase: 'DISPATCHING'
    });
    expect(crashSummary.finalStatus).toBe('DISPATCHING');
    expect(store.getProjection().fabricWorldState[ctx.parcelId]?.version).toBe(1);

    // Worker B tries before lease expires -> respects active lease
    store.advanceTick(2);
    const workerB = new OutboxRelayWorker({ workerId: 'worker-B', leaseDurationTicks: 5 });
    const premature = await workerB.processRecord(store, 'outbox-crash-1');
    expect(premature.reclaimedFromCrash).toBe(false);
    expect(premature.finalStatus).toBe('DISPATCHING');

    // Advance past lease_expires_at -> Worker B reclaims and commits once
    store.advanceTick(3);
    const recovered = await workerB.processRecord(store, 'outbox-crash-1');
    expect(recovered.reclaimedFromCrash).toBe(true);
    expect(recovered.finalStatus).toBe('COMMITTED');
    expect(store.getProjection().fabricWorldState[ctx.parcelId]?.version).toBe(2);

    // Second record with same idempotency check path: even if ORDERED and Fabric already committed, idempotently reconciles
    await persistDeedMutationWithOutbox(store, {
      outbox_id: 'outbox-post-commit-crash',
      idempotency_key: 'idem-crash-post-ack',
      parcel_id: ctx.parcelId,
      payload_hash: await sha256Canonical({ parcelId: ctx.parcelId, crashTest: 2 }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex('OWNER:post-ack'),
      nullifier_hex: await sha256Hex('NULLIFIER:crash-2')
    });

    // Simulate Fabric commit happening while outbox record stays ORDERED with an expiring lease
    await store.append({
      type: 'OUTBOX_LEASE_ACQUIRED',
      layer: 'L2_ZERO_TRUST_OUTBOX',
      outbox_id: 'outbox-post-commit-crash',
      worker_id: 'worker-C',
      attempt_count: 1,
      lease_expires_at: store.getLogicalTick() + 2
    });
    await endorseOutboxTransaction(
      store,
      store.getProjection().outboxRecords['outbox-post-commit-crash']!,
      DEFAULT_X509_ENDORSERS
    );
    await orderOutboxTransaction(
      store,
      store.getProjection().outboxRecords['outbox-post-commit-crash']!
    );
    await commitOrderedOutboxTransaction(store, 'outbox-post-commit-crash');
    expect(store.getProjection().fabricWorldState[ctx.parcelId]?.version).toBe(3);

    // Calling commitOrderedOutboxTransaction again with the same idempotency_key reconciles without incrementing version to 4
    const idempotentAgain = await commitOrderedOutboxTransaction(
      store,
      'outbox-post-commit-crash'
    );
    expect(idempotentAgain.status).toBe('IDEMPOTENT_ALREADY_COMMITTED');
    expect(store.getProjection().fabricWorldState[ctx.parcelId]?.version).toBe(3);
  });

  it('detects concurrent MVCC_READ_CONFLICT when two transfers race on the same parcel version', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    await persistDeedMutationWithOutbox(store, {
      outbox_id: 'outbox-race-1',
      idempotency_key: 'idem-race-1',
      parcel_id: ctx.parcelId,
      payload_hash: await sha256Canonical({ tx: 1 }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex('OWNER:race-1'),
      nullifier_hex: await sha256Hex('NULLIFIER:race-1')
    });
    await persistDeedMutationWithOutbox(store, {
      outbox_id: 'outbox-race-2',
      idempotency_key: 'idem-race-2',
      parcel_id: ctx.parcelId,
      payload_hash: await sha256Canonical({ tx: 2 }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex('OWNER:race-2'),
      nullifier_hex: await sha256Hex('NULLIFIER:race-2')
    });

    // Both transactions endorse & order against ReadSet version 1
    await endorseOutboxTransaction(
      store,
      store.getProjection().outboxRecords['outbox-race-1']!,
      DEFAULT_X509_ENDORSERS
    );
    await endorseOutboxTransaction(
      store,
      store.getProjection().outboxRecords['outbox-race-2']!,
      DEFAULT_X509_ENDORSERS
    );
    await orderOutboxTransaction(
      store,
      store.getProjection().outboxRecords['outbox-race-1']!
    );
    await orderOutboxTransaction(
      store,
      store.getProjection().outboxRecords['outbox-race-2']!
    );

    const res1 = await commitOrderedOutboxTransaction(store, 'outbox-race-1');
    const res2 = await commitOrderedOutboxTransaction(store, 'outbox-race-2');

    expect(res1.committed).toBe(true);
    expect(res1.status).toBe('COMMITTED');

    expect(res2.committed).toBe(false);
    expect(res2.status).toBe('MVCC_CONFLICT');

    const state = store.getProjection();
    expect(state.outboxRecords['outbox-race-1']?.status).toBe('COMMITTED');
    expect(state.outboxRecords['outbox-race-2']?.status).toBe('MVCC_CONFLICT');
    expect(state.outboxRecords['outbox-race-2']?.last_error_code).toBe(
      'MVCC_READ_CONFLICT'
    );
    expect(state.fabricWorldState[ctx.parcelId]?.version).toBe(2);
  });

  it('rejects endorsement failures (Idemix endorser & insufficient X.509 orgs) and supports retry backoff + dead-letter', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    await persistDeedMutationWithOutbox(store, {
      outbox_id: 'outbox-idemix-reject',
      idempotency_key: 'idem-idemix-reject',
      parcel_id: ctx.parcelId,
      payload_hash: await sha256Canonical({ reject: 'idemix' }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex('OWNER:idemix-reject'),
      nullifier_hex: await sha256Hex('NULLIFIER:idemix-reject')
    });

    const worker = new OutboxRelayWorker({ workerId: 'worker-faults', baseBackoffTicks: 2 });
    const idemixFail = await worker.processRecord(store, 'outbox-idemix-reject', {
      customEndorsers: [
        {
          orgMspId: 'CitizenIdemixMSP',
          keyId: 'key-citizen-idemix-v1',
          mspIdentityType: 'IDEMIX_MSP'
        }
      ]
    });
    expect(idemixFail.finalStatus).toBe('ENDORSEMENT_REJECTED');
    expect(
      store.getProjection().outboxRecords['outbox-idemix-reject']?.last_error_code
    ).toBe('ERR_IDEMIX_ENDORSEMENT_FORBIDDEN');

    // Retry backoff -> Dead Letter after max_attempts=2
    await persistDeedMutationWithOutbox(store, {
      outbox_id: 'outbox-dlq',
      idempotency_key: 'idem-dlq',
      parcel_id: ctx.parcelId,
      payload_hash: await sha256Canonical({ dlq: true }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex('OWNER:dlq'),
      nullifier_hex: await sha256Hex('NULLIFIER:dlq'),
      max_attempts: 2
    });

    const attempt1 = await worker.processRecord(store, 'outbox-dlq', {
      transientOrdererFailure: true
    });
    expect(attempt1.finalStatus).toBe('RETRY_BACKOFF');

    store.advanceTick(2);
    const attempt2 = await worker.processRecord(store, 'outbox-dlq', {
      transientOrdererFailure: true
    });
    expect(attempt2.finalStatus).toBe('DEAD_LETTER');
    expect(store.getProjection().fabricWorldState[ctx.parcelId]?.version).toBe(1);
  });
});
