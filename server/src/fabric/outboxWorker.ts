import type {
  EndorserSignerSpec,
  LedgerClientAdapter,
  LedgerEndorsement,
  LedgerReadSetEntry,
  LedgerWriteSetEntry
} from '../adapters/ledgerAdapter.js';
import { sha256Canonical } from '../crypto/realCrypto.js';
import type { DatabasePool } from '../db/dbPool.js';
import { appendAuditEvent } from './auditRepository.js';
import { normalizeOutboxRow, type ServerOutboxStatus } from './outboxRepository.js';

export interface OutboxWorkerOptions {
  readonly workerId: string;
  readonly leaseDurationMs?: number;
  readonly baseBackoffMs?: number;
  readonly jitterMs?: number;
}

export interface BatchRelaySummary {
  readonly totalProcessed: number;
  readonly committed: number;
  readonly mvccConflicts: number;
  readonly blockedByContainment: number;
  readonly deadLetters: number;
  readonly retriesScheduled: number;
  readonly outcomes: readonly WorkerRelayOutcome[];
}

export interface WorkerDispatchFaults {
  readonly crashAfterPhase?: 'DISPATCHING' | 'ENDORSED' | 'ORDERED';
  readonly transientOrdererFailure?: boolean;
  readonly endorsers?: readonly EndorserSignerSpec[];
  readonly requiredOrgs?: readonly string[];
  readonly nowMs?: number;
}

export interface WorkerRelayOutcome {
  readonly processed: boolean;
  readonly outboxId?: string;
  readonly finalStatus?: ServerOutboxStatus;
  readonly reclaimedExpiredLease: boolean;
  readonly blockedByContainment: boolean;
  readonly detail: string;
}

/**
 * PostgreSQL-backed Transactional Outbox Relay Worker using FOR UPDATE SKIP LOCKED.
 */
export class PgOutboxRelayWorker {
  readonly workerId: string;
  readonly leaseDurationMs: number;
  readonly baseBackoffMs: number;
  readonly jitterMs: number;

  constructor(opts: OutboxWorkerOptions) {
    this.workerId = opts.workerId;
    this.leaseDurationMs = opts.leaseDurationMs ?? 5_000;
    this.baseBackoffMs = opts.baseBackoffMs ?? 2_000;
    this.jitterMs = opts.jitterMs ?? 0;
  }

  /**
   * Drain up to `batchSize` eligible outbox rows across `concurrency` parallel
   * `FOR UPDATE SKIP LOCKED` relay loops.
   */
  async pollBatch(
    pool: DatabasePool,
    ledger: LedgerClientAdapter,
    opts: {
      readonly batchSize?: number;
      readonly concurrency?: number;
      readonly faults?: WorkerDispatchFaults;
    } = {}
  ): Promise<BatchRelaySummary> {
    const batchSize = Math.max(1, opts.batchSize ?? 10);
    const concurrency = Math.max(1, Math.min(batchSize, opts.concurrency ?? 4));
    const faults = opts.faults ?? {};

    let claimed = 0;
    const outcomes: WorkerRelayOutcome[] = [];

    const runSlot = async (slot: number) => {
      const slotWorker =
        concurrency === 1
          ? this
          : new PgOutboxRelayWorker({
              workerId: `${this.workerId}-s${slot}`,
              leaseDurationMs: this.leaseDurationMs,
              baseBackoffMs: this.baseBackoffMs,
              jitterMs: this.jitterMs
            });

      while (claimed < batchSize) {
        claimed += 1;
        const outcome = await slotWorker.pollNext(pool, ledger, faults);
        if (!outcome.processed) {
          break;
        }
        outcomes.push(outcome);
      }
    };

    await Promise.all(Array.from({ length: concurrency }, (_, i) => runSlot(i)));

    return {
      totalProcessed: outcomes.length,
      committed: outcomes.filter((o) => o.finalStatus === 'COMMITTED').length,
      mvccConflicts: outcomes.filter((o) => o.finalStatus === 'MVCC_CONFLICT').length,
      blockedByContainment: outcomes.filter((o) => o.blockedByContainment).length,
      deadLetters: outcomes.filter((o) => o.finalStatus === 'DEAD_LETTER').length,
      retriesScheduled: outcomes.filter((o) => o.finalStatus === 'RETRY_BACKOFF').length,
      outcomes
    };
  }

  /**
   * Claim the next eligible outbox record with FOR UPDATE SKIP LOCKED and execute SMR progression.
   */
  async pollNext(
    pool: DatabasePool,
    ledger: LedgerClientAdapter,
    faults: WorkerDispatchFaults = {}
  ): Promise<WorkerRelayOutcome> {
    return this.claimAndProcess(pool, ledger, null, faults);
  }

  /**
   * Process a specific outbox_id (locking with FOR UPDATE SKIP LOCKED).
   */
  async processOutboxById(
    pool: DatabasePool,
    ledger: LedgerClientAdapter,
    outboxId: string,
    faults: WorkerDispatchFaults = {}
  ): Promise<WorkerRelayOutcome> {
    return this.claimAndProcess(pool, ledger, outboxId, faults);
  }

  /**
   * Endorse an outbox record without committing yet (for deterministic concurrent MVCC race tests).
   */
  async endorseOnly(
    pool: DatabasePool,
    ledger: LedgerClientAdapter,
    outboxId: string,
    endorsers: readonly EndorserSignerSpec[],
    nowMs = Date.now()
  ): Promise<{ ok: boolean; detail: string }> {
    return pool.withTransaction(async (client) => {
      const rowRes = await client.query<Record<string, unknown>>(
        'SELECT * FROM outbox_events WHERE outbox_id = $1 FOR UPDATE SKIP LOCKED',
        [outboxId]
      );
      const raw = rowRes.rows[0];
      if (!raw) {
        return { ok: false, detail: `Outbox ${outboxId} locked or missing.` };
      }
      const row = normalizeOutboxRow(raw);

      const parcelLockRes = await client.query<{ lock_state: string }>(
        'SELECT lock_state FROM parcels WHERE parcel_id = $1',
        [row.parcel_id]
      );
      if (parcelLockRes.rows[0]?.lock_state === 'FROZEN_CONTAINMENT') {
        return {
          ok: false,
          detail: `Parcel ${row.parcel_id} is in FROZEN_CONTAINMENT.`
        };
      }

      const endorse = await ledger.endorseTransaction(client, {
        outboxId: row.outbox_id,
        idempotencyKey: row.idempotency_key,
        parcelId: row.parcel_id,
        payloadHash: row.payload_hash,
        evidenceCid: row.evidence_cid,
        actorId: row.actor_id,
        signingKeyId: row.signing_key_id,
        newOwnerCommitment: row.new_owner_commitment,
        nullifierHex: row.nullifier_hex,
        endorsers,
        nowMs
      });

      if (!endorse.ok || !endorse.writeSet) {
        await client.query(
          `UPDATE outbox_events
           SET status = 'ENDORSEMENT_REJECTED', last_error_code = $1, last_error_detail = $2, updated_at_ms = $3
           WHERE outbox_id = $4`,
          [endorse.errorCode ?? 'ERR_INSUFFICIENT_ENDORSEMENTS', endorse.detail, nowMs, row.outbox_id]
        );
        return { ok: false, detail: endorse.detail };
      }

      await client.query(
        `UPDATE outbox_events
         SET status = 'ENDORSED', attempt_count = attempt_count + 1, worker_id = $1,
             read_set = $2::jsonb, write_set = $3::jsonb, endorsements = $4::jsonb, updated_at_ms = $5
         WHERE outbox_id = $6`,
        [
          this.workerId,
          JSON.stringify(endorse.readSet),
          JSON.stringify(endorse.writeSet),
          JSON.stringify(endorse.endorsements),
          nowMs,
          row.outbox_id
        ]
      );

      return { ok: true, detail: endorse.detail };
    });
  }

  /**
   * Commit a previously endorsed outbox record against live parcel version (checking MVCC_READ_CONFLICT).
   */
  async commitEndorsed(
    pool: DatabasePool,
    ledger: LedgerClientAdapter,
    outboxId: string,
    nowMs = Date.now()
  ): Promise<WorkerRelayOutcome> {
    return pool.withTransaction(async (client) => {
      const rowRes = await client.query<Record<string, unknown>>(
        'SELECT * FROM outbox_events WHERE outbox_id = $1 FOR UPDATE SKIP LOCKED',
        [outboxId]
      );
      const raw = rowRes.rows[0];
      if (!raw) {
        return {
          processed: false,
          reclaimedExpiredLease: false,
          blockedByContainment: false,
          detail: `Outbox ${outboxId} missing or locked.`
        };
      }
      const row = normalizeOutboxRow(raw);
      if (!row.write_set) {
        return {
          processed: false,
          outboxId,
          finalStatus: row.status,
          reclaimedExpiredLease: false,
          blockedByContainment: false,
          detail: `Outbox ${outboxId} has no WriteSet.`
        };
      }

      const commitRes = await ledger.commitTransaction(client, {
        outboxId: row.outbox_id,
        idempotencyKey: row.idempotency_key,
        actorId: row.actor_id,
        signingKeyId: row.signing_key_id,
        readSet: row.read_set,
        writeSet: row.write_set as unknown as LedgerWriteSetEntry,
        endorsements: row.endorsements as unknown as LedgerEndorsement[],
        nowMs
      });

      if (!commitRes.committed) {
        await client.query(
          `UPDATE outbox_events
           SET status = 'MVCC_CONFLICT', lease_expires_at = NULL, last_error_code = 'MVCC_READ_CONFLICT', last_error_detail = $1, updated_at_ms = $2
           WHERE outbox_id = $3`,
          [commitRes.detail, nowMs, row.outbox_id]
        );
        await appendAuditEvent(client, {
          logicalTick: nowMs,
          layer: 'L3_FABRIC_SMR',
          eventType: 'FABRIC_TX_MVCC_CONFLICT',
          actorId: row.actor_id,
          parcelId: row.parcel_id,
          payload: { outboxId: row.outbox_id, detail: commitRes.detail },
          nowMs
        });
        return {
          processed: true,
          outboxId,
          finalStatus: 'MVCC_CONFLICT',
          reclaimedExpiredLease: false,
          blockedByContainment: false,
          detail: commitRes.detail
        };
      }

      await client.query(
        `UPDATE outbox_events
         SET status = 'COMMITTED', lease_expires_at = NULL, committed_block_number = $1, committed_tx_id = $2,
             last_error_code = NULL, last_error_detail = NULL, updated_at_ms = $3
         WHERE outbox_id = $4`,
        [commitRes.blockNumber, commitRes.txId, nowMs, row.outbox_id]
      );
      await appendAuditEvent(client, {
        logicalTick: nowMs,
        layer: 'L3_FABRIC_SMR',
        eventType: 'FABRIC_BLOCK_COMMITTED',
        actorId: row.actor_id,
        parcelId: row.parcel_id,
        payload: {
          outboxId: row.outbox_id,
          blockNumber: commitRes.blockNumber,
          txId: commitRes.txId
        },
        nowMs
      });
      return {
        processed: true,
        outboxId,
        finalStatus: 'COMMITTED',
        reclaimedExpiredLease: false,
        blockedByContainment: false,
        detail: commitRes.detail
      };
    });
  }

  private async claimAndProcess(
    pool: DatabasePool,
    ledger: LedgerClientAdapter,
    targetOutboxId: string | null,
    faults: WorkerDispatchFaults
  ): Promise<WorkerRelayOutcome> {
    const nowMs = faults.nowMs ?? Date.now();

    return pool.withTransaction(async (client) => {
      const claimQuery = targetOutboxId
        ? `SELECT o.*, p.lock_state
           FROM outbox_events o
           JOIN parcels p ON o.parcel_id = p.parcel_id
           WHERE o.outbox_id = $1
             AND (
               o.status = 'PENDING'
               OR (o.status = 'RETRY_BACKOFF' AND o.next_retry_at <= $2)
               OR (o.status IN ('DISPATCHING', 'ENDORSED', 'ORDERED') AND o.lease_expires_at <= $2)
             )
           FOR UPDATE OF o SKIP LOCKED`
        : `SELECT o.*, p.lock_state
           FROM outbox_events o
           JOIN parcels p ON o.parcel_id = p.parcel_id
           WHERE (
               o.status = 'PENDING'
               OR (o.status = 'RETRY_BACKOFF' AND o.next_retry_at <= $1)
               OR (o.status IN ('DISPATCHING', 'ENDORSED', 'ORDERED') AND o.lease_expires_at <= $1)
             )
           ORDER BY o.created_at_ms ASC
           LIMIT 1
           FOR UPDATE OF o SKIP LOCKED`;

      const res = await client.query<Record<string, unknown>>(
        claimQuery,
        targetOutboxId ? [targetOutboxId, nowMs] : [nowMs]
      );
      const raw = res.rows[0];
      if (!raw) {
        return {
          processed: false,
          reclaimedExpiredLease: false,
          blockedByContainment: false,
          detail: 'No eligible outbox records ready to claim.'
        };
      }

      const row = normalizeOutboxRow(raw);
      const lockState = String(raw.lock_state);

      // Containment gate: FROZEN_CONTAINMENT blocks outbox dispatch
      if (lockState === 'FROZEN_CONTAINMENT') {
        const reason = `Outbox dispatch blocked: parcel ${row.parcel_id} is in FROZEN_CONTAINMENT.`;
        await client.query(
          `UPDATE outbox_events
           SET last_error_code = 'ERR_PARCEL_FROZEN_CONTAINMENT', last_error_detail = $1, updated_at_ms = $2
           WHERE outbox_id = $3`,
          [reason, nowMs, row.outbox_id]
        );
        await appendAuditEvent(client, {
          logicalTick: nowMs,
          layer: 'L2_ZERO_TRUST_OUTBOX',
          eventType: 'OUTBOX_DISPATCH_BLOCKED_BY_CONTAINMENT',
          actorId: row.actor_id,
          parcelId: row.parcel_id,
          payload: { outboxId: row.outbox_id, reason },
          nowMs
        });
        return {
          processed: true,
          outboxId: row.outbox_id,
          finalStatus: row.status,
          reclaimedExpiredLease: false,
          blockedByContainment: true,
          detail: reason
        };
      }

      const reclaimedExpiredLease =
        (row.status === 'DISPATCHING' ||
          row.status === 'ENDORSED' ||
          row.status === 'ORDERED') &&
        row.lease_expires_at !== null &&
        row.lease_expires_at <= nowMs;

      const nextAttempt = row.attempt_count + 1;
      const leaseExpiresAt = nowMs + this.leaseDurationMs;

      await client.query(
        `UPDATE outbox_events
         SET status = 'DISPATCHING', worker_id = $1, attempt_count = $2, lease_expires_at = $3, next_retry_at = NULL, updated_at_ms = $4
         WHERE outbox_id = $5`,
        [this.workerId, nextAttempt, leaseExpiresAt, nowMs, row.outbox_id]
      );

      if (reclaimedExpiredLease) {
        await appendAuditEvent(client, {
          logicalTick: nowMs,
          layer: 'L2_ZERO_TRUST_OUTBOX',
          eventType: 'OUTBOX_LEASE_EXPIRED_RECLAIMED',
          actorId: row.actor_id,
          parcelId: row.parcel_id,
          payload: {
            outboxId: row.outbox_id,
            previousWorkerId: row.worker_id,
            reclaimedBy: this.workerId,
            attemptCount: nextAttempt
          },
          nowMs
        });
      }

      // Idempotency reconciliation if already committed on Fabric
      const priorCommitRes = await client.query<{
        block_number: number;
        transactions: readonly { idempotencyKey?: string; txId?: string }[];
      }>('SELECT block_number, transactions FROM fabric_blocks ORDER BY block_number DESC');
      for (const blk of priorCommitRes.rows) {
        const match = blk.transactions.find(
          (t) => t.idempotencyKey === row.idempotency_key
        );
        if (match) {
          await client.query(
            `UPDATE outbox_events
             SET status = 'COMMITTED', lease_expires_at = NULL, committed_block_number = $1, committed_tx_id = $2,
                 last_error_code = NULL, last_error_detail = 'Idempotently reconciled from committed Fabric block', updated_at_ms = $3
             WHERE outbox_id = $4`,
            [Number(blk.block_number), match.txId ?? null, nowMs, row.outbox_id]
          );
          return {
            processed: true,
            outboxId: row.outbox_id,
            finalStatus: 'COMMITTED',
            reclaimedExpiredLease,
            blockedByContainment: false,
            detail: `Reconciled via idempotency_key=${row.idempotency_key} (Block #${blk.block_number}).`
          };
        }
      }

      if (faults.crashAfterPhase === 'DISPATCHING') {
        return {
          processed: true,
          outboxId: row.outbox_id,
          finalStatus: 'DISPATCHING',
          reclaimedExpiredLease,
          blockedByContainment: false,
          detail: `Worker ${this.workerId} crashed mid-dispatch (lease expires at ${leaseExpiresAt}).`
        };
      }

      const endorsers = faults.endorsers ?? [];
      const endorse = await ledger.endorseTransaction(client, {
        outboxId: row.outbox_id,
        idempotencyKey: row.idempotency_key,
        parcelId: row.parcel_id,
        payloadHash: row.payload_hash,
        evidenceCid: row.evidence_cid,
        actorId: row.actor_id,
        signingKeyId: row.signing_key_id,
        newOwnerCommitment: row.new_owner_commitment,
        nullifierHex: row.nullifier_hex,
        endorsers,
        requiredOrgs: faults.requiredOrgs,
        nowMs
      });

      if (!endorse.ok || !endorse.writeSet) {
        await client.query(
          `UPDATE outbox_events
           SET status = 'ENDORSEMENT_REJECTED', lease_expires_at = NULL, last_error_code = $1, last_error_detail = $2, updated_at_ms = $3
           WHERE outbox_id = $4`,
          [
            endorse.errorCode ?? 'ERR_INSUFFICIENT_ENDORSEMENTS',
            endorse.detail,
            nowMs,
            row.outbox_id
          ]
        );
        await appendAuditEvent(client, {
          logicalTick: nowMs,
          layer: 'L3_FABRIC_SMR',
          eventType: 'FABRIC_TX_ENDORSEMENT_REJECTED',
          actorId: row.actor_id,
          parcelId: row.parcel_id,
          payload: { outboxId: row.outbox_id, errorCode: endorse.errorCode, detail: endorse.detail },
          nowMs
        });
        return {
          processed: true,
          outboxId: row.outbox_id,
          finalStatus: 'ENDORSEMENT_REJECTED',
          reclaimedExpiredLease,
          blockedByContainment: false,
          detail: endorse.detail
        };
      }

      await client.query(
        `UPDATE outbox_events
         SET status = 'ENDORSED', read_set = $1::jsonb, write_set = $2::jsonb, endorsements = $3::jsonb, updated_at_ms = $4
         WHERE outbox_id = $5`,
        [
          JSON.stringify(endorse.readSet),
          JSON.stringify(endorse.writeSet),
          JSON.stringify(endorse.endorsements),
          nowMs,
          row.outbox_id
        ]
      );

      if (faults.crashAfterPhase === 'ENDORSED') {
        return {
          processed: true,
          outboxId: row.outbox_id,
          finalStatus: 'ENDORSED',
          reclaimedExpiredLease,
          blockedByContainment: false,
          detail: `Worker ${this.workerId} crashed after ENDORSED.`
        };
      }

      if (faults.transientOrdererFailure) {
        if (nextAttempt >= row.max_attempts) {
          const detail = `Max attempts (${row.max_attempts}) exhausted: transient orderer unavailable.`;
          await client.query(
            `UPDATE outbox_events
             SET status = 'DEAD_LETTER', lease_expires_at = NULL, last_error_code = 'ERR_TRANSIENT_ORDERER_UNAVAILABLE', last_error_detail = $1, updated_at_ms = $2
             WHERE outbox_id = $3`,
            [detail, nowMs, row.outbox_id]
          );
          await appendAuditEvent(client, {
            logicalTick: nowMs,
            layer: 'L2_ZERO_TRUST_OUTBOX',
            eventType: 'OUTBOX_DEAD_LETTERED',
            actorId: row.actor_id,
            parcelId: row.parcel_id,
            payload: { outboxId: row.outbox_id, attemptCount: nextAttempt, detail },
            nowMs
          });
          return {
            processed: true,
            outboxId: row.outbox_id,
            finalStatus: 'DEAD_LETTER',
            reclaimedExpiredLease,
            blockedByContainment: false,
            detail
          };
        }

        const jitter =
          faults.nowMs === undefined && this.jitterMs > 0
            ? Math.floor(Math.random() * this.jitterMs)
            : 0;
        const backoff = this.baseBackoffMs * Math.pow(2, nextAttempt - 1) + jitter;
        const nextRetryAt = nowMs + backoff;
        const detail = `Orderer unavailable; scheduled RETRY_BACKOFF until ${nextRetryAt}.`;
        await client.query(
          `UPDATE outbox_events
           SET status = 'RETRY_BACKOFF', lease_expires_at = NULL, next_retry_at = $1, last_error_code = 'ERR_TRANSIENT_ORDERER_UNAVAILABLE', last_error_detail = $2, updated_at_ms = $3
           WHERE outbox_id = $4`,
          [nextRetryAt, detail, nowMs, row.outbox_id]
        );
        await appendAuditEvent(client, {
          logicalTick: nowMs,
          layer: 'L2_ZERO_TRUST_OUTBOX',
          eventType: 'OUTBOX_RETRY_SCHEDULED',
          actorId: row.actor_id,
          parcelId: row.parcel_id,
          payload: { outboxId: row.outbox_id, attemptCount: nextAttempt, nextRetryAt },
          nowMs
        });
        return {
          processed: true,
          outboxId: row.outbox_id,
          finalStatus: 'RETRY_BACKOFF',
          reclaimedExpiredLease,
          blockedByContainment: false,
          detail
        };
      }

      const orderedTxId = sha256Canonical({
        outboxId: row.outbox_id,
        idempotencyKey: row.idempotency_key,
        writeSet: endorse.writeSet,
        nowMs
      });

      await client.query(
        `UPDATE outbox_events
         SET status = 'ORDERED', ordered_tx_id = $1, updated_at_ms = $2
         WHERE outbox_id = $3`,
        [orderedTxId, nowMs, row.outbox_id]
      );

      if (faults.crashAfterPhase === 'ORDERED') {
        return {
          processed: true,
          outboxId: row.outbox_id,
          finalStatus: 'ORDERED',
          reclaimedExpiredLease,
          blockedByContainment: false,
          detail: `Worker ${this.workerId} crashed after ORDERED.`
        };
      }

      const commitRes = await ledger.commitTransaction(client, {
        outboxId: row.outbox_id,
        idempotencyKey: row.idempotency_key,
        actorId: row.actor_id,
        signingKeyId: row.signing_key_id,
        readSet: endorse.readSet as LedgerReadSetEntry[],
        writeSet: endorse.writeSet,
        endorsements: endorse.endorsements as LedgerEndorsement[],
        nowMs
      });

      if (!commitRes.committed) {
        await client.query(
          `UPDATE outbox_events
           SET status = 'MVCC_CONFLICT', lease_expires_at = NULL, last_error_code = 'MVCC_READ_CONFLICT', last_error_detail = $1, updated_at_ms = $2
           WHERE outbox_id = $3`,
          [commitRes.detail, nowMs, row.outbox_id]
        );
        await appendAuditEvent(client, {
          logicalTick: nowMs,
          layer: 'L3_FABRIC_SMR',
          eventType: 'FABRIC_TX_MVCC_CONFLICT',
          actorId: row.actor_id,
          parcelId: row.parcel_id,
          payload: { outboxId: row.outbox_id, detail: commitRes.detail },
          nowMs
        });
        return {
          processed: true,
          outboxId: row.outbox_id,
          finalStatus: 'MVCC_CONFLICT',
          reclaimedExpiredLease,
          blockedByContainment: false,
          detail: commitRes.detail
        };
      }

      await client.query(
        `UPDATE outbox_events
         SET status = 'COMMITTED', lease_expires_at = NULL, committed_block_number = $1, committed_tx_id = $2,
             last_error_code = NULL, last_error_detail = NULL, updated_at_ms = $3
         WHERE outbox_id = $4`,
        [commitRes.blockNumber, commitRes.txId, nowMs, row.outbox_id]
      );
      await appendAuditEvent(client, {
        logicalTick: nowMs,
        layer: 'L3_FABRIC_SMR',
        eventType: 'FABRIC_BLOCK_COMMITTED',
        actorId: row.actor_id,
        parcelId: row.parcel_id,
        payload: {
          outboxId: row.outbox_id,
          blockNumber: commitRes.blockNumber,
          txId: commitRes.txId
        },
        nowMs
      });

      return {
        processed: true,
        outboxId: row.outbox_id,
        finalStatus: 'COMMITTED',
        reclaimedExpiredLease,
        blockedByContainment: false,
        detail: commitRes.detail
      };
    });
  }
}
