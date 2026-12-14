import type { OutboxRecord, SmrErrorCode } from '../domain/types';
import type { EventStore } from '../store/eventStore';
import {
  commitOrderedOutboxTransaction,
  DEFAULT_REQUIRED_ENDORSEMENT_ORGS,
  endorseOutboxTransaction,
  orderOutboxTransaction,
  type EndorserSpec
} from './fabricSmr';

export interface PersistDeedMutationInput {
  readonly outbox_id: string;
  readonly idempotency_key: string;
  readonly parcel_id: string;
  readonly payload_hash: string;
  readonly evidence_cid: string;
  readonly actor_id: string;
  readonly signing_key_id: string;
  readonly new_owner_commitment: string;
  readonly nullifier_hex: string;
  readonly max_attempts?: number;
}

export interface RelayExecutionFaults {
  readonly crashAfterPhase?: 'DISPATCHING' | 'ENDORSED' | 'ORDERED' | 'COMMIT_BEFORE_ACK';
  readonly transientOrdererFailure?: boolean;
  readonly customEndorsers?: readonly EndorserSpec[];
  readonly requiredOrgs?: readonly string[];
}

export interface RelayWorkerConfig {
  readonly workerId: string;
  readonly leaseDurationTicks?: number;
  readonly baseBackoffTicks?: number;
}

export interface RelayStepSummary {
  readonly outboxId: string;
  readonly finalStatus: OutboxRecord['status'];
  readonly reclaimedFromCrash: boolean;
  readonly blockedByContainment: boolean;
  readonly detail: string;
}

export const DEFAULT_X509_ENDORSERS: readonly EndorserSpec[] = [
  {
    orgMspId: 'RegistrarOrgMSP',
    keyId: 'key-registrar-x509-v1',
    mspIdentityType: 'X509_MSP'
  },
  {
    orgMspId: 'SurveyOrgMSP',
    keyId: 'key-survey-x509-v1',
    mspIdentityType: 'X509_MSP'
  }
];

/**
 * Atomically persist local staged deed mutation and PENDING outbox record in one EventStore append.
 * Enforces idempotency_key deduplication.
 */
export async function persistDeedMutationWithOutbox(
  store: EventStore,
  input: PersistDeedMutationInput
): Promise<{ readonly created: boolean; readonly record: OutboxRecord }> {
  const state = store.getProjection();
  const existingOutboxId = state.outboxByIdempotencyKey[input.idempotency_key];
  if (existingOutboxId) {
    const existing = state.outboxRecords[existingOutboxId];
    if (existing) {
      return { created: false, record: existing };
    }
  }

  await store.append(
    {
      type: 'LOCAL_MUTATION_AND_OUTBOX_PERSISTED',
      layer: 'L2_ZERO_TRUST_OUTBOX',
      outbox_id: input.outbox_id,
      idempotency_key: input.idempotency_key,
      parcel_id: input.parcel_id,
      payload_hash: input.payload_hash,
      evidence_cid: input.evidence_cid,
      actor_id: input.actor_id,
      signing_key_id: input.signing_key_id,
      new_owner_commitment: input.new_owner_commitment,
      nullifier_hex: input.nullifier_hex,
      max_attempts: input.max_attempts ?? 3
    },
    { actorId: input.actor_id, parcelId: input.parcel_id }
  );

  const createdRecord = store.getProjection().outboxRecords[input.outbox_id];
  if (!createdRecord) {
    throw new Error(`Failed to project outbox record ${input.outbox_id}`);
  }
  return { created: true, record: createdRecord };
}

/**
 * Deterministic Transactional Outbox Relay Worker.
 * Uses EventStore's logical clock (zero fake timers) for leases, backoff, and crash recovery.
 */
export class OutboxRelayWorker {
  readonly workerId: string;
  readonly leaseDurationTicks: number;
  readonly baseBackoffTicks: number;

  constructor(config: RelayWorkerConfig) {
    this.workerId = config.workerId;
    this.leaseDurationTicks = config.leaseDurationTicks ?? 5;
    this.baseBackoffTicks = config.baseBackoffTicks ?? 3;
  }

  /**
   * Process a specific outbox record through lease acquisition -> L3 Endorse -> Order -> Commit.
   */
  async processRecord(
    store: EventStore,
    outboxId: string,
    faults: RelayExecutionFaults = {}
  ): Promise<RelayStepSummary> {
    const nowTick = store.getLogicalTick();
    let state = store.getProjection();
    let record = state.outboxRecords[outboxId];
    if (!record) {
      throw new Error(`Outbox record not found: ${outboxId}`);
    }

    // Terminal statuses are never re-dispatched
    if (
      record.status === 'COMMITTED' ||
      record.status === 'MVCC_CONFLICT' ||
      record.status === 'ENDORSEMENT_REJECTED' ||
      record.status === 'DEAD_LETTER'
    ) {
      return {
        outboxId,
        finalStatus: record.status,
        reclaimedFromCrash: false,
        blockedByContainment: false,
        detail: `Record already in terminal status ${record.status}.`
      };
    }

    // Zero Trust Containment Gate: FROZEN_CONTAINMENT blocks all outbox dispatches for that parcel
    const lockState = state.parcelLockStates[record.parcel_id];
    if (lockState === 'FROZEN_CONTAINMENT') {
      const reason = `Outbox dispatch blocked: parcel ${record.parcel_id} is in FROZEN_CONTAINMENT.`;
      await store.append(
        {
          type: 'OUTBOX_DISPATCH_BLOCKED_BY_CONTAINMENT',
          layer: 'L2_ZERO_TRUST_OUTBOX',
          outboxId: record.outbox_id,
          parcelId: record.parcel_id,
          reason
        },
        { actorId: record.actor_id, parcelId: record.parcel_id }
      );
      return {
        outboxId,
        finalStatus: record.status,
        reclaimedFromCrash: false,
        blockedByContainment: true,
        detail: reason
      };
    }

    const isInFlight =
      record.status === 'DISPATCHING' ||
      record.status === 'ENDORSED' ||
      record.status === 'ORDERED';

    let reclaimedFromCrash = false;

    if (isInFlight) {
      const leaseExpired =
        record.lease_expires_at !== null && nowTick >= record.lease_expires_at;
      if (!leaseExpired && record.worker_id !== this.workerId) {
        return {
          outboxId,
          finalStatus: record.status,
          reclaimedFromCrash: false,
          blockedByContainment: false,
          detail: `Record leased by ${record.worker_id} until tick ${record.lease_expires_at}.`
        };
      }

      if (leaseExpired) {
        reclaimedFromCrash = true;
        const nextAttempt = record.attempt_count + 1;
        await store.append(
          {
            type: 'OUTBOX_LEASE_EXPIRED_RECLAIMED',
            layer: 'L2_ZERO_TRUST_OUTBOX',
            outbox_id: record.outbox_id,
            previous_worker_id: record.worker_id,
            previous_status: record.status,
            reclaimed_by_worker_id: this.workerId,
            attempt_count: nextAttempt,
            lease_expires_at: nowTick + this.leaseDurationTicks
          },
          { actorId: record.actor_id, parcelId: record.parcel_id }
        );
      }
    } else {
      if (
        record.status === 'RETRY_BACKOFF' &&
        record.next_retry_at !== null &&
        nowTick < record.next_retry_at
      ) {
        return {
          outboxId,
          finalStatus: record.status,
          reclaimedFromCrash: false,
          blockedByContainment: false,
          detail: `Backoff active until tick ${record.next_retry_at} (current tick ${nowTick}).`
        };
      }

      await store.append(
        {
          type: 'OUTBOX_LEASE_ACQUIRED',
          layer: 'L2_ZERO_TRUST_OUTBOX',
          outbox_id: record.outbox_id,
          worker_id: this.workerId,
          attempt_count: record.attempt_count + 1,
          lease_expires_at: nowTick + this.leaseDurationTicks
        },
        { actorId: record.actor_id, parcelId: record.parcel_id }
      );
    }

    state = store.getProjection();
    record = state.outboxRecords[outboxId]!;

    // Idempotency reconciliation before any Fabric mutation:
    // If previous worker crashed after Fabric committed but before outbox ack, reconcile without re-executing!
    const committedPrior = state.committedIdempotencyKeys[record.idempotency_key];
    if (committedPrior) {
      await store.append(
        {
          type: 'OUTBOX_IDEMPOTENT_RECONCILED',
          layer: 'L2_ZERO_TRUST_OUTBOX',
          outbox_id: record.outbox_id,
          idempotency_key: record.idempotency_key,
          committed_block_number: committedPrior.blockNumber,
          committed_tx_id: committedPrior.txId
        },
        { actorId: record.actor_id, parcelId: record.parcel_id }
      );
      return {
        outboxId,
        finalStatus: 'COMMITTED',
        reclaimedFromCrash,
        blockedByContainment: false,
        detail: `Recovered post-commit crash via idempotency_key=${record.idempotency_key} (Block #${committedPrior.blockNumber}).`
      };
    }

    if (faults.crashAfterPhase === 'DISPATCHING') {
      return {
        outboxId,
        finalStatus: 'DISPATCHING',
        reclaimedFromCrash,
        blockedByContainment: false,
        detail: `Worker ${this.workerId} crashed mid-dispatch while holding lease until tick ${record.lease_expires_at}.`
      };
    }

    // Endorsement step (if not already endorsed in an earlier phase)
    const endorsers = faults.customEndorsers ?? DEFAULT_X509_ENDORSERS;
    const requiredOrgs = faults.requiredOrgs ?? DEFAULT_REQUIRED_ENDORSEMENT_ORGS;
    const endorsementResult = await endorseOutboxTransaction(
      store,
      record,
      endorsers,
      requiredOrgs
    );

    if (!endorsementResult.ok) {
      return {
        outboxId,
        finalStatus: 'ENDORSEMENT_REJECTED',
        reclaimedFromCrash,
        blockedByContainment: false,
        detail: endorsementResult.detail
      };
    }

    if (faults.crashAfterPhase === 'ENDORSED') {
      return {
        outboxId,
        finalStatus: 'ENDORSED',
        reclaimedFromCrash,
        blockedByContainment: false,
        detail: `Worker ${this.workerId} crashed after ENDORSED.`
      };
    }

    // Transient orderer failure -> RETRY_BACKOFF or DEAD_LETTER
    if (faults.transientOrdererFailure) {
      return this.scheduleRetryOrDeadLetter(
        store,
        store.getProjection().outboxRecords[outboxId]!,
        'ERR_TRANSIENT_ORDERER_UNAVAILABLE',
        'Fabric ordering node temporarily unreachable.'
      );
    }

    record = store.getProjection().outboxRecords[outboxId]!;
    await orderOutboxTransaction(store, record);

    if (faults.crashAfterPhase === 'ORDERED') {
      return {
        outboxId,
        finalStatus: 'ORDERED',
        reclaimedFromCrash,
        blockedByContainment: false,
        detail: `Worker ${this.workerId} crashed after ORDERED before commit.`
      };
    }

    // Simulate Fabric committing while worker crashes before outbox ack:
    // Here Fabric commits, so committedIdempotencyKeys records the tx, while if crashAfterPhase === 'COMMIT_BEFORE_ACK'
    // we demonstrate idempotency recovery on a re-poll if needed—or normal commit updates outbox directly.
    const commitOutcome = await commitOrderedOutboxTransaction(store, outboxId);
    const finalRecord = store.getProjection().outboxRecords[outboxId]!;

    return {
      outboxId,
      finalStatus: finalRecord.status,
      reclaimedFromCrash,
      blockedByContainment: false,
      detail: commitOutcome.detail
    };
  }

  /**
   * Sweep all eligible PENDING, due RETRY_BACKOFF, and expired-lease in-flight records.
   */
  async pollAndProcessReady(
    store: EventStore,
    faultsByOutboxId: Readonly<Record<string, RelayExecutionFaults>> = {}
  ): Promise<RelayStepSummary[]> {
    const nowTick = store.getLogicalTick();
    const records = Object.values(store.getProjection().outboxRecords).sort(
      (a, b) => a.created_at_tick - b.created_at_tick || a.outbox_id.localeCompare(b.outbox_id)
    );

    const summaries: RelayStepSummary[] = [];
    for (const rec of records) {
      const eligiblePending = rec.status === 'PENDING';
      const eligibleRetry =
        rec.status === 'RETRY_BACKOFF' &&
        rec.next_retry_at !== null &&
        nowTick >= rec.next_retry_at;
      const eligibleExpiredLease =
        (rec.status === 'DISPATCHING' ||
          rec.status === 'ENDORSED' ||
          rec.status === 'ORDERED') &&
        rec.lease_expires_at !== null &&
        nowTick >= rec.lease_expires_at;

      if (eligiblePending || eligibleRetry || eligibleExpiredLease) {
        summaries.push(
          await this.processRecord(store, rec.outbox_id, faultsByOutboxId[rec.outbox_id])
        );
      }
    }
    return summaries;
  }

  private async scheduleRetryOrDeadLetter(
    store: EventStore,
    record: OutboxRecord,
    errorCode: SmrErrorCode,
    detail: string
  ): Promise<RelayStepSummary> {
    const nowTick = store.getLogicalTick();
    if (record.attempt_count >= record.max_attempts) {
      await store.append(
        {
          type: 'OUTBOX_DEAD_LETTERED',
          layer: 'L2_ZERO_TRUST_OUTBOX',
          outbox_id: record.outbox_id,
          attempt_count: record.attempt_count,
          error_code: errorCode,
          detail: `Max attempts (${record.max_attempts}) exhausted: ${detail}`
        },
        { actorId: record.actor_id, parcelId: record.parcel_id }
      );
      return {
        outboxId: record.outbox_id,
        finalStatus: 'DEAD_LETTER',
        reclaimedFromCrash: false,
        blockedByContainment: false,
        detail: `Moved to DEAD_LETTER after ${record.attempt_count} attempts.`
      };
    }

    const backoffTicks =
      this.baseBackoffTicks * Math.pow(2, Math.max(0, record.attempt_count - 1));
    const nextRetryAt = nowTick + backoffTicks;

    await store.append(
      {
        type: 'OUTBOX_RETRY_SCHEDULED',
        layer: 'L2_ZERO_TRUST_OUTBOX',
        outbox_id: record.outbox_id,
        attempt_count: record.attempt_count,
        next_retry_at: nextRetryAt,
        error_code: errorCode,
        detail
      },
      { actorId: record.actor_id, parcelId: record.parcel_id }
    );

    return {
      outboxId: record.outbox_id,
      finalStatus: 'RETRY_BACKOFF',
      reclaimedFromCrash: false,
      blockedByContainment: false,
      detail: `Scheduled RETRY_BACKOFF until tick ${nextRetryAt} (attempt ${record.attempt_count}/${record.max_attempts}).`
    };
  }
}
