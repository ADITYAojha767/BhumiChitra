import { sha256Canonical } from '../crypto/realCrypto.js';
import type { DatabasePool } from '../db/dbPool.js';
import type { ServerDeedAttributes } from '../zk/selectiveDisclosure.js';
import { appendAuditEvent } from './auditRepository.js';

export type ServerOutboxStatus =
  | 'PENDING'
  | 'DISPATCHING'
  | 'ENDORSED'
  | 'ORDERED'
  | 'COMMITTED'
  | 'RETRY_BACKOFF'
  | 'MVCC_CONFLICT'
  | 'ENDORSEMENT_REJECTED'
  | 'DEAD_LETTER';

export interface ServerOutboxRow {
  readonly outbox_id: string;
  readonly idempotency_key: string;
  readonly parcel_id: string;
  readonly deed_id: string | null;
  readonly payload_hash: string;
  readonly evidence_cid: string;
  readonly actor_id: string;
  readonly signing_key_id: string;
  readonly new_owner_commitment: string;
  readonly nullifier_hex: string;
  readonly attempt_count: number;
  readonly max_attempts: number;
  readonly lease_expires_at: number | null;
  readonly next_retry_at: number | null;
  readonly worker_id: string | null;
  readonly status: ServerOutboxStatus;
  readonly read_set: readonly { parcelId: string; version: number }[];
  readonly write_set: Record<string, unknown> | null;
  readonly endorsements: readonly Record<string, unknown>[];
  readonly ordered_tx_id: string | null;
  readonly committed_block_number: number | null;
  readonly committed_tx_id: string | null;
  readonly last_error_code: string | null;
  readonly last_error_detail: string | null;
  readonly created_at_ms: number;
  readonly updated_at_ms: number;
}

export interface PersistDeedAndOutboxInput {
  readonly outboxId: string;
  readonly idempotencyKey: string;
  readonly parcelId: string;
  readonly newDeedId: string;
  readonly ownerSecretHash: string;
  readonly attributeRoot: string;
  readonly blindingSalt: string;
  readonly epoch: number;
  readonly attributeCommitments: Readonly<Record<string, string>>;
  readonly attributes: ServerDeedAttributes;
  readonly evidenceCid: string;
  readonly evidenceSha256: string;
  readonly actorId: string;
  readonly signingKeyId: string;
  readonly newOwnerCommitment: string;
  readonly nullifierHex: string;
  readonly maxAttempts?: number;
  readonly simulateDbErrorAfterDeedInsert?: boolean;
  readonly nowMs?: number;
}

export function normalizeOutboxRow(raw: Record<string, unknown>): ServerOutboxRow {
  return {
    outbox_id: String(raw.outbox_id),
    idempotency_key: String(raw.idempotency_key),
    parcel_id: String(raw.parcel_id),
    deed_id: raw.deed_id ? String(raw.deed_id) : null,
    payload_hash: String(raw.payload_hash),
    evidence_cid: String(raw.evidence_cid),
    actor_id: String(raw.actor_id),
    signing_key_id: String(raw.signing_key_id),
    new_owner_commitment: String(raw.new_owner_commitment),
    nullifier_hex: String(raw.nullifier_hex),
    attempt_count: Number(raw.attempt_count),
    max_attempts: Number(raw.max_attempts),
    lease_expires_at:
      raw.lease_expires_at !== null && raw.lease_expires_at !== undefined
        ? Number(raw.lease_expires_at)
        : null,
    next_retry_at:
      raw.next_retry_at !== null && raw.next_retry_at !== undefined
        ? Number(raw.next_retry_at)
        : null,
    worker_id: raw.worker_id ? String(raw.worker_id) : null,
    status: raw.status as ServerOutboxStatus,
    read_set: (raw.read_set as { parcelId: string; version: number }[]) ?? [],
    write_set: (raw.write_set as Record<string, unknown> | null) ?? null,
    endorsements: (raw.endorsements as Record<string, unknown>[]) ?? [],
    ordered_tx_id: raw.ordered_tx_id ? String(raw.ordered_tx_id) : null,
    committed_block_number:
      raw.committed_block_number !== null && raw.committed_block_number !== undefined
        ? Number(raw.committed_block_number)
        : null,
    committed_tx_id: raw.committed_tx_id ? String(raw.committed_tx_id) : null,
    last_error_code: raw.last_error_code ? String(raw.last_error_code) : null,
    last_error_detail: raw.last_error_detail ? String(raw.last_error_detail) : null,
    created_at_ms: Number(raw.created_at_ms),
    updated_at_ms: Number(raw.updated_at_ms)
  };
}

/**
 * Atomically persist the staged deed record, PENDING outbox_events row, and audit_events row
 * inside one ACID PostgreSQL transaction.
 */
export async function persistDeedAndOutboxAtomically(
  pool: DatabasePool,
  input: PersistDeedAndOutboxInput
): Promise<{ readonly created: boolean; readonly outbox: ServerOutboxRow }> {
  const nowMs = input.nowMs ?? Date.now();
  const payloadHash = sha256Canonical({
    parcelId: input.parcelId,
    newDeedId: input.newDeedId,
    newOwnerCommitment: input.newOwnerCommitment,
    evidenceCid: input.evidenceCid,
    evidenceSha256: input.evidenceSha256
  });

  return pool.withTransaction(async (client) => {
    const existingRes = await client.query<Record<string, unknown>>(
      'SELECT * FROM outbox_events WHERE idempotency_key = $1',
      [input.idempotencyKey]
    );
    if (existingRes.rows[0]) {
      return {
        created: false,
        outbox: normalizeOutboxRow(existingRes.rows[0])
      };
    }

    await client.query(
      `INSERT INTO deeds
        (deed_id, parcel_id, commitment_hex, owner_secret_hash, attribute_root, blinding_salt, epoch, attribute_commitments, attributes, evidence_cid, evidence_sha256, status, created_at_ms)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, $10, $11, 'ACTIVE', $12)
       ON CONFLICT (deed_id) DO NOTHING`,
      [
        input.newDeedId,
        input.parcelId,
        input.newOwnerCommitment,
        input.ownerSecretHash,
        input.attributeRoot,
        input.blindingSalt,
        input.epoch,
        JSON.stringify(input.attributeCommitments),
        JSON.stringify(input.attributes),
        input.evidenceCid,
        input.evidenceSha256,
        nowMs
      ]
    );

    if (input.simulateDbErrorAfterDeedInsert) {
      throw new Error('Simulated ACID failure after deed insert before outbox insert');
    }

    const inserted = await client.query<Record<string, unknown>>(
      `INSERT INTO outbox_events
        (outbox_id, idempotency_key, parcel_id, deed_id, payload_hash, evidence_cid, actor_id, signing_key_id, new_owner_commitment, nullifier_hex, attempt_count, max_attempts, status, created_at_ms, updated_at_ms)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 0, $11, 'PENDING', $12, $12)
       RETURNING *`,
      [
        input.outboxId,
        input.idempotencyKey,
        input.parcelId,
        input.newDeedId,
        payloadHash,
        input.evidenceCid,
        input.actorId,
        input.signingKeyId,
        input.newOwnerCommitment,
        input.nullifierHex,
        input.maxAttempts ?? 3,
        nowMs
      ]
    );

    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: 'LOCAL_MUTATION_AND_OUTBOX_PERSISTED',
      actorId: input.actorId,
      parcelId: input.parcelId,
      payload: {
        outboxId: input.outboxId,
        idempotencyKey: input.idempotencyKey,
        deedId: input.newDeedId,
        payloadHash
      },
      nowMs
    });

    return {
      created: true,
      outbox: normalizeOutboxRow(inserted.rows[0]!)
    };
  });
}

export async function listOutboxEvents(
  pool: DatabasePool
): Promise<ServerOutboxRow[]> {
  const res = await pool.query<Record<string, unknown>>(
    'SELECT * FROM outbox_events ORDER BY created_at_ms DESC'
  );
  return res.rows.map(normalizeOutboxRow);
}
