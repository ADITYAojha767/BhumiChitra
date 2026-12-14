import { sha256Canonical } from '../crypto/realCrypto.js';
import type { DatabasePool, DbClient } from '../db/dbPool.js';

export const GENESIS_AUDIT_HASH =
  '0000000000000000000000000000000000000000000000000000000000000000';

export interface AppendAuditInput {
  readonly logicalTick: number;
  readonly layer:
    | 'L1_CLIENT_EDGE'
    | 'L2_ZERO_TRUST_OUTBOX'
    | 'L3_FABRIC_SMR'
    | 'L4_KEY_CUSTODY_MSP'
    | 'L5_MERKLE_ANCHOR';
  readonly eventType: string;
  readonly actorId?: string | null;
  readonly parcelId?: string | null;
  readonly payload: Record<string, unknown>;
  readonly nowMs?: number;
}

export interface AuditEventRow {
  readonly seq: number;
  readonly logical_tick: number;
  readonly layer: string;
  readonly event_type: string;
  readonly actor_id: string | null;
  readonly parcel_id: string | null;
  readonly prev_event_hash: string;
  readonly event_hash: string;
  readonly payload: Record<string, unknown>;
  readonly created_at_ms: number;
}

export async function appendAuditEvent(
  client: DbClient,
  input: AppendAuditInput
): Promise<AuditEventRow> {
  const prevRes = await client.query<{ event_hash: string }>(
    'SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1'
  );
  const prevEventHash = prevRes.rows[0]?.event_hash ?? GENESIS_AUDIT_HASH;
  const nowMs = input.nowMs ?? Date.now();
  const actorId = input.actorId ?? null;
  const parcelId = input.parcelId ?? null;

  const eventHash = sha256Canonical({
    prevEventHash,
    logicalTick: input.logicalTick,
    layer: input.layer,
    eventType: input.eventType,
    actorId,
    parcelId,
    payload: input.payload,
    nowMs
  });

  const inserted = await client.query<{
    seq: string | number;
    logical_tick: string | number;
    layer: string;
    event_type: string;
    actor_id: string | null;
    parcel_id: string | null;
    prev_event_hash: string;
    event_hash: string;
    payload: Record<string, unknown>;
    created_at_ms: string | number;
  }>(
    `INSERT INTO audit_events
      (logical_tick, layer, event_type, actor_id, parcel_id, prev_event_hash, event_hash, payload, created_at_ms)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9)
     RETURNING seq, logical_tick, layer, event_type, actor_id, parcel_id, prev_event_hash, event_hash, payload, created_at_ms`,
    [
      input.logicalTick,
      input.layer,
      input.eventType,
      actorId,
      parcelId,
      prevEventHash,
      eventHash,
      JSON.stringify(input.payload),
      nowMs
    ]
  );

  const row = inserted.rows[0]!;
  return {
    seq: Number(row.seq),
    logical_tick: Number(row.logical_tick),
    layer: row.layer,
    event_type: row.event_type,
    actor_id: row.actor_id,
    parcel_id: row.parcel_id,
    prev_event_hash: row.prev_event_hash,
    event_hash: row.event_hash,
    payload: row.payload,
    created_at_ms: Number(row.created_at_ms)
  };
}

export async function verifyAuditEventChain(pool: DatabasePool): Promise<{
  readonly valid: boolean;
  readonly eventCount: number;
  readonly brokenAtSeq: number | null;
  readonly headEventHash: string;
}> {
  const res = await pool.query<{
    seq: string | number;
    logical_tick: string | number;
    layer: string;
    event_type: string;
    actor_id: string | null;
    parcel_id: string | null;
    prev_event_hash: string;
    event_hash: string;
    payload: Record<string, unknown>;
    created_at_ms: string | number;
  }>(
    'SELECT seq, logical_tick, layer, event_type, actor_id, parcel_id, prev_event_hash, event_hash, payload, created_at_ms FROM audit_events ORDER BY seq ASC'
  );

  let expectedPrev = GENESIS_AUDIT_HASH;
  for (const row of res.rows) {
    const seq = Number(row.seq);
    if (row.prev_event_hash !== expectedPrev) {
      return {
        valid: false,
        eventCount: res.rows.length,
        brokenAtSeq: seq,
        headEventHash: expectedPrev
      };
    }

    const recomputed = sha256Canonical({
      prevEventHash: row.prev_event_hash,
      logicalTick: Number(row.logical_tick),
      layer: row.layer,
      eventType: row.event_type,
      actorId: row.actor_id,
      parcelId: row.parcel_id,
      payload: row.payload,
      nowMs: Number(row.created_at_ms)
    });

    if (recomputed !== row.event_hash) {
      return {
        valid: false,
        eventCount: res.rows.length,
        brokenAtSeq: seq,
        headEventHash: expectedPrev
      };
    }
    expectedPrev = row.event_hash;
  }

  return {
    valid: true,
    eventCount: res.rows.length,
    brokenAtSeq: null,
    headEventHash: expectedPrev
  };
}
