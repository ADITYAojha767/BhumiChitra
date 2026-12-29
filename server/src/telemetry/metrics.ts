import type { DatabasePool } from '../db/dbPool.js';
import type { RuntimeTelemetryCounters } from './runtimeCounters.js';

export interface ServerMetricsSnapshot {
  readonly uptimeSeconds: number;
  readonly dbEngine: 'postgres' | 'pglite';
  readonly registeredParcelsTotal: number;
  readonly committedBlocksTotal: number;
  readonly merkleAnchorsTotal: number;
  readonly spentNullifiersTotal: number;
  readonly containmentHoldsTotal: number;
  readonly autoRevokedActorsTotal: number;
  readonly mvccConflictsTotal: number;
  readonly deadLetterTotal: number;
  readonly outboxDepthTotal: number;
  readonly outboxDepthByStatus: Readonly<Record<string, number>>;
  readonly rateLimitRejectionsTotal: number;
  readonly pdpThrottledTotal: number;
  readonly idempotencyReplaysTotal: number;
  readonly idempotencyConflictsTotal: number;
}

export async function collectServerMetrics(
  pool: DatabasePool,
  startedAtMs: number,
  counters?: RuntimeTelemetryCounters
): Promise<ServerMetricsSnapshot> {
  const [
    parcelsRes,
    holdsRes,
    blocksRes,
    anchorsRes,
    nullifiersRes,
    revokedRes,
    outboxRes
  ] = await Promise.all([
    pool.query<{ cnt: string | number }>('SELECT COUNT(*) AS cnt FROM parcels'),
    pool.query<{ cnt: string | number }>(
      "SELECT COUNT(*) AS cnt FROM parcels WHERE lock_state = 'FROZEN_CONTAINMENT'"
    ),
    pool.query<{ cnt: string | number }>('SELECT COUNT(*) AS cnt FROM fabric_blocks'),
    pool.query<{ cnt: string | number }>('SELECT COUNT(*) AS cnt FROM merkle_anchors'),
    pool.query<{ cnt: string | number }>('SELECT COUNT(*) AS cnt FROM spent_nullifiers'),
    pool.query<{ cnt: string | number }>(
      "SELECT COUNT(*) AS cnt FROM zero_trust_risk_states WHERE entity_type = 'ACTOR' AND auto_revoked = TRUE"
    ),
    pool.query<{ status: string; cnt: string | number }>(
      'SELECT status, COUNT(*) AS cnt FROM outbox_events GROUP BY status'
    )
  ]);

  const outboxDepthByStatus: Record<string, number> = {};
  for (const row of outboxRes.rows) {
    outboxDepthByStatus[String(row.status)] = Number(row.cnt);
  }

  const outboxDepthTotal =
    (outboxDepthByStatus.PENDING ?? 0) +
    (outboxDepthByStatus.DISPATCHING ?? 0) +
    (outboxDepthByStatus.ENDORSED ?? 0) +
    (outboxDepthByStatus.ORDERED ?? 0) +
    (outboxDepthByStatus.RETRY_BACKOFF ?? 0);

  return {
    uptimeSeconds: Number(((Date.now() - startedAtMs) / 1000).toFixed(2)),
    dbEngine: pool.engine,
    registeredParcelsTotal: Number(parcelsRes.rows[0]?.cnt ?? 0),
    committedBlocksTotal: Number(blocksRes.rows[0]?.cnt ?? 0),
    merkleAnchorsTotal: Number(anchorsRes.rows[0]?.cnt ?? 0),
    spentNullifiersTotal: Number(nullifiersRes.rows[0]?.cnt ?? 0),
    containmentHoldsTotal: Number(holdsRes.rows[0]?.cnt ?? 0),
    autoRevokedActorsTotal: Number(revokedRes.rows[0]?.cnt ?? 0),
    mvccConflictsTotal: outboxDepthByStatus.MVCC_CONFLICT ?? 0,
    deadLetterTotal: outboxDepthByStatus.DEAD_LETTER ?? 0,
    outboxDepthTotal,
    outboxDepthByStatus,
    rateLimitRejectionsTotal: counters?.rateLimitRejectionsTotal ?? 0,
    pdpThrottledTotal: counters?.pdpThrottledTotal ?? 0,
    idempotencyReplaysTotal: counters?.idempotencyReplaysTotal ?? 0,
    idempotencyConflictsTotal: counters?.idempotencyConflictsTotal ?? 0
  };
}

export function formatPrometheusMetrics(m: ServerMetricsSnapshot): string {
  const lines = [
    '# HELP bhumi_chitra_uptime_seconds Server uptime in seconds',
    '# TYPE bhumi_chitra_uptime_seconds gauge',
    `bhumi_chitra_uptime_seconds ${m.uptimeSeconds}`,
    '# HELP bhumi_chitra_parcels_total Total registered land parcels',
    '# TYPE bhumi_chitra_parcels_total gauge',
    `bhumi_chitra_parcels_total ${m.registeredParcelsTotal}`,
    '# HELP bhumi_chitra_committed_blocks_total Committed Layer 3 Fabric blocks',
    '# TYPE bhumi_chitra_committed_blocks_total counter',
    `bhumi_chitra_committed_blocks_total ${m.committedBlocksTotal}`,
    '# HELP bhumi_chitra_merkle_anchors_total External Layer 5 Merkle checkpoints',
    '# TYPE bhumi_chitra_merkle_anchors_total counter',
    `bhumi_chitra_merkle_anchors_total ${m.merkleAnchorsTotal}`,
    '# HELP bhumi_chitra_outbox_depth Active queued/in-flight outbox events',
    '# TYPE bhumi_chitra_outbox_depth gauge',
    `bhumi_chitra_outbox_depth ${m.outboxDepthTotal}`,
    '# HELP bhumi_chitra_mvcc_conflicts_total Total MVCC read conflicts detected',
    '# TYPE bhumi_chitra_mvcc_conflicts_total counter',
    `bhumi_chitra_mvcc_conflicts_total ${m.mvccConflictsTotal}`,
    '# HELP bhumi_chitra_dead_letters_total Outbox entries moved to DEAD_LETTER',
    '# TYPE bhumi_chitra_dead_letters_total counter',
    `bhumi_chitra_dead_letters_total ${m.deadLetterTotal}`,
    '# HELP bhumi_chitra_containment_holds_total Parcels currently in FROZEN_CONTAINMENT',
    '# TYPE bhumi_chitra_containment_holds_total gauge',
    `bhumi_chitra_containment_holds_total ${m.containmentHoldsTotal}`,
    '# HELP bhumi_chitra_rate_limit_rejections_total HTTP 429 rate-limit rejections',
    '# TYPE bhumi_chitra_rate_limit_rejections_total counter',
    `bhumi_chitra_rate_limit_rejections_total ${m.rateLimitRejectionsTotal}`,
    '# HELP bhumi_chitra_pdp_throttled_total Zero Trust PDP session cooldown throttles under containment',
    '# TYPE bhumi_chitra_pdp_throttled_total counter',
    `bhumi_chitra_pdp_throttled_total ${m.pdpThrottledTotal}`,
    '# HELP bhumi_chitra_idempotency_replays_total Cached Idempotency-Key replays served',
    '# TYPE bhumi_chitra_idempotency_replays_total counter',
    `bhumi_chitra_idempotency_replays_total ${m.idempotencyReplaysTotal}`,
    '# HELP bhumi_chitra_idempotency_conflicts_total HTTP 409 idempotency key mismatch rejections',
    '# TYPE bhumi_chitra_idempotency_conflicts_total counter',
    `bhumi_chitra_idempotency_conflicts_total ${m.idempotencyConflictsTotal}`
  ];
  for (const [status, count] of Object.entries(m.outboxDepthByStatus)) {
    lines.push(
      `bhumi_chitra_outbox_status_count{status="${status}"} ${count}`
    );
  }
  return `${lines.join('\n')}\n`;
}
