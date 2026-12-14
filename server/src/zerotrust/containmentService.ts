import type { DatabasePool } from '../db/dbPool.js';
import { appendAuditEvent } from '../fabric/auditRepository.js';
import { evaluateServerPdp, type ServerPdpRequest } from './pdpService.js';

export type ServerThreatType =
  | 'REPLAY_BURST'
  | 'SHADOW_MUTATION'
  | 'CUSTODY_DESYNC'
  | 'VELOCITY_ANOMALY';

export const THREAT_WEIGHTS: Readonly<Record<ServerThreatType, number>> = {
  REPLAY_BURST: 45,
  SHADOW_MUTATION: 50,
  CUSTODY_DESYNC: 45,
  VELOCITY_ANOMALY: 35
};

export function classifyServerContainment(score: number):
  | 'NOMINAL'
  | 'WARN'
  | 'QUARANTINE'
  | 'AUTO_REVOKE' {
  if (score >= 90) return 'AUTO_REVOKE';
  if (score >= 70) return 'QUARANTINE';
  if (score >= 40) return 'WARN';
  return 'NOMINAL';
}

export async function recordThreatAndContain(
  pool: DatabasePool,
  params: {
    readonly threatType: ServerThreatType;
    readonly actorId: string;
    readonly parcelId?: string;
    readonly weightOverride?: number;
    readonly detail: string;
    readonly nowMs?: number;
  }
): Promise<{
  readonly actorScore: number;
  readonly actorLevel: string;
  readonly parcelLockState: string;
  readonly autoRevoked: boolean;
}> {
  const nowMs = params.nowMs ?? Date.now();
  const weight = params.weightOverride ?? THREAT_WEIGHTS[params.threatType];

  return pool.withTransaction(async (client) => {
    const signal = {
      threatType: params.threatType,
      weight,
      detail: params.detail,
      detectedAtMs: nowMs
    };

    const actorKey = `ACTOR:${params.actorId}`;
    const prevActorRes = await client.query<{
      risk_score: number;
      signals: unknown[];
      auto_revoked: boolean;
    }>('SELECT risk_score, signals, auto_revoked FROM zero_trust_risk_states WHERE entity_key = $1 FOR UPDATE', [
      actorKey
    ]);
    const prevActor = prevActorRes.rows[0];
    const actorScore = Math.min(100, Number(prevActor?.risk_score ?? 0) + weight);
    const actorLevel = classifyServerContainment(actorScore);
    const actorSignals = [...(prevActor?.signals ?? []), signal];
    const stepUpRequired = actorScore >= 40;
    const autoRevoked = Boolean(prevActor?.auto_revoked) || actorScore >= 90;

    await client.query(
      `INSERT INTO zero_trust_risk_states
        (entity_key, entity_type, actor_id, parcel_id, risk_score, containment_level, lock_state, step_up_required, auto_revoked, signals, updated_at_ms)
       VALUES ($1, 'ACTOR', $2, NULL, $3, $4, 'UNLOCKED', $5, $6, $7::jsonb, $8)
       ON CONFLICT (entity_key) DO UPDATE SET
         risk_score = EXCLUDED.risk_score,
         containment_level = EXCLUDED.containment_level,
         step_up_required = EXCLUDED.step_up_required,
         auto_revoked = EXCLUDED.auto_revoked,
         signals = EXCLUDED.signals,
         updated_at_ms = EXCLUDED.updated_at_ms`,
      [
        actorKey,
        params.actorId,
        actorScore,
        actorLevel,
        stepUpRequired,
        autoRevoked,
        JSON.stringify(actorSignals),
        nowMs
      ]
    );

    let parcelLockState = 'UNLOCKED';
    if (params.parcelId) {
      const parcelKey = `PARCEL:${params.parcelId}`;
      const prevParcelRes = await client.query<{
        risk_score: number;
        signals: unknown[];
      }>(
        'SELECT risk_score, signals FROM zero_trust_risk_states WHERE entity_key = $1 FOR UPDATE',
        [parcelKey]
      );
      const prevParcel = prevParcelRes.rows[0];
      const parcelScore = Math.min(100, Number(prevParcel?.risk_score ?? 0) + weight);
      const parcelLevel = classifyServerContainment(parcelScore);
      const effectiveScore = Math.max(actorScore, parcelScore);
      parcelLockState =
        effectiveScore >= 70
          ? 'FROZEN_CONTAINMENT'
          : effectiveScore >= 40
            ? 'STEP_UP_REQUIRED'
            : 'UNLOCKED';

      await client.query(
        `INSERT INTO zero_trust_risk_states
          (entity_key, entity_type, actor_id, parcel_id, risk_score, containment_level, lock_state, step_up_required, auto_revoked, signals, updated_at_ms)
         VALUES ($1, 'PARCEL', NULL, $2, $3, $4, $5, $6, FALSE, $7::jsonb, $8)
         ON CONFLICT (entity_key) DO UPDATE SET
           risk_score = EXCLUDED.risk_score,
           containment_level = EXCLUDED.containment_level,
           lock_state = EXCLUDED.lock_state,
           step_up_required = EXCLUDED.step_up_required,
           signals = EXCLUDED.signals,
           updated_at_ms = EXCLUDED.updated_at_ms`,
        [
          parcelKey,
          params.parcelId,
          parcelScore,
          parcelLevel,
          parcelLockState,
          effectiveScore >= 40,
          JSON.stringify([...(prevParcel?.signals ?? []), signal]),
          nowMs
        ]
      );

      await client.query(
        'UPDATE parcels SET lock_state = $1, updated_at_ms = $2 WHERE parcel_id = $3',
        [parcelLockState, nowMs, params.parcelId]
      );
    }

    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: 'THREAT_SIGNAL_DETECTED',
      actorId: params.actorId,
      parcelId: params.parcelId ?? null,
      payload: { ...signal, actorScore, actorLevel, parcelLockState },
      nowMs
    });

    if (actorScore >= 90) {
      const keysRes = await client.query<{ key_id: string }>(
        "SELECT key_id FROM custody_keys WHERE owner_actor_id = $1 AND status = 'ACTIVE'",
        [params.actorId]
      );
      for (const k of keysRes.rows) {
        const revId = `rev-${k.key_id}-${nowMs}`;
        const reason = `Auto-revoked at risk score ${actorScore} >= 90 (${params.threatType})`;
        await client.query(
          `UPDATE custody_keys
           SET status = 'COMPROMISED_REVOKED', compromised_at_ms = COALESCE(compromised_at_ms, $1), revoked_at_ms = $1, revocation_reason = $2
           WHERE key_id = $3`,
          [nowMs, reason, k.key_id]
        );
        await client.query(
          `INSERT INTO revocations
            (revocation_id, key_id, actor_id, parcel_id, reason, compromised_at_ms, revoked_at_ms, triggered_by)
           VALUES ($1, $2, $3, $4, $5, $6, $6, 'AUTO_REVOKE_THRESHOLD')
           ON CONFLICT (revocation_id) DO NOTHING`,
          [revId, k.key_id, params.actorId, params.parcelId ?? null, reason, nowMs]
        );
      }

      await client.query(
        `UPDATE zero_trust_sessions
         SET active = FALSE, invalidated_reason = $1
         WHERE actor_id = $2 AND active = TRUE`,
        [`AUTO_REVOKE at risk score ${actorScore}`, params.actorId]
      );

      await appendAuditEvent(client, {
        logicalTick: nowMs,
        layer: 'L4_KEY_CUSTODY_MSP',
        eventType: 'KEY_CREDENTIAL_AUTO_REVOKED',
        actorId: params.actorId,
        parcelId: params.parcelId ?? null,
        payload: { actorScore, threatType: params.threatType },
        nowMs
      });
    }

    return {
      actorScore,
      actorLevel,
      parcelLockState,
      autoRevoked
    };
  });
}

export async function submitServerStepUpAttestation(
  pool: DatabasePool,
  req: Omit<ServerPdpRequest, 'action'> & { readonly hardwareTokenAssertion: string }
): Promise<{ readonly accepted: boolean; readonly detail: string }> {
  const pdp = await evaluateServerPdp(pool, {
    ...req,
    action: 'STEP_UP_ATTESTATION'
  });
  if (!pdp.allowed || req.hardwareTokenAssertion.trim().length < 8) {
    return {
      accepted: false,
      detail: pdp.reasons.join('; ')
    };
  }

  const nowMs = req.nowMs ?? Date.now();
  await pool.withTransaction(async (client) => {
    await client.query(
      'UPDATE zero_trust_risk_states SET step_up_required = FALSE, updated_at_ms = $1 WHERE entity_key = $2',
      [nowMs, `ACTOR:${req.actorId}`]
    );
    await client.query(
      'UPDATE zero_trust_sessions SET step_up_verified_at_ms = $1 WHERE session_id = $2',
      [nowMs, req.sessionId]
    );
    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: 'STEP_UP_ATTESTATION_SATISFIED',
      actorId: req.actorId,
      payload: { sessionId: req.sessionId },
      nowMs
    });
  });

  return { accepted: true, detail: 'Step-up attestation satisfied.' };
}

export async function executeServerDualCustodianRecovery(
  pool: DatabasePool,
  params: {
    readonly parcelId: string;
    readonly targetActorId: string;
    readonly custodians: readonly Omit<ServerPdpRequest, 'action' | 'parcelId'>[];
    readonly reason: string;
    readonly nowMs?: number;
  }
): Promise<{ readonly recovered: boolean; readonly detail: string }> {
  const nowMs = params.nowMs ?? Date.now();

  if (params.custodians.length < 2) {
    const detail = `Dual-custodian recovery requires 2 distinct custodians (received ${params.custodians.length}).`;
    await pool.withTransaction(async (client) => {
      await appendAuditEvent(client, {
        logicalTick: nowMs,
        layer: 'L4_KEY_CUSTODY_MSP',
        eventType: 'DUAL_CUSTODIAN_RECOVERY_REJECTED',
        parcelId: params.parcelId,
        payload: { detail },
        nowMs
      });
    });
    return { recovered: false, detail };
  }

  const distinct = new Set(params.custodians.map((c) => c.actorId));
  if (distinct.size < 2 || distinct.has(params.targetActorId)) {
    const detail =
      'Dual-custodian recovery requires 2 distinct non-target custodians.';
    await pool.withTransaction(async (client) => {
      await appendAuditEvent(client, {
        logicalTick: nowMs,
        layer: 'L4_KEY_CUSTODY_MSP',
        eventType: 'DUAL_CUSTODIAN_RECOVERY_REJECTED',
        parcelId: params.parcelId,
        payload: { detail },
        nowMs
      });
    });
    return { recovered: false, detail };
  }

  for (const c of params.custodians.slice(0, 2)) {
    const pdp = await evaluateServerPdp(pool, {
      ...c,
      action: 'DUAL_CUSTODIAN_UNFREEZE',
      parcelId: params.parcelId,
      nowMs
    });
    if (!pdp.allowed) {
      return {
        recovered: false,
        detail: `Custodian ${c.actorId} failed PDP check: ${pdp.reasons.join('; ')}`
      };
    }
  }

  const custodianPair = [
    params.custodians[0]!.actorId,
    params.custodians[1]!.actorId
  ];

  await pool.withTransaction(async (client) => {
    await client.query(
      "UPDATE parcels SET lock_state = 'UNLOCKED', updated_at_ms = $1 WHERE parcel_id = $2",
      [nowMs, params.parcelId]
    );
    await client.query(
      `UPDATE zero_trust_risk_states
       SET risk_score = 0, containment_level = 'NOMINAL', lock_state = 'UNLOCKED', step_up_required = FALSE, auto_revoked = FALSE, updated_at_ms = $1
       WHERE entity_key IN ($2, $3)`,
      [nowMs, `PARCEL:${params.parcelId}`, `ACTOR:${params.targetActorId}`]
    );
    await client.query(
      `UPDATE revocations
       SET dual_custodian_recovered = TRUE, recovered_by_custodians = $1::jsonb, recovered_at_ms = $2
       WHERE actor_id = $3 AND dual_custodian_recovered = FALSE`,
      [JSON.stringify(custodianPair), nowMs, params.targetActorId]
    );
    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L4_KEY_CUSTODY_MSP',
      eventType: 'DUAL_CUSTODIAN_RECOVERY_EXECUTED',
      parcelId: params.parcelId,
      actorId: custodianPair.join('+'),
      payload: {
        parcelId: params.parcelId,
        targetActorId: params.targetActorId,
        custodianPair,
        reason: params.reason
      },
      nowMs
    });
  });

  return {
    recovered: true,
    detail: `Parcel ${params.parcelId} unfrozen by dual custodians (${custodianPair.join(' & ')}).`
  };
}
