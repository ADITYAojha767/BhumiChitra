import { sha256Canonical } from '../crypto/hash';
import type {
  ContainmentLevel,
  ImmutableAuditEntry,
  RiskContribution
} from '../domain/types';
import type { EventStore } from '../store/eventStore';
import { evaluateZeroTrustInteraction } from './pdpPep';

export const RISK_THRESHOLDS = {
  WARN_STEP_UP: 40,
  QUARANTINE_FREEZE: 70,
  AUTO_REVOKE: 90
} as const;

export function classifyContainmentLevel(score: number): ContainmentLevel {
  if (score >= RISK_THRESHOLDS.AUTO_REVOKE) return 'AUTO_REVOKE';
  if (score >= RISK_THRESHOLDS.QUARANTINE_FREEZE) return 'QUARANTINE';
  if (score >= RISK_THRESHOLDS.WARN_STEP_UP) return 'WARN';
  return 'NOMINAL';
}

export interface ContainmentEvaluationOutcome {
  readonly actorScore: number;
  readonly actorLevel: ContainmentLevel;
  readonly parcelScore: number | null;
  readonly parcelLevel: ContainmentLevel | null;
  readonly triggeredWarnStepUp: boolean;
  readonly triggeredQuarantineFreeze: boolean;
  readonly triggeredAutoRevoke: boolean;
}

/**
 * Record a threat signal into the EventStore and automatically enforce
 * threshold containment:
 *   >= 40 WARN (step-up attestation required)
 *   >= 70 QUARANTINE (parcel FROZEN_CONTAINMENT + outbox blocked)
 *   >= 90 AUTO_REVOKE (key/credential revoked, active sessions invalidated, immutable audit log appended)
 */
export async function recordThreatAndEnforceContainment(
  store: EventStore,
  contribution: RiskContribution
): Promise<ContainmentEvaluationOutcome> {
  await store.append(
    {
      type: 'THREAT_SIGNAL_DETECTED',
      layer: 'L2_ZERO_TRUST_OUTBOX',
      contribution
    },
    {
      actorId: contribution.actorId,
      parcelId: contribution.parcelId ?? undefined
    }
  );

  const stateBefore = store.getProjection();
  const prevActor = stateBefore.actorRiskProfiles[contribution.actorId];
  const prevParcel = contribution.parcelId
    ? stateBefore.parcelRiskProfiles[contribution.parcelId]
    : undefined;

  const actorScore = Math.min(100, (prevActor?.score ?? 0) + contribution.weight);
  const actorLevel = classifyContainmentLevel(actorScore);

  const parcelScore = contribution.parcelId
    ? Math.min(100, (prevParcel?.score ?? 0) + contribution.weight)
    : null;
  const parcelLevel =
    parcelScore !== null ? classifyContainmentLevel(parcelScore) : null;

  await store.append(
    {
      type: 'RISK_SCORE_UPDATED',
      layer: 'L2_ZERO_TRUST_OUTBOX',
      actorId: contribution.actorId,
      parcelId: contribution.parcelId,
      actorScore,
      actorLevel,
      parcelScore,
      parcelLevel
    },
    {
      actorId: contribution.actorId,
      parcelId: contribution.parcelId ?? undefined
    }
  );

  const effectiveMaxScore = Math.max(actorScore, parcelScore ?? 0);
  const tick = store.getLogicalTick();

  let triggeredWarnStepUp = false;
  let triggeredQuarantineFreeze = false;
  let triggeredAutoRevoke = false;

  if (effectiveMaxScore >= RISK_THRESHOLDS.WARN_STEP_UP) {
    triggeredWarnStepUp = true;
    await store.append(
      {
        type: 'CONTAINMENT_WARN_STEP_UP_REQUIRED',
        layer: 'L2_ZERO_TRUST_OUTBOX',
        actorId: contribution.actorId,
        parcelId: contribution.parcelId,
        score: effectiveMaxScore
      },
      {
        actorId: contribution.actorId,
        parcelId: contribution.parcelId ?? undefined
      }
    );
  }

  if (
    effectiveMaxScore >= RISK_THRESHOLDS.QUARANTINE_FREEZE &&
    contribution.parcelId
  ) {
    triggeredQuarantineFreeze = true;
    const freezeReason = `Risk score ${effectiveMaxScore} >= ${RISK_THRESHOLDS.QUARANTINE_FREEZE} (${contribution.threatType}): parcel quarantined in FROZEN_CONTAINMENT.`;
    await store.append(
      {
        type: 'PARCEL_QUARANTINED_FROZEN',
        layer: 'L2_ZERO_TRUST_OUTBOX',
        parcelId: contribution.parcelId,
        actorId: contribution.actorId,
        score: effectiveMaxScore,
        reason: freezeReason
      },
      {
        actorId: contribution.actorId,
        parcelId: contribution.parcelId
      }
    );

    const freezeEntry = await buildAuditEntry(
      store,
      'CONTAINMENT_FREEZE',
      contribution.actorId,
      contribution.parcelId,
      freezeReason,
      tick
    );
    await store.append(
      {
        type: 'IMMUTABLE_AUDIT_LOG_APPENDED',
        layer: 'L2_ZERO_TRUST_OUTBOX',
        entry: freezeEntry
      },
      { actorId: contribution.actorId, parcelId: contribution.parcelId }
    );
  }

  if (effectiveMaxScore >= RISK_THRESHOLDS.AUTO_REVOKE) {
    triggeredAutoRevoke = true;
    const currentKeys = Object.values(store.getProjection().custodyKeys).filter(
      (k) => k.ownerActorId === contribution.actorId && k.status === 'ACTIVE'
    );
    const revokeReason = `Automated revocation triggered at risk score ${effectiveMaxScore} >= ${RISK_THRESHOLDS.AUTO_REVOKE} (${contribution.threatType}).`;

    for (const key of currentKeys) {
      await store.append(
        {
          type: 'KEY_CREDENTIAL_AUTO_REVOKED',
          layer: 'L4_KEY_CUSTODY_MSP',
          actorId: contribution.actorId,
          keyId: key.keyId,
          score: effectiveMaxScore,
          reason: revokeReason
        },
        {
          actorId: contribution.actorId,
          parcelId: contribution.parcelId ?? undefined
        }
      );
    }

    await store.append(
      {
        type: 'ACTIVE_SESSIONS_INVALIDATED',
        layer: 'L2_ZERO_TRUST_OUTBOX',
        actorId: contribution.actorId,
        reason: revokeReason
      },
      {
        actorId: contribution.actorId,
        parcelId: contribution.parcelId ?? undefined
      }
    );

    const auditEntry = await buildAuditEntry(
      store,
      'AUTO_REVOCATION',
      contribution.actorId,
      contribution.parcelId,
      revokeReason,
      tick
    );
    await store.append(
      {
        type: 'IMMUTABLE_AUDIT_LOG_APPENDED',
        layer: 'L2_ZERO_TRUST_OUTBOX',
        entry: auditEntry
      },
      {
        actorId: contribution.actorId,
        parcelId: contribution.parcelId ?? undefined
      }
    );
  }

  return {
    actorScore,
    actorLevel,
    parcelScore,
    parcelLevel,
    triggeredWarnStepUp,
    triggeredQuarantineFreeze,
    triggeredAutoRevoke
  };
}

export interface CustodianRecoveryCredential {
  readonly custodianId: string;
  readonly sessionId: string;
  readonly challengeId: string;
  readonly nonce: string;
  readonly sessionBindingHash: string;
}

export interface DualCustodianRecoveryResult {
  readonly recovered: boolean;
  readonly reason: string;
}

/**
 * Dual-Custodian Recovery Path:
 * Requires two distinct ACTIVE custodians passing continuous PDP Hash(ID || nonce) checks
 * to unfreeze FROZEN_CONTAINMENT and clear parcel containment.
 */
export async function executeDualCustodianRecovery(
  store: EventStore,
  params: {
    readonly parcelId: string;
    readonly targetActorId: string;
    readonly custodians: readonly CustodianRecoveryCredential[];
    readonly reason: string;
  }
): Promise<DualCustodianRecoveryResult> {
  const reject = async (reason: string): Promise<DualCustodianRecoveryResult> => {
    await store.append(
      {
        type: 'DUAL_CUSTODIAN_RECOVERY_REJECTED',
        layer: 'L4_KEY_CUSTODY_MSP',
        parcelId: params.parcelId,
        reason
      },
      { parcelId: params.parcelId }
    );
    return { recovered: false, reason };
  };

  if (params.custodians.length < 2) {
    return reject(
      `Dual-custodian recovery requires 2 distinct custodians; received ${params.custodians.length}.`
    );
  }

  const distinctIds = new Set(params.custodians.map((c) => c.custodianId));
  if (distinctIds.size < 2) {
    return reject(
      'Dual-custodian recovery rejected: custodian signatures must come from 2 distinct custodians.'
    );
  }

  if (distinctIds.has(params.targetActorId)) {
    return reject(
      `Dual-custodian recovery rejected: target actor ${params.targetActorId} cannot self-recover.`
    );
  }

  const verifiedCustodians: string[] = [];
  for (const cred of params.custodians.slice(0, 2)) {
    const decision = await evaluateZeroTrustInteraction(store, {
      actorId: cred.custodianId,
      sessionId: cred.sessionId,
      challengeId: cred.challengeId,
      nonce: cred.nonce,
      sessionBindingHash: cred.sessionBindingHash,
      action: 'DUAL_CUSTODIAN_UNFREEZE',
      parcelId: params.parcelId
    });
    if (!decision.allowed) {
      return reject(
        `Custodian ${cred.custodianId} failed Zero Trust PDP check: ${decision.reasons.join('; ')}`
      );
    }
    verifiedCustodians.push(cred.custodianId);
  }

  const pair: readonly [string, string] = [
    verifiedCustodians[0]!,
    verifiedCustodians[1]!
  ];

  await store.append(
    {
      type: 'DUAL_CUSTODIAN_RECOVERY_EXECUTED',
      layer: 'L4_KEY_CUSTODY_MSP',
      parcelId: params.parcelId,
      targetActorId: params.targetActorId,
      custodianIds: pair,
      reason: params.reason
    },
    { parcelId: params.parcelId }
  );

  const entry = await buildAuditEntry(
    store,
    'DUAL_CUSTODIAN_RECOVERY',
    `${pair[0]}+${pair[1]}`,
    params.parcelId,
    `Dual-custodian recovery unblocked ${params.parcelId}: ${params.reason}`,
    store.getLogicalTick()
  );
  await store.append(
    {
      type: 'IMMUTABLE_AUDIT_LOG_APPENDED',
      layer: 'L2_ZERO_TRUST_OUTBOX',
      entry
    },
    { parcelId: params.parcelId }
  );

  return {
    recovered: true,
    reason: `Parcel ${params.parcelId} unfrozen via dual-custodian recovery (${pair[0]} & ${pair[1]}).`
  };
}

async function buildAuditEntry(
  store: EventStore,
  category: ImmutableAuditEntry['category'],
  actorId: string,
  parcelId: string | null,
  summary: string,
  tick: number
): Promise<ImmutableAuditEntry> {
  const state = store.getProjection();
  const auditId = `audit-${state.immutableAuditLog.length + 1}-${category}`;
  const prevAuditHash =
    state.immutableAuditLog[state.immutableAuditLog.length - 1]?.entryHash ??
    '0000000000000000000000000000000000000000000000000000000000000000';
  const entryHash = await sha256Canonical({
    auditId,
    category,
    actorId,
    parcelId,
    summary,
    prevAuditHash,
    tick
  });
  return {
    auditId,
    category,
    actorId,
    parcelId,
    summary,
    entryHash,
    recordedAtTick: tick
  };
}
