import type { RiskContribution, ThreatType } from '../domain/types';
import type { EventStore } from '../store/eventStore';

export const THREAT_WEIGHTS: Readonly<Record<ThreatType, number>> = {
  REPLAY_BURST: 45,
  SHADOW_MUTATION: 50,
  CUSTODY_DESYNC: 45,
  VELOCITY_ANOMALY: 35
};

export interface ThreatSignalInput {
  readonly threatType: ThreatType;
  readonly actorId: string;
  readonly parcelId?: string;
  readonly weightOverride?: number;
  readonly detail: string;
}

export function buildThreatContribution(
  store: EventStore,
  input: ThreatSignalInput
): RiskContribution {
  const state = store.getProjection();
  const tick = store.getLogicalTick();
  return {
    signalId: `sig-${state.lastSeq + 1}-${input.threatType}`,
    threatType: input.threatType,
    weight: input.weightOverride ?? THREAT_WEIGHTS[input.threatType],
    actorId: input.actorId,
    parcelId: input.parcelId ?? null,
    detail: input.detail,
    detectedAtTick: tick
  };
}

/**
 * Evaluate a REPLAY_BURST threat: repeated nonce/nullifier/idempotency reuse in burst window.
 */
export function evaluateReplayBurst(
  store: EventStore,
  params: {
    readonly actorId: string;
    readonly parcelId?: string;
    readonly reusedToken: string;
    readonly attemptCountInWindow: number;
  }
): RiskContribution {
  const weight = params.attemptCountInWindow >= 3 ? 50 : THREAT_WEIGHTS.REPLAY_BURST;
  return buildThreatContribution(store, {
    threatType: 'REPLAY_BURST',
    actorId: params.actorId,
    parcelId: params.parcelId,
    weightOverride: weight,
    detail: `REPLAY_BURST: ${params.attemptCountInWindow} duplicate/replayed token attempts (${params.reusedToken.slice(0, 14)}...)`
  });
}

/**
 * Evaluate a SHADOW_MUTATION threat: state mutation attempting to bypass Transactional Outbox or X.509 endorsement.
 */
export function evaluateShadowMutation(
  store: EventStore,
  params: {
    readonly actorId: string;
    readonly parcelId: string;
    readonly missingOutbox: boolean;
    readonly missingEndorsement: boolean;
  }
): RiskContribution {
  const flags: string[] = [];
  if (params.missingOutbox) flags.push('no_outbox_record');
  if (params.missingEndorsement) flags.push('no_x509_endorsement');
  return buildThreatContribution(store, {
    threatType: 'SHADOW_MUTATION',
    actorId: params.actorId,
    parcelId: params.parcelId,
    detail: `SHADOW_MUTATION: attempted ledger mutation bypassing ${flags.join(' & ') || 'smr_pipeline'}`
  });
}

/**
 * Evaluate a CUSTODY_DESYNC threat: revoked/expired key usage or L3/L4 state divergence against Layer 5 Merkle anchor.
 */
export function evaluateCustodyDesync(
  store: EventStore,
  params: {
    readonly actorId: string;
    readonly parcelId?: string;
    readonly keyId: string;
    readonly reason: string;
  }
): RiskContribution {
  return buildThreatContribution(store, {
    threatType: 'CUSTODY_DESYNC',
    actorId: params.actorId,
    parcelId: params.parcelId,
    detail: `CUSTODY_DESYNC (${params.keyId}): ${params.reason}`
  });
}

/**
 * Evaluate a VELOCITY_ANOMALY threat: rapid transfer burst within sliding logical tick window.
 */
export function evaluateVelocityAnomaly(
  store: EventStore,
  params: {
    readonly actorId: string;
    readonly parcelId: string;
    readonly transfersInWindow: number;
    readonly windowTicks: number;
  }
): RiskContribution {
  const weight = params.transfersInWindow >= 4 ? 50 : THREAT_WEIGHTS.VELOCITY_ANOMALY;
  return buildThreatContribution(store, {
    threatType: 'VELOCITY_ANOMALY',
    actorId: params.actorId,
    parcelId: params.parcelId,
    weightOverride: weight,
    detail: `VELOCITY_ANOMALY: ${params.transfersInWindow} transfer attempts within ${params.windowTicks} logical ticks`
  });
}
