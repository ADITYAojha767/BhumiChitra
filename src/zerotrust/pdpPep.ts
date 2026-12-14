import { hashIdNonce, sha256Hex } from '../crypto/hash';
import type {
  DisclosureRole,
  MspIdentityType,
  PdpDecision,
  SessionChallenge,
  ZeroTrustAction,
  ZeroTrustSession
} from '../domain/types';
import type { EventStore } from '../store/eventStore';

export interface OpenSessionInput {
  readonly sessionId: string;
  readonly actorId: string;
  readonly keyId: string;
  readonly actorRole: DisclosureRole | 'CUSTODIAN';
  readonly mspIdentityType: MspIdentityType;
}

export interface PepInteractionRequest {
  readonly actorId: string;
  readonly sessionId: string;
  readonly challengeId: string;
  readonly nonce: string;
  readonly sessionBindingHash: string;
  readonly action: ZeroTrustAction;
  readonly parcelId?: string;
}

const ROLE_ACTION_ALLOWLIST: Readonly<
  Record<DisclosureRole | 'CUSTODIAN', readonly ZeroTrustAction[]>
> = {
  BUYER: ['VERIFY_DISCLOSURE', 'SUBMIT_DEED_TRANSFER', 'STEP_UP_ATTESTATION'],
  REGISTRAR: [
    'SUBMIT_DEED_TRANSFER',
    'DISPATCH_OUTBOX',
    'ENDORSE_CHAINCODE',
    'VERIFY_DISCLOSURE',
    'ANCHOR_CHECKPOINT',
    'STEP_UP_ATTESTATION'
  ],
  LENDER: ['VERIFY_DISCLOSURE', 'STEP_UP_ATTESTATION'],
  TAX_AUTHORITY: ['VERIFY_DISCLOSURE', 'STEP_UP_ATTESTATION'],
  AUDITOR: ['VERIFY_DISCLOSURE', 'ANCHOR_CHECKPOINT', 'STEP_UP_ATTESTATION'],
  CUSTODIAN: ['DUAL_CUSTODIAN_UNFREEZE', 'ANCHOR_CHECKPOINT', 'VERIFY_DISCLOSURE']
};

export async function openZeroTrustSession(
  store: EventStore,
  input: OpenSessionInput
): Promise<ZeroTrustSession> {
  const session: ZeroTrustSession = {
    sessionId: input.sessionId,
    actorId: input.actorId,
    keyId: input.keyId,
    actorRole: input.actorRole,
    mspIdentityType: input.mspIdentityType,
    active: true,
    stepUpVerifiedAtTick: null,
    invalidatedReason: null,
    createdAtTick: store.getLogicalTick()
  };

  await store.append(
    {
      type: 'SESSION_OPENED',
      layer: 'L2_ZERO_TRUST_OUTBOX',
      session
    },
    { actorId: input.actorId }
  );

  return session;
}

export async function issueSessionChallenge(
  store: EventStore,
  params: {
    readonly challengeId: string;
    readonly sessionId: string;
    readonly actorId: string;
    readonly ttlTicks?: number;
    readonly deterministicSeed?: string;
  }
): Promise<SessionChallenge> {
  const nowTick = store.getLogicalTick();
  const nonce = await sha256Hex(
    `CHALLENGE:${params.challengeId}:${params.sessionId}:${params.actorId}:${nowTick}:${params.deterministicSeed ?? ''}`
  );
  const challenge: SessionChallenge = {
    challengeId: params.challengeId,
    sessionId: params.sessionId,
    actorId: params.actorId,
    nonce,
    issuedAtTick: nowTick,
    expiresAtTick: nowTick + (params.ttlTicks ?? 10),
    consumed: false
  };

  await store.append(
    {
      type: 'SESSION_CHALLENGE_ISSUED',
      layer: 'L2_ZERO_TRUST_OUTBOX',
      challenge
    },
    { actorId: params.actorId }
  );

  return challenge;
}

export async function submitStepUpAttestation(
  store: EventStore,
  params: {
    readonly actorId: string;
    readonly sessionId: string;
    readonly challengeId: string;
    readonly nonce: string;
    readonly sessionBindingHash: string;
    readonly hardwareTokenAssertion: string;
  }
): Promise<PdpDecision> {
  const decision = await evaluateZeroTrustInteraction(store, {
    actorId: params.actorId,
    sessionId: params.sessionId,
    challengeId: params.challengeId,
    nonce: params.nonce,
    sessionBindingHash: params.sessionBindingHash,
    action: 'STEP_UP_ATTESTATION'
  });

  if (decision.allowed && params.hardwareTokenAssertion.trim().length >= 8) {
    const attestationDigest = await sha256Hex(
      `STEP_UP:${params.actorId}:${params.sessionId}:${params.hardwareTokenAssertion}:${store.getLogicalTick()}`
    );
    await store.append(
      {
        type: 'STEP_UP_ATTESTATION_SATISFIED',
        layer: 'L2_ZERO_TRUST_OUTBOX',
        actorId: params.actorId,
        sessionId: params.sessionId,
        attestationDigest
      },
      { actorId: params.actorId }
    );
  }

  return decision;
}

/**
 * NIST SP 800-207 Continuous Policy Enforcement / Policy Decision Point (PEP/PDP):
 * Evaluates Hash(ID || nonce), key lifecycle, least-privilege, step-up WARN gate, and FROZEN_CONTAINMENT.
 */
export async function evaluateZeroTrustInteraction(
  store: EventStore,
  request: PepInteractionRequest
): Promise<PdpDecision> {
  const state = store.getProjection();
  const nowTick = store.getLogicalTick();
  const reasons: string[] = [];

  const session = state.sessions[request.sessionId];
  const challenge = state.challenges[request.challengeId];
  const key = session ? state.custodyKeys[session.keyId] : undefined;
  const actorRisk = state.actorRiskProfiles[request.actorId];
  const parcelLock = request.parcelId
    ? state.parcelLockStates[request.parcelId] ?? 'UNLOCKED'
    : 'UNLOCKED';

  // 1. Session existence & active check
  if (!session || !session.active || session.actorId !== request.actorId) {
    reasons.push(
      session && !session.active
        ? `Session invalidated: ${session.invalidatedReason ?? 'inactive'}`
        : 'Active Zero Trust session not found for actor.'
    );
  }

  // 2. Hash(ID || nonce) challenge-response binding & anti-replay
  const expectedBinding = await hashIdNonce(request.actorId, request.nonce);
  const nonceUsedBefore = state.consumedNonces.includes(request.nonce);
  let sessionBindingVerified = false;

  if (!challenge) {
    reasons.push(`Challenge ${request.challengeId} does not exist.`);
  } else if (challenge.consumed || nonceUsedBefore) {
    reasons.push(`Session nonce already consumed (replay blocked).`);
  } else if (
    challenge.actorId !== request.actorId ||
    challenge.sessionId !== request.sessionId ||
    challenge.nonce !== request.nonce
  ) {
    reasons.push('Challenge metadata mismatch (actor/session/nonce).');
  } else if (nowTick > challenge.expiresAtTick) {
    reasons.push(
      `Challenge expired at tick ${challenge.expiresAtTick} (now=${nowTick}).`
    );
  } else if (request.sessionBindingHash !== expectedBinding) {
    reasons.push('Hash(ID || nonce) binding verification failed.');
  } else {
    sessionBindingVerified = true;
  }

  // 3. Key lifecycle status check (L4 custody check)
  const keyStatus = key ? key.status : 'MISSING';
  if (!key) {
    reasons.push('Actor custody key not found in Layer 4 registry.');
  } else if (key.status !== 'ACTIVE') {
    reasons.push(`Key ${key.keyId} is ${key.status} and cannot authorize new actions.`);
  } else if (key.expiresAtTick !== undefined && nowTick > key.expiresAtTick) {
    reasons.push(`Key ${key.keyId} expired at tick ${key.expiresAtTick}.`);
  }

  // 4. Least-privilege role & Idemix endorsement boundary check
  if (session) {
    const allowedActions = ROLE_ACTION_ALLOWLIST[session.actorRole];
    if (!allowedActions.includes(request.action)) {
      reasons.push(
        `Least-privilege denial: role ${session.actorRole} cannot perform ${request.action}.`
      );
    }
    if (
      request.action === 'ENDORSE_CHAINCODE' &&
      session.mspIdentityType === 'IDEMIX_MSP'
    ) {
      reasons.push(
        'Fabric MSP boundary: IDEMIX_MSP cannot perform ENDORSE_CHAINCODE (X509_MSP required).'
      );
    }
  }

  // 5. Containment & Step-Up Gates (skip parcel freeze block for DUAL_CUSTODIAN_UNFREEZE & STEP_UP_ATTESTATION)
  if (
    request.action !== 'DUAL_CUSTODIAN_UNFREEZE' &&
    request.action !== 'STEP_UP_ATTESTATION'
  ) {
    if (parcelLock === 'FROZEN_CONTAINMENT') {
      reasons.push(
        `Parcel ${request.parcelId} is in FROZEN_CONTAINMENT (dual-custodian recovery required).`
      );
    } else if (actorRisk?.stepUpRequired) {
      reasons.push(
        `Actor risk score ${actorRisk.score} >= 40 (WARN): step-up attestation required before proceeding.`
      );
    }
  }

  const allowed = reasons.length === 0;
  const decision: PdpDecision = {
    decisionId: `pdp-${state.lastSeq + 1}-${request.action}`,
    actorId: request.actorId,
    parcelId: request.parcelId ?? null,
    action: request.action,
    allowed,
    reasons: allowed ? ['All continuous Zero Trust PDP checks passed.'] : reasons,
    sessionBindingVerified,
    keyStatusChecked: keyStatus,
    containmentLevel: actorRisk?.level ?? 'NOMINAL',
    evaluatedAtTick: nowTick
  };

  if (sessionBindingVerified && challenge) {
    await store.append(
      {
        type: 'SESSION_CHALLENGE_CONSUMED',
        layer: 'L2_ZERO_TRUST_OUTBOX',
        challengeId: challenge.challengeId,
        nonce: challenge.nonce,
        actorId: request.actorId
      },
      { actorId: request.actorId, parcelId: request.parcelId }
    );
  }

  await store.append(
    {
      type: 'PDP_ACCESS_DECISION_RECORDED',
      layer: 'L2_ZERO_TRUST_OUTBOX',
      decision
    },
    { actorId: request.actorId, parcelId: request.parcelId }
  );

  return decision;
}
