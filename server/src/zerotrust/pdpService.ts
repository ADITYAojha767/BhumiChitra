import {
  hashIdNonce,
  randomNonceHex,
  verifyEd25519
} from '../crypto/realCrypto.js';
import type { DatabasePool } from '../db/dbPool.js';
import { appendAuditEvent } from '../fabric/auditRepository.js';

export type ServerZeroTrustAction =
  | 'REGISTER_PARCEL'
  | 'SUBMIT_DEED_TRANSFER'
  | 'DISPATCH_OUTBOX'
  | 'ENDORSE_CHAINCODE'
  | 'VERIFY_DISCLOSURE'
  | 'ANCHOR_CHECKPOINT'
  | 'STEP_UP_ATTESTATION'
  | 'DUAL_CUSTODIAN_UNFREEZE';

const ROLE_ACTIONS: Readonly<Record<string, readonly ServerZeroTrustAction[]>> = {
  BUYER: ['VERIFY_DISCLOSURE', 'SUBMIT_DEED_TRANSFER', 'STEP_UP_ATTESTATION'],
  REGISTRAR: [
    'REGISTER_PARCEL',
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

export async function openServerSession(
  pool: DatabasePool,
  params: {
    readonly sessionId: string;
    readonly actorId: string;
    readonly keyId: string;
    readonly actorRole: string;
    readonly mspIdentityType: 'X509_MSP' | 'IDEMIX_MSP';
    readonly nowMs?: number;
  }
): Promise<void> {
  const nowMs = params.nowMs ?? Date.now();
  await pool.withTransaction(async (client) => {
    await client.query(
      `INSERT INTO zero_trust_sessions
        (session_id, actor_id, key_id, actor_role, msp_identity_type, active, created_at_ms)
       VALUES ($1, $2, $3, $4, $5, TRUE, $6)
       ON CONFLICT (session_id) DO UPDATE SET active = TRUE, key_id = EXCLUDED.key_id, invalidated_reason = NULL`,
      [
        params.sessionId,
        params.actorId,
        params.keyId,
        params.actorRole,
        params.mspIdentityType,
        nowMs
      ]
    );
    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: 'SESSION_OPENED',
      actorId: params.actorId,
      payload: { sessionId: params.sessionId, keyId: params.keyId },
      nowMs
    });
  });
}

export async function issueServerChallenge(
  pool: DatabasePool,
  params: {
    readonly challengeId: string;
    readonly sessionId: string;
    readonly actorId: string;
    readonly ttlMs?: number;
    readonly nowMs?: number;
  }
): Promise<{
  readonly challengeId: string;
  readonly nonce: string;
  readonly issuedAtMs: number;
  readonly expiresAtMs: number;
}> {
  const nowMs = params.nowMs ?? Date.now();
  const expiresAtMs = nowMs + (params.ttlMs ?? 60_000);
  const nonce = randomNonceHex(32);

  await pool.withTransaction(async (client) => {
    await client.query(
      `INSERT INTO session_challenges
        (challenge_id, session_id, actor_id, nonce, issued_at_ms, expires_at_ms, consumed)
       VALUES ($1, $2, $3, $4, $5, $6, FALSE)`,
      [params.challengeId, params.sessionId, params.actorId, nonce, nowMs, expiresAtMs]
    );
    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: 'SESSION_CHALLENGE_ISSUED',
      actorId: params.actorId,
      payload: { challengeId: params.challengeId, sessionId: params.sessionId, expiresAtMs },
      nowMs
    });
  });

  return {
    challengeId: params.challengeId,
    nonce,
    issuedAtMs: nowMs,
    expiresAtMs
  };
}

export interface ServerPdpRequest {
  readonly actorId: string;
  readonly sessionId: string;
  readonly challengeId: string;
  readonly nonce: string;
  readonly sessionBindingHash: string;
  readonly action: ServerZeroTrustAction;
  readonly parcelId?: string;
  readonly requestSignatureHex?: string;
  readonly nowMs?: number;
}

export interface ServerPdpDecision {
  readonly allowed: boolean;
  readonly reasons: readonly string[];
  readonly sessionBindingVerified: boolean;
  readonly signatureVerified: boolean;
  readonly keyStatus: string;
  readonly riskScore: number;
  readonly containmentLevel: string;
  readonly privilegeDowngraded: boolean;
  readonly throttled: boolean;
}

const sessionLastAttemptMs = new Map<string, number>();

/**
 * Continuous per-request Zero Trust PDP verification backed by PostgreSQL state.
 */
export async function evaluateServerPdp(
  pool: DatabasePool,
  req: ServerPdpRequest
): Promise<ServerPdpDecision> {
  const nowMs = req.nowMs ?? Date.now();

  return pool.withTransaction(async (client) => {
    const reasons: string[] = [];

    const sessRes = await client.query<{
      session_id: string;
      actor_id: string;
      key_id: string;
      actor_role: string;
      msp_identity_type: string;
      active: boolean;
      invalidated_reason: string | null;
    }>('SELECT * FROM zero_trust_sessions WHERE session_id = $1', [req.sessionId]);
    const session = sessRes.rows[0];

    if (!session || !session.active || session.actor_id !== req.actorId) {
      reasons.push(
        session && !session.active
          ? `Session invalidated: ${session.invalidated_reason ?? 'inactive'}`
          : 'Active Zero Trust session not found.'
      );
    }

    const chalRes = await client.query<{
      challenge_id: string;
      session_id: string;
      actor_id: string;
      nonce: string;
      expires_at_ms: string | number;
      consumed: boolean;
    }>('SELECT * FROM session_challenges WHERE challenge_id = $1 FOR UPDATE', [
      req.challengeId
    ]);
    const challenge = chalRes.rows[0];

    const expectedBinding = hashIdNonce(req.actorId, req.nonce);
    let sessionBindingVerified = false;
    if (!challenge) {
      reasons.push(`Challenge ${req.challengeId} not found.`);
    } else if (challenge.consumed) {
      reasons.push('Session nonce already consumed (replay blocked).');
    } else if (
      challenge.actor_id !== req.actorId ||
      challenge.session_id !== req.sessionId ||
      challenge.nonce !== req.nonce
    ) {
      reasons.push('Challenge actor/session/nonce mismatch.');
    } else if (nowMs > Number(challenge.expires_at_ms)) {
      reasons.push('Session challenge expired.');
    } else if (req.sessionBindingHash !== expectedBinding) {
      reasons.push('Hash(ID || nonce) binding verification failed.');
    } else {
      sessionBindingVerified = true;
    }

    let keyStatus = 'MISSING';
    let signatureVerified = true;
    if (session) {
      const keyRes = await client.query<{
        status: string;
        public_key_pem: string;
        expires_at_ms: string | number | null;
      }>(
        'SELECT status, public_key_pem, expires_at_ms FROM custody_keys WHERE key_id = $1',
        [session.key_id]
      );
      const keyRow = keyRes.rows[0];
      if (!keyRow) {
        reasons.push('Custody key not found.');
      } else {
        keyStatus = keyRow.status;
        if (keyRow.status !== 'ACTIVE') {
          reasons.push(`Key ${session.key_id} status is ${keyRow.status}.`);
        }
        if (keyRow.expires_at_ms !== null && nowMs > Number(keyRow.expires_at_ms)) {
          reasons.push('Custody key expired.');
        }
        if (req.requestSignatureHex) {
          signatureVerified = verifyEd25519(
            {
              actorId: req.actorId,
              sessionId: req.sessionId,
              challengeId: req.challengeId,
              nonce: req.nonce,
              action: req.action,
              parcelId: req.parcelId ?? null
            },
            req.requestSignatureHex,
            keyRow.public_key_pem
          );
          if (!signatureVerified) {
            reasons.push('Ed25519 request signature verification failed.');
          }
        }
      }

      const roleActions = ROLE_ACTIONS[session.actor_role] ?? [];
      if (!roleActions.includes(req.action)) {
        reasons.push(
          `Least-privilege violation: ${session.actor_role} cannot execute ${req.action}.`
        );
      }
      if (
        req.action === 'ENDORSE_CHAINCODE' &&
        session.msp_identity_type === 'IDEMIX_MSP'
      ) {
        reasons.push(
          'Fabric Idemix constraint: IDEMIX_MSP cannot perform ENDORSE_CHAINCODE.'
        );
      }
    }

    // Risk & Containment check
    const actorRiskRes = await client.query<{
      risk_score: number;
      containment_level: string;
      step_up_required: boolean;
    }>('SELECT risk_score, containment_level, step_up_required FROM zero_trust_risk_states WHERE entity_key = $1', [
      `ACTOR:${req.actorId}`
    ]);
    const actorRisk = actorRiskRes.rows[0];
    const riskScore = Number(actorRisk?.risk_score ?? 0);
    const containmentLevel = actorRisk?.containment_level ?? 'NOMINAL';
    const privilegeDowngraded = Boolean(actorRisk?.step_up_required) || riskScore >= 40;
    let throttled = false;

    if (
      req.action !== 'DUAL_CUSTODIAN_UNFREEZE' &&
      req.action !== 'STEP_UP_ATTESTATION'
    ) {
      if (privilegeDowngraded) {
        const prevAttempt = sessionLastAttemptMs.get(req.sessionId);
        if (prevAttempt !== undefined && nowMs - prevAttempt < 250) {
          throttled = true;
          reasons.push(
            `Session ${req.sessionId} throttled under risk containment (score ${riskScore} >= 40; privilege downgraded to read/step-up only).`
          );
        }
        sessionLastAttemptMs.set(req.sessionId, nowMs);
      }
      if (req.parcelId) {
        const parcelRes = await client.query<{ lock_state: string }>(
          'SELECT lock_state FROM parcels WHERE parcel_id = $1',
          [req.parcelId]
        );
        if (parcelRes.rows[0]?.lock_state === 'FROZEN_CONTAINMENT') {
          reasons.push(
            `Parcel ${req.parcelId} is in FROZEN_CONTAINMENT (dual-custodian recovery required).`
          );
        }
      }
      if (actorRisk?.step_up_required) {
        reasons.push(
          `Risk score ${riskScore} >= 40 (WARN): privilege downgraded; step-up attestation required before proceeding.`
        );
      }
    }

    if (sessionBindingVerified && challenge) {
      await client.query(
        'UPDATE session_challenges SET consumed = TRUE WHERE challenge_id = $1',
        [challenge.challenge_id]
      );
    }

    const allowed = reasons.length === 0;
    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: 'PDP_ACCESS_DECISION_RECORDED',
      actorId: req.actorId,
      parcelId: req.parcelId ?? null,
      payload: {
        action: req.action,
        allowed,
        reasons,
        sessionBindingVerified,
        signatureVerified,
        keyStatus,
        riskScore,
        containmentLevel
      },
      nowMs
    });

    return {
      allowed,
      reasons: allowed ? ['All Zero Trust PDP checks passed.'] : reasons,
      sessionBindingVerified,
      signatureVerified,
      keyStatus,
      riskScore,
      containmentLevel,
      privilegeDowngraded,
      throttled
    };
  });
}
