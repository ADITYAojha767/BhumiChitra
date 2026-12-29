import { sha256Canonical, verifyEd25519 } from '../crypto/realCrypto.js';
import type { DatabasePool } from '../db/dbPool.js';
import { appendAuditEvent } from '../fabric/auditRepository.js';

export type ServerParcelLifecycleState =
  | 'draft'
  | 'pending_approval'
  | 'on_sale'
  | 'contested_hold'
  | 'transferred'
  | 'voided_reversal';

export type ServerDisputeClaimType =
  | 'BOUNDARY_DISPUTE'
  | 'LIEN_CLAIM'
  | 'TITLE_CONTEST'
  | 'INSPECTION_DAMAGE_CLAIM';

export type ServerDisputeClaimStatus =
  | 'OPEN'
  | 'UNDER_REVIEW'
  | 'RESOLVED'
  | 'VOIDED';

export const VALID_LIFECYCLE_TRANSITIONS: Readonly<
  Record<ServerParcelLifecycleState, readonly ServerParcelLifecycleState[]>
> = {
  draft: ['pending_approval', 'on_sale', 'voided_reversal'],
  pending_approval: ['on_sale', 'contested_hold', 'voided_reversal'],
  on_sale: ['pending_approval', 'contested_hold', 'transferred', 'voided_reversal'],
  contested_hold: ['on_sale', 'voided_reversal'],
  transferred: ['on_sale', 'contested_hold', 'voided_reversal'],
  voided_reversal: ['draft']
};

export function isTransferPermittedForLifecycle(
  state: ServerParcelLifecycleState
): boolean {
  return state === 'on_sale' || state === 'pending_approval' || state === 'transferred';
}

export interface LifecycleTransitionResult {
  readonly accepted: boolean;
  readonly parcelId: string;
  readonly fromState: ServerParcelLifecycleState | null;
  readonly toState: ServerParcelLifecycleState;
  readonly contractId: string | null;
  readonly errorCode?:
    | 'ERR_PARCEL_NOT_FOUND'
    | 'ERR_INVALID_LIFECYCLE_TRANSITION'
    | 'ERR_INVALID_SIGNATURE'
    | 'ERR_KEY_REVOKED_OR_EXPIRED';
  readonly detail: string;
}

export async function transitionParcelLifecycle(
  pool: DatabasePool,
  input: {
    readonly parcelId: string;
    readonly toState: ServerParcelLifecycleState;
    readonly actorId: string;
    readonly signingKeyId?: string;
    readonly actorSignature?: string;
    readonly contractId?: string;
    readonly reason: string;
    readonly nowMs?: number;
  }
): Promise<LifecycleTransitionResult> {
  const nowMs = input.nowMs ?? Date.now();

  return pool.withTransaction(async (client) => {
    const pRes = await client.query<{
      parcel_id: string;
      lifecycle_state: ServerParcelLifecycleState;
      contract_id: string | null;
    }>(
      'SELECT parcel_id, lifecycle_state, contract_id FROM parcels WHERE parcel_id = $1',
      [input.parcelId]
    );
    const parcelRow = pRes.rows[0];
    if (!parcelRow) {
      return {
        accepted: false,
        parcelId: input.parcelId,
        fromState: null,
        toState: input.toState,
        contractId: null,
        errorCode: 'ERR_PARCEL_NOT_FOUND',
        detail: `Parcel ${input.parcelId} not found.`
      };
    }

    const fromState = parcelRow.lifecycle_state;
    const allowedTargets = VALID_LIFECYCLE_TRANSITIONS[fromState] ?? [];
    if (!allowedTargets.includes(input.toState)) {
      return {
        accepted: false,
        parcelId: input.parcelId,
        fromState,
        toState: input.toState,
        contractId: parcelRow.contract_id,
        errorCode: 'ERR_INVALID_LIFECYCLE_TRANSITION',
        detail: `Lifecycle transition '${fromState}' -> '${input.toState}' is forbidden (allowed: ${allowedTargets.join(', ')}).`
      };
    }

    let sigDigest: string | undefined;
    if (input.signingKeyId || input.actorSignature) {
      if (!input.signingKeyId || !input.actorSignature) {
        return {
          accepted: false,
          parcelId: input.parcelId,
          fromState,
          toState: input.toState,
          contractId: parcelRow.contract_id,
          errorCode: 'ERR_INVALID_SIGNATURE',
          detail: 'Both signingKeyId and actorSignature are required when supplying signature attestation.'
        };
      }
      const keyRes = await client.query<{
        status: string;
        public_key_pem: string;
      }>('SELECT status, public_key_pem FROM custody_keys WHERE key_id = $1', [
        input.signingKeyId
      ]);
      const keyRow = keyRes.rows[0];
      if (!keyRow || keyRow.status !== 'ACTIVE') {
        return {
          accepted: false,
          parcelId: input.parcelId,
          fromState,
          toState: input.toState,
          contractId: parcelRow.contract_id,
          errorCode: 'ERR_KEY_REVOKED_OR_EXPIRED',
          detail: `Signing key ${input.signingKeyId} is ${keyRow?.status ?? 'MISSING'}.`
        };
      }
      const signedPayload = {
        parcelId: input.parcelId,
        fromState,
        toState: input.toState,
        contractId: input.contractId ?? parcelRow.contract_id ?? null,
        actorId: input.actorId,
        signedTimestampMs: nowMs
      };
      if (!verifyEd25519(signedPayload, input.actorSignature, keyRow.public_key_pem)) {
        return {
          accepted: false,
          parcelId: input.parcelId,
          fromState,
          toState: input.toState,
          contractId: parcelRow.contract_id,
          errorCode: 'ERR_INVALID_SIGNATURE',
          detail: 'Lifecycle transition Ed25519 signature verification failed.'
        };
      }
      sigDigest = sha256Canonical({ signature: input.actorSignature });
    }

    const nextContractId = input.contractId ?? parcelRow.contract_id ?? null;
    await client.query(
      `UPDATE parcels
       SET lifecycle_state = $1, contract_id = $2, updated_at_ms = $3
       WHERE parcel_id = $4`,
      [input.toState, nextContractId, nowMs, input.parcelId]
    );

    const eventType =
      input.toState === 'voided_reversal'
        ? 'PARCEL_LIFECYCLE_VOIDED_REVERSAL'
        : input.toState === 'contested_hold'
          ? 'PARCEL_LIFECYCLE_CONTESTED_HOLD'
          : 'PARCEL_LIFECYCLE_TRANSITIONED';

    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L3_FABRIC_SMR',
      eventType,
      actorId: input.actorId,
      parcelId: input.parcelId,
      payload: {
        parcelId: input.parcelId,
        fromState,
        toState: input.toState,
        contractId: nextContractId,
        reason: input.reason,
        ...(sigDigest ? { actorSignatureDigest: sigDigest } : {})
      },
      nowMs
    });

    return {
      accepted: true,
      parcelId: input.parcelId,
      fromState,
      toState: input.toState,
      contractId: nextContractId,
      detail: `Parcel ${input.parcelId} transitioned '${fromState}' -> '${input.toState}'.`
    };
  });
}

export interface FileClaimResult {
  readonly accepted: boolean;
  readonly claimId: string;
  readonly parcelId: string;
  readonly lifecycleState?: ServerParcelLifecycleState;
  readonly errorCode?:
    | 'ERR_PARCEL_NOT_FOUND'
    | 'ERR_KEY_REVOKED_OR_EXPIRED'
    | 'ERR_INVALID_SIGNATURE'
    | 'ERR_EVIDENCE_NOT_FOUND';
  readonly detail: string;
}

export async function fileSignedDisputeClaim(
  pool: DatabasePool,
  input: {
    readonly claimId: string;
    readonly parcelId: string;
    readonly contractId: string;
    readonly claimType: ServerDisputeClaimType;
    readonly evidenceCid: string;
    readonly evidenceDigest: string;
    readonly signedTimestampMs: number;
    readonly actorId: string;
    readonly signingKeyId: string;
    readonly actorSignature: string;
    readonly reason?: string;
    readonly nowMs?: number;
  }
): Promise<FileClaimResult> {
  const nowMs = input.nowMs ?? Date.now();

  return pool.withTransaction(async (client) => {
    const pRes = await client.query<{
      parcel_id: string;
      lifecycle_state: ServerParcelLifecycleState;
    }>('SELECT parcel_id, lifecycle_state FROM parcels WHERE parcel_id = $1', [
      input.parcelId
    ]);
    const parcelRow = pRes.rows[0];
    if (!parcelRow) {
      return {
        accepted: false,
        claimId: input.claimId,
        parcelId: input.parcelId,
        errorCode: 'ERR_PARCEL_NOT_FOUND',
        detail: `Parcel ${input.parcelId} not found.`
      };
    }

    const evRes = await client.query<{ sha256: string }>(
      'SELECT sha256 FROM offchain_evidence WHERE evidence_cid = $1',
      [input.evidenceCid]
    );
    if (!evRes.rows[0]) {
      return {
        accepted: false,
        claimId: input.claimId,
        parcelId: input.parcelId,
        errorCode: 'ERR_EVIDENCE_NOT_FOUND',
        detail: `Off-chain evidence CID ${input.evidenceCid} must be registered before filing a claim.`
      };
    }

    const keyRes = await client.query<{
      status: string;
      public_key_pem: string;
    }>('SELECT status, public_key_pem FROM custody_keys WHERE key_id = $1', [
      input.signingKeyId
    ]);
    const keyRow = keyRes.rows[0];
    if (!keyRow || keyRow.status !== 'ACTIVE') {
      return {
        accepted: false,
        claimId: input.claimId,
        parcelId: input.parcelId,
        errorCode: 'ERR_KEY_REVOKED_OR_EXPIRED',
        detail: `Signing key ${input.signingKeyId} is ${keyRow?.status ?? 'MISSING'}.`
      };
    }

    const signable = {
      claimId: input.claimId,
      parcelId: input.parcelId,
      contractId: input.contractId,
      claimType: input.claimType,
      evidenceCid: input.evidenceCid,
      evidenceDigest: input.evidenceDigest,
      signedTimestampMs: input.signedTimestampMs,
      actorId: input.actorId
    };
    if (!verifyEd25519(signable, input.actorSignature, keyRow.public_key_pem)) {
      return {
        accepted: false,
        claimId: input.claimId,
        parcelId: input.parcelId,
        errorCode: 'ERR_INVALID_SIGNATURE',
        detail: `Claim ${input.claimId} Ed25519 signature failed verification against ${input.signingKeyId}.`
      };
    }

    await client.query(
      `INSERT INTO dispute_claims
        (claim_id, parcel_id, contract_id, claim_type, evidence_cid, evidence_digest, signed_timestamp_ms, actor_id, actor_signature, status, created_at_ms)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'OPEN', $10)`,
      [
        input.claimId,
        input.parcelId,
        input.contractId,
        input.claimType,
        input.evidenceCid,
        input.evidenceDigest,
        input.signedTimestampMs,
        input.actorId,
        input.actorSignature,
        nowMs
      ]
    );

    const prevState = parcelRow.lifecycle_state;
    const nextState: ServerParcelLifecycleState =
      prevState === 'voided_reversal' ? prevState : 'contested_hold';

    if (nextState !== prevState) {
      await client.query(
        `UPDATE parcels
         SET lifecycle_state = $1, contract_id = $2, updated_at_ms = $3
         WHERE parcel_id = $4`,
        [nextState, input.contractId, nowMs, input.parcelId]
      );
    }

    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: 'DISPUTE_CLAIM_FILED',
      actorId: input.actorId,
      parcelId: input.parcelId,
      payload: {
        claimId: input.claimId,
        parcelId: input.parcelId,
        contractId: input.contractId,
        claimType: input.claimType,
        evidenceCid: input.evidenceCid,
        evidenceDigest: input.evidenceDigest,
        signedTimestampMs: input.signedTimestampMs,
        fromLifecycleState: prevState,
        toLifecycleState: nextState,
        reason: input.reason ?? `Signed ${input.claimType} placed parcel on contested_hold`
      },
      nowMs
    });

    return {
      accepted: true,
      claimId: input.claimId,
      parcelId: input.parcelId,
      lifecycleState: nextState,
      detail: `Claim ${input.claimId} filed and verified; parcel ${input.parcelId} set to '${nextState}'.`
    };
  });
}
