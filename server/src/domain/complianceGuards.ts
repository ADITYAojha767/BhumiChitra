import { sha256Canonical, verifyEd25519 } from '../crypto/realCrypto.js';
import type { DatabasePool } from '../db/dbPool.js';
import { appendAuditEvent } from '../fabric/auditRepository.js';
import type { ServerParcelLifecycleState } from './registryLifecycle.js';

export type ServerClaimStage =
  | 'PRESENTED'
  | 'PROCESSING'
  | 'HANDLED'
  | 'CANCELED';

export const VALID_CLAIM_STAGE_TRANSITIONS: Readonly<
  Record<ServerClaimStage, readonly ServerClaimStage[]>
> = {
  PRESENTED: ['PROCESSING', 'CANCELED'],
  PROCESSING: ['HANDLED', 'CANCELED'],
  HANDLED: [],
  CANCELED: []
};

export interface CourtOrderReversalResult {
  readonly accepted: boolean;
  readonly parcelId: string;
  readonly courtOrderRef: string;
  readonly lifecycleState?: ServerParcelLifecycleState;
  readonly errorCode?: 'ERR_PARCEL_NOT_FOUND' | 'ERR_INVALID_SIGNATURE' | 'ERR_KEY_REVOKED_OR_EXPIRED';
  readonly detail: string;
}

export async function executeCourtOrderedReversal(
  pool: DatabasePool,
  input: {
    readonly parcelId: string;
    readonly courtOrderRef: string;
    readonly actorId: string;
    readonly signingKeyId: string;
    readonly actorSignature: string;
    readonly reason: string;
    readonly nowMs?: number;
  }
): Promise<CourtOrderReversalResult> {
  const nowMs = input.nowMs ?? Date.now();
  return pool.withTransaction(async (client) => {
    const pRes = await client.query<{ parcel_id: string }>(
      'SELECT parcel_id FROM parcels WHERE parcel_id = $1 FOR UPDATE',
      [input.parcelId]
    );
    if (!pRes.rows[0]) {
      return {
        accepted: false,
        parcelId: input.parcelId,
        courtOrderRef: input.courtOrderRef,
        errorCode: 'ERR_PARCEL_NOT_FOUND',
        detail: `Parcel ${input.parcelId} not found.`
      };
    }

    const kRes = await client.query<{ status: string; public_key_pem: string }>(
      'SELECT status, public_key_pem FROM custody_keys WHERE key_id = $1',
      [input.signingKeyId]
    );
    const key = kRes.rows[0];
    if (!key || key.status !== 'ACTIVE') {
      return {
        accepted: false,
        parcelId: input.parcelId,
        courtOrderRef: input.courtOrderRef,
        errorCode: 'ERR_KEY_REVOKED_OR_EXPIRED',
        detail: `Key ${input.signingKeyId} is ${key?.status ?? 'MISSING'}.`
      };
    }

    const okSig = verifyEd25519(
      {
        action: 'VOIDED_BY_COURT_ORDER',
        parcelId: input.parcelId,
        courtOrderRef: input.courtOrderRef,
        actorId: input.actorId
      },
      input.actorSignature,
      key.public_key_pem
    );
    if (!okSig) {
      return {
        accepted: false,
        parcelId: input.parcelId,
        courtOrderRef: input.courtOrderRef,
        errorCode: 'ERR_INVALID_SIGNATURE',
        detail: 'Court-order reversal Ed25519 signature verification failed.'
      };
    }

    await client.query(
      `UPDATE parcels
       SET lifecycle_state = 'voided_reversal', court_order_ref = $1, updated_at_ms = $2
       WHERE parcel_id = $3`,
      [input.courtOrderRef, nowMs, input.parcelId]
    );

    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L3_FABRIC_SMR',
      eventType: 'VOIDED_BY_COURT_ORDER',
      actorId: input.actorId,
      parcelId: input.parcelId,
      payload: {
        parcelId: input.parcelId,
        courtOrderRef: input.courtOrderRef,
        toState: 'voided_reversal',
        reason: input.reason
      },
      nowMs
    });

    return {
      accepted: true,
      parcelId: input.parcelId,
      courtOrderRef: input.courtOrderRef,
      lifecycleState: 'voided_reversal',
      detail: `Append-only VOIDED_BY_COURT_ORDER (${input.courtOrderRef}) recorded for ${input.parcelId}.`
    };
  });
}

export interface LienLockResult {
  readonly accepted: boolean;
  readonly parcelId: string;
  readonly encumbranceCount: number;
  readonly collateralLocked: boolean;
  readonly lienHolderDid: string | null;
  readonly errorCode?: 'ERR_PARCEL_NOT_FOUND' | 'ERR_DOUBLE_PLEDGE_FORBIDDEN' | 'ERR_LIEN_HOLDER_MISMATCH';
  readonly detail: string;
}

export async function placeOrClearLienLock(
  pool: DatabasePool,
  input: {
    readonly parcelId: string;
    readonly operation: 'PLACE_LIEN' | 'CLEAR_LIEN';
    readonly lienHolderDid: string;
    readonly actorId: string;
    readonly reason: string;
    readonly nowMs?: number;
  }
): Promise<LienLockResult> {
  const nowMs = input.nowMs ?? Date.now();
  return pool.withTransaction(async (client) => {
    const pRes = await client.query<{
      parcel_id: string;
      encumbrance_count: number;
      collateral_locked: boolean;
      lien_holder_did: string | null;
    }>(
      'SELECT parcel_id, encumbrance_count, collateral_locked, lien_holder_did FROM parcels WHERE parcel_id = $1 FOR UPDATE',
      [input.parcelId]
    );
    const p = pRes.rows[0];
    if (!p) {
      return {
        accepted: false,
        parcelId: input.parcelId,
        encumbranceCount: 0,
        collateralLocked: false,
        lienHolderDid: null,
        errorCode: 'ERR_PARCEL_NOT_FOUND',
        detail: `Parcel ${input.parcelId} not found.`
      };
    }

    if (input.operation === 'PLACE_LIEN') {
      if (Boolean(p.collateral_locked) || Number(p.encumbrance_count) > 0) {
        return {
          accepted: false,
          parcelId: input.parcelId,
          encumbranceCount: Number(p.encumbrance_count),
          collateralLocked: Boolean(p.collateral_locked),
          lienHolderDid: p.lien_holder_did,
          errorCode: 'ERR_DOUBLE_PLEDGE_FORBIDDEN',
          detail: `Double-pledge blocked: ${input.parcelId} already carries active lien/collateral lock (${p.lien_holder_did ?? 'encumbered'}).`
        };
      }
      const nextCount = Number(p.encumbrance_count) + 1;
      await client.query(
        `UPDATE parcels
         SET encumbrance_count = $1, collateral_locked = TRUE, lien_holder_did = $2, updated_at_ms = $3
         WHERE parcel_id = $4`,
        [nextCount, input.lienHolderDid, nowMs, input.parcelId]
      );
      await appendAuditEvent(client, {
        logicalTick: nowMs,
        layer: 'L3_FABRIC_SMR',
        eventType: 'PARCEL_LIEN_UPDATED',
        actorId: input.actorId,
        parcelId: input.parcelId,
        payload: {
          parcelId: input.parcelId,
          encumbranceCount: nextCount,
          collateralLocked: true,
          lienHolderDid: input.lienHolderDid,
          reason: input.reason
        },
        nowMs
      });
      return {
        accepted: true,
        parcelId: input.parcelId,
        encumbranceCount: nextCount,
        collateralLocked: true,
        lienHolderDid: input.lienHolderDid,
        detail: `Collateral lien placed by ${input.lienHolderDid} on ${input.parcelId}.`
      };
    }

    if (p.lien_holder_did && p.lien_holder_did !== input.lienHolderDid) {
      return {
        accepted: false,
        parcelId: input.parcelId,
        encumbranceCount: Number(p.encumbrance_count),
        collateralLocked: Boolean(p.collateral_locked),
        lienHolderDid: p.lien_holder_did,
        errorCode: 'ERR_LIEN_HOLDER_MISMATCH',
        detail: `Only active lien holder ${p.lien_holder_did} may clear encumbrance on ${input.parcelId}.`
      };
    }

    await client.query(
      `UPDATE parcels
       SET encumbrance_count = 0, collateral_locked = FALSE, lien_holder_did = NULL, updated_at_ms = $1
       WHERE parcel_id = $2`,
      [nowMs, input.parcelId]
    );
    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L3_FABRIC_SMR',
      eventType: 'PARCEL_LIEN_UPDATED',
      actorId: input.actorId,
      parcelId: input.parcelId,
      payload: {
        parcelId: input.parcelId,
        encumbranceCount: 0,
        collateralLocked: false,
        reason: input.reason
      },
      nowMs
    });
    return {
      accepted: true,
      parcelId: input.parcelId,
      encumbranceCount: 0,
      collateralLocked: false,
      lienHolderDid: null,
      detail: `Collateral lien cleared on ${input.parcelId}.`
    };
  });
}

export interface DualAgreementResult {
  readonly accepted: boolean;
  readonly agreementId: string;
  readonly parcelId: string;
  readonly status?: 'AWAITING_SIGNATURES' | 'RATIFIED' | 'INVALIDATED_ON_EDIT' | 'VOIDED';
  readonly revision?: number;
  readonly termsDigest?: string;
  readonly partyASigned?: boolean;
  readonly partyBSigned?: boolean;
  readonly errorCode?: string;
  readonly detail: string;
}

export async function createParcelAgreement(
  pool: DatabasePool,
  input: {
    readonly agreementId: string;
    readonly parcelId: string;
    readonly terms: Record<string, unknown>;
    readonly partyAId: string;
    readonly partyAKeyId: string;
    readonly partyBId: string;
    readonly partyBKeyId: string;
    readonly nowMs?: number;
  }
): Promise<DualAgreementResult> {
  const nowMs = input.nowMs ?? Date.now();
  if (input.partyAId === input.partyBId) {
    return {
      accepted: false,
      agreementId: input.agreementId,
      parcelId: input.parcelId,
      errorCode: 'ERR_DISTINCT_PARTIES_REQUIRED',
      detail: 'Dual-party agreements require two distinct parties (partyAId !== partyBId).'
    };
  }
  const termsDigest = sha256Canonical(input.terms);
  return pool.withTransaction(async (client) => {
    const p = await client.query<{ parcel_id: string }>(
      'SELECT parcel_id FROM parcels WHERE parcel_id = $1',
      [input.parcelId]
    );
    if (!p.rows[0]) {
      return {
        accepted: false,
        agreementId: input.agreementId,
        parcelId: input.parcelId,
        errorCode: 'ERR_PARCEL_NOT_FOUND',
        detail: `Parcel ${input.parcelId} not found.`
      };
    }

    await client.query(
      `INSERT INTO parcel_agreements
        (agreement_id, parcel_id, terms_json, terms_digest, party_a_id, party_a_key_id, party_b_id, party_b_key_id, revision, status, updated_at_ms)
       VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7, $8, 1, 'AWAITING_SIGNATURES', $9)`,
      [
        input.agreementId,
        input.parcelId,
        JSON.stringify(input.terms),
        termsDigest,
        input.partyAId,
        input.partyAKeyId,
        input.partyBId,
        input.partyBKeyId,
        nowMs
      ]
    );
    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: 'AGREEMENT_CREATED',
      actorId: input.partyAId,
      parcelId: input.parcelId,
      payload: {
        agreementId: input.agreementId,
        termsDigest,
        partyAId: input.partyAId,
        partyBId: input.partyBId
      },
      nowMs
    });

    return {
      accepted: true,
      agreementId: input.agreementId,
      parcelId: input.parcelId,
      status: 'AWAITING_SIGNATURES',
      revision: 1,
      termsDigest,
      partyASigned: false,
      partyBSigned: false,
      detail: `Agreement ${input.agreementId} created; awaiting dual-party signatures for revision 1.`
    };
  });
}

export async function cosignParcelAgreement(
  pool: DatabasePool,
  input: {
    readonly agreementId: string;
    readonly signerId: string;
    readonly signatureHex: string;
    readonly nowMs?: number;
  }
): Promise<DualAgreementResult> {
  const nowMs = input.nowMs ?? Date.now();
  return pool.withTransaction(async (client) => {
    const aRes = await client.query<{
      agreement_id: string;
      parcel_id: string;
      terms_digest: string;
      party_a_id: string;
      party_a_key_id: string;
      party_a_signature: string | null;
      party_b_id: string;
      party_b_key_id: string;
      party_b_signature: string | null;
      revision: number;
      status: 'AWAITING_SIGNATURES' | 'RATIFIED' | 'INVALIDATED_ON_EDIT' | 'VOIDED';
    }>('SELECT * FROM parcel_agreements WHERE agreement_id = $1 FOR UPDATE', [
      input.agreementId
    ]);
    const ag = aRes.rows[0];
    if (!ag) {
      return {
        accepted: false,
        agreementId: input.agreementId,
        parcelId: '',
        errorCode: 'ERR_AGREEMENT_NOT_FOUND',
        detail: `Agreement ${input.agreementId} not found.`
      };
    }

    const isPartyA = input.signerId === ag.party_a_id;
    const isPartyB = input.signerId === ag.party_b_id;
    if (!isPartyA && !isPartyB) {
      return {
        accepted: false,
        agreementId: ag.agreement_id,
        parcelId: ag.parcel_id,
        errorCode: 'ERR_UNAUTHORIZED_SIGNER',
        detail: `Actor ${input.signerId} is neither party A nor party B on agreement ${ag.agreement_id}.`
      };
    }

    const keyId = isPartyA ? ag.party_a_key_id : ag.party_b_key_id;
    const kRes = await client.query<{ status: string; public_key_pem: string }>(
      'SELECT status, public_key_pem FROM custody_keys WHERE key_id = $1',
      [keyId]
    );
    const keyRow = kRes.rows[0];
    if (!keyRow || keyRow.status !== 'ACTIVE') {
      return {
        accepted: false,
        agreementId: ag.agreement_id,
        parcelId: ag.parcel_id,
        errorCode: 'ERR_KEY_REVOKED_OR_EXPIRED',
        detail: `Co-sign key ${keyId} is ${keyRow?.status ?? 'MISSING'}.`
      };
    }

    const sigOk = verifyEd25519(
      {
        agreementId: ag.agreement_id,
        parcelId: ag.parcel_id,
        termsDigest: ag.terms_digest,
        revision: Number(ag.revision)
      },
      input.signatureHex,
      keyRow.public_key_pem
    );
    if (!sigOk) {
      return {
        accepted: false,
        agreementId: ag.agreement_id,
        parcelId: ag.parcel_id,
        errorCode: 'ERR_INVALID_SIGNATURE',
        detail: 'Agreement co-signature Ed25519 verification failed against current termsDigest.'
      };
    }

    const nextSigA = isPartyA ? input.signatureHex : ag.party_a_signature;
    const nextSigB = isPartyB ? input.signatureHex : ag.party_b_signature;
    const bothSigned = Boolean(nextSigA && nextSigB);
    const nextStatus: 'AWAITING_SIGNATURES' | 'RATIFIED' = bothSigned
      ? 'RATIFIED'
      : 'AWAITING_SIGNATURES';

    await client.query(
      `UPDATE parcel_agreements
       SET party_a_signature = $1, party_b_signature = $2, status = $3, updated_at_ms = $4
       WHERE agreement_id = $5`,
      [nextSigA, nextSigB, nextStatus, nowMs, ag.agreement_id]
    );
    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: bothSigned ? 'AGREEMENT_RATIFIED' : 'AGREEMENT_COSIGNED',
      actorId: input.signerId,
      parcelId: ag.parcel_id,
      payload: {
        agreementId: ag.agreement_id,
        revision: Number(ag.revision),
        termsDigest: ag.terms_digest,
        partyASigned: Boolean(nextSigA),
        partyBSigned: Boolean(nextSigB),
        status: nextStatus
      },
      nowMs
    });

    return {
      accepted: true,
      agreementId: ag.agreement_id,
      parcelId: ag.parcel_id,
      status: nextStatus,
      revision: Number(ag.revision),
      termsDigest: ag.terms_digest,
      partyASigned: Boolean(nextSigA),
      partyBSigned: Boolean(nextSigB),
      detail: bothSigned
        ? `Agreement ${ag.agreement_id} RATIFIED by both parties at revision ${ag.revision}.`
        : `Co-signature recorded for ${input.signerId}; awaiting counterparty signature.`
    };
  });
}

export async function editParcelAgreementTerms(
  pool: DatabasePool,
  input: {
    readonly agreementId: string;
    readonly editorId: string;
    readonly updatedTerms: Record<string, unknown>;
    readonly nowMs?: number;
  }
): Promise<DualAgreementResult> {
  const nowMs = input.nowMs ?? Date.now();
  return pool.withTransaction(async (client) => {
    const aRes = await client.query<{
      agreement_id: string;
      parcel_id: string;
      revision: number;
    }>('SELECT agreement_id, parcel_id, revision FROM parcel_agreements WHERE agreement_id = $1 FOR UPDATE', [
      input.agreementId
    ]);
    const ag = aRes.rows[0];
    if (!ag) {
      return {
        accepted: false,
        agreementId: input.agreementId,
        parcelId: '',
        errorCode: 'ERR_AGREEMENT_NOT_FOUND',
        detail: `Agreement ${input.agreementId} not found.`
      };
    }

    const nextRevision = Number(ag.revision) + 1;
    const nextDigest = sha256Canonical(input.updatedTerms);

    // Clear BOTH prior signatures automatically on any underlying terms edit!
    await client.query(
      `UPDATE parcel_agreements
       SET terms_json = $1::jsonb,
           terms_digest = $2,
           party_a_signature = NULL,
           party_b_signature = NULL,
           revision = $3,
           status = 'INVALIDATED_ON_EDIT',
           updated_at_ms = $4
       WHERE agreement_id = $5`,
      [
        JSON.stringify(input.updatedTerms),
        nextDigest,
        nextRevision,
        nowMs,
        ag.agreement_id
      ]
    );

    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: 'AGREEMENT_SIGNATURES_INVALIDATED_ON_EDIT',
      actorId: input.editorId,
      parcelId: ag.parcel_id,
      payload: {
        agreementId: ag.agreement_id,
        nextRevision,
        nextTermsDigest: nextDigest,
        reason: 'Terms modified; prior signatures cleared and re-ratification required.'
      },
      nowMs
    });

    return {
      accepted: true,
      agreementId: ag.agreement_id,
      parcelId: ag.parcel_id,
      status: 'INVALIDATED_ON_EDIT',
      revision: nextRevision,
      termsDigest: nextDigest,
      partyASigned: false,
      partyBSigned: false,
      detail: `Terms edited (revision ${nextRevision}); both prior signatures invalidated pending fresh re-ratification.`
    };
  });
}

export interface ClaimStageResult {
  readonly accepted: boolean;
  readonly claimId: string;
  readonly parcelId: string;
  readonly fromStage?: ServerClaimStage;
  readonly toStage: ServerClaimStage;
  readonly errorCode?:
    | 'ERR_CLAIM_NOT_FOUND'
    | 'ERR_MONOTONIC_CLAIM_VIOLATION'
    | 'ERR_INVALID_SIGNATURE'
    | 'ERR_KEY_REVOKED_OR_EXPIRED';
  readonly detail: string;
}

export async function transitionDisputeClaimStage(
  pool: DatabasePool,
  input: {
    readonly claimId: string;
    readonly toStage: ServerClaimStage;
    readonly actorId: string;
    readonly signingKeyId: string;
    readonly actorSignature: string;
    readonly reason: string;
    readonly nowMs?: number;
  }
): Promise<ClaimStageResult> {
  const nowMs = input.nowMs ?? Date.now();
  return pool.withTransaction(async (client) => {
    const cRes = await client.query<{
      claim_id: string;
      parcel_id: string;
      claim_stage: ServerClaimStage;
    }>(
      'SELECT claim_id, parcel_id, claim_stage FROM dispute_claims WHERE claim_id = $1 FOR UPDATE',
      [input.claimId]
    );
    const claim = cRes.rows[0];
    if (!claim) {
      return {
        accepted: false,
        claimId: input.claimId,
        parcelId: '',
        toStage: input.toStage,
        errorCode: 'ERR_CLAIM_NOT_FOUND',
        detail: `Claim ${input.claimId} not found.`
      };
    }

    const fromStage = claim.claim_stage ?? 'PRESENTED';
    const allowed = VALID_CLAIM_STAGE_TRANSITIONS[fromStage] ?? [];
    if (!allowed.includes(input.toStage)) {
      return {
        accepted: false,
        claimId: claim.claim_id,
        parcelId: claim.parcel_id,
        fromStage,
        toStage: input.toStage,
        errorCode: 'ERR_MONOTONIC_CLAIM_VIOLATION',
        detail: `Monotonic claim stage violation: cannot move '${fromStage}' -> '${input.toStage}' (allowed: ${allowed.join(', ') || 'none'}).`
      };
    }

    const kRes = await client.query<{ status: string; public_key_pem: string }>(
      'SELECT status, public_key_pem FROM custody_keys WHERE key_id = $1',
      [input.signingKeyId]
    );
    const keyRow = kRes.rows[0];
    if (!keyRow || keyRow.status !== 'ACTIVE') {
      return {
        accepted: false,
        claimId: claim.claim_id,
        parcelId: claim.parcel_id,
        fromStage,
        toStage: input.toStage,
        errorCode: 'ERR_KEY_REVOKED_OR_EXPIRED',
        detail: `Signing key ${input.signingKeyId} is ${keyRow?.status ?? 'MISSING'}.`
      };
    }

    const sigOk = verifyEd25519(
      {
        claimId: claim.claim_id,
        parcelId: claim.parcel_id,
        fromStage,
        toStage: input.toStage,
        actorId: input.actorId
      },
      input.actorSignature,
      keyRow.public_key_pem
    );
    if (!sigOk) {
      return {
        accepted: false,
        claimId: claim.claim_id,
        parcelId: claim.parcel_id,
        fromStage,
        toStage: input.toStage,
        errorCode: 'ERR_INVALID_SIGNATURE',
        detail: 'Claim stage transition Ed25519 signature verification failed.'
      };
    }

    const nextStatus =
      input.toStage === 'HANDLED'
        ? 'RESOLVED'
        : input.toStage === 'CANCELED'
          ? 'VOIDED'
          : 'UNDER_REVIEW';

    await client.query(
      `UPDATE dispute_claims SET claim_stage = $1, status = $2 WHERE claim_id = $3`,
      [input.toStage, nextStatus, claim.claim_id]
    );

    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: 'DISPUTE_CLAIM_STAGE_TRANSITIONED',
      actorId: input.actorId,
      parcelId: claim.parcel_id,
      payload: {
        claimId: claim.claim_id,
        parcelId: claim.parcel_id,
        fromStage,
        toStage: input.toStage,
        reason: input.reason
      },
      nowMs
    });

    return {
      accepted: true,
      claimId: claim.claim_id,
      parcelId: claim.parcel_id,
      fromStage,
      toStage: input.toStage,
      detail: `Claim ${claim.claim_id} progressed '${fromStage}' -> '${input.toStage}'.`
    };
  });
}

/**
 * Read-only DID/VC & Auditor Compliance Lookup helper returning zero raw PII.
 */
export async function resolveDidAndVerifyCredentials(
  pool: DatabasePool,
  opts: { readonly parcelId?: string; readonly actorId?: string }
): Promise<{
  readonly readOnlyAuditorSafe: true;
  readonly didCredentials: readonly Record<string, unknown>[];
  readonly disputeClaims: readonly Record<string, unknown>[];
  readonly offChainDigests: readonly Record<string, unknown>[];
  readonly verificationHistory: readonly Record<string, unknown>[];
}> {
  const [keysRes, claimsRes, evRes, auditRes] = await Promise.all([
    opts.actorId
      ? pool.query(
          'SELECT key_id, owner_actor_id, org_msp_id, msp_identity_type, custody_role, actor_role, public_key_digest, status, valid_from_ms FROM custody_keys WHERE owner_actor_id = $1 ORDER BY key_id ASC',
          [opts.actorId]
        )
      : pool.query(
          'SELECT key_id, owner_actor_id, org_msp_id, msp_identity_type, custody_role, actor_role, public_key_digest, status, valid_from_ms FROM custody_keys ORDER BY key_id ASC'
        ),
    opts.parcelId
      ? pool.query(
          'SELECT claim_id, parcel_id, contract_id, claim_type, evidence_cid, evidence_digest, signed_timestamp_ms, actor_id, status, claim_stage, created_at_ms FROM dispute_claims WHERE parcel_id = $1 ORDER BY created_at_ms DESC',
          [opts.parcelId]
        )
      : pool.query(
          'SELECT claim_id, parcel_id, contract_id, claim_type, evidence_cid, evidence_digest, signed_timestamp_ms, actor_id, status, claim_stage, created_at_ms FROM dispute_claims ORDER BY created_at_ms DESC'
        ),
    opts.parcelId
      ? pool.query(
          'SELECT evidence_cid, sha256, parcel_id, survey_boundary_hash, attachment_kind, pinned, pin_service, gc_protected, tampered, stored_at_ms FROM offchain_evidence WHERE parcel_id = $1 ORDER BY stored_at_ms DESC',
          [opts.parcelId]
        )
      : pool.query(
          'SELECT evidence_cid, sha256, parcel_id, survey_boundary_hash, attachment_kind, pinned, pin_service, gc_protected, tampered, stored_at_ms FROM offchain_evidence ORDER BY stored_at_ms DESC'
        ),
    opts.parcelId
      ? pool.query(
          'SELECT seq, logical_tick, layer, event_type, actor_id, parcel_id, event_hash FROM audit_events WHERE parcel_id = $1 ORDER BY seq DESC LIMIT 40',
          [opts.parcelId]
        )
      : pool.query(
          'SELECT seq, logical_tick, layer, event_type, actor_id, parcel_id, event_hash FROM audit_events ORDER BY seq DESC LIMIT 40'
        )
  ]);

  return {
    readOnlyAuditorSafe: true,
    didCredentials: keysRes.rows.map((k) => ({
      did: `did:bhumi:${String(k.owner_actor_id).replace(/^[^:]+:/, '')}`,
      keyId: k.key_id,
      orgMspId: k.org_msp_id,
      mspIdentityType: k.msp_identity_type,
      role: k.actor_role,
      publicKeyDigest: k.public_key_digest,
      status: k.status
    })),
    disputeClaims: claimsRes.rows,
    offChainDigests: evRes.rows,
    verificationHistory: auditRes.rows
  };
}
