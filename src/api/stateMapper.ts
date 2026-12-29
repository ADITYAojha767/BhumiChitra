import type { BackendStateSnapshot } from './backendClient';
import type { DomainEvent } from '../domain/events';
import type {
  ActorRiskProfile,
  ArchitectureLayerId,
  ContainmentLevel,
  CustodyKeyRecord,
  CustodyRole,
  DisclosureAttributeKey,
  DisclosureRole,
  DisputeClaimRecord,
  DisputeClaimStage,
  DisputeClaimStatus,
  DisputeClaimType,
  EvidenceAttachmentKind,
  ExternalMerkleAnchor,
  FabricBlock,
  FabricParcelState,
  ImmutableAuditEntry,
  KeyLifecycleStatus,
  MspIdentityType,
  OffChainEvidenceRecord,
  OutboxRecord,
  OutboxStatus,
  ParcelCommitmentRecord,
  ParcelDeedAttributes,
  ParcelLifecycleState,
  ParcelLockState,
  ParcelRiskProfile,
  RiskContribution,
  SmrErrorCode,
  ZeroTrustSession
} from '../domain/types';
import { GENESIS_EVENT_HASH } from '../store/eventStore';
import {
  createInitialWorkbenchState,
  type WorkbenchState
} from '../store/projections';
import type { WorkbenchBootstrapContext } from '../store/scenarios';

export interface MappedBackendProjection {
  readonly state: WorkbenchState;
  readonly events: readonly DomainEvent[];
  readonly ctx: WorkbenchBootstrapContext;
  readonly parcelAttributes: Readonly<Record<string, ParcelDeedAttributes>>;
  readonly pendingSettlementCount: number;
}

function asNum(v: unknown, fallback = 0): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

function asOptNum(v: unknown): number | undefined {
  if (v === null || v === undefined) return undefined;
  const n = Number(v);
  return Number.isFinite(n) ? n : undefined;
}

function parseJson<T>(v: unknown, fallback: T): T {
  if (v === null || v === undefined) return fallback;
  if (typeof v === 'string') {
    try {
      return JSON.parse(v) as T;
    } catch {
      return fallback;
    }
  }
  return v as T;
}

const DEFAULT_ATTRS: ParcelDeedAttributes = {
  parcelId: 'PARCEL-KA-101',
  surveyBoundaryHash: '0'.repeat(64),
  parcelAreaSqm: 1250,
  zoningClass: 'RESIDENTIAL_R2',
  ownershipClaim: 'FREEHOLD_CLEAR_TITLE',
  ownerLegalName: 'Ananya Rao',
  ownerGovId: 'GOV-ID-8842-KA',
  lienFreeStatus: true,
  encumbranceCount: 0,
  taxClearanceValid: true,
  taxPayerTin: 'TIN-KA-99201',
  assessedValuationInr: 14500000,
  deedCid: 'b' + 'a'.repeat(58)
};

export function mapBackendSnapshotToWorkbenchState(
  snap: BackendStateSnapshot,
  activeRoleActorId?: string
): MappedBackendProjection {
  const base = createInitialWorkbenchState();

  const custodyKeys: Record<string, CustodyKeyRecord> = {};
  for (const r of snap.custodyKeys) {
    const keyId = String(r.key_id);
    custodyKeys[keyId] = {
      keyId,
      ownerActorId: String(r.owner_actor_id),
      orgMspId: String(r.org_msp_id),
      mspIdentityType: String(r.msp_identity_type) as MspIdentityType,
      custodyRole: String(r.custody_role) as CustodyRole,
      actorRole: String(r.actor_role) as DisclosureRole | 'CUSTODIAN',
      publicKeyDigest: String(r.public_key_digest),
      status: String(r.status) as KeyLifecycleStatus,
      validFromTick: asNum(r.valid_from_ms),
      ...(asOptNum(r.rotated_at_ms) !== undefined
        ? { rotatedAtTick: asOptNum(r.rotated_at_ms) }
        : {}),
      ...(asOptNum(r.revoked_at_ms) !== undefined
        ? { revokedAtTick: asOptNum(r.revoked_at_ms) }
        : {}),
      ...(asOptNum(r.compromised_at_ms) !== undefined
        ? { compromisedAtTick: asOptNum(r.compromised_at_ms) }
        : {}),
      ...(r.successor_key_id
        ? { successorKeyId: String(r.successor_key_id) }
        : {}),
      ...(r.revocation_reason
        ? { revocationReason: String(r.revocation_reason) }
        : {})
    };
  }

  const sessions: Record<string, ZeroTrustSession> = {};
  for (const r of snap.sessions ?? []) {
    const sessionId = String(r.session_id);
    sessions[sessionId] = {
      sessionId,
      actorId: String(r.actor_id),
      keyId: String(r.key_id),
      actorRole: String(r.actor_role) as DisclosureRole | 'CUSTODIAN',
      mspIdentityType: String(r.msp_identity_type) as MspIdentityType,
      active: Boolean(r.active),
      stepUpVerifiedAtTick:
        r.step_up_verified_at_ms !== null && r.step_up_verified_at_ms !== undefined
          ? asNum(r.step_up_verified_at_ms)
          : null,
      invalidatedReason: r.invalidated_reason ? String(r.invalidated_reason) : null,
      createdAtTick: asNum(r.created_at_ms)
    };
  }

  const offChainEvidence: Record<string, OffChainEvidenceRecord> = {};
  for (const r of snap.offChainEvidence ?? []) {
    const evidenceCid = String(r.evidence_cid);
    const payloadJson = JSON.stringify({
      surveyBoundaryGeoJson: r.surveyBoundaryGeoJson ?? null,
      deedTitleText: r.deedTitleText ?? null,
      parcelAreaSqm: asNum(r.parcel_area_sqm)
    });
    offChainEvidence[evidenceCid] = {
      evidenceCid,
      sha256: String(r.sha256),
      parcelId: String(r.parcel_id),
      surveyBoundaryHash: String(r.survey_boundary_hash),
      parcelAreaSqm: asNum(r.parcel_area_sqm),
      deedTitleDigest: String(r.deed_title_digest),
      payloadJson,
      attachmentKind: (r.attachment_kind
        ? String(r.attachment_kind)
        : 'SURVEY_PLOT') as EvidenceAttachmentKind,
      pinned: r.pinned !== undefined ? Boolean(r.pinned) : true,
      pinService: r.pin_service ? String(r.pin_service) : 'local_pin_guard',
      gcProtected: r.gc_protected !== undefined ? Boolean(r.gc_protected) : true,
      tampered: Boolean(r.tampered),
      storedAtTick: asNum(r.stored_at_ms)
    };
  }

  const fabricBlocks: FabricBlock[] = snap.blocks.map((b) => {
    const rawTxs = parseJson<readonly Record<string, unknown>[]>(b.transactions, []);
    return {
      blockNumber: asNum(b.block_number),
      previousBlockHash: String(b.previous_block_hash),
      blockHash: String(b.block_hash),
      dataHash: String(b.data_hash),
      committedAtTick: asNum(b.committed_at_ms),
      transactions: rawTxs.map((t) => ({
        txId: String(t.txId ?? `tx-b${asNum(b.block_number)}`),
        outboxId: String(t.outboxId ?? t.txId ?? ''),
        idempotencyKey: String(t.idempotencyKey ?? t.txId ?? ''),
        parcelId: String(t.parcelId ?? snap.seedParcelId),
        actorId: String(t.actorId ?? snap.seedActorId),
        signingKeyId: String(t.signingKeyId ?? 'key-registrar-x509-v1'),
        readSet: parseJson(t.readSet, []),
        writeSet: parseJson(t.writeSet, {
          parcelId: String(t.parcelId ?? snap.seedParcelId),
          nextVersion: 1,
          ownerCommitment: String(t.commitmentHex ?? ''),
          payloadHash: '',
          evidenceCid: String(t.evidenceCid ?? ''),
          nullifierHex: ''
        }),
        endorsements: parseJson(t.endorsements, []),
        valid: t.valid !== false,
        validationCode: 'VALID' as const,
        committedAtTick: asNum(t.committedAtMs ?? b.committed_at_ms)
      }))
    };
  });

  const latestBlockByParcel = new Map<string, { blockNumber: number; txId: string }>();
  for (const blk of fabricBlocks) {
    for (const tx of blk.transactions) {
      latestBlockByParcel.set(tx.parcelId, {
        blockNumber: blk.blockNumber,
        txId: tx.txId
      });
    }
  }

  const fabricWorldState: Record<string, FabricParcelState> = {};
  const parcelLockStates: Record<string, ParcelLockState> = {};
  for (const p of snap.parcels) {
    const parcelId = String(p.parcel_id);
    const blkRef = latestBlockByParcel.get(parcelId) ?? {
      blockNumber: 1,
      txId: `tx-genesis-${parcelId}`
    };
    fabricWorldState[parcelId] = {
      parcelId,
      version: asNum(p.version, 1),
      ownerCommitment: String(p.owner_commitment),
      payloadHash: String(p.payload_sha256),
      evidenceCid: String(p.survey_cid),
      lastTxId: blkRef.txId,
      lastBlockNumber: blkRef.blockNumber,
      lifecycleState: String(p.lifecycle_state ?? 'on_sale') as ParcelLifecycleState,
      ...(p.contract_id ? { contractId: String(p.contract_id) } : {}),
      encumbranceCount: asNum(p.encumbrance_count, 0),
      collateralLocked: Boolean(p.collateral_locked),
      ...(p.lien_holder_did ? { lienHolderDid: String(p.lien_holder_did) } : {}),
      ...(p.court_order_ref ? { courtOrderRef: String(p.court_order_ref) } : {}),
      updatedAtTick: asNum(p.updated_at_ms)
    };
    parcelLockStates[parcelId] = String(p.lock_state ?? 'UNLOCKED') as ParcelLockState;
  }

  const commitments: Record<string, ParcelCommitmentRecord> = {};
  const parcelAttributes: Record<string, ParcelDeedAttributes> = {};
  for (const d of snap.deeds) {
    const commitmentHex = String(d.commitment_hex);
    const parcelId = String(d.parcel_id);
    const attrs = parseJson<ParcelDeedAttributes>(d.attributes, {
      ...DEFAULT_ATTRS,
      parcelId
    });
    if (!parcelAttributes[parcelId]) {
      parcelAttributes[parcelId] = attrs;
    }
    const attrCommitments = parseJson<Record<DisclosureAttributeKey, string>>(
      d.attribute_commitments,
      {} as Record<DisclosureAttributeKey, string>
    );
    commitments[commitmentHex] = {
      commitmentId: String(d.deed_id),
      parcelId,
      commitmentHex,
      ownerSecretHash: String(d.owner_secret_hash),
      attributeRoot: String(d.attribute_root),
      blindingSalt: String(d.blinding_salt),
      epoch: asNum(d.epoch, 1),
      attributeCommitments: attrCommitments,
      registeredAtTick: asNum(d.created_at_ms),
      active: String(d.status) === 'ACTIVE'
    };
  }

  const outboxRecords: Record<string, OutboxRecord> = {};
  const outboxByIdempotencyKey: Record<string, string> = {};
  let pendingSettlementCount = 0;
  for (const o of snap.outbox) {
    const outboxId = String(o.outbox_id);
    const status = String(o.status) as OutboxStatus;
    if (
      status === 'PENDING' ||
      status === 'DISPATCHING' ||
      status === 'ENDORSED' ||
      status === 'ORDERED' ||
      status === 'RETRY_BACKOFF'
    ) {
      pendingSettlementCount += 1;
    }
    outboxByIdempotencyKey[String(o.idempotency_key)] = outboxId;
    outboxRecords[outboxId] = {
      outbox_id: outboxId,
      idempotency_key: String(o.idempotency_key),
      parcel_id: String(o.parcel_id),
      payload_hash: String(o.payload_hash),
      evidence_cid: String(o.evidence_cid),
      attempt_count: asNum(o.attempt_count),
      lease_expires_at:
        o.lease_expires_at !== null && o.lease_expires_at !== undefined
          ? asNum(o.lease_expires_at)
          : null,
      status,
      actor_id: String(o.actor_id),
      signing_key_id: String(o.signing_key_id),
      new_owner_commitment: String(o.new_owner_commitment),
      nullifier_hex: String(o.nullifier_hex),
      worker_id: o.worker_id ? String(o.worker_id) : null,
      next_retry_at:
        o.next_retry_at !== null && o.next_retry_at !== undefined
          ? asNum(o.next_retry_at)
          : null,
      max_attempts: asNum(o.max_attempts, 3),
      endorsements: parseJson(o.endorsements, []),
      read_set: parseJson(o.read_set, []),
      write_set: parseJson(o.write_set, null),
      ordered_tx_id: o.ordered_tx_id ? String(o.ordered_tx_id) : null,
      committed_block_number:
        o.committed_block_number !== null && o.committed_block_number !== undefined
          ? asNum(o.committed_block_number)
          : null,
      committed_tx_id: o.committed_tx_id ? String(o.committed_tx_id) : null,
      last_error_code: (o.last_error_code ? String(o.last_error_code) : null) as SmrErrorCode | null,
      last_error_detail: o.last_error_detail ? String(o.last_error_detail) : null,
      created_at_tick: asNum(o.created_at_ms),
      updated_at_tick: asNum(o.updated_at_ms)
    };
  }

  const actorRiskProfiles: Record<string, ActorRiskProfile> = {};
  const parcelRiskProfiles: Record<string, ParcelRiskProfile> = {};
  for (const r of snap.riskStates) {
    const entityType = String(r.entity_type);
    const entityId = String(r.entity_id);
    const score = asNum(r.score);
    const level = String(r.level) as ContainmentLevel;
    const rawContribs = parseJson<readonly Record<string, unknown>[]>(
      r.contributions,
      []
    );
    const contributions: RiskContribution[] = rawContribs.map((c, idx) => ({
      signalId: String(c.signalId ?? `sig-${entityId}-${idx}`),
      threatType: String(c.threatType ?? 'REPLAY_BURST') as RiskContribution['threatType'],
      weight: asNum(c.weight),
      actorId: String(c.actorId ?? entityId),
      parcelId: c.parcelId ? String(c.parcelId) : null,
      detail: String(c.detail ?? ''),
      detectedAtTick: asNum(c.detectedAtMs ?? c.detectedAtTick ?? r.updated_at_ms)
    }));

    if (entityType === 'ACTOR') {
      actorRiskProfiles[entityId] = {
        actorId: entityId,
        score,
        level,
        stepUpRequired: Boolean(r.step_up_required),
        stepUpSatisfiedTick:
          r.step_up_satisfied_ms !== null && r.step_up_satisfied_ms !== undefined
            ? asNum(r.step_up_satisfied_ms)
            : null,
        autoRevoked: Boolean(r.auto_revoked),
        contributions,
        updatedAtTick: asNum(r.updated_at_ms)
      };
    } else if (entityType === 'PARCEL') {
      parcelRiskProfiles[entityId] = {
        parcelId: entityId,
        score,
        level,
        lockState: parcelLockStates[entityId] ?? 'UNLOCKED',
        stepUpRequired: Boolean(r.step_up_required),
        contributions,
        updatedAtTick: asNum(r.updated_at_ms)
      };
    }
  }

  const layer5Anchors: ExternalMerkleAnchor[] = [...snap.anchors]
    .sort((a, b) => asNum(a.to_block_number) - asNum(b.to_block_number))
    .map((a) => ({
      anchorId: String(a.anchor_id),
      fromBlockNumber: asNum(a.from_block_number),
      toBlockNumber: asNum(a.to_block_number),
      blockHashes: parseJson<readonly string[]>(a.block_hashes, []),
      merkleRoot: String(a.merkle_root),
      prevAnchorHash: String(a.prev_anchor_hash),
      anchorHash: String(a.anchor_hash),
      anchoredAtTick: asNum(a.anchored_at_ms)
    }));

  const spentNullifiers: Record<
    string,
    {
      readonly nullifierHex: string;
      readonly parcelId: string;
      readonly presentationId: string;
      readonly commitmentHex: string;
      readonly spentAtTick: number;
    }
  > = {};
  for (const n of snap.spentNullifiers) {
    const nullifierHex = String(n.nullifier_hex);
    spentNullifiers[nullifierHex] = {
      nullifierHex,
      parcelId: String(n.parcel_id),
      presentationId: String(n.presentation_id),
      commitmentHex: String(n.commitment_hex),
      spentAtTick: asNum(n.spent_at_ms)
    };
  }

  const sortedAudit = [...snap.auditEvents].sort(
    (a, b) => asNum(a.seq) - asNum(b.seq)
  );
  const events: DomainEvent[] = sortedAudit.map((ev) => ({
    seq: asNum(ev.seq),
    logicalTick: asNum(ev.logical_tick),
    prevEventHash: String(ev.prev_event_hash),
    eventHash: String(ev.event_hash),
    layer: String(ev.layer) as ArchitectureLayerId,
    type: String(ev.event_type) as DomainEvent['type'],
    ...(ev.actor_id ? { metaActorId: String(ev.actor_id) } : {}),
    ...(ev.parcel_id ? { metaParcelId: String(ev.parcel_id) } : {}),
    ...(parseJson<Record<string, unknown>>(ev.payload, {}))
  } as unknown as DomainEvent));

  const immutableAuditLog: ImmutableAuditEntry[] = sortedAudit
    .filter((ev) => {
      const t = String(ev.event_type);
      return (
        t === 'AUTO_REVOCATION_EXECUTED' ||
        t === 'CUSTODY_KEY_REVOKED' ||
        t === 'THREAT_SIGNAL_RECORDED' ||
        t === 'PARCEL_QUARANTINED' ||
        t === 'DUAL_CUSTODIAN_RECOVERED'
      );
    })
    .map((ev) => ({
      auditId: `audit-${ev.seq}`,
      category:
        String(ev.event_type) === 'DUAL_CUSTODIAN_RECOVERED'
          ? 'DUAL_CUSTODIAN_RECOVERY'
          : String(ev.event_type) === 'PARCEL_QUARANTINED'
            ? 'CONTAINMENT_FREEZE'
            : String(ev.event_type).includes('REVOKE')
              ? 'AUTO_REVOCATION'
              : 'THREAT_ALERT',
      actorId: String(ev.actor_id ?? snap.seedActorId),
      parcelId: ev.parcel_id ? String(ev.parcel_id) : null,
      summary: String(ev.event_type),
      entryHash: String(ev.event_hash),
      recordedAtTick: asNum(ev.logical_tick)
    }));

  const registrarSession = snap.roleSessions?.REGISTRAR;
  const activeActor = activeRoleActorId ?? registrarSession?.actorId ?? snap.seedActorId;
  const activeKey = Object.values(custodyKeys).find(
    (k) => k.ownerActorId === activeActor && k.custodyRole === 'PRIMARY_SIGNER'
  ) ?? custodyKeys[registrarSession?.keyId ?? 'key-clerk-x509-v1'];
  const activeSess = Object.values(sessions).find((s) => s.actorId === activeActor);

  const firstParcelId =
    snap.parcels.find((p) => String(p.parcel_id) === snap.seedParcelId)
      ? snap.seedParcelId
      : String(snap.parcels[0]?.parcel_id ?? 'PARCEL-KA-101');
  const secondParcelId =
    snap.parcels.find((p) => String(p.parcel_id) === 'PARCEL-KA-202')
      ? 'PARCEL-KA-202'
      : String(snap.parcels[1]?.parcel_id ?? firstParcelId);

  const primaryWorld = fabricWorldState[firstParcelId];
  const primaryCommitment = primaryWorld
    ? commitments[primaryWorld.ownerCommitment]
    : undefined;
  const primaryAttrs = parcelAttributes[firstParcelId] ?? DEFAULT_ATTRS;

  const secondaryWorld = fabricWorldState[secondParcelId];
  const secondaryCommitment = secondaryWorld
    ? commitments[secondaryWorld.ownerCommitment]
    : undefined;
  const secondaryAttrs = parcelAttributes[secondParcelId] ?? {
    ...DEFAULT_ATTRS,
    parcelId: secondParcelId,
    lienFreeStatus: false,
    encumbranceCount: 1,
    ownershipClaim: 'MORTGAGED_TITLE'
  };

  const buildBundle = (
    c: ParcelCommitmentRecord | undefined,
    attrs: ParcelDeedAttributes
  ) => {
    const record = c ?? {
      commitmentId: `deed-${attrs.parcelId}-v1`,
      parcelId: attrs.parcelId,
      commitmentHex: '0'.repeat(64),
      ownerSecretHash: '0'.repeat(64),
      attributeRoot: '0'.repeat(64),
      blindingSalt: 'salt-default',
      epoch: 1,
      attributeCommitments: {} as Record<DisclosureAttributeKey, string>,
      registeredAtTick: 0,
      active: true
    };
    return {
      record,
      attributes: attrs,
      attributeSalts: {} as Record<DisclosureAttributeKey, string>,
      ownerSecretHash: record.ownerSecretHash
    };
  };

  const disputeClaims: Record<string, DisputeClaimRecord> = {};
  for (const c of snap.disputeClaims ?? []) {
    const claimId = String(c.claim_id);
    disputeClaims[claimId] = {
      claimId,
      parcelId: String(c.parcel_id),
      contractId: String(c.contract_id),
      claimType: String(c.claim_type) as DisputeClaimType,
      evidenceCid: String(c.evidence_cid),
      evidenceDigest: String(c.evidence_digest),
      signedTimestampMs: asNum(c.signed_timestamp_ms),
      actorId: String(c.actor_id),
      actorSignature: String(c.actor_signature),
      status: String(c.status ?? 'OPEN') as DisputeClaimStatus,
      claimStage: (c.claim_stage ? String(c.claim_stage) : 'PRESENTED') as DisputeClaimStage,
      createdAtTick: asNum(c.created_at_ms)
    };
  }

  const lastEv = sortedAudit[sortedAudit.length - 1];

  const state: WorkbenchState = {
    ...base,
    lastSeq: snap.auditChain?.eventCount ?? asNum(lastEv?.seq, 0),
    lastLogicalTick: asNum(lastEv?.logical_tick, Date.now()),
    headEventHash: snap.auditChain?.headEventHash ?? String(lastEv?.event_hash ?? GENESIS_EVENT_HASH),
    custodyKeys,
    offChainEvidence,
    sessions,
    actorRiskProfiles,
    parcelRiskProfiles,
    parcelLockStates,
    immutableAuditLog,
    commitments,
    spentNullifiers,
    outboxRecords,
    outboxByIdempotencyKey,
    fabricWorldState,
    fabricBlocks,
    layer5Anchors,
    disputeClaims
  };

  const custodianA = Object.values(custodyKeys).find((k) => k.custodyRole === 'CUSTODIAN_A');
  const custodianB = Object.values(custodyKeys).find((k) => k.custodyRole === 'CUSTODIAN_B');

  const ctx: WorkbenchBootstrapContext = {
    parcelId: firstParcelId,
    secondParcelId,
    ownerSecret: 'owner-secret-ka-101-kaveri',
    actorId: activeActor,
    actorKeyId: activeKey?.keyId ?? registrarSession?.keyId ?? 'key-clerk-x509-v1',
    actorSessionId: activeSess?.sessionId ?? registrarSession?.sessionId ?? 'sess-registrar-01',
    custodianAId: custodianA?.ownerActorId ?? 'actor:custodian-alpha',
    custodianASessionId: 'sess-custodian-a',
    custodianBId: custodianB?.ownerActorId ?? 'actor:custodian-beta',
    custodianBSessionId: 'sess-custodian-b',
    bundle: buildBundle(primaryCommitment, primaryAttrs),
    encumberedBundle: buildBundle(secondaryCommitment, secondaryAttrs)
  };

  return { state, events, ctx, parcelAttributes, pendingSettlementCount };
}
