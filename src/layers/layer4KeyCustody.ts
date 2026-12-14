import { cidFromBytes, sha256Canonical, sha256Hex } from '../crypto/hash';
import type {
  CustodyKeyRecord,
  CustodyRole,
  DidDocument,
  DisclosureRole,
  MspIdentityType,
  OffChainEvidenceRecord,
  VerifiableCredential
} from '../domain/types';
import type { EventStore } from '../store/eventStore';

export interface ProvisionKeyInput {
  readonly keyId: string;
  readonly ownerActorId: string;
  readonly orgMspId: string;
  readonly mspIdentityType: MspIdentityType;
  readonly custodyRole: CustodyRole;
  readonly actorRole: DisclosureRole | 'CUSTODIAN';
  readonly expiresAtTick?: number;
}

export async function provisionCustodyKey(
  store: EventStore,
  input: ProvisionKeyInput
): Promise<CustodyKeyRecord> {
  const tick = store.getLogicalTick();
  const publicKeyDigest = await sha256Hex(
    `PUBKEY:${input.keyId}:${input.ownerActorId}:${input.orgMspId}:${tick}`
  );

  const key: CustodyKeyRecord = {
    keyId: input.keyId,
    ownerActorId: input.ownerActorId,
    orgMspId: input.orgMspId,
    mspIdentityType: input.mspIdentityType,
    custodyRole: input.custodyRole,
    actorRole: input.actorRole,
    publicKeyDigest,
    status: 'ACTIVE',
    validFromTick: tick,
    ...(input.expiresAtTick !== undefined
      ? { expiresAtTick: input.expiresAtTick }
      : {})
  };

  await store.append(
    {
      type: 'CUSTODY_KEY_PROVISIONED',
      layer: 'L4_KEY_CUSTODY_MSP',
      key
    },
    { actorId: input.ownerActorId }
  );

  return key;
}

export async function addThresholdCustodyApproval(
  store: EventStore,
  params: {
    readonly proposalId: string;
    readonly action: 'ROTATE_KEY' | 'REVOKE_KEY' | 'UNFREEZE_PARCEL';
    readonly targetId: string;
    readonly requiredApprovals: number;
    readonly custodianId: string;
    readonly custodianKeyId: string;
  }
): Promise<void> {
  const state = store.getProjection();
  const custodianKey = state.custodyKeys[params.custodianKeyId];
  if (!custodianKey || custodianKey.status !== 'ACTIVE') {
    throw new Error(
      `Custodian key ${params.custodianKeyId} is not ACTIVE and cannot approve threshold proposal.`
    );
  }
  const existingProposal = state.thresholdProposals[params.proposalId];
  if (
    existingProposal?.approvals.some((a) => a.custodianId === params.custodianId)
  ) {
    throw new Error(
      `Custodian ${params.custodianId} already signed proposal ${params.proposalId}.`
    );
  }

  const tick = store.getLogicalTick();
  const attestationDigest = await sha256Canonical({
    proposalId: params.proposalId,
    action: params.action,
    targetId: params.targetId,
    custodianId: params.custodianId,
    custodianKeyId: params.custodianKeyId,
    tick
  });

  await store.append(
    {
      type: 'CUSTODY_THRESHOLD_APPROVAL_ADDED',
      layer: 'L4_KEY_CUSTODY_MSP',
      proposalId: params.proposalId,
      action: params.action,
      targetId: params.targetId,
      requiredApprovals: params.requiredApprovals,
      approval: {
        custodianId: params.custodianId,
        keyId: params.custodianKeyId,
        approvedAtTick: tick,
        attestationDigest
      }
    },
    { actorId: params.custodianId }
  );
}

/**
 * Rotate a key in Layer 4, optionally requiring an M-of-N threshold proposal to have reached quorum.
 */
export async function rotateCustodyKey(
  store: EventStore,
  params: {
    readonly oldKeyId: string;
    readonly newKeyId: string;
    readonly proposalId?: string;
  }
): Promise<CustodyKeyRecord> {
  const state = store.getProjection();
  const oldKey = state.custodyKeys[params.oldKeyId];
  if (!oldKey) {
    throw new Error(`Cannot rotate unknown key ${params.oldKeyId}`);
  }
  if (params.proposalId) {
    const proposal = state.thresholdProposals[params.proposalId];
    if (!proposal || proposal.approvals.length < proposal.requiredApprovals) {
      throw new Error(
        `Threshold quorum not met for proposal ${params.proposalId} (${proposal?.approvals.length ?? 0}/${proposal?.requiredApprovals ?? '?'})`
      );
    }
  }

  const tick = store.getLogicalTick();
  const newPublicKeyDigest = await sha256Hex(
    `PUBKEY:${params.newKeyId}:${oldKey.ownerActorId}:${oldKey.orgMspId}:${tick}`
  );
  const newKey: CustodyKeyRecord = {
    keyId: params.newKeyId,
    ownerActorId: oldKey.ownerActorId,
    orgMspId: oldKey.orgMspId,
    mspIdentityType: oldKey.mspIdentityType,
    custodyRole: oldKey.custodyRole,
    actorRole: oldKey.actorRole,
    publicKeyDigest: newPublicKeyDigest,
    status: 'ACTIVE',
    validFromTick: tick
  };

  await store.append(
    {
      type: 'CUSTODY_KEY_ROTATED',
      layer: 'L4_KEY_CUSTODY_MSP',
      oldKeyId: params.oldKeyId,
      newKey,
      rotatedAtTick: tick
    },
    { actorId: oldKey.ownerActorId }
  );

  return newKey;
}

/**
 * Revoke a compromised key at Layer 4, blocking all new operations while preserving historical timeline for Layer 5 alibi proofs.
 */
export async function revokeCompromisedKey(
  store: EventStore,
  params: {
    readonly keyId: string;
    readonly compromisedAtTick?: number;
    readonly reason: string;
  }
): Promise<void> {
  const state = store.getProjection();
  const key = state.custodyKeys[params.keyId];
  if (!key) {
    throw new Error(`Unknown custody key ${params.keyId}`);
  }

  const nowTick = store.getLogicalTick();
  const compromisedTick = params.compromisedAtTick ?? nowTick;

  await store.append(
    {
      type: 'CUSTODY_KEY_REVOKED',
      layer: 'L4_KEY_CUSTODY_MSP',
      keyId: params.keyId,
      compromisedAtTick: compromisedTick,
      revokedAtTick: nowTick,
      reason: params.reason
    },
    { actorId: key.ownerActorId }
  );

  await store.append(
    {
      type: 'ACTIVE_SESSIONS_INVALIDATED',
      layer: 'L2_ZERO_TRUST_OUTBOX',
      actorId: key.ownerActorId,
      reason: `Key ${params.keyId} compromised/revoked: ${params.reason}`
    },
    { actorId: key.ownerActorId }
  );
}

export async function expireCustodyKey(
  store: EventStore,
  keyId: string
): Promise<void> {
  const key = store.getProjection().custodyKeys[keyId];
  if (!key) {
    throw new Error(`Unknown custody key ${keyId}`);
  }
  await store.append(
    {
      type: 'CUSTODY_KEY_EXPIRED',
      layer: 'L4_KEY_CUSTODY_MSP',
      keyId,
      expiredAtTick: store.getLogicalTick()
    },
    { actorId: key.ownerActorId }
  );
}

export async function registerDidDocument(
  store: EventStore,
  params: {
    readonly did: string;
    readonly controllerActorId: string;
    readonly activeKeyIds: readonly string[];
    readonly orgMspId: string;
    readonly mspIdentityType: MspIdentityType;
  }
): Promise<DidDocument> {
  const tick = store.getLogicalTick();
  const didDocument: DidDocument = {
    did: params.did,
    controllerActorId: params.controllerActorId,
    activeKeyIds: [...params.activeKeyIds],
    keyHistoryIds: [...params.activeKeyIds],
    orgMspId: params.orgMspId,
    mspIdentityType: params.mspIdentityType,
    createdAtTick: tick,
    updatedAtTick: tick
  };

  await store.append(
    {
      type: 'DID_DOCUMENT_REGISTERED',
      layer: 'L1_CLIENT_EDGE',
      didDocument
    },
    { actorId: params.controllerActorId }
  );

  return didDocument;
}

export async function issueVerifiableCredential(
  store: EventStore,
  params: {
    readonly vcId: string;
    readonly issuerDid: string;
    readonly subjectDid: string;
    readonly parcelId: string;
    readonly credentialType: VerifiableCredential['credentialType'];
    readonly evidenceCid: string;
    readonly evidenceSha256: string;
  }
): Promise<VerifiableCredential> {
  const tick = store.getLogicalTick();
  const digest = await sha256Canonical({
    vcId: params.vcId,
    issuerDid: params.issuerDid,
    subjectDid: params.subjectDid,
    parcelId: params.parcelId,
    credentialType: params.credentialType,
    evidenceCid: params.evidenceCid,
    evidenceSha256: params.evidenceSha256,
    issuedAtTick: tick
  });

  const vc: VerifiableCredential = {
    vcId: params.vcId,
    issuerDid: params.issuerDid,
    subjectDid: params.subjectDid,
    parcelId: params.parcelId,
    credentialType: params.credentialType,
    evidenceCid: params.evidenceCid,
    evidenceSha256: params.evidenceSha256,
    issuedAtTick: tick,
    digest,
    revoked: false
  };

  await store.append(
    {
      type: 'VC_ISSUED',
      layer: 'L1_CLIENT_EDGE',
      vc
    },
    { parcelId: params.parcelId }
  );

  return vc;
}

export async function storeOffChainEvidence(
  store: EventStore,
  params: {
    readonly parcelId: string;
    readonly surveyBoundaryGeoJson: unknown;
    readonly parcelAreaSqm: number;
    readonly deedTitleText: string;
  }
): Promise<OffChainEvidenceRecord> {
  const surveyBoundaryHash = await sha256Canonical(params.surveyBoundaryGeoJson);
  const deedTitleDigest = await sha256Hex(params.deedTitleText);
  const payloadObj = {
    parcelId: params.parcelId,
    surveyBoundaryHash,
    parcelAreaSqm: params.parcelAreaSqm,
    deedTitleDigest,
    surveyBoundaryGeoJson: params.surveyBoundaryGeoJson
  };
  const payloadJson = JSON.stringify(payloadObj);
  const sha256 = await sha256Hex(payloadJson);
  const evidenceCid = await cidFromBytes(payloadJson);

  const evidence: OffChainEvidenceRecord = {
    evidenceCid,
    sha256,
    parcelId: params.parcelId,
    surveyBoundaryHash,
    parcelAreaSqm: params.parcelAreaSqm,
    deedTitleDigest,
    payloadJson,
    tampered: false,
    storedAtTick: store.getLogicalTick()
  };

  await store.append(
    {
      type: 'OFFCHAIN_EVIDENCE_STORED',
      layer: 'L1_CLIENT_EDGE',
      evidence
    },
    { parcelId: params.parcelId }
  );

  return evidence;
}

export async function simulateOffChainEvidenceTamper(
  store: EventStore,
  evidenceCid: string,
  forgedText: string
): Promise<void> {
  const existing = store.getProjection().offChainEvidence[evidenceCid];
  if (!existing) {
    throw new Error(`Evidence CID ${evidenceCid} not found`);
  }
  const tamperedPayloadJson = JSON.stringify({
    parcelId: existing.parcelId,
    tamperedContent: forgedText
  });
  const tamperedSha256 = await sha256Hex(tamperedPayloadJson);

  await store.append(
    {
      type: 'OFFCHAIN_EVIDENCE_TAMPERED',
      layer: 'L1_CLIENT_EDGE',
      evidenceCid,
      tamperedPayloadJson,
      tamperedSha256
    },
    { parcelId: existing.parcelId }
  );
}
