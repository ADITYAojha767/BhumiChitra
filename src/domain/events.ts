import type {
  AlibiVerificationResult,
  ArchitectureLayerId,
  ContainmentLevel,
  CustodyKeyRecord,
  DidDocument,
  DisclosureAttributeKey,
  DisclosureRole,
  DisputeClaimRecord,
  DisputeClaimStage,
  DisputeClaimStatus,
  ExternalMerkleAnchor,
  FabricBlock,
  FabricEndorsement,
  FabricReadSetEntry,
  FabricWriteSetEntry,
  ImmutableAuditEntry,
  MspIdentityType,
  OffChainEvidenceRecord,
  ParcelCommitmentRecord,
  ParcelLifecycleState,
  PdpDecision,
  RiskContribution,
  SessionChallenge,
  SmrErrorCode,
  ThresholdApproval,
  VerifiableCredential,
  ZeroTrustSession,
  ZkVerificationTrace
} from './types';

export type DomainEventPayload =
  | {
      readonly type: 'CUSTODY_KEY_PROVISIONED';
      readonly layer: 'L4_KEY_CUSTODY_MSP';
      readonly key: CustodyKeyRecord;
    }
  | {
      readonly type: 'CUSTODY_THRESHOLD_APPROVAL_ADDED';
      readonly layer: 'L4_KEY_CUSTODY_MSP';
      readonly proposalId: string;
      readonly action: 'ROTATE_KEY' | 'REVOKE_KEY' | 'UNFREEZE_PARCEL';
      readonly targetId: string;
      readonly requiredApprovals: number;
      readonly approval: ThresholdApproval;
    }
  | {
      readonly type: 'CUSTODY_KEY_ROTATED';
      readonly layer: 'L4_KEY_CUSTODY_MSP';
      readonly oldKeyId: string;
      readonly newKey: CustodyKeyRecord;
      readonly rotatedAtTick: number;
    }
  | {
      readonly type: 'CUSTODY_KEY_REVOKED';
      readonly layer: 'L4_KEY_CUSTODY_MSP';
      readonly keyId: string;
      readonly compromisedAtTick: number;
      readonly revokedAtTick: number;
      readonly reason: string;
    }
  | {
      readonly type: 'CUSTODY_KEY_EXPIRED';
      readonly layer: 'L4_KEY_CUSTODY_MSP';
      readonly keyId: string;
      readonly expiredAtTick: number;
    }
  | {
      readonly type: 'DID_DOCUMENT_REGISTERED';
      readonly layer: 'L1_CLIENT_EDGE';
      readonly didDocument: DidDocument;
    }
  | {
      readonly type: 'VC_ISSUED';
      readonly layer: 'L1_CLIENT_EDGE';
      readonly vc: VerifiableCredential;
    }
  | {
      readonly type: 'OFFCHAIN_EVIDENCE_STORED';
      readonly layer: 'L1_CLIENT_EDGE';
      readonly evidence: OffChainEvidenceRecord;
    }
  | {
      readonly type: 'OFFCHAIN_EVIDENCE_TAMPERED';
      readonly layer: 'L1_CLIENT_EDGE';
      readonly evidenceCid: string;
      readonly tamperedPayloadJson: string;
      readonly tamperedSha256: string;
    }
  | {
      readonly type: 'SESSION_OPENED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly session: ZeroTrustSession;
    }
  | {
      readonly type: 'SESSION_CHALLENGE_ISSUED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly challenge: SessionChallenge;
    }
  | {
      readonly type: 'SESSION_CHALLENGE_CONSUMED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly challengeId: string;
      readonly nonce: string;
      readonly actorId: string;
    }
  | {
      readonly type: 'PDP_ACCESS_DECISION_RECORDED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly decision: PdpDecision;
    }
  | {
      readonly type: 'THREAT_SIGNAL_DETECTED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly contribution: RiskContribution;
    }
  | {
      readonly type: 'RISK_SCORE_UPDATED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly actorId: string;
      readonly parcelId: string | null;
      readonly actorScore: number;
      readonly actorLevel: ContainmentLevel;
      readonly parcelScore: number | null;
      readonly parcelLevel: ContainmentLevel | null;
    }
  | {
      readonly type: 'CONTAINMENT_WARN_STEP_UP_REQUIRED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly actorId: string;
      readonly parcelId: string | null;
      readonly score: number;
    }
  | {
      readonly type: 'STEP_UP_ATTESTATION_SATISFIED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly actorId: string;
      readonly sessionId: string;
      readonly attestationDigest: string;
    }
  | {
      readonly type: 'PARCEL_QUARANTINED_FROZEN';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly parcelId: string;
      readonly actorId: string;
      readonly score: number;
      readonly reason: string;
    }
  | {
      readonly type: 'OUTBOX_DISPATCH_BLOCKED_BY_CONTAINMENT';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly outboxId: string;
      readonly parcelId: string;
      readonly reason: string;
    }
  | {
      readonly type: 'KEY_CREDENTIAL_AUTO_REVOKED';
      readonly layer: 'L4_KEY_CUSTODY_MSP';
      readonly actorId: string;
      readonly keyId: string;
      readonly score: number;
      readonly reason: string;
    }
  | {
      readonly type: 'ACTIVE_SESSIONS_INVALIDATED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly actorId: string;
      readonly reason: string;
    }
  | {
      readonly type: 'IMMUTABLE_AUDIT_LOG_APPENDED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly entry: ImmutableAuditEntry;
    }
  | {
      readonly type: 'DUAL_CUSTODIAN_RECOVERY_EXECUTED';
      readonly layer: 'L4_KEY_CUSTODY_MSP';
      readonly parcelId: string;
      readonly targetActorId: string;
      readonly custodianIds: readonly [string, string];
      readonly reason: string;
    }
  | {
      readonly type: 'DUAL_CUSTODIAN_RECOVERY_REJECTED';
      readonly layer: 'L4_KEY_CUSTODY_MSP';
      readonly parcelId: string;
      readonly reason: string;
    }
  | {
      readonly type: 'COMMITMENT_REGISTERED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly record: ParcelCommitmentRecord;
    }
  | {
      readonly type: 'NULLIFIER_SPENT';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly nullifierHex: string;
      readonly parcelId: string;
      readonly presentationId: string;
      readonly commitmentHex: string;
    }
  | {
      readonly type: 'ZK_PRESENTATION_VERIFIED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly trace: ZkVerificationTrace;
    }
  | {
      readonly type: 'ZK_PRESENTATION_REJECTED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly trace: ZkVerificationTrace;
    }
  | {
      readonly type: 'IDEMIX_ENDORSEMENT_CHECKED';
      readonly layer: 'L3_FABRIC_SMR';
      readonly orgMspId: string;
      readonly identityType: MspIdentityType;
      readonly operation: 'ENDORSE_CHAINCODE' | 'APPROVE_CHAINCODE_DEFINITION' | 'CLIENT_PRESENTATION';
      readonly allowed: boolean;
      readonly detail: string;
    }
  | {
      readonly type: 'PARCEL_GENESIS_SEEDED';
      readonly layer: 'L3_FABRIC_SMR';
      readonly parcelId: string;
      readonly version: number;
      readonly ownerCommitment: string;
      readonly payloadHash: string;
      readonly evidenceCid: string;
      readonly txId: string;
      readonly block: FabricBlock;
    }
  | {
      readonly type: 'LOCAL_MUTATION_AND_OUTBOX_PERSISTED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly outbox_id: string;
      readonly idempotency_key: string;
      readonly parcel_id: string;
      readonly payload_hash: string;
      readonly evidence_cid: string;
      readonly actor_id: string;
      readonly signing_key_id: string;
      readonly new_owner_commitment: string;
      readonly nullifier_hex: string;
      readonly max_attempts: number;
    }
  | {
      readonly type: 'OUTBOX_LEASE_ACQUIRED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly outbox_id: string;
      readonly worker_id: string;
      readonly attempt_count: number;
      readonly lease_expires_at: number;
    }
  | {
      readonly type: 'OUTBOX_LEASE_EXPIRED_RECLAIMED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly outbox_id: string;
      readonly previous_worker_id: string | null;
      readonly previous_status: string;
      readonly reclaimed_by_worker_id: string;
      readonly attempt_count: number;
      readonly lease_expires_at: number;
    }
  | {
      readonly type: 'FABRIC_TX_ENDORSED';
      readonly layer: 'L3_FABRIC_SMR';
      readonly outbox_id: string;
      readonly read_set: readonly FabricReadSetEntry[];
      readonly write_set: FabricWriteSetEntry;
      readonly endorsements: readonly FabricEndorsement[];
    }
  | {
      readonly type: 'FABRIC_TX_ENDORSEMENT_REJECTED';
      readonly layer: 'L3_FABRIC_SMR';
      readonly outbox_id: string;
      readonly error_code: SmrErrorCode;
      readonly detail: string;
    }
  | {
      readonly type: 'FABRIC_TX_ORDERED';
      readonly layer: 'L3_FABRIC_SMR';
      readonly outbox_id: string;
      readonly ordered_tx_id: string;
    }
  | {
      readonly type: 'FABRIC_BLOCK_COMMITTED';
      readonly layer: 'L3_FABRIC_SMR';
      readonly outbox_id: string;
      readonly idempotency_key: string;
      readonly block: FabricBlock;
    }
  | {
      readonly type: 'FABRIC_TX_MVCC_CONFLICT';
      readonly layer: 'L3_FABRIC_SMR';
      readonly outbox_id: string;
      readonly parcel_id: string;
      readonly expected_version: number;
      readonly actual_version: number;
      readonly detail: string;
    }
  | {
      readonly type: 'OUTBOX_RETRY_SCHEDULED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly outbox_id: string;
      readonly attempt_count: number;
      readonly next_retry_at: number;
      readonly error_code: SmrErrorCode;
      readonly detail: string;
    }
  | {
      readonly type: 'OUTBOX_DEAD_LETTERED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly outbox_id: string;
      readonly attempt_count: number;
      readonly error_code: SmrErrorCode;
      readonly detail: string;
    }
  | {
      readonly type: 'OUTBOX_IDEMPOTENT_RECONCILED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly outbox_id: string;
      readonly idempotency_key: string;
      readonly committed_block_number: number;
      readonly committed_tx_id: string;
    }
  | {
      readonly type: 'LAYER5_MERKLE_ANCHOR_COMMITTED';
      readonly layer: 'L5_MERKLE_ANCHOR';
      readonly anchor: ExternalMerkleAnchor;
    }
  | {
      readonly type: 'LAYER5_ALIBI_PROOF_CHECKED';
      readonly layer: 'L5_MERKLE_ANCHOR';
      readonly result: AlibiVerificationResult;
    }
  | {
      readonly type: 'PARCEL_LIFECYCLE_TRANSITIONED';
      readonly layer: 'L3_FABRIC_SMR';
      readonly parcelId: string;
      readonly fromState: ParcelLifecycleState;
      readonly toState: ParcelLifecycleState;
      readonly contractId?: string;
      readonly actorId: string;
      readonly reason: string;
      readonly actorSignatureDigest?: string;
    }
  | {
      readonly type: 'DISPUTE_CLAIM_FILED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly claim: DisputeClaimRecord;
    }
  | {
      readonly type: 'DISPUTE_CLAIM_RESOLVED';
      readonly layer: 'L3_FABRIC_SMR';
      readonly claimId: string;
      readonly parcelId: string;
      readonly nextStatus: DisputeClaimStatus;
      readonly actorId: string;
      readonly reason: string;
    }
  | {
      readonly type: 'VOIDED_BY_COURT_ORDER';
      readonly layer: 'L3_FABRIC_SMR';
      readonly parcelId: string;
      readonly courtOrderRef: string;
      readonly actorId: string;
      readonly reason: string;
    }
  | {
      readonly type: 'DISPUTE_CLAIM_STAGE_TRANSITIONED';
      readonly layer: 'L2_ZERO_TRUST_OUTBOX';
      readonly claimId: string;
      readonly parcelId: string;
      readonly fromStage: DisputeClaimStage;
      readonly toStage: DisputeClaimStage;
      readonly actorId: string;
    }
  | {
      readonly type: 'PARCEL_LIEN_UPDATED';
      readonly layer: 'L3_FABRIC_SMR';
      readonly parcelId: string;
      readonly encumbranceCount: number;
      readonly collateralLocked: boolean;
      readonly lienHolderDid?: string;
      readonly reason: string;
    };

export type DomainEvent = DomainEventPayload & {
  readonly seq: number;
  readonly logicalTick: number;
  readonly prevEventHash: string;
  readonly eventHash: string;
  readonly metaActorId?: string;
  readonly metaParcelId?: string;
};

export interface EventLogSummaryFilter {
  readonly layer?: ArchitectureLayerId;
  readonly parcelId?: string;
  readonly actorId?: string;
  readonly eventType?: DomainEventPayload['type'];
  readonly role?: DisclosureRole;
  readonly attributeKey?: DisclosureAttributeKey;
}
