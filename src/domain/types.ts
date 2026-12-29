export type ArchitectureLayerId =
  | 'L1_CLIENT_EDGE'
  | 'L2_ZERO_TRUST_OUTBOX'
  | 'L3_FABRIC_SMR'
  | 'L4_KEY_CUSTODY_MSP'
  | 'L5_MERKLE_ANCHOR';

export type DisclosureRole =
  | 'BUYER'
  | 'REGISTRAR'
  | 'LENDER'
  | 'TAX_AUTHORITY'
  | 'AUDITOR';

export type MspIdentityType = 'X509_MSP' | 'IDEMIX_MSP';

export type CustodyRole =
  | 'PRIMARY_SIGNER'
  | 'CUSTODIAN_A'
  | 'CUSTODIAN_B'
  | 'MSP_CA_ADMIN'
  | 'ANCHOR_WITNESS';

export type KeyLifecycleStatus =
  | 'ACTIVE'
  | 'ROTATED'
  | 'EXPIRED'
  | 'COMPROMISED_REVOKED';

export interface CustodyKeyRecord {
  readonly keyId: string;
  readonly ownerActorId: string;
  readonly orgMspId: string;
  readonly mspIdentityType: MspIdentityType;
  readonly custodyRole: CustodyRole;
  readonly actorRole: DisclosureRole | 'CUSTODIAN';
  readonly publicKeyDigest: string;
  readonly status: KeyLifecycleStatus;
  readonly validFromTick: number;
  readonly expiresAtTick?: number;
  readonly rotatedAtTick?: number;
  readonly revokedAtTick?: number;
  readonly compromisedAtTick?: number;
  readonly successorKeyId?: string;
  readonly revocationReason?: string;
}

export interface ThresholdApproval {
  readonly custodianId: string;
  readonly keyId: string;
  readonly approvedAtTick: number;
  readonly attestationDigest: string;
}

export interface ThresholdProposal {
  readonly proposalId: string;
  readonly action: 'ROTATE_KEY' | 'REVOKE_KEY' | 'UNFREEZE_PARCEL';
  readonly targetId: string;
  readonly requiredApprovals: number;
  readonly approvals: readonly ThresholdApproval[];
  readonly executed: boolean;
  readonly createdAtTick: number;
}

export interface DidDocument {
  readonly did: string;
  readonly controllerActorId: string;
  readonly activeKeyIds: readonly string[];
  readonly keyHistoryIds: readonly string[];
  readonly orgMspId: string;
  readonly mspIdentityType: MspIdentityType;
  readonly createdAtTick: number;
  readonly updatedAtTick: number;
}

export interface VerifiableCredential {
  readonly vcId: string;
  readonly issuerDid: string;
  readonly subjectDid: string;
  readonly parcelId: string;
  readonly credentialType: 'SURVEY_RECORD_VC' | 'LAND_TITLE_VC' | 'TAX_CLEARANCE_VC';
  readonly evidenceCid: string;
  readonly evidenceSha256: string;
  readonly issuedAtTick: number;
  readonly digest: string;
  readonly revoked: boolean;
}

export type EvidenceAttachmentKind =
  | 'SURVEY_PLOT'
  | 'DEED_ATTACHMENT'
  | 'DISASTER_INSPECTION';

export type ParcelLifecycleState =
  | 'draft'
  | 'pending_approval'
  | 'on_sale'
  | 'contested_hold'
  | 'transferred'
  | 'voided_reversal';

export type DisputeClaimType =
  | 'BOUNDARY_DISPUTE'
  | 'LIEN_CLAIM'
  | 'TITLE_CONTEST'
  | 'INSPECTION_DAMAGE_CLAIM';

export type DisputeClaimStage =
  | 'PRESENTED'
  | 'PROCESSING'
  | 'HANDLED'
  | 'CANCELED';

export type DisputeClaimStatus =
  | 'OPEN'
  | 'UNDER_REVIEW'
  | 'RESOLVED'
  | 'VOIDED';

export interface DisputeClaimRecord {
  readonly claimId: string;
  readonly parcelId: string;
  readonly contractId: string;
  readonly claimType: DisputeClaimType;
  readonly evidenceCid: string;
  readonly evidenceDigest: string;
  readonly signedTimestampMs: number;
  readonly actorId: string;
  readonly actorSignature: string;
  readonly status: DisputeClaimStatus;
  readonly claimStage?: DisputeClaimStage;
  readonly createdAtTick: number;
}

export interface BackpressureMetricsSnapshot {
  readonly rateLimitRejectionsTotal: number;
  readonly pdpThrottledTotal: number;
  readonly idempotencyReplaysTotal: number;
  readonly idempotencyConflictsTotal: number;
  readonly outboxDepthTotal: number;
  readonly retryBackoffTotal: number;
  readonly mvccConflictsTotal: number;
}

export interface OffChainEvidenceRecord {
  readonly evidenceCid: string;
  readonly sha256: string;
  readonly parcelId: string;
  readonly surveyBoundaryHash: string;
  readonly parcelAreaSqm: number;
  readonly deedTitleDigest: string;
  readonly payloadJson: string;
  readonly attachmentKind?: EvidenceAttachmentKind;
  readonly pinned?: boolean;
  readonly pinService?: string;
  readonly gcProtected?: boolean;
  readonly tampered: boolean;
  readonly storedAtTick: number;
}

export interface ParcelDeedAttributes {
  readonly parcelId: string;
  readonly surveyBoundaryHash: string;
  readonly parcelAreaSqm: number;
  readonly zoningClass: string;
  readonly ownershipClaim: string;
  readonly ownerLegalName: string;
  readonly ownerGovId: string;
  readonly lienFreeStatus: boolean;
  readonly encumbranceCount: number;
  readonly taxClearanceValid: boolean;
  readonly taxPayerTin: string;
  readonly assessedValuationInr: number;
  readonly deedCid: string;
}

export type DisclosureAttributeKey = keyof ParcelDeedAttributes;

export interface SaltedAttributeEntry {
  readonly key: DisclosureAttributeKey;
  readonly value: string | number | boolean;
  readonly salt: string;
  readonly commitmentHex: string;
}

export interface ParcelCommitmentRecord {
  readonly commitmentId: string;
  readonly parcelId: string;
  readonly commitmentHex: string;
  readonly ownerSecretHash: string;
  readonly attributeRoot: string;
  readonly blindingSalt: string;
  readonly epoch: number;
  readonly attributeCommitments: Readonly<Record<DisclosureAttributeKey, string>>;
  readonly registeredAtTick: number;
  readonly active: boolean;
}

export interface IdemixNativeAttributes {
  readonly ou: string;
  readonly role: string;
  readonly enrollmentIdHidden: true;
  readonly revocationHandleHidden: true;
  readonly clSignatureRandomizer: string;
  readonly pseudonymDigest: string;
}

export interface SelectiveDisclosurePresentation {
  readonly presentationId: string;
  readonly parcelId: string;
  readonly audienceRole: DisclosureRole;
  readonly proverActorId: string;
  readonly proverMspId: string;
  readonly proverMspType: MspIdentityType;
  readonly idemixAttributes: IdemixNativeAttributes;
  readonly commitmentHex: string;
  readonly nullifierHex: string;
  readonly epoch: number;
  readonly action: 'TRANSFER' | 'ENCUMBRANCE_CHECK' | 'AUDIT';
  readonly sessionNonce: string;
  readonly sessionBindingHash: string;
  readonly disclosedAttributes: readonly SaltedAttributeEntry[];
  readonly withheldAttributeKeys: readonly DisclosureAttributeKey[];
  readonly predicateClaims: {
    readonly lienFreeRequired: boolean;
    readonly taxClearanceRequired: boolean;
    readonly positiveAreaRequired: boolean;
  };
  readonly proofDigest: string;
  readonly createdAtTick: number;
}

export type ZkFailureCode =
  | 'ERR_REPLAY_NULLIFIER_USED'
  | 'ERR_COMMITMENT_MISMATCH'
  | 'ERR_ENCUMBRANCE_PREDICATE_FAILED'
  | 'ERR_UNAUTHORIZED_ATTRIBUTE_LEAK'
  | 'ERR_STALE_SESSION_NONCE'
  | 'ERR_IDEMIX_ENDORSEMENT_FORBIDDEN';

export interface ZkAssertionResult {
  readonly id: string;
  readonly checkName: string;
  readonly layer: ArchitectureLayerId;
  readonly passed: boolean;
  readonly failureCode?: ZkFailureCode;
  readonly expected: string;
  readonly actual: string;
  readonly detail: string;
}

export interface ZkVerificationTrace {
  readonly traceId: string;
  readonly presentationId: string;
  readonly parcelId: string;
  readonly audienceRole: DisclosureRole;
  readonly commitmentHex: string;
  readonly nullifierHex: string;
  readonly verified: boolean;
  readonly failureCodes: readonly ZkFailureCode[];
  readonly assertions: readonly ZkAssertionResult[];
  readonly disclosedKeys: readonly DisclosureAttributeKey[];
  readonly withheldKeys: readonly DisclosureAttributeKey[];
  readonly idemixBoundaryNote: string;
  readonly verifiedAtTick: number;
}

export type OutboxStatus =
  | 'PENDING'
  | 'DISPATCHING'
  | 'ENDORSED'
  | 'ORDERED'
  | 'COMMITTED'
  | 'RETRY_BACKOFF'
  | 'MVCC_CONFLICT'
  | 'ENDORSEMENT_REJECTED'
  | 'DEAD_LETTER';

export type SmrErrorCode =
  | 'MVCC_READ_CONFLICT'
  | 'ERR_IDEMIX_ENDORSEMENT_FORBIDDEN'
  | 'ERR_INSUFFICIENT_ENDORSEMENTS'
  | 'ERR_TRANSIENT_ORDERER_UNAVAILABLE'
  | 'ERR_PARCEL_FROZEN_CONTAINMENT'
  | 'ERR_KEY_REVOKED_OR_EXPIRED';

export interface FabricReadSetEntry {
  readonly parcelId: string;
  readonly version: number;
}

export interface FabricWriteSetEntry {
  readonly parcelId: string;
  readonly nextVersion: number;
  readonly ownerCommitment: string;
  readonly payloadHash: string;
  readonly evidenceCid: string;
  readonly nullifierHex: string;
}

export interface FabricEndorsement {
  readonly orgMspId: string;
  readonly keyId: string;
  readonly mspIdentityType: MspIdentityType;
  readonly signatureDigest: string;
  readonly endorsedAtTick: number;
}

export interface OutboxRecord {
  readonly outbox_id: string;
  readonly idempotency_key: string;
  readonly parcel_id: string;
  readonly payload_hash: string;
  readonly evidence_cid: string;
  readonly attempt_count: number;
  readonly lease_expires_at: number | null;
  readonly status: OutboxStatus;
  readonly actor_id: string;
  readonly signing_key_id: string;
  readonly new_owner_commitment: string;
  readonly nullifier_hex: string;
  readonly worker_id: string | null;
  readonly next_retry_at: number | null;
  readonly max_attempts: number;
  readonly endorsements: readonly FabricEndorsement[];
  readonly read_set: readonly FabricReadSetEntry[];
  readonly write_set: FabricWriteSetEntry | null;
  readonly ordered_tx_id: string | null;
  readonly committed_block_number: number | null;
  readonly committed_tx_id: string | null;
  readonly last_error_code: SmrErrorCode | null;
  readonly last_error_detail: string | null;
  readonly created_at_tick: number;
  readonly updated_at_tick: number;
}

export interface LocalDeedStagingMutation {
  readonly outbox_id: string;
  readonly idempotency_key: string;
  readonly parcel_id: string;
  readonly payload_hash: string;
  readonly evidence_cid: string;
  readonly actor_id: string;
  readonly stagedAtTick: number;
}

export interface FabricParcelState {
  readonly parcelId: string;
  readonly version: number;
  readonly ownerCommitment: string;
  readonly payloadHash: string;
  readonly evidenceCid: string;
  readonly lastTxId: string;
  readonly lastBlockNumber: number;
  readonly lifecycleState?: ParcelLifecycleState;
  readonly contractId?: string;
  readonly encumbranceCount?: number;
  readonly collateralLocked?: boolean;
  readonly lienHolderDid?: string;
  readonly courtOrderRef?: string;
  readonly updatedAtTick: number;
}

export interface FabricTransaction {
  readonly txId: string;
  readonly outboxId: string;
  readonly idempotencyKey: string;
  readonly parcelId: string;
  readonly actorId: string;
  readonly signingKeyId: string;
  readonly readSet: readonly FabricReadSetEntry[];
  readonly writeSet: FabricWriteSetEntry;
  readonly endorsements: readonly FabricEndorsement[];
  readonly valid: boolean;
  readonly validationCode: 'VALID' | 'MVCC_READ_CONFLICT' | 'ENDORSEMENT_INVALID';
  readonly committedAtTick: number;
}

export interface FabricBlock {
  readonly blockNumber: number;
  readonly previousBlockHash: string;
  readonly blockHash: string;
  readonly dataHash: string;
  readonly transactions: readonly FabricTransaction[];
  readonly committedAtTick: number;
}

export type ThreatType =
  | 'REPLAY_BURST'
  | 'SHADOW_MUTATION'
  | 'CUSTODY_DESYNC'
  | 'VELOCITY_ANOMALY';

export type ContainmentLevel =
  | 'NOMINAL'
  | 'WARN'
  | 'QUARANTINE'
  | 'AUTO_REVOKE';

export type ParcelLockState =
  | 'UNLOCKED'
  | 'STEP_UP_REQUIRED'
  | 'FROZEN_CONTAINMENT';

export type ZeroTrustAction =
  | 'SUBMIT_DEED_TRANSFER'
  | 'DISPATCH_OUTBOX'
  | 'ENDORSE_CHAINCODE'
  | 'VERIFY_DISCLOSURE'
  | 'ANCHOR_CHECKPOINT'
  | 'STEP_UP_ATTESTATION'
  | 'DUAL_CUSTODIAN_UNFREEZE';

export interface SessionChallenge {
  readonly challengeId: string;
  readonly sessionId: string;
  readonly actorId: string;
  readonly nonce: string;
  readonly issuedAtTick: number;
  readonly expiresAtTick: number;
  readonly consumed: boolean;
}

export interface ZeroTrustSession {
  readonly sessionId: string;
  readonly actorId: string;
  readonly keyId: string;
  readonly actorRole: DisclosureRole | 'CUSTODIAN';
  readonly mspIdentityType: MspIdentityType;
  readonly active: boolean;
  readonly stepUpVerifiedAtTick: number | null;
  readonly invalidatedReason: string | null;
  readonly createdAtTick: number;
}

export interface PdpDecision {
  readonly decisionId: string;
  readonly actorId: string;
  readonly parcelId: string | null;
  readonly action: ZeroTrustAction;
  readonly allowed: boolean;
  readonly reasons: readonly string[];
  readonly sessionBindingVerified: boolean;
  readonly keyStatusChecked: KeyLifecycleStatus | 'MISSING';
  readonly containmentLevel: ContainmentLevel;
  readonly evaluatedAtTick: number;
}

export interface RiskContribution {
  readonly signalId: string;
  readonly threatType: ThreatType;
  readonly weight: number;
  readonly actorId: string;
  readonly parcelId: string | null;
  readonly detail: string;
  readonly detectedAtTick: number;
}

export interface ActorRiskProfile {
  readonly actorId: string;
  readonly score: number;
  readonly level: ContainmentLevel;
  readonly stepUpRequired: boolean;
  readonly stepUpSatisfiedTick: number | null;
  readonly autoRevoked: boolean;
  readonly contributions: readonly RiskContribution[];
  readonly updatedAtTick: number;
}

export interface ParcelRiskProfile {
  readonly parcelId: string;
  readonly score: number;
  readonly level: ContainmentLevel;
  readonly lockState: ParcelLockState;
  readonly stepUpRequired: boolean;
  readonly contributions: readonly RiskContribution[];
  readonly updatedAtTick: number;
}

export interface ImmutableAuditEntry {
  readonly auditId: string;
  readonly category: 'AUTO_REVOCATION' | 'CONTAINMENT_FREEZE' | 'DUAL_CUSTODIAN_RECOVERY' | 'THREAT_ALERT';
  readonly actorId: string;
  readonly parcelId: string | null;
  readonly summary: string;
  readonly entryHash: string;
  readonly recordedAtTick: number;
}

export interface MerkleProofStep {
  readonly level: number;
  readonly position: 'left' | 'right';
  readonly siblingHash: string;
}

export interface ExternalMerkleAnchor {
  readonly anchorId: string;
  readonly fromBlockNumber: number;
  readonly toBlockNumber: number;
  readonly blockHashes: readonly string[];
  readonly merkleRoot: string;
  readonly prevAnchorHash: string;
  readonly anchorHash: string;
  readonly anchoredAtTick: number;
}

export interface AlibiProof {
  readonly alibiId: string;
  readonly txId: string;
  readonly parcelId: string;
  readonly blockNumber: number;
  readonly blockHash: string;
  readonly commitTick: number;
  readonly signingKeyId: string;
  readonly anchorId: string;
  readonly merkleRoot: string;
  readonly anchoredAtTick: number;
  readonly inclusionProof: readonly MerkleProofStep[];
}

export interface AlibiVerificationResult {
  readonly alibiId: string;
  readonly txId: string;
  readonly parcelId: string;
  readonly valid: boolean;
  readonly keyStatusAtVerification: KeyLifecycleStatus | 'MISSING';
  readonly failureReason: string | null;
  readonly checks: readonly {
    readonly name: string;
    readonly passed: boolean;
    readonly detail: string;
  }[];
  readonly verifiedAtTick: number;
}
