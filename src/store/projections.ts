import type { DomainEvent } from '../domain/events';
import type {
  ActorRiskProfile,
  AlibiVerificationResult,
  CustodyKeyRecord,
  DidDocument,
  DisputeClaimRecord,
  ExternalMerkleAnchor,
  FabricBlock,
  FabricParcelState,
  ImmutableAuditEntry,
  LocalDeedStagingMutation,
  MspIdentityType,
  OffChainEvidenceRecord,
  OutboxRecord,
  ParcelCommitmentRecord,
  ParcelLockState,
  ParcelRiskProfile,
  PdpDecision,
  SessionChallenge,
  ThresholdProposal,
  VerifiableCredential,
  ZeroTrustSession,
  ZkVerificationTrace
} from '../domain/types';

export interface IdemixBoundaryCheckRecord {
  readonly seq: number;
  readonly orgMspId: string;
  readonly identityType: MspIdentityType;
  readonly operation: 'ENDORSE_CHAINCODE' | 'APPROVE_CHAINCODE_DEFINITION' | 'CLIENT_PRESENTATION';
  readonly allowed: boolean;
  readonly detail: string;
  readonly tick: number;
}

export interface WorkbenchState {
  readonly lastSeq: number;
  readonly lastLogicalTick: number;
  readonly headEventHash: string;
  readonly custodyKeys: Readonly<Record<string, CustodyKeyRecord>>;
  readonly thresholdProposals: Readonly<Record<string, ThresholdProposal>>;
  readonly didDocuments: Readonly<Record<string, DidDocument>>;
  readonly verifiableCredentials: Readonly<Record<string, VerifiableCredential>>;
  readonly offChainEvidence: Readonly<Record<string, OffChainEvidenceRecord>>;
  readonly sessions: Readonly<Record<string, ZeroTrustSession>>;
  readonly challenges: Readonly<Record<string, SessionChallenge>>;
  readonly consumedNonces: readonly string[];
  readonly pdpDecisions: readonly PdpDecision[];
  readonly actorRiskProfiles: Readonly<Record<string, ActorRiskProfile>>;
  readonly parcelRiskProfiles: Readonly<Record<string, ParcelRiskProfile>>;
  readonly parcelLockStates: Readonly<Record<string, ParcelLockState>>;
  readonly immutableAuditLog: readonly ImmutableAuditEntry[];
  readonly commitments: Readonly<Record<string, ParcelCommitmentRecord>>;
  readonly spentNullifiers: Readonly<Record<string, {
    readonly nullifierHex: string;
    readonly parcelId: string;
    readonly presentationId: string;
    readonly commitmentHex: string;
    readonly spentAtTick: number;
  }>>;
  readonly zkTraces: readonly ZkVerificationTrace[];
  readonly idemixBoundaryChecks: readonly IdemixBoundaryCheckRecord[];
  readonly localDeedStaging: Readonly<Record<string, LocalDeedStagingMutation>>;
  readonly outboxRecords: Readonly<Record<string, OutboxRecord>>;
  readonly outboxByIdempotencyKey: Readonly<Record<string, string>>;
  readonly fabricWorldState: Readonly<Record<string, FabricParcelState>>;
  readonly fabricBlocks: readonly FabricBlock[];
  readonly committedIdempotencyKeys: Readonly<Record<string, {
    readonly blockNumber: number;
    readonly txId: string;
  }>>;
  readonly layer5Anchors: readonly ExternalMerkleAnchor[];
  readonly alibiVerifications: readonly AlibiVerificationResult[];
  readonly disputeClaims: Readonly<Record<string, DisputeClaimRecord>>;
}

export function createInitialWorkbenchState(): WorkbenchState {
  return {
    lastSeq: 0,
    lastLogicalTick: 0,
    headEventHash: '0000000000000000000000000000000000000000000000000000000000000000',
    custodyKeys: {},
    thresholdProposals: {},
    didDocuments: {},
    verifiableCredentials: {},
    offChainEvidence: {},
    sessions: {},
    challenges: {},
    consumedNonces: [],
    pdpDecisions: [],
    actorRiskProfiles: {},
    parcelRiskProfiles: {},
    parcelLockStates: {},
    immutableAuditLog: [],
    commitments: {},
    spentNullifiers: {},
    zkTraces: [],
    idemixBoundaryChecks: [],
    localDeedStaging: {},
    outboxRecords: {},
    outboxByIdempotencyKey: {},
    fabricWorldState: {},
    fabricBlocks: [],
    committedIdempotencyKeys: {},
    layer5Anchors: [],
    alibiVerifications: [],
    disputeClaims: {}
  };
}

function emptyActorProfile(actorId: string, tick: number): ActorRiskProfile {
  return {
    actorId,
    score: 0,
    level: 'NOMINAL',
    stepUpRequired: false,
    stepUpSatisfiedTick: null,
    autoRevoked: false,
    contributions: [],
    updatedAtTick: tick
  };
}

function emptyParcelProfile(parcelId: string, tick: number): ParcelRiskProfile {
  return {
    parcelId,
    score: 0,
    level: 'NOMINAL',
    lockState: 'UNLOCKED',
    stepUpRequired: false,
    contributions: [],
    updatedAtTick: tick
  };
}

export function reduceWorkbenchEvent(
  state: WorkbenchState,
  event: DomainEvent
): WorkbenchState {
  const base: WorkbenchState = {
    ...state,
    lastSeq: event.seq,
    lastLogicalTick: event.logicalTick,
    headEventHash: event.eventHash
  };

  switch (event.type) {
    case 'CUSTODY_KEY_PROVISIONED':
      return {
        ...base,
        custodyKeys: {
          ...base.custodyKeys,
          [event.key.keyId]: event.key
        }
      };

    case 'CUSTODY_THRESHOLD_APPROVAL_ADDED': {
      const existing = base.thresholdProposals[event.proposalId];
      const nextProposal: ThresholdProposal = existing
        ? {
            ...existing,
            approvals: [...existing.approvals, event.approval]
          }
        : {
            proposalId: event.proposalId,
            action: event.action,
            targetId: event.targetId,
            requiredApprovals: event.requiredApprovals,
            approvals: [event.approval],
            executed: false,
            createdAtTick: event.logicalTick
          };
      return {
        ...base,
        thresholdProposals: {
          ...base.thresholdProposals,
          [event.proposalId]: nextProposal
        }
      };
    }

    case 'CUSTODY_KEY_ROTATED': {
      const oldKey = base.custodyKeys[event.oldKeyId];
      const updatedKeys: Record<string, CustodyKeyRecord> = {
        ...base.custodyKeys,
        [event.newKey.keyId]: event.newKey
      };
      if (oldKey) {
        updatedKeys[event.oldKeyId] = {
          ...oldKey,
          status: 'ROTATED',
          rotatedAtTick: event.rotatedAtTick,
          successorKeyId: event.newKey.keyId
        };
      }
      return {
        ...base,
        custodyKeys: updatedKeys
      };
    }

    case 'CUSTODY_KEY_REVOKED': {
      const target = base.custodyKeys[event.keyId];
      if (!target) {
        return base;
      }
      return {
        ...base,
        custodyKeys: {
          ...base.custodyKeys,
          [event.keyId]: {
            ...target,
            status: 'COMPROMISED_REVOKED',
            compromisedAtTick: target.compromisedAtTick ?? event.compromisedAtTick,
            revokedAtTick: event.revokedAtTick,
            revocationReason: event.reason
          }
        }
      };
    }

    case 'CUSTODY_KEY_EXPIRED': {
      const target = base.custodyKeys[event.keyId];
      if (!target) {
        return base;
      }
      return {
        ...base,
        custodyKeys: {
          ...base.custodyKeys,
          [event.keyId]: {
            ...target,
            status: 'EXPIRED',
            expiresAtTick: event.expiredAtTick
          }
        }
      };
    }

    case 'DID_DOCUMENT_REGISTERED':
      return {
        ...base,
        didDocuments: {
          ...base.didDocuments,
          [event.didDocument.did]: event.didDocument
        }
      };

    case 'VC_ISSUED':
      return {
        ...base,
        verifiableCredentials: {
          ...base.verifiableCredentials,
          [event.vc.vcId]: event.vc
        }
      };

    case 'OFFCHAIN_EVIDENCE_STORED':
      return {
        ...base,
        offChainEvidence: {
          ...base.offChainEvidence,
          [event.evidence.evidenceCid]: event.evidence
        }
      };

    case 'OFFCHAIN_EVIDENCE_TAMPERED': {
      const existing = base.offChainEvidence[event.evidenceCid];
      if (!existing) {
        return base;
      }
      return {
        ...base,
        offChainEvidence: {
          ...base.offChainEvidence,
          [event.evidenceCid]: {
            ...existing,
            payloadJson: event.tamperedPayloadJson,
            sha256: event.tamperedSha256,
            tampered: true
          }
        }
      };
    }

    case 'SESSION_OPENED':
      return {
        ...base,
        sessions: {
          ...base.sessions,
          [event.session.sessionId]: event.session
        }
      };

    case 'SESSION_CHALLENGE_ISSUED':
      return {
        ...base,
        challenges: {
          ...base.challenges,
          [event.challenge.challengeId]: event.challenge
        }
      };

    case 'SESSION_CHALLENGE_CONSUMED': {
      const existing = base.challenges[event.challengeId];
      return {
        ...base,
        challenges: existing
          ? {
              ...base.challenges,
              [event.challengeId]: {
                ...existing,
                consumed: true
              }
            }
          : base.challenges,
        consumedNonces: base.consumedNonces.includes(event.nonce)
          ? base.consumedNonces
          : [...base.consumedNonces, event.nonce]
      };
    }

    case 'PDP_ACCESS_DECISION_RECORDED':
      return {
        ...base,
        pdpDecisions: [...base.pdpDecisions, event.decision]
      };

    case 'THREAT_SIGNAL_DETECTED': {
      const c = event.contribution;
      const actorPrev = base.actorRiskProfiles[c.actorId] ?? emptyActorProfile(c.actorId, event.logicalTick);
      const nextActor: ActorRiskProfile = {
        ...actorPrev,
        contributions: [...actorPrev.contributions, c],
        updatedAtTick: event.logicalTick
      };

      let nextParcelProfiles = base.parcelRiskProfiles;
      if (c.parcelId) {
        const parcelPrev =
          base.parcelRiskProfiles[c.parcelId] ?? emptyParcelProfile(c.parcelId, event.logicalTick);
        nextParcelProfiles = {
          ...base.parcelRiskProfiles,
          [c.parcelId]: {
            ...parcelPrev,
            contributions: [...parcelPrev.contributions, c],
            updatedAtTick: event.logicalTick
          }
        };
      }

      return {
        ...base,
        actorRiskProfiles: {
          ...base.actorRiskProfiles,
          [c.actorId]: nextActor
        },
        parcelRiskProfiles: nextParcelProfiles
      };
    }

    case 'RISK_SCORE_UPDATED': {
      const actorPrev =
        base.actorRiskProfiles[event.actorId] ?? emptyActorProfile(event.actorId, event.logicalTick);
      const nextActor: ActorRiskProfile = {
        ...actorPrev,
        score: event.actorScore,
        level: event.actorLevel,
        stepUpRequired: event.actorScore >= 40,
        autoRevoked: actorPrev.autoRevoked || event.actorScore >= 90,
        updatedAtTick: event.logicalTick
      };

      let nextParcelProfiles = base.parcelRiskProfiles;
      if (event.parcelId && event.parcelScore !== null && event.parcelLevel !== null) {
        const parcelPrev =
          base.parcelRiskProfiles[event.parcelId] ??
          emptyParcelProfile(event.parcelId, event.logicalTick);
        const lockState: ParcelLockState =
          event.parcelScore >= 70
            ? 'FROZEN_CONTAINMENT'
            : event.parcelScore >= 40
              ? 'STEP_UP_REQUIRED'
              : 'UNLOCKED';
        nextParcelProfiles = {
          ...base.parcelRiskProfiles,
          [event.parcelId]: {
            ...parcelPrev,
            score: event.parcelScore,
            level: event.parcelLevel,
            lockState,
            stepUpRequired: event.parcelScore >= 40,
            updatedAtTick: event.logicalTick
          }
        };
      }

      return {
        ...base,
        actorRiskProfiles: {
          ...base.actorRiskProfiles,
          [event.actorId]: nextActor
        },
        parcelRiskProfiles: nextParcelProfiles,
        parcelLockStates:
          event.parcelId && event.parcelScore !== null
            ? {
                ...base.parcelLockStates,
                [event.parcelId]:
                  event.parcelScore >= 70
                    ? 'FROZEN_CONTAINMENT'
                    : event.parcelScore >= 40
                      ? 'STEP_UP_REQUIRED'
                      : 'UNLOCKED'
              }
            : base.parcelLockStates
      };
    }

    case 'CONTAINMENT_WARN_STEP_UP_REQUIRED': {
      const actorPrev =
        base.actorRiskProfiles[event.actorId] ?? emptyActorProfile(event.actorId, event.logicalTick);
      return {
        ...base,
        actorRiskProfiles: {
          ...base.actorRiskProfiles,
          [event.actorId]: {
            ...actorPrev,
            stepUpRequired: true,
            stepUpSatisfiedTick: null,
            level: actorPrev.score >= 70 ? actorPrev.level : 'WARN',
            updatedAtTick: event.logicalTick
          }
        },
        parcelLockStates: event.parcelId
          ? {
              ...base.parcelLockStates,
              [event.parcelId]:
                base.parcelLockStates[event.parcelId] === 'FROZEN_CONTAINMENT'
                  ? 'FROZEN_CONTAINMENT'
                  : 'STEP_UP_REQUIRED'
            }
          : base.parcelLockStates
      };
    }

    case 'STEP_UP_ATTESTATION_SATISFIED': {
      const actorPrev =
        base.actorRiskProfiles[event.actorId] ?? emptyActorProfile(event.actorId, event.logicalTick);
      const session = base.sessions[event.sessionId];
      return {
        ...base,
        actorRiskProfiles: {
          ...base.actorRiskProfiles,
          [event.actorId]: {
            ...actorPrev,
            stepUpRequired: false,
            stepUpSatisfiedTick: event.logicalTick,
            updatedAtTick: event.logicalTick
          }
        },
        sessions: session
          ? {
              ...base.sessions,
              [event.sessionId]: {
                ...session,
                stepUpVerifiedAtTick: event.logicalTick
              }
            }
          : base.sessions
      };
    }

    case 'PARCEL_QUARANTINED_FROZEN': {
      const parcelPrev =
        base.parcelRiskProfiles[event.parcelId] ??
        emptyParcelProfile(event.parcelId, event.logicalTick);
      return {
        ...base,
        parcelLockStates: {
          ...base.parcelLockStates,
          [event.parcelId]: 'FROZEN_CONTAINMENT'
        },
        parcelRiskProfiles: {
          ...base.parcelRiskProfiles,
          [event.parcelId]: {
            ...parcelPrev,
            score: Math.max(parcelPrev.score, event.score),
            level: parcelPrev.score >= 90 ? 'AUTO_REVOKE' : 'QUARANTINE',
            lockState: 'FROZEN_CONTAINMENT',
            updatedAtTick: event.logicalTick
          }
        }
      };
    }

    case 'OUTBOX_DISPATCH_BLOCKED_BY_CONTAINMENT': {
      const existing = base.outboxRecords[event.outboxId];
      if (!existing) {
        return base;
      }
      return {
        ...base,
        outboxRecords: {
          ...base.outboxRecords,
          [event.outboxId]: {
            ...existing,
            last_error_code: 'ERR_PARCEL_FROZEN_CONTAINMENT',
            last_error_detail: event.reason,
            updated_at_tick: event.logicalTick
          }
        }
      };
    }

    case 'KEY_CREDENTIAL_AUTO_REVOKED': {
      const key = base.custodyKeys[event.keyId];
      const actorPrev =
        base.actorRiskProfiles[event.actorId] ?? emptyActorProfile(event.actorId, event.logicalTick);
      return {
        ...base,
        custodyKeys: key
          ? {
              ...base.custodyKeys,
              [event.keyId]: {
                ...key,
                status: 'COMPROMISED_REVOKED',
                compromisedAtTick: key.compromisedAtTick ?? event.logicalTick,
                revokedAtTick: event.logicalTick,
                revocationReason: event.reason
              }
            }
          : base.custodyKeys,
        actorRiskProfiles: {
          ...base.actorRiskProfiles,
          [event.actorId]: {
            ...actorPrev,
            score: Math.max(actorPrev.score, event.score),
            level: 'AUTO_REVOKE',
            autoRevoked: true,
            updatedAtTick: event.logicalTick
          }
        }
      };
    }

    case 'ACTIVE_SESSIONS_INVALIDATED': {
      const updatedSessions: Record<string, ZeroTrustSession> = {};
      for (const [sid, session] of Object.entries(base.sessions)) {
        updatedSessions[sid] =
          session.actorId === event.actorId && session.active
            ? {
                ...session,
                active: false,
                invalidatedReason: event.reason
              }
            : session;
      }
      return {
        ...base,
        sessions: updatedSessions
      };
    }

    case 'IMMUTABLE_AUDIT_LOG_APPENDED':
      return {
        ...base,
        immutableAuditLog: [...base.immutableAuditLog, event.entry]
      };

    case 'DUAL_CUSTODIAN_RECOVERY_EXECUTED': {
      const parcelPrev =
        base.parcelRiskProfiles[event.parcelId] ??
        emptyParcelProfile(event.parcelId, event.logicalTick);
      const actorPrev =
        base.actorRiskProfiles[event.targetActorId] ??
        emptyActorProfile(event.targetActorId, event.logicalTick);

      return {
        ...base,
        parcelLockStates: {
          ...base.parcelLockStates,
          [event.parcelId]: 'UNLOCKED'
        },
        parcelRiskProfiles: {
          ...base.parcelRiskProfiles,
          [event.parcelId]: {
            ...parcelPrev,
            score: 0,
            level: 'NOMINAL',
            lockState: 'UNLOCKED',
            stepUpRequired: false,
            updatedAtTick: event.logicalTick
          }
        },
        actorRiskProfiles: {
          ...base.actorRiskProfiles,
          [event.targetActorId]: {
            ...actorPrev,
            score: 0,
            level: 'NOMINAL',
            stepUpRequired: false,
            autoRevoked: false,
            updatedAtTick: event.logicalTick
          }
        }
      };
    }

    case 'DUAL_CUSTODIAN_RECOVERY_REJECTED':
      return base;

    case 'COMMITMENT_REGISTERED':
      return {
        ...base,
        commitments: {
          ...base.commitments,
          [event.record.commitmentHex]: event.record
        }
      };

    case 'NULLIFIER_SPENT':
      return {
        ...base,
        spentNullifiers: {
          ...base.spentNullifiers,
          [event.nullifierHex]: {
            nullifierHex: event.nullifierHex,
            parcelId: event.parcelId,
            presentationId: event.presentationId,
            commitmentHex: event.commitmentHex,
            spentAtTick: event.logicalTick
          }
        }
      };

    case 'ZK_PRESENTATION_VERIFIED':
    case 'ZK_PRESENTATION_REJECTED':
      return {
        ...base,
        zkTraces: [...base.zkTraces, event.trace]
      };

    case 'IDEMIX_ENDORSEMENT_CHECKED':
      return {
        ...base,
        idemixBoundaryChecks: [
          ...base.idemixBoundaryChecks,
          {
            seq: event.seq,
            orgMspId: event.orgMspId,
            identityType: event.identityType,
            operation: event.operation,
            allowed: event.allowed,
            detail: event.detail,
            tick: event.logicalTick
          }
        ]
      };

    case 'PARCEL_GENESIS_SEEDED':
      return {
        ...base,
        fabricWorldState: {
          ...base.fabricWorldState,
          [event.parcelId]: {
            parcelId: event.parcelId,
            version: event.version,
            ownerCommitment: event.ownerCommitment,
            payloadHash: event.payloadHash,
            evidenceCid: event.evidenceCid,
            lastTxId: event.txId,
            lastBlockNumber: event.block.blockNumber,
            lifecycleState: 'on_sale',
            updatedAtTick: event.logicalTick
          }
        },
        fabricBlocks: [...base.fabricBlocks, event.block]
      };

    case 'LOCAL_MUTATION_AND_OUTBOX_PERSISTED': {
      const staging: LocalDeedStagingMutation = {
        outbox_id: event.outbox_id,
        idempotency_key: event.idempotency_key,
        parcel_id: event.parcel_id,
        payload_hash: event.payload_hash,
        evidence_cid: event.evidence_cid,
        actor_id: event.actor_id,
        stagedAtTick: event.logicalTick
      };
      const outbox: OutboxRecord = {
        outbox_id: event.outbox_id,
        idempotency_key: event.idempotency_key,
        parcel_id: event.parcel_id,
        payload_hash: event.payload_hash,
        evidence_cid: event.evidence_cid,
        attempt_count: 0,
        lease_expires_at: null,
        status: 'PENDING',
        actor_id: event.actor_id,
        signing_key_id: event.signing_key_id,
        new_owner_commitment: event.new_owner_commitment,
        nullifier_hex: event.nullifier_hex,
        worker_id: null,
        next_retry_at: null,
        max_attempts: event.max_attempts,
        endorsements: [],
        read_set: [],
        write_set: null,
        ordered_tx_id: null,
        committed_block_number: null,
        committed_tx_id: null,
        last_error_code: null,
        last_error_detail: null,
        created_at_tick: event.logicalTick,
        updated_at_tick: event.logicalTick
      };
      return {
        ...base,
        localDeedStaging: {
          ...base.localDeedStaging,
          [event.outbox_id]: staging
        },
        outboxRecords: {
          ...base.outboxRecords,
          [event.outbox_id]: outbox
        },
        outboxByIdempotencyKey: {
          ...base.outboxByIdempotencyKey,
          [event.idempotency_key]: event.outbox_id
        }
      };
    }

    case 'OUTBOX_LEASE_ACQUIRED': {
      const existing = base.outboxRecords[event.outbox_id];
      if (!existing) {
        return base;
      }
      return {
        ...base,
        outboxRecords: {
          ...base.outboxRecords,
          [event.outbox_id]: {
            ...existing,
            status: 'DISPATCHING',
            worker_id: event.worker_id,
            attempt_count: event.attempt_count,
            lease_expires_at: event.lease_expires_at,
            next_retry_at: null,
            updated_at_tick: event.logicalTick
          }
        }
      };
    }

    case 'OUTBOX_LEASE_EXPIRED_RECLAIMED': {
      const existing = base.outboxRecords[event.outbox_id];
      if (!existing) {
        return base;
      }
      return {
        ...base,
        outboxRecords: {
          ...base.outboxRecords,
          [event.outbox_id]: {
            ...existing,
            status: 'DISPATCHING',
            worker_id: event.reclaimed_by_worker_id,
            attempt_count: event.attempt_count,
            lease_expires_at: event.lease_expires_at,
            updated_at_tick: event.logicalTick
          }
        }
      };
    }

    case 'FABRIC_TX_ENDORSED': {
      const existing = base.outboxRecords[event.outbox_id];
      if (!existing) {
        return base;
      }
      return {
        ...base,
        outboxRecords: {
          ...base.outboxRecords,
          [event.outbox_id]: {
            ...existing,
            status: 'ENDORSED',
            read_set: event.read_set,
            write_set: event.write_set,
            endorsements: event.endorsements,
            last_error_code: null,
            last_error_detail: null,
            updated_at_tick: event.logicalTick
          }
        }
      };
    }

    case 'FABRIC_TX_ENDORSEMENT_REJECTED': {
      const existing = base.outboxRecords[event.outbox_id];
      if (!existing) {
        return base;
      }
      return {
        ...base,
        outboxRecords: {
          ...base.outboxRecords,
          [event.outbox_id]: {
            ...existing,
            status: 'ENDORSEMENT_REJECTED',
            lease_expires_at: null,
            last_error_code: event.error_code,
            last_error_detail: event.detail,
            updated_at_tick: event.logicalTick
          }
        }
      };
    }

    case 'FABRIC_TX_ORDERED': {
      const existing = base.outboxRecords[event.outbox_id];
      if (!existing) {
        return base;
      }
      return {
        ...base,
        outboxRecords: {
          ...base.outboxRecords,
          [event.outbox_id]: {
            ...existing,
            status: 'ORDERED',
            ordered_tx_id: event.ordered_tx_id,
            updated_at_tick: event.logicalTick
          }
        }
      };
    }

    case 'FABRIC_BLOCK_COMMITTED': {
      const existing = base.outboxRecords[event.outbox_id];
      const nextWorldState = { ...base.fabricWorldState };
      let committedTxId = existing?.committed_tx_id ?? null;

      for (const tx of event.block.transactions) {
        if (tx.valid) {
          committedTxId = tx.txId;
          const prevParcel = nextWorldState[tx.parcelId];
          nextWorldState[tx.parcelId] = {
            parcelId: tx.parcelId,
            version: tx.writeSet.nextVersion,
            ownerCommitment: tx.writeSet.ownerCommitment,
            payloadHash: tx.writeSet.payloadHash,
            evidenceCid: tx.writeSet.evidenceCid,
            lastTxId: tx.txId,
            lastBlockNumber: event.block.blockNumber,
            lifecycleState:
              prevParcel?.lifecycleState === 'contested_hold' ||
              prevParcel?.lifecycleState === 'voided_reversal'
                ? prevParcel.lifecycleState
                : 'transferred',
            ...(prevParcel?.contractId ? { contractId: prevParcel.contractId } : {}),
            updatedAtTick: event.logicalTick
          };
        }
      }

      return {
        ...base,
        fabricWorldState: nextWorldState,
        fabricBlocks: [...base.fabricBlocks, event.block],
        committedIdempotencyKeys: {
          ...base.committedIdempotencyKeys,
          [event.idempotency_key]: {
            blockNumber: event.block.blockNumber,
            txId: committedTxId ?? `tx-${event.block.blockNumber}`
          }
        },
        outboxRecords: existing
          ? {
              ...base.outboxRecords,
              [event.outbox_id]: {
                ...existing,
                status: 'COMMITTED',
                lease_expires_at: null,
                committed_block_number: event.block.blockNumber,
                committed_tx_id: committedTxId,
                last_error_code: null,
                last_error_detail: null,
                updated_at_tick: event.logicalTick
              }
            }
          : base.outboxRecords
      };
    }

    case 'FABRIC_TX_MVCC_CONFLICT': {
      const existing = base.outboxRecords[event.outbox_id];
      if (!existing) {
        return base;
      }
      return {
        ...base,
        outboxRecords: {
          ...base.outboxRecords,
          [event.outbox_id]: {
            ...existing,
            status: 'MVCC_CONFLICT',
            lease_expires_at: null,
            last_error_code: 'MVCC_READ_CONFLICT',
            last_error_detail: event.detail,
            updated_at_tick: event.logicalTick
          }
        }
      };
    }

    case 'OUTBOX_RETRY_SCHEDULED': {
      const existing = base.outboxRecords[event.outbox_id];
      if (!existing) {
        return base;
      }
      return {
        ...base,
        outboxRecords: {
          ...base.outboxRecords,
          [event.outbox_id]: {
            ...existing,
            status: 'RETRY_BACKOFF',
            lease_expires_at: null,
            next_retry_at: event.next_retry_at,
            last_error_code: event.error_code,
            last_error_detail: event.detail,
            updated_at_tick: event.logicalTick
          }
        }
      };
    }

    case 'OUTBOX_DEAD_LETTERED': {
      const existing = base.outboxRecords[event.outbox_id];
      if (!existing) {
        return base;
      }
      return {
        ...base,
        outboxRecords: {
          ...base.outboxRecords,
          [event.outbox_id]: {
            ...existing,
            status: 'DEAD_LETTER',
            lease_expires_at: null,
            last_error_code: event.error_code,
            last_error_detail: event.detail,
            updated_at_tick: event.logicalTick
          }
        }
      };
    }

    case 'OUTBOX_IDEMPOTENT_RECONCILED': {
      const existing = base.outboxRecords[event.outbox_id];
      if (!existing) {
        return base;
      }
      return {
        ...base,
        outboxRecords: {
          ...base.outboxRecords,
          [event.outbox_id]: {
            ...existing,
            status: 'COMMITTED',
            lease_expires_at: null,
            committed_block_number: event.committed_block_number,
            committed_tx_id: event.committed_tx_id,
            last_error_code: null,
            last_error_detail: 'Reconciled idempotently from committed Fabric block',
            updated_at_tick: event.logicalTick
          }
        }
      };
    }

    case 'LAYER5_MERKLE_ANCHOR_COMMITTED':
      return {
        ...base,
        layer5Anchors: [...base.layer5Anchors, event.anchor]
      };

    case 'LAYER5_ALIBI_PROOF_CHECKED':
      return {
        ...base,
        alibiVerifications: [...base.alibiVerifications, event.result]
      };

    case 'PARCEL_LIFECYCLE_TRANSITIONED': {
      const existingParcel = base.fabricWorldState[event.parcelId];
      if (!existingParcel) {
        return base;
      }
      return {
        ...base,
        fabricWorldState: {
          ...base.fabricWorldState,
          [event.parcelId]: {
            ...existingParcel,
            lifecycleState: event.toState,
            ...(event.contractId ? { contractId: event.contractId } : {}),
            updatedAtTick: event.logicalTick
          }
        }
      };
    }

    case 'DISPUTE_CLAIM_FILED':
      return {
        ...base,
        disputeClaims: {
          ...base.disputeClaims,
          [event.claim.claimId]: event.claim
        }
      };

    case 'DISPUTE_CLAIM_RESOLVED': {
      const existingClaim = base.disputeClaims[event.claimId];
      if (!existingClaim) {
        return base;
      }
      return {
        ...base,
        disputeClaims: {
          ...base.disputeClaims,
          [event.claimId]: {
            ...existingClaim,
            status: event.nextStatus
          }
        }
      };
    }

    case 'VOIDED_BY_COURT_ORDER': {
      const existingParcel = base.fabricWorldState[event.parcelId];
      if (!existingParcel) {
        return base;
      }
      return {
        ...base,
        fabricWorldState: {
          ...base.fabricWorldState,
          [event.parcelId]: {
            ...existingParcel,
            lifecycleState: 'voided_reversal',
            courtOrderRef: event.courtOrderRef,
            updatedAtTick: event.logicalTick
          }
        }
      };
    }

    case 'DISPUTE_CLAIM_STAGE_TRANSITIONED': {
      const existingClaim = base.disputeClaims[event.claimId];
      if (!existingClaim) {
        return base;
      }
      const nextStatus =
        event.toStage === 'HANDLED'
          ? 'RESOLVED'
          : event.toStage === 'CANCELED'
            ? 'VOIDED'
            : event.toStage === 'PROCESSING'
              ? 'UNDER_REVIEW'
              : 'OPEN';
      return {
        ...base,
        disputeClaims: {
          ...base.disputeClaims,
          [event.claimId]: {
            ...existingClaim,
            claimStage: event.toStage,
            status: nextStatus
          }
        }
      };
    }

    case 'PARCEL_LIEN_UPDATED': {
      const existingParcel = base.fabricWorldState[event.parcelId];
      if (!existingParcel) {
        return base;
      }
      return {
        ...base,
        fabricWorldState: {
          ...base.fabricWorldState,
          [event.parcelId]: {
            ...existingParcel,
            encumbranceCount: event.encumbranceCount,
            collateralLocked: event.collateralLocked,
            ...(event.lienHolderDid ? { lienHolderDid: event.lienHolderDid } : {}),
            updatedAtTick: event.logicalTick
          }
        }
      };
    }
  }
}
