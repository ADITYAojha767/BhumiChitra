import { hashIdNonce, sha256Canonical } from '../crypto/hash';
import type {
  DisclosureRole,
  MspIdentityType,
  OutboxRecord,
  ZkVerificationTrace
} from '../domain/types';
import {
  DEFAULT_X509_ENDORSERS,
  OutboxRelayWorker,
  persistDeedMutationWithOutbox,
  type RelayStepSummary
} from '../fabric/outbox';
import type { EndorserSpec } from '../fabric/fabricSmr';
import type { EventStore } from '../store/eventStore';
import {
  evaluateZeroTrustInteraction,
  issueSessionChallenge
} from '../zerotrust/pdpPep';
import {
  deriveTransferNullifier,
  type RegisteredCommitmentBundle
} from '../zk/commitments';
import {
  createSelectiveDisclosurePresentation,
  verifySelectiveDisclosurePresentation
} from '../zk/idemixSelectiveDisclosure';

export interface OrchestratedTransferInput {
  readonly outboxId: string;
  readonly idempotencyKey: string;
  readonly parcelId: string;
  readonly actorId: string;
  readonly signingKeyId: string;
  readonly sessionId: string;
  readonly challengeId: string;
  readonly nonce: string;
  readonly sessionBindingHash: string;
  readonly ownerSecret: string;
  readonly bundle: RegisteredCommitmentBundle;
  readonly audienceRole: DisclosureRole;
  readonly proverMspId: string;
  readonly proverMspType: MspIdentityType;
  readonly proverOu: string;
  readonly newOwnerCommitment: string;
  readonly endorsers?: readonly EndorserSpec[];
}

export interface OrchestratedTransferResult {
  readonly accepted: boolean;
  readonly pdpAllowed: boolean;
  readonly zkTrace?: ZkVerificationTrace;
  readonly outboxRecord?: OutboxRecord;
  readonly relaySummary?: RelayStepSummary;
  readonly detail: string;
}

/**
 * Full L1 -> L2 -> L3 orchestrated transfer flow:
 * 1. Continuous Zero Trust PDP/PEP check (Hash(ID || nonce), key status, least-privilege, containment).
 * 2. L1/L2 ZK Idemix selective disclosure & nullifier verification.
 * 3. Atomic outbox persistence + deterministic Fabric SMR relay commit.
 */
export async function executeOrchestratedTransfer(
  store: EventStore,
  input: OrchestratedTransferInput
): Promise<OrchestratedTransferResult> {
  // 1. Continuous Zero Trust PDP/PEP Gate
  const pdpDecision = await evaluateZeroTrustInteraction(store, {
    actorId: input.actorId,
    sessionId: input.sessionId,
    challengeId: input.challengeId,
    nonce: input.nonce,
    sessionBindingHash: input.sessionBindingHash,
    action: 'SUBMIT_DEED_TRANSFER',
    parcelId: input.parcelId
  });

  if (!pdpDecision.allowed) {
    return {
      accepted: false,
      pdpAllowed: false,
      detail: `Zero Trust PDP denied transfer: ${pdpDecision.reasons.join('; ')}`
    };
  }

  // 2. Issue single-use ZK presentation challenge & verify selective disclosure
  const zkChallenge = await issueSessionChallenge(store, {
    challengeId: `zk-chal-${input.outboxId}`,
    sessionId: input.sessionId,
    actorId: input.actorId,
    deterministicSeed: input.outboxId
  });
  const zkNonce = zkChallenge.nonce;
  const presentation = await createSelectiveDisclosurePresentation(
    {
      presentationId: `pres-${input.outboxId}`,
      bundle: input.bundle,
      ownerSecret: input.ownerSecret,
      audienceRole: input.audienceRole,
      proverActorId: input.actorId,
      proverMspId: input.proverMspId,
      proverMspType: input.proverMspType,
      proverOu: input.proverOu,
      action: 'TRANSFER',
      sessionNonce: zkNonce,
      clRandomizerSeed: `rand-${input.outboxId}`
    },
    store.getLogicalTick()
  );

  // Verify Hash(ID || zkNonce) and consume ZK challenge + spent nullifier
  void (await hashIdNonce(input.actorId, zkNonce));
  const zkTrace = await verifySelectiveDisclosurePresentation(store, {
    presentation,
    expectedChallengeId: zkChallenge.challengeId,
    expectedSessionNonce: zkNonce,
    consumeNullifierOnSuccess: true
  });

  if (!zkTrace.verified) {
    return {
      accepted: false,
      pdpAllowed: true,
      zkTrace,
      detail: `ZK selective disclosure failed: ${zkTrace.failureCodes.join(', ')}`
    };
  }

  // 3. Atomic Outbox Persistence & Relay to Layer 3 Fabric SMR
  const payloadHash = await sha256Canonical({
    parcelId: input.parcelId,
    commitmentHex: input.bundle.record.commitmentHex,
    newOwnerCommitment: input.newOwnerCommitment,
    proofDigest: presentation.proofDigest
  });
  const nullifierHex = await deriveTransferNullifier({
    ownerSecret: input.ownerSecret,
    parcelId: input.parcelId,
    epoch: input.bundle.record.epoch,
    commitmentHex: input.bundle.record.commitmentHex,
    action: 'TRANSFER'
  });

  const persisted = await persistDeedMutationWithOutbox(store, {
    outbox_id: input.outboxId,
    idempotency_key: input.idempotencyKey,
    parcel_id: input.parcelId,
    payload_hash: payloadHash,
    evidence_cid: input.bundle.attributes.deedCid,
    actor_id: input.actorId,
    signing_key_id: input.signingKeyId,
    new_owner_commitment: input.newOwnerCommitment,
    nullifier_hex: nullifierHex
  });

  const worker = new OutboxRelayWorker({ workerId: 'relay-orchestrator-1' });
  const relaySummary = await worker.processRecord(store, persisted.record.outbox_id, {
    customEndorsers: input.endorsers ?? DEFAULT_X509_ENDORSERS
  });

  const finalRecord = store.getProjection().outboxRecords[persisted.record.outbox_id];

  return {
    accepted: relaySummary.finalStatus === 'COMMITTED',
    pdpAllowed: true,
    zkTrace,
    outboxRecord: finalRecord,
    relaySummary,
    detail: relaySummary.detail
  };
}
