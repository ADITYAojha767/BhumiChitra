import { hashIdNonce, sha256Canonical, sha256Hex } from '../crypto/hash';
import type { ParcelDeedAttributes } from '../domain/types';
import {
  endorseOutboxTransaction,
  orderOutboxTransaction,
  commitOrderedOutboxTransaction,
  seedFabricParcelGenesis
} from '../fabric/fabricSmr';
import {
  DEFAULT_X509_ENDORSERS,
  OutboxRelayWorker,
  persistDeedMutationWithOutbox
} from '../fabric/outbox';
import {
  issueVerifiableCredential,
  provisionCustodyKey,
  registerDidDocument,
  revokeCompromisedKey,
  storeOffChainEvidence
} from '../layers/layer4KeyCustody';
import {
  anchorCommittedBlocks,
  generateAlibiProof,
  verifyAlibiProof
} from '../layers/layer5Anchoring';
import { executeOrchestratedTransfer } from '../layers/orchestrator';
import {
  evaluateCustodyDesync,
  evaluateReplayBurst,
  evaluateVelocityAnomaly
} from '../zerotrust/anomalyDetector';
import {
  evaluateZeroTrustInteraction,
  issueSessionChallenge,
  openZeroTrustSession
} from '../zerotrust/pdpPep';
import {
  executeDualCustodianRecovery,
  recordThreatAndEnforceContainment
} from '../zerotrust/trustEngine';
import {
  deriveTransferNullifier,
  registerParcelCommitment,
  type RegisteredCommitmentBundle
} from '../zk/commitments';
import type { EventStore } from './eventStore';

export interface WorkbenchBootstrapContext {
  readonly parcelId: string;
  readonly secondParcelId: string;
  readonly ownerSecret: string;
  readonly actorId: string;
  readonly actorKeyId: string;
  readonly actorSessionId: string;
  readonly custodianAId: string;
  readonly custodianASessionId: string;
  readonly custodianBId: string;
  readonly custodianBSessionId: string;
  readonly bundle: RegisteredCommitmentBundle;
  readonly encumberedBundle: RegisteredCommitmentBundle;
}

export async function initializeGenesisWorkbench(
  store: EventStore
): Promise<WorkbenchBootstrapContext> {
  store.advanceTick(1);

  // Layer 4 Custody Keys: X.509 MSP endorsers, Idemix client, Registrar primary signer, Dual Custodians
  await provisionCustodyKey(store, {
    keyId: 'key-registrar-x509-v1',
    ownerActorId: 'org:registrar-endorser',
    orgMspId: 'RegistrarOrgMSP',
    mspIdentityType: 'X509_MSP',
    custodyRole: 'MSP_CA_ADMIN',
    actorRole: 'REGISTRAR'
  });
  await provisionCustodyKey(store, {
    keyId: 'key-survey-x509-v1',
    ownerActorId: 'org:survey-endorser',
    orgMspId: 'SurveyOrgMSP',
    mspIdentityType: 'X509_MSP',
    custodyRole: 'ANCHOR_WITNESS',
    actorRole: 'REGISTRAR'
  });

  const actorId = 'actor:registrar-clerk-01';
  const actorKeyId = 'key-clerk-x509-v1';
  await provisionCustodyKey(store, {
    keyId: actorKeyId,
    ownerActorId: actorId,
    orgMspId: 'RegistrarOrgMSP',
    mspIdentityType: 'X509_MSP',
    custodyRole: 'PRIMARY_SIGNER',
    actorRole: 'REGISTRAR'
  });

  await provisionCustodyKey(store, {
    keyId: 'key-citizen-idemix-v1',
    ownerActorId: 'actor:citizen-prover-01',
    orgMspId: 'CitizenIdemixMSP',
    mspIdentityType: 'IDEMIX_MSP',
    custodyRole: 'PRIMARY_SIGNER',
    actorRole: 'BUYER'
  });

  const custodianAId = 'custodian:alpha';
  const custodianBId = 'custodian:beta';
  await provisionCustodyKey(store, {
    keyId: 'key-custodian-a-v1',
    ownerActorId: custodianAId,
    orgMspId: 'CustodianOrgMSP',
    mspIdentityType: 'X509_MSP',
    custodyRole: 'CUSTODIAN_A',
    actorRole: 'CUSTODIAN'
  });
  await provisionCustodyKey(store, {
    keyId: 'key-custodian-b-v1',
    ownerActorId: custodianBId,
    orgMspId: 'CustodianOrgMSP',
    mspIdentityType: 'X509_MSP',
    custodyRole: 'CUSTODIAN_B',
    actorRole: 'CUSTODIAN'
  });

  // Layer 1 DIDs
  await registerDidDocument(store, {
    did: 'did:bhumi:registrar-clerk-01',
    controllerActorId: actorId,
    activeKeyIds: [actorKeyId],
    orgMspId: 'RegistrarOrgMSP',
    mspIdentityType: 'X509_MSP'
  });
  await registerDidDocument(store, {
    did: 'did:bhumi:citizen-prover-01',
    controllerActorId: 'actor:citizen-prover-01',
    activeKeyIds: ['key-citizen-idemix-v1'],
    orgMspId: 'CitizenIdemixMSP',
    mspIdentityType: 'IDEMIX_MSP'
  });

  // Layer 1 Off-Chain Evidence + VCs
  const parcelId = 'PARCEL-KA-101';
  const evidence1 = await storeOffChainEvidence(store, {
    parcelId,
    surveyBoundaryGeoJson: {
      type: 'Polygon',
      coordinates: [
        [77.5946, 12.9716],
        [77.5952, 12.9716],
        [77.5952, 12.9721],
        [77.5946, 12.9721]
      ]
    },
    parcelAreaSqm: 1250,
    deedTitleText: 'Bhumi Chitra Clear Freehold Title Deed PARCEL-KA-101'
  });

  await issueVerifiableCredential(store, {
    vcId: 'vc-survey-101',
    issuerDid: 'did:bhumi:registrar-clerk-01',
    subjectDid: 'did:bhumi:citizen-prover-01',
    parcelId,
    credentialType: 'SURVEY_RECORD_VC',
    evidenceCid: evidence1.evidenceCid,
    evidenceSha256: evidence1.sha256
  });

  const secondParcelId = 'PARCEL-KA-202';
  const evidence2 = await storeOffChainEvidence(store, {
    parcelId: secondParcelId,
    surveyBoundaryGeoJson: {
      type: 'Polygon',
      coordinates: [
        [77.601, 12.98],
        [77.602, 12.98],
        [77.602, 12.981],
        [77.601, 12.981]
      ]
    },
    parcelAreaSqm: 980,
    deedTitleText: 'Bhumi Chitra Encumbered Deed PARCEL-KA-202'
  });

  const ownerSecret = 'owner-secret-ka-101-kaveri';
  const attrs1: ParcelDeedAttributes = {
    parcelId,
    surveyBoundaryHash: evidence1.surveyBoundaryHash,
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
    deedCid: evidence1.evidenceCid
  };

  const bundle = await registerParcelCommitment(store, {
    commitmentId: 'comm-ka-101-v1',
    ownerSecret,
    blindingSalt: 'salt-ka-101-genesis',
    epoch: 1,
    attributes: attrs1,
    actorId
  });

  const encumberedAttrs: ParcelDeedAttributes = {
    parcelId: secondParcelId,
    surveyBoundaryHash: evidence2.surveyBoundaryHash,
    parcelAreaSqm: 980,
    zoningClass: 'COMMERCIAL_C1',
    ownershipClaim: 'MORTGAGED_TITLE',
    ownerLegalName: 'Vikram Hegde',
    ownerGovId: 'GOV-ID-4410-KA',
    lienFreeStatus: false,
    encumbranceCount: 1,
    taxClearanceValid: true,
    taxPayerTin: 'TIN-KA-55120',
    assessedValuationInr: 22000000,
    deedCid: evidence2.evidenceCid
  };

  const encumberedBundle = await registerParcelCommitment(store, {
    commitmentId: 'comm-ka-202-v1',
    ownerSecret: 'owner-secret-ka-202',
    blindingSalt: 'salt-ka-202-genesis',
    epoch: 1,
    attributes: encumberedAttrs,
    actorId
  });

  // Layer 3 Fabric Genesis Blocks
  await seedFabricParcelGenesis(store, {
    parcelId,
    ownerCommitment: bundle.record.commitmentHex,
    payloadHash: evidence1.sha256,
    evidenceCid: evidence1.evidenceCid
  });
  await seedFabricParcelGenesis(store, {
    parcelId: secondParcelId,
    ownerCommitment: encumberedBundle.record.commitmentHex,
    payloadHash: evidence2.sha256,
    evidenceCid: evidence2.evidenceCid
  });

  // Layer 2 Zero Trust Sessions
  const actorSessionId = 'sess-clerk-01';
  await openZeroTrustSession(store, {
    sessionId: actorSessionId,
    actorId,
    keyId: actorKeyId,
    actorRole: 'REGISTRAR',
    mspIdentityType: 'X509_MSP'
  });
  const custodianASessionId = 'sess-custodian-a';
  await openZeroTrustSession(store, {
    sessionId: custodianASessionId,
    actorId: custodianAId,
    keyId: 'key-custodian-a-v1',
    actorRole: 'CUSTODIAN',
    mspIdentityType: 'X509_MSP'
  });
  const custodianBSessionId = 'sess-custodian-b';
  await openZeroTrustSession(store, {
    sessionId: custodianBSessionId,
    actorId: custodianBId,
    keyId: 'key-custodian-b-v1',
    actorRole: 'CUSTODIAN',
    mspIdentityType: 'X509_MSP'
  });

  return {
    parcelId,
    secondParcelId,
    ownerSecret,
    actorId,
    actorKeyId,
    actorSessionId,
    custodianAId,
    custodianASessionId,
    custodianBId,
    custodianBSessionId,
    bundle,
    encumberedBundle
  };
}

/**
 * Guided Scenario 1: Happy Path + Layer 5 Merkle Anchor + Post-Compromise Alibi Proof
 */
export async function runScenarioHappyPathAndAlibi(
  store: EventStore
): Promise<WorkbenchBootstrapContext> {
  const ctx = await initializeGenesisWorkbench(store);
  store.advanceTick(1);

  const challenge = await issueSessionChallenge(store, {
    challengeId: 'chal-happy-1',
    sessionId: ctx.actorSessionId,
    actorId: ctx.actorId,
    deterministicSeed: 'happy-1'
  });
  const bindingHash = await hashIdNonce(ctx.actorId, challenge.nonce);
  const newOwnerCommitment = await sha256Hex('NEW_OWNER:buyer-meera-2026');

  const transfer = await executeOrchestratedTransfer(store, {
    outboxId: 'outbox-happy-1',
    idempotencyKey: 'idem-happy-1',
    parcelId: ctx.parcelId,
    actorId: ctx.actorId,
    signingKeyId: ctx.actorKeyId,
    sessionId: ctx.actorSessionId,
    challengeId: challenge.challengeId,
    nonce: challenge.nonce,
    sessionBindingHash: bindingHash,
    ownerSecret: ctx.ownerSecret,
    bundle: ctx.bundle,
    audienceRole: 'BUYER',
    proverMspId: 'CitizenIdemixMSP',
    proverMspType: 'IDEMIX_MSP',
    proverOu: 'citizen-buyer',
    newOwnerCommitment
  });

  store.advanceTick(1);
  await anchorCommittedBlocks(store);

  const txId = transfer.outboxRecord?.committed_tx_id;
  if (txId) {
    const alibi = await generateAlibiProof(store, txId);
    store.advanceTick(2);
    await revokeCompromisedKey(store, {
      keyId: ctx.actorKeyId,
      compromisedAtTick: store.getLogicalTick(),
      reason: 'Post-anchor HSM leak simulation (Scenario 1)'
    });
    store.advanceTick(1);
    await verifyAlibiProof(store, alibi);
  }

  return ctx;
}

/**
 * Guided Scenario 2: Replay Attack -> Quarantine (FROZEN_CONTAINMENT) -> Auto-Revoke -> Dual-Custodian Recovery
 */
export async function runScenarioReplayQuarantineRevokeRecovery(
  store: EventStore
): Promise<WorkbenchBootstrapContext> {
  const ctx = await initializeGenesisWorkbench(store);
  store.advanceTick(1);

  // Queue a pending outbox transfer so we can prove FROZEN_CONTAINMENT blocks its dispatch
  const nullifierHex = await deriveTransferNullifier({
    ownerSecret: ctx.ownerSecret,
    parcelId: ctx.parcelId,
    epoch: 1,
    commitmentHex: ctx.bundle.record.commitmentHex,
    action: 'TRANSFER'
  });
  await persistDeedMutationWithOutbox(store, {
    outbox_id: 'outbox-blocked-by-freeze',
    idempotency_key: 'idem-blocked-by-freeze',
    parcel_id: ctx.parcelId,
    payload_hash: await sha256Canonical({ parcelId: ctx.parcelId, pending: true }),
    evidence_cid: ctx.bundle.attributes.deedCid,
    actor_id: ctx.actorId,
    signing_key_id: ctx.actorKeyId,
    new_owner_commitment: await sha256Hex('NEW_OWNER:pending-freeze-test'),
    nullifier_hex: nullifierHex
  });

  // 1. REPLAY_BURST (+45) -> crosses >= 40 WARN (Step-up required)
  await recordThreatAndEnforceContainment(
    store,
    evaluateReplayBurst(store, {
      actorId: ctx.actorId,
      parcelId: ctx.parcelId,
      reusedToken: 'nonce-replay-0xdeadbeef',
      attemptCountInWindow: 2
    })
  );

  store.advanceTick(1);

  // 2. VELOCITY_ANOMALY (+35 -> 80) -> crosses >= 70 QUARANTINE (FROZEN_CONTAINMENT)
  await recordThreatAndEnforceContainment(
    store,
    evaluateVelocityAnomaly(store, {
      actorId: ctx.actorId,
      parcelId: ctx.parcelId,
      transfersInWindow: 3,
      windowTicks: 2
    })
  );

  // Attempt outbox dispatch while FROZEN_CONTAINMENT -> explicitly blocked
  const worker = new OutboxRelayWorker({ workerId: 'relay-containment-check' });
  await worker.processRecord(store, 'outbox-blocked-by-freeze');

  store.advanceTick(1);

  // 3. CUSTODY_DESYNC (+45 -> 100) -> crosses >= 90 AUTO_REVOKE
  await recordThreatAndEnforceContainment(
    store,
    evaluateCustodyDesync(store, {
      actorId: ctx.actorId,
      parcelId: ctx.parcelId,
      keyId: ctx.actorKeyId,
      reason: 'Unauthorized key material reuse detected after containment freeze'
    })
  );

  store.advanceTick(1);

  // 4. Reject single-custodian unfreeze attempt
  const chalA1 = await issueSessionChallenge(store, {
    challengeId: 'chal-cust-a-single',
    sessionId: ctx.custodianASessionId,
    actorId: ctx.custodianAId,
    deterministicSeed: 'single'
  });
  await executeDualCustodianRecovery(store, {
    parcelId: ctx.parcelId,
    targetActorId: ctx.actorId,
    custodians: [
      {
        custodianId: ctx.custodianAId,
        sessionId: ctx.custodianASessionId,
        challengeId: chalA1.challengeId,
        nonce: chalA1.nonce,
        sessionBindingHash: await hashIdNonce(ctx.custodianAId, chalA1.nonce)
      }
    ],
    reason: 'Attempted single-custodian bypass'
  });

  // 5. Execute valid Dual-Custodian Recovery
  const chalA2 = await issueSessionChallenge(store, {
    challengeId: 'chal-cust-a-dual',
    sessionId: ctx.custodianASessionId,
    actorId: ctx.custodianAId,
    deterministicSeed: 'dual-a'
  });
  const chalB2 = await issueSessionChallenge(store, {
    challengeId: 'chal-cust-b-dual',
    sessionId: ctx.custodianBSessionId,
    actorId: ctx.custodianBId,
    deterministicSeed: 'dual-b'
  });

  await executeDualCustodianRecovery(store, {
    parcelId: ctx.parcelId,
    targetActorId: ctx.actorId,
    custodians: [
      {
        custodianId: ctx.custodianAId,
        sessionId: ctx.custodianASessionId,
        challengeId: chalA2.challengeId,
        nonce: chalA2.nonce,
        sessionBindingHash: await hashIdNonce(ctx.custodianAId, chalA2.nonce)
      },
      {
        custodianId: ctx.custodianBId,
        sessionId: ctx.custodianBSessionId,
        challengeId: chalB2.challengeId,
        nonce: chalB2.nonce,
        sessionBindingHash: await hashIdNonce(ctx.custodianBId, chalB2.nonce)
      }
    ],
    reason: 'Verified dual-custodian forensic sign-off after key rotation'
  });

  // Verify PDP interaction with revoked actor key still remains denied
  const revokedChal = await issueSessionChallenge(store, {
    challengeId: 'chal-revoked-probe',
    sessionId: ctx.actorSessionId,
    actorId: ctx.actorId,
    deterministicSeed: 'probe'
  });
  await evaluateZeroTrustInteraction(store, {
    actorId: ctx.actorId,
    sessionId: ctx.actorSessionId,
    challengeId: revokedChal.challengeId,
    nonce: revokedChal.nonce,
    sessionBindingHash: await hashIdNonce(ctx.actorId, revokedChal.nonce),
    action: 'SUBMIT_DEED_TRANSFER',
    parcelId: ctx.parcelId
  });

  return ctx;
}

/**
 * Guided Scenario 3: Outbox Crash Recovery + Concurrent MVCC Race
 */
export async function runScenarioOutboxCrashAndMvccRace(
  store: EventStore
): Promise<WorkbenchBootstrapContext> {
  const ctx = await initializeGenesisWorkbench(store);
  store.advanceTick(1);

  const nullifier1 = await sha256Hex('NULLIFIER:race-1');
  const nullifier2 = await sha256Hex('NULLIFIER:race-2');

  await persistDeedMutationWithOutbox(store, {
    outbox_id: 'outbox-race-winner',
    idempotency_key: 'idem-race-winner',
    parcel_id: ctx.parcelId,
    payload_hash: await sha256Canonical({ parcelId: ctx.parcelId, buyer: 'Buyer-A' }),
    evidence_cid: ctx.bundle.attributes.deedCid,
    actor_id: ctx.actorId,
    signing_key_id: ctx.actorKeyId,
    new_owner_commitment: await sha256Hex('OWNER:Buyer-A'),
    nullifier_hex: nullifier1
  });

  await persistDeedMutationWithOutbox(store, {
    outbox_id: 'outbox-race-loser',
    idempotency_key: 'idem-race-loser',
    parcel_id: ctx.parcelId,
    payload_hash: await sha256Canonical({ parcelId: ctx.parcelId, buyer: 'Buyer-B' }),
    evidence_cid: ctx.bundle.attributes.deedCid,
    actor_id: ctx.actorId,
    signing_key_id: ctx.actorKeyId,
    new_owner_commitment: await sha256Hex('OWNER:Buyer-B'),
    nullifier_hex: nullifier2
  });

  // Worker A leases outbox-race-winner and crashes mid-dispatch
  const workerA = new OutboxRelayWorker({ workerId: 'worker-A', leaseDurationTicks: 4 });
  await workerA.processRecord(store, 'outbox-race-winner', {
    crashAfterPhase: 'DISPATCHING'
  });

  // Meanwhile, outbox-race-loser is endorsed at ReadSet version 1 and ordered before winner recovers
  const loserRecord = store.getProjection().outboxRecords['outbox-race-loser']!;
  await store.append(
    {
      type: 'OUTBOX_LEASE_ACQUIRED',
      layer: 'L2_ZERO_TRUST_OUTBOX',
      outbox_id: loserRecord.outbox_id,
      worker_id: 'worker-race-endorser',
      attempt_count: 1,
      lease_expires_at: store.getLogicalTick() + 10
    },
    { actorId: ctx.actorId, parcelId: ctx.parcelId }
  );
  await endorseOutboxTransaction(
    store,
    store.getProjection().outboxRecords['outbox-race-loser']!,
    DEFAULT_X509_ENDORSERS
  );
  await orderOutboxTransaction(
    store,
    store.getProjection().outboxRecords['outbox-race-loser']!
  );

  // Advance logical clock past Worker A's lease_expires_at so Worker B reclaims outbox-race-winner
  store.advanceTick(5);
  const workerB = new OutboxRelayWorker({ workerId: 'worker-B', leaseDurationTicks: 5 });
  await workerB.processRecord(store, 'outbox-race-winner');

  // Now commit the concurrently ordered outbox-race-loser (ReadSet v1 vs World State v2) -> MVCC_CONFLICT!
  await commitOrderedOutboxTransaction(store, 'outbox-race-loser');

  return ctx;
}
