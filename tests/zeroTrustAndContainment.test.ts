import { describe, expect, it } from 'vitest';
import { hashIdNonce, sha256Canonical, sha256Hex } from '../src/crypto/hash';
import { OutboxRelayWorker, persistDeedMutationWithOutbox } from '../src/fabric/outbox';
import { EventStore } from '../src/store/eventStore';
import { initializeGenesisWorkbench } from '../src/store/scenarios';
import {
  evaluateCustodyDesync,
  evaluateReplayBurst,
  evaluateShadowMutation,
  evaluateVelocityAnomaly
} from '../src/zerotrust/anomalyDetector';
import {
  evaluateZeroTrustInteraction,
  issueSessionChallenge,
  openZeroTrustSession,
  submitStepUpAttestation
} from '../src/zerotrust/pdpPep';
import {
  executeDualCustodianRecovery,
  recordThreatAndEnforceContainment
} from '../src/zerotrust/trustEngine';

describe('Continuous Zero Trust PDP/PEP, Threat Detection & Automated Containment', () => {
  it('enforces Hash(ID || nonce) challenge-response binding and least-privilege on every interaction', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    const chal1 = await issueSessionChallenge(store, {
      challengeId: 'pdp-c1',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: 'c1'
    });
    const okDecision = await evaluateZeroTrustInteraction(store, {
      actorId: ctx.actorId,
      sessionId: ctx.actorSessionId,
      challengeId: chal1.challengeId,
      nonce: chal1.nonce,
      sessionBindingHash: await hashIdNonce(ctx.actorId, chal1.nonce),
      action: 'SUBMIT_DEED_TRANSFER',
      parcelId: ctx.parcelId
    });
    expect(okDecision.allowed).toBe(true);
    expect(okDecision.sessionBindingVerified).toBe(true);

    // Replaying the consumed nonce is denied
    const replayDecision = await evaluateZeroTrustInteraction(store, {
      actorId: ctx.actorId,
      sessionId: ctx.actorSessionId,
      challengeId: chal1.challengeId,
      nonce: chal1.nonce,
      sessionBindingHash: await hashIdNonce(ctx.actorId, chal1.nonce),
      action: 'SUBMIT_DEED_TRANSFER',
      parcelId: ctx.parcelId
    });
    expect(replayDecision.allowed).toBe(false);
    expect(replayDecision.sessionBindingVerified).toBe(false);

    // Least-privilege check: IDEMIX_MSP buyer cannot ENDORSE_CHAINCODE
    await openZeroTrustSession(store, {
      sessionId: 'sess-idemix',
      actorId: 'actor:citizen-prover-01',
      keyId: 'key-citizen-idemix-v1',
      actorRole: 'BUYER',
      mspIdentityType: 'IDEMIX_MSP'
    });
    const chalIdemix = await issueSessionChallenge(store, {
      challengeId: 'pdp-c-idemix',
      sessionId: 'sess-idemix',
      actorId: 'actor:citizen-prover-01',
      deterministicSeed: 'idemix'
    });
    const deniedEndorse = await evaluateZeroTrustInteraction(store, {
      actorId: 'actor:citizen-prover-01',
      sessionId: 'sess-idemix',
      challengeId: chalIdemix.challengeId,
      nonce: chalIdemix.nonce,
      sessionBindingHash: await hashIdNonce(
        'actor:citizen-prover-01',
        chalIdemix.nonce
      ),
      action: 'ENDORSE_CHAINCODE',
      parcelId: ctx.parcelId
    });
    expect(deniedEndorse.allowed).toBe(false);
    expect(
      deniedEndorse.reasons.some((r) => r.includes('Least-privilege') || r.includes('IDEMIX_MSP'))
    ).toBe(true);
  });

  it('crosses >=40 WARN (step-up), >=70 QUARANTINE (FROZEN_CONTAINMENT blocking outbox), >=90 AUTO_REVOKE, and recovers only via dual custodians', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    // Queue a pending outbox mutation on PARCEL-KA-101
    await persistDeedMutationWithOutbox(store, {
      outbox_id: 'outbox-contain-test',
      idempotency_key: 'idem-contain-test',
      parcel_id: ctx.parcelId,
      payload_hash: await sha256Canonical({ parcelId: ctx.parcelId, test: 'contain' }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex('OWNER:contain'),
      nullifier_hex: await sha256Hex('NULLIFIER:contain')
    });

    // 1. REPLAY_BURST (+45) -> crosses >= 40 WARN
    const warnOutcome = await recordThreatAndEnforceContainment(
      store,
      evaluateReplayBurst(store, {
        actorId: ctx.actorId,
        parcelId: ctx.parcelId,
        reusedToken: 'nonce-burst-01',
        attemptCountInWindow: 2
      })
    );
    expect(warnOutcome.actorScore).toBe(45);
    expect(warnOutcome.actorLevel).toBe('WARN');
    expect(warnOutcome.triggeredWarnStepUp).toBe(true);
    expect(warnOutcome.triggeredQuarantineFreeze).toBe(false);

    // Subsequent PDP action blocked until step-up attestation is satisfied
    const chalBlocked = await issueSessionChallenge(store, {
      challengeId: 'chal-stepup-block',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: 'sb'
    });
    const blockedByWarn = await evaluateZeroTrustInteraction(store, {
      actorId: ctx.actorId,
      sessionId: ctx.actorSessionId,
      challengeId: chalBlocked.challengeId,
      nonce: chalBlocked.nonce,
      sessionBindingHash: await hashIdNonce(ctx.actorId, chalBlocked.nonce),
      action: 'SUBMIT_DEED_TRANSFER',
      parcelId: ctx.parcelId
    });
    expect(blockedByWarn.allowed).toBe(false);

    // Submit valid Step-Up Attestation -> clears stepUpRequired
    const chalStepUp = await issueSessionChallenge(store, {
      challengeId: 'chal-stepup-ok',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: 'sok'
    });
    const stepUpRes = await submitStepUpAttestation(store, {
      actorId: ctx.actorId,
      sessionId: ctx.actorSessionId,
      challengeId: chalStepUp.challengeId,
      nonce: chalStepUp.nonce,
      sessionBindingHash: await hashIdNonce(ctx.actorId, chalStepUp.nonce),
      hardwareTokenAssertion: 'FIDO2-HARDWARE-KEY-OK'
    });
    expect(stepUpRes.allowed).toBe(true);
    expect(store.getProjection().actorRiskProfiles[ctx.actorId]?.stepUpRequired).toBe(
      false
    );

    // 2. VELOCITY_ANOMALY (+35 -> 80) -> crosses >= 70 QUARANTINE (FROZEN_CONTAINMENT)
    const quarantineOutcome = await recordThreatAndEnforceContainment(
      store,
      evaluateVelocityAnomaly(store, {
        actorId: ctx.actorId,
        parcelId: ctx.parcelId,
        transfersInWindow: 3,
        windowTicks: 2
      })
    );
    expect(quarantineOutcome.actorScore).toBe(80);
    expect(quarantineOutcome.actorLevel).toBe('QUARANTINE');
    expect(quarantineOutcome.triggeredQuarantineFreeze).toBe(true);
    expect(store.getProjection().parcelLockStates[ctx.parcelId]).toBe(
      'FROZEN_CONTAINMENT'
    );

    // Pending outbox dispatch for frozen parcel MUST be blocked
    const worker = new OutboxRelayWorker({ workerId: 'relay-blocked-check' });
    const blockedDispatch = await worker.processRecord(store, 'outbox-contain-test');
    expect(blockedDispatch.blockedByContainment).toBe(true);
    expect(blockedDispatch.finalStatus).toBe('PENDING');
    expect(
      store.getProjection().outboxRecords['outbox-contain-test']?.last_error_code
    ).toBe('ERR_PARCEL_FROZEN_CONTAINMENT');

    // 3. SHADOW_MUTATION (+50 -> clamped 100) -> crosses >= 90 AUTO_REVOKE
    const revokeOutcome = await recordThreatAndEnforceContainment(
      store,
      evaluateShadowMutation(store, {
        actorId: ctx.actorId,
        parcelId: ctx.parcelId,
        missingOutbox: true,
        missingEndorsement: true
      })
    );
    expect(revokeOutcome.actorScore).toBe(100);
    expect(revokeOutcome.actorLevel).toBe('AUTO_REVOKE');
    expect(revokeOutcome.triggeredAutoRevoke).toBe(true);
    expect(store.getProjection().custodyKeys[ctx.actorKeyId]?.status).toBe(
      'COMPROMISED_REVOKED'
    );
    expect(store.getProjection().sessions[ctx.actorSessionId]?.active).toBe(false);
    expect(
      store
        .getProjection()
        .immutableAuditLog.some((e) => e.category === 'AUTO_REVOCATION')
    ).toBe(true);

    // 4. Reject single-custodian and duplicate-custodian recovery attempts
    const cSingle = await issueSessionChallenge(store, {
      challengeId: 'chal-rec-single',
      sessionId: ctx.custodianASessionId,
      actorId: ctx.custodianAId,
      deterministicSeed: 'rs'
    });
    const singleFail = await executeDualCustodianRecovery(store, {
      parcelId: ctx.parcelId,
      targetActorId: ctx.actorId,
      custodians: [
        {
          custodianId: ctx.custodianAId,
          sessionId: ctx.custodianASessionId,
          challengeId: cSingle.challengeId,
          nonce: cSingle.nonce,
          sessionBindingHash: await hashIdNonce(ctx.custodianAId, cSingle.nonce)
        }
      ],
      reason: 'Attempt single custodian'
    });
    expect(singleFail.recovered).toBe(false);
    expect(store.getProjection().parcelLockStates[ctx.parcelId]).toBe(
      'FROZEN_CONTAINMENT'
    );

    // 5. Dual-Custodian Recovery succeeds with 2 distinct custodians
    const cA = await issueSessionChallenge(store, {
      challengeId: 'chal-rec-a',
      sessionId: ctx.custodianASessionId,
      actorId: ctx.custodianAId,
      deterministicSeed: 'ra'
    });
    const cB = await issueSessionChallenge(store, {
      challengeId: 'chal-rec-b',
      sessionId: ctx.custodianBSessionId,
      actorId: ctx.custodianBId,
      deterministicSeed: 'rb'
    });
    const dualOk = await executeDualCustodianRecovery(store, {
      parcelId: ctx.parcelId,
      targetActorId: ctx.actorId,
      custodians: [
        {
          custodianId: ctx.custodianAId,
          sessionId: ctx.custodianASessionId,
          challengeId: cA.challengeId,
          nonce: cA.nonce,
          sessionBindingHash: await hashIdNonce(ctx.custodianAId, cA.nonce)
        },
        {
          custodianId: ctx.custodianBId,
          sessionId: ctx.custodianBSessionId,
          challengeId: cB.challengeId,
          nonce: cB.nonce,
          sessionBindingHash: await hashIdNonce(ctx.custodianBId, cB.nonce)
        }
      ],
      reason: 'Two custodians verified forensic remediation'
    });
    expect(dualOk.recovered).toBe(true);
    expect(store.getProjection().parcelLockStates[ctx.parcelId]).toBe('UNLOCKED');
    expect(
      store
        .getProjection()
        .immutableAuditLog.some((e) => e.category === 'DUAL_CUSTODIAN_RECOVERY')
    ).toBe(true);

    // Also verify CUSTODY_DESYNC threat evaluation records cleanly
    const desyncOutcome = await recordThreatAndEnforceContainment(
      store,
      evaluateCustodyDesync(store, {
        actorId: 'actor:other',
        parcelId: ctx.secondParcelId,
        keyId: 'key-stale',
        reason: 'Expired key presented'
      })
    );
    expect(desyncOutcome.actorScore).toBe(45);
    expect(desyncOutcome.triggeredWarnStepUp).toBe(true);
  });
});
