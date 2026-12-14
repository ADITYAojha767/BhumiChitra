import { describe, expect, it } from 'vitest';
import { hashIdNonce } from '../src/crypto/hash';
import { EventStore } from '../src/store/eventStore';
import { initializeGenesisWorkbench } from '../src/store/scenarios';
import { issueSessionChallenge } from '../src/zerotrust/pdpPep';
import {
  evaluateFabricIdemixBoundary,
  ROLE_DISCLOSURE_POLICIES
} from '../src/zk/disclosurePolicy';
import {
  createSelectiveDisclosurePresentation,
  verifySelectiveDisclosurePresentation
} from '../src/zk/idemixSelectiveDisclosure';

describe('ZK Selective Disclosure, Commitments, Nullifiers & Idemix Boundary', () => {
  it('verifies valid role-scoped Idemix presentations across all 5 roles and records spent nullifiers', async () => {
    const roles = [
      'BUYER',
      'REGISTRAR',
      'LENDER',
      'TAX_AUTHORITY',
      'AUDITOR'
    ] as const;

    for (const role of roles) {
      const store = new EventStore();
      const ctx = await initializeGenesisWorkbench(store);
      store.advanceTick(1);

      const challenge = await issueSessionChallenge(store, {
        challengeId: `chal-${role}`,
        sessionId: ctx.actorSessionId,
        actorId: ctx.actorId,
        deterministicSeed: role
      });

      const pres = await createSelectiveDisclosurePresentation(
        {
          presentationId: `pres-${role}`,
          bundle: ctx.bundle,
          ownerSecret: ctx.ownerSecret,
          audienceRole: role,
          proverActorId: ctx.actorId,
          proverMspId: 'CitizenIdemixMSP',
          proverMspType: 'IDEMIX_MSP',
          proverOu: 'citizen-edge',
          action: 'TRANSFER',
          sessionNonce: challenge.nonce,
          clRandomizerSeed: `cl-${role}`
        },
        store.getLogicalTick()
      );

      // Idemix native metadata: ou & role exposed, Enrollment ID & Revocation Handle hidden
      expect(pres.idemixAttributes.ou).toBe('citizen-edge');
      expect(pres.idemixAttributes.role).toBe(role);
      expect(pres.idemixAttributes.enrollmentIdHidden).toBe(true);
      expect(pres.idemixAttributes.revocationHandleHidden).toBe(true);

      const trace = await verifySelectiveDisclosurePresentation(store, {
        presentation: pres,
        expectedChallengeId: challenge.challengeId,
        expectedSessionNonce: challenge.nonce
      });

      expect(trace.verified).toBe(true);
      expect(trace.failureCodes).toEqual([]);
      expect(trace.assertions.every((a) => a.passed)).toBe(true);
      expect(trace.disclosedKeys).toEqual(
        ROLE_DISCLOSURE_POLICIES[role].allowedAttributes
      );
      expect(
        store.getProjection().spentNullifiers[pres.nullifierHex]
      ).toBeDefined();
    }
  });

  it('rejects nullifier replay attacks with ERR_REPLAY_NULLIFIER_USED', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    const chal1 = await issueSessionChallenge(store, {
      challengeId: 'chal-1',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: '1'
    });
    const pres1 = await createSelectiveDisclosurePresentation(
      {
        presentationId: 'pres-1',
        bundle: ctx.bundle,
        ownerSecret: ctx.ownerSecret,
        audienceRole: 'BUYER',
        proverActorId: ctx.actorId,
        proverMspId: 'CitizenIdemixMSP',
        proverMspType: 'IDEMIX_MSP',
        proverOu: 'citizen',
        action: 'TRANSFER',
        sessionNonce: chal1.nonce,
        clRandomizerSeed: 'r1'
      },
      store.getLogicalTick()
    );
    const firstTrace = await verifySelectiveDisclosurePresentation(store, {
      presentation: pres1,
      expectedChallengeId: chal1.challengeId,
      expectedSessionNonce: chal1.nonce
    });
    expect(firstTrace.verified).toBe(true);

    // Second transfer with a fresh session nonce & different CL randomizer, but same epoch/secret/commitment -> same nullifier
    store.advanceTick(1);
    const chal2 = await issueSessionChallenge(store, {
      challengeId: 'chal-2',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: '2'
    });
    const replayPres = await createSelectiveDisclosurePresentation(
      {
        presentationId: 'pres-replay',
        bundle: ctx.bundle,
        ownerSecret: ctx.ownerSecret,
        audienceRole: 'BUYER',
        proverActorId: ctx.actorId,
        proverMspId: 'CitizenIdemixMSP',
        proverMspType: 'IDEMIX_MSP',
        proverOu: 'citizen',
        action: 'TRANSFER',
        sessionNonce: chal2.nonce,
        clRandomizerSeed: 'r2'
      },
      store.getLogicalTick()
    );

    const replayTrace = await verifySelectiveDisclosurePresentation(store, {
      presentation: replayPres,
      expectedChallengeId: chal2.challengeId,
      expectedSessionNonce: chal2.nonce
    });

    expect(replayTrace.verified).toBe(false);
    expect(replayTrace.failureCodes).toContain('ERR_REPLAY_NULLIFIER_USED');
  });

  it('rejects tampered attributes and tampered commitments with ERR_COMMITMENT_MISMATCH', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    const chal = await issueSessionChallenge(store, {
      challengeId: 'chal-tamper',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: 'tamper'
    });

    const pres = await createSelectiveDisclosurePresentation(
      {
        presentationId: 'pres-tamper',
        bundle: ctx.bundle,
        ownerSecret: ctx.ownerSecret,
        audienceRole: 'BUYER',
        proverActorId: ctx.actorId,
        proverMspId: 'CitizenIdemixMSP',
        proverMspType: 'IDEMIX_MSP',
        proverOu: 'citizen',
        action: 'TRANSFER',
        sessionNonce: chal.nonce,
        clRandomizerSeed: 'rtamper'
      },
      store.getLogicalTick()
    );

    const tamperedPres = {
      ...pres,
      disclosedAttributes: pres.disclosedAttributes.map((attr) =>
        attr.key === 'parcelAreaSqm' ? { ...attr, value: 99999 } : attr
      )
    };

    const trace = await verifySelectiveDisclosurePresentation(store, {
      presentation: tamperedPres,
      expectedChallengeId: chal.challengeId,
      expectedSessionNonce: chal.nonce
    });

    expect(trace.verified).toBe(false);
    expect(trace.failureCodes).toContain('ERR_COMMITMENT_MISMATCH');
  });

  it('rejects encumbered parcels with ERR_ENCUMBRANCE_PREDICATE_FAILED', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    const chal = await issueSessionChallenge(store, {
      challengeId: 'chal-lien',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: 'lien'
    });

    const pres = await createSelectiveDisclosurePresentation(
      {
        presentationId: 'pres-lien',
        bundle: ctx.encumberedBundle,
        ownerSecret: 'owner-secret-ka-202',
        audienceRole: 'BUYER',
        proverActorId: ctx.actorId,
        proverMspId: 'CitizenIdemixMSP',
        proverMspType: 'IDEMIX_MSP',
        proverOu: 'citizen',
        action: 'TRANSFER',
        sessionNonce: chal.nonce,
        clRandomizerSeed: 'rlien'
      },
      store.getLogicalTick()
    );

    const trace = await verifySelectiveDisclosurePresentation(store, {
      presentation: pres,
      expectedChallengeId: chal.challengeId,
      expectedSessionNonce: chal.nonce
    });

    expect(trace.verified).toBe(false);
    expect(trace.failureCodes).toContain('ERR_ENCUMBRANCE_PREDICATE_FAILED');
  });

  it('rejects stale/expired or mismatched Hash(ID || nonce) with ERR_STALE_SESSION_NONCE', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    const chal = await issueSessionChallenge(store, {
      challengeId: 'chal-exp',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      ttlTicks: 2,
      deterministicSeed: 'exp'
    });

    // Advance past challenge expiry
    store.advanceTick(5);

    const pres = await createSelectiveDisclosurePresentation(
      {
        presentationId: 'pres-exp',
        bundle: ctx.bundle,
        ownerSecret: ctx.ownerSecret,
        audienceRole: 'BUYER',
        proverActorId: ctx.actorId,
        proverMspId: 'CitizenIdemixMSP',
        proverMspType: 'IDEMIX_MSP',
        proverOu: 'citizen',
        action: 'TRANSFER',
        sessionNonce: chal.nonce,
        clRandomizerSeed: 'rexp'
      },
      store.getLogicalTick()
    );

    const expiredTrace = await verifySelectiveDisclosurePresentation(store, {
      presentation: pres,
      expectedChallengeId: chal.challengeId,
      expectedSessionNonce: chal.nonce
    });
    expect(expiredTrace.verified).toBe(false);
    expect(expiredTrace.failureCodes).toContain('ERR_STALE_SESSION_NONCE');

    // Also test wrong Hash(ID || nonce) binding
    const chalFresh = await issueSessionChallenge(store, {
      challengeId: 'chal-bad-hash',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: 'bad-hash'
    });
    const presWrongHash = await createSelectiveDisclosurePresentation(
      {
        presentationId: 'pres-bad-hash',
        bundle: ctx.bundle,
        ownerSecret: ctx.ownerSecret,
        audienceRole: 'AUDITOR',
        proverActorId: ctx.actorId,
        proverMspId: 'CitizenIdemixMSP',
        proverMspType: 'IDEMIX_MSP',
        proverOu: 'citizen',
        action: 'AUDIT',
        sessionNonce: chalFresh.nonce,
        clRandomizerSeed: 'rbadhash'
      },
      store.getLogicalTick()
    );
    const badBindingHash = await hashIdNonce('wrong-actor', chalFresh.nonce);
    const mismatchTrace = await verifySelectiveDisclosurePresentation(store, {
      presentation: { ...presWrongHash, sessionBindingHash: badBindingHash },
      expectedChallengeId: chalFresh.challengeId,
      expectedSessionNonce: chalFresh.nonce
    });
    expect(mismatchTrace.verified).toBe(false);
    expect(mismatchTrace.failureCodes).toContain('ERR_STALE_SESSION_NONCE');
  });

  it('rejects unauthorized attribute disclosure leaks with ERR_UNAUTHORIZED_ATTRIBUTE_LEAK', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    const chal = await issueSessionChallenge(store, {
      challengeId: 'chal-leak',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: 'leak'
    });

    const leakyPres = await createSelectiveDisclosurePresentation(
      {
        presentationId: 'pres-leak',
        bundle: ctx.bundle,
        ownerSecret: ctx.ownerSecret,
        audienceRole: 'BUYER',
        proverActorId: ctx.actorId,
        proverMspId: 'CitizenIdemixMSP',
        proverMspType: 'IDEMIX_MSP',
        proverOu: 'citizen',
        action: 'TRANSFER',
        sessionNonce: chal.nonce,
        clRandomizerSeed: 'rleak',
        includeAttributeKeys: [
          ...ROLE_DISCLOSURE_POLICIES.BUYER.allowedAttributes,
          'ownerGovId',
          'assessedValuationInr'
        ]
      },
      store.getLogicalTick()
    );

    const trace = await verifySelectiveDisclosurePresentation(store, {
      presentation: leakyPres,
      expectedChallengeId: chal.challengeId,
      expectedSessionNonce: chal.nonce
    });

    expect(trace.verified).toBe(false);
    expect(trace.failureCodes).toContain('ERR_UNAUTHORIZED_ATTRIBUTE_LEAK');
  });

  it('enforces the Hyperledger Fabric Idemix endorsement boundary vs X.509/MSP', async () => {
    const store = new EventStore();
    await initializeGenesisWorkbench(store);

    const clientOk = await evaluateFabricIdemixBoundary(store, {
      orgMspId: 'CitizenIdemixMSP',
      identityType: 'IDEMIX_MSP',
      operation: 'CLIENT_PRESENTATION'
    });
    expect(clientOk.allowed).toBe(true);

    const endorseBlocked = await evaluateFabricIdemixBoundary(store, {
      orgMspId: 'CitizenIdemixMSP',
      identityType: 'IDEMIX_MSP',
      operation: 'ENDORSE_CHAINCODE'
    });
    expect(endorseBlocked.allowed).toBe(false);
    expect(endorseBlocked.failureCode).toBe('ERR_IDEMIX_ENDORSEMENT_FORBIDDEN');

    const lifecycleBlocked = await evaluateFabricIdemixBoundary(store, {
      orgMspId: 'CitizenIdemixMSP',
      identityType: 'IDEMIX_MSP',
      operation: 'APPROVE_CHAINCODE_DEFINITION'
    });
    expect(lifecycleBlocked.allowed).toBe(false);
    expect(lifecycleBlocked.failureCode).toBe('ERR_IDEMIX_ENDORSEMENT_FORBIDDEN');

    const x509EndorseOk = await evaluateFabricIdemixBoundary(store, {
      orgMspId: 'RegistrarOrgMSP',
      identityType: 'X509_MSP',
      operation: 'ENDORSE_CHAINCODE'
    });
    expect(x509EndorseOk.allowed).toBe(true);
  });
});
