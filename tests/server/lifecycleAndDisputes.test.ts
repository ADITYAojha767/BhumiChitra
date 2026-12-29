import { afterEach, describe, expect, it } from 'vitest';
import { buildServer, type BuiltServer } from '../../server/src/app.js';
import { loadServerConfig } from '../../server/src/config.js';
import { hashIdNonce, signEd25519 } from '../../server/src/crypto/realCrypto.js';
import { PgOutboxRelayWorker } from '../../server/src/fabric/outboxWorker.js';
import { EventStore } from '../../src/store/eventStore.js';
import { initializeGenesisWorkbench } from '../../src/store/scenarios.js';

describe('Property Lifecycle State Machine, Signed Dispute Claims, Append-Only History & GC Pinning Safeguards', () => {
  const servers: BuiltServer[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const s = servers.pop();
      if (s) await s.close();
    }
  });

  it('keeps contested_hold & voided_reversal append-only in EventStore, blocks transfers during contested_hold, verifies signed claims, and protects active evidence from GC purge', async () => {
    // 1. Frontend EventStore append-only invariant for contested_hold and voided_reversal
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    const lenBefore = store.getEvents().length;

    await store.append({
      layer: 'L3_FABRIC_SMR',
      type: 'PARCEL_LIFECYCLE_TRANSITIONED',
      parcelId: ctx.parcelId,
      fromState: 'on_sale',
      toState: 'contested_hold',
      contractId: 'contract-dispute-101',
      actorId: ctx.actorId,
      reason: 'Boundary contestation hold filed'
    });
    await store.append({
      layer: 'L3_FABRIC_SMR',
      type: 'PARCEL_LIFECYCLE_TRANSITIONED',
      parcelId: ctx.parcelId,
      fromState: 'contested_hold',
      toState: 'voided_reversal',
      contractId: 'contract-dispute-101',
      actorId: ctx.actorId,
      reason: 'Signed reversal voiding contested contract'
    });
    expect(store.getEvents().length).toBe(lenBefore + 2);
    expect(store.getProjection().fabricWorldState[ctx.parcelId]?.lifecycleState).toBe(
      'voided_reversal'
    );
    expect((await store.verifyHashChainAndReplayParity()).stateMatchesReplay).toBe(true);

    // 2. Backend Postgres lifecycle state machine, Ed25519 signed dispute claims & GC guard
    const srv = await buildServer({
      config: loadServerConfig({
        ...process.env,
        PGLITE_DATA_DIR: 'memory://',
        OUTBOX_POLL_INTERVAL_MS: '0'
      })
    });
    servers.push(srv);

    const claimEv = await srv.evidence.putEvidence({
      parcelId: srv.seed.parcelId,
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
      deedTitleText: 'Disaster inspection & boundary claim attachment',
      attachmentKind: 'DISASTER_INSPECTION',
      gcProtected: true
    });
    expect(claimEv.attachmentKind).toBe('DISASTER_INSPECTION');
    expect(claimEv.pinned).toBe(true);
    expect(claimEv.gcProtected).toBe(true);

    // Unreferenced synthetic CID without gcProtected allows purge; active claim/parcel/deed/anchor CIDs are blocked
    const tempEv = await srv.evidence.putEvidence({
      parcelId: 'PARCEL-UNREFERENCED',
      surveyBoundaryGeoJson: { type: 'Polygon', coordinates: [[77.6, 12.97], [77.601, 12.97], [77.601, 12.971], [77.6, 12.971]] },
      parcelAreaSqm: 400,
      deedTitleText: 'Temporary scratch inspection photo',
      attachmentKind: 'DISASTER_INSPECTION',
      gcProtected: false
    });
    const unrefGc = await srv.evidence.guardGarbageCollection(tempEv.evidenceCid);
    expect(unrefGc.safeToPurge).toBe(true);

    const genesisGc = await srv.evidence.guardGarbageCollection(
      srv.seed.clearAttributes.deedCid
    );
    expect(genesisGc.safeToPurge).toBe(false);
    expect(genesisGc.blockedBy.some((b) => b.startsWith('parcel:'))).toBe(true);
    expect(genesisGc.blockedBy.some((b) => b.startsWith('deed:'))).toBe(true);

    // Sign a formal boundary/inspection claim and submit to POST /api/claims
    const signedTimestampMs = Date.now();
    const claimId = 'claim-ka-101-01';
    const contractId = 'contract-ka-101-sale';
    const claimSignable = {
      claimId,
      parcelId: srv.seed.parcelId,
      contractId,
      claimType: 'INSPECTION_DAMAGE_CLAIM',
      evidenceCid: claimEv.evidenceCid,
      evidenceDigest: claimEv.sha256,
      signedTimestampMs,
      actorId: srv.seed.actorId
    };
    const badSig = '0'.repeat(128);

    const issueChal = async () => {
      const r = await srv.app.inject({
        method: 'POST',
        url: '/api/challenges',
        payload: { sessionId: srv.seed.actorSessionId, actorId: srv.seed.actorId }
      });
      return r.json<{ challengeId: string; nonce: string }>();
    };

    const chBad = await issueChal();
    const rejectBadSig = await srv.app.inject({
      method: 'POST',
      url: '/api/claims',
      payload: {
        ...claimSignable,
        sessionId: srv.seed.actorSessionId,
        challengeId: chBad.challengeId,
        nonce: chBad.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chBad.nonce),
        signingKeyId: srv.seed.actorKeyId,
        actorSignature: badSig
      }
    });
    expect(rejectBadSig.statusCode).toBe(400);

    const validSig = signEd25519(
      claimSignable,
      srv.seed.keys.clerk.privateKeyPem
    );
    const chGood = await issueChal();
    const acceptClaim = await srv.app.inject({
      method: 'POST',
      url: '/api/claims',
      payload: {
        ...claimSignable,
        sessionId: srv.seed.actorSessionId,
        challengeId: chGood.challengeId,
        nonce: chGood.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chGood.nonce),
        signingKeyId: srv.seed.actorKeyId,
        actorSignature: validSig,
        reason: 'Field inspection damage claim requires hold'
      }
    });
    expect(acceptClaim.statusCode).toBe(200);
    expect(acceptClaim.json<{ lifecycleState: string }>().lifecycleState).toBe(
      'contested_hold'
    );

    // GC guard now blocks purging claimEv due to BOTH gc_protected_flag AND dispute_claims reference
    const claimGcRes = await srv.app.inject({
      method: 'GET',
      url: `/api/evidence/${encodeURIComponent(claimEv.evidenceCid)}/gc-guard`
    });
    expect(claimGcRes.statusCode).toBe(200);
    const claimGc = claimGcRes.json<{ safeToPurge: boolean; blockedBy: string[] }>();
    expect(claimGc.safeToPurge).toBe(false);
    expect(claimGc.blockedBy).toContain(`claim:${claimId}`);

    // Transfers MUST be blocked while parcel is in contested_hold (HTTP 409)
    const chTxBlocked = await issueChal();
    const blockedTx = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-blocked-contested',
        idempotencyKey: 'idem-blocked-contested',
        parcelId: srv.seed.parcelId,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chTxBlocked.challengeId,
        nonce: chTxBlocked.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chTxBlocked.nonce),
        signingKeyId: srv.seed.actorKeyId,
        newOwnerSecret: 'secret-contested-hold'
      }
    });
    expect(blockedTx.statusCode).toBe(409);
    expect(blockedTx.json<{ error: string }>().error).toBe(
      'ERR_PARCEL_LIFECYCLE_BLOCKED'
    );

    // Illegal lifecycle transition contested_hold -> transferred MUST be rejected (HTTP 409)
    const chIllegal = await issueChal();
    const illegalTrans = await srv.app.inject({
      method: 'POST',
      url: `/api/parcels/${srv.seed.parcelId}/lifecycle`,
      payload: {
        toState: 'transferred',
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chIllegal.challengeId,
        nonce: chIllegal.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chIllegal.nonce),
        reason: 'Attempt invalid direct skip from contested_hold to transferred'
      }
    });
    expect(illegalTrans.statusCode).toBe(409);

    // Transition contested_hold -> voided_reversal -> draft -> on_sale and commit transfer + Layer 5 Merkle anchor
    const transitionTo = async (toState: string, reason: string) => {
      const ch = await issueChal();
      return srv.app.inject({
        method: 'POST',
        url: `/api/parcels/${srv.seed.parcelId}/lifecycle`,
        payload: {
          toState,
          actorId: srv.seed.actorId,
          sessionId: srv.seed.actorSessionId,
          challengeId: ch.challengeId,
          nonce: ch.nonce,
          sessionBindingHash: hashIdNonce(srv.seed.actorId, ch.nonce),
          reason
        }
      });
    };

    expect((await transitionTo('voided_reversal', 'Reverse contested sale')).statusCode).toBe(200);
    expect((await transitionTo('draft', 'Re-draft parcel record')).statusCode).toBe(200);
    expect((await transitionTo('on_sale', 'Re-open clear parcel')).statusCode).toBe(200);

    const chOkTx = await issueChal();
    const okTx = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-cleared-transfer',
        idempotencyKey: 'idem-cleared-transfer',
        parcelId: srv.seed.parcelId,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chOkTx.challengeId,
        nonce: chOkTx.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chOkTx.nonce),
        signingKeyId: srv.seed.actorKeyId,
        newOwnerSecret: 'secret-cleared-transfer'
      }
    });
    expect(okTx.statusCode).toBe(200);

    const worker = new PgOutboxRelayWorker({ workerId: 'lifecycle-relay', jitterMs: 0 });
    const relayRes = await worker.pollNext(srv.pool, srv.ledger, {
      endorsers: srv.seed.endorsers
    });
    expect(relayRes.finalStatus).toBe('COMMITTED');

    const anchorRes = await srv.app.inject({
      method: 'POST',
      url: '/api/anchoring/anchor',
      payload: {}
    });
    expect(anchorRes.statusCode).toBe(200);

    // Confirm Layer 5 Merkle anchor protection on genesis evidence CID
    const postAnchorGc = await srv.evidence.guardGarbageCollection(
      srv.seed.clearAttributes.deedCid
    );
    expect(postAnchorGc.safeToPurge).toBe(false);
    expect(postAnchorGc.blockedBy.some((b) => b.startsWith('merkle_anchor:'))).toBe(true);

    // Confirm append-only audit chain & dispute_claims exposure in GET /api/state
    const stateRes = await srv.app.inject({ method: 'GET', url: '/api/state' });
    const stateJson = stateRes.json<{
      disputeClaims: { claim_id: string }[];
      auditChain: { valid: boolean };
    }>();
    expect(stateJson.disputeClaims.some((c) => c.claim_id === claimId)).toBe(true);
    expect(stateJson.auditChain.valid).toBe(true);
  });
});
