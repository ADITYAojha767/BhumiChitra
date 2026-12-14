import { afterEach, describe, expect, it } from 'vitest';
import { buildServer, type BuiltServer } from '../../server/src/app.js';
import { hashIdNonce } from '../../server/src/crypto/realCrypto.js';

describe('Fastify HTTP API: Zero Trust PDP, Containment, Off-Chain CID & Layer 5 Merkle Alibi', () => {
  let srv: BuiltServer | null = null;

  afterEach(async () => {
    if (srv) {
      await srv.close();
      srv = null;
    }
  });

  it('enforces per-request Hash(ID || nonce) PDP, 40/70/90 containment blocking outbox, dual-custodian recovery, CID tamper check & Layer 5 alibi', async () => {
    srv = await buildServer({ nowMs: 1_700_000_000_000 });
    const { app, seed } = srv;

    // 1. Health & Initial State
    const healthRes = await app.inject({ method: 'GET', url: '/api/health' });
    expect(healthRes.statusCode).toBe(200);
    expect(healthRes.json().auditChainValid).toBe(true);

    // 2. Submit transfer via HTTP with fresh Hash(ID || nonce) challenge -> commit via /api/outbox/poll
    const chalRes = await app.inject({
      method: 'POST',
      url: '/api/challenges',
      payload: {
        challengeId: 'http-chal-1',
        sessionId: seed.actorSessionId,
        actorId: seed.actorId,
        nowMs: 1_700_000_001_000
      }
    });
    const chal1 = chalRes.json();

    const transferRes = await app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-http-1',
        idempotencyKey: 'idem-http-1',
        parcelId: seed.parcelId,
        actorId: seed.actorId,
        sessionId: seed.actorSessionId,
        challengeId: chal1.challengeId,
        nonce: chal1.nonce,
        sessionBindingHash: hashIdNonce(seed.actorId, chal1.nonce),
        signingKeyId: seed.actorKeyId,
        newOwnerSecret: 'buyer-http-secret',
        nowMs: 1_700_000_001_500
      }
    });
    expect(transferRes.statusCode).toBe(200);
    expect(transferRes.json().accepted).toBe(true);

    const pollRes = await app.inject({
      method: 'POST',
      url: '/api/outbox/poll',
      payload: { outboxId: 'outbox-http-1', nowMs: 1_700_000_002_000 }
    });
    expect(pollRes.json().finalStatus).toBe('COMMITTED');

    // 3. Anchor committed blocks in Layer 5 BEFORE key compromise
    const anchorRes = await app.inject({
      method: 'POST',
      url: '/api/anchoring/anchor',
      payload: { nowMs: 1_700_000_003_000 }
    });
    expect(anchorRes.statusCode).toBe(200);
    const anchorBody = anchorRes.json();
    expect(anchorBody.to_block_number).toBeGreaterThanOrEqual(2);

    // 4. Queue another transfer so we can test FROZEN_CONTAINMENT blocking outbox dispatch
    const chal2 = (
      await app.inject({
        method: 'POST',
        url: '/api/challenges',
        payload: {
          challengeId: 'http-chal-2',
          sessionId: seed.actorSessionId,
          actorId: seed.actorId,
          nowMs: 1_700_000_004_000
        }
      })
    ).json();
    await app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-http-blocked',
        idempotencyKey: 'idem-http-blocked',
        parcelId: seed.parcelId,
        actorId: seed.actorId,
        sessionId: seed.actorSessionId,
        challengeId: chal2.challengeId,
        nonce: chal2.nonce,
        sessionBindingHash: hashIdNonce(seed.actorId, chal2.nonce),
        signingKeyId: seed.actorKeyId,
        newOwnerSecret: 'buyer-http-secret-2',
        nowMs: 1_700_000_004_500
      }
    });

    // 5. Threat >= 40 WARN -> step-up required; then >= 70 QUARANTINE -> FROZEN_CONTAINMENT
    const warnThreat = (
      await app.inject({
        method: 'POST',
        url: '/api/zerotrust/threats',
        payload: {
          threatType: 'REPLAY_BURST',
          actorId: seed.actorId,
          parcelId: seed.parcelId,
          detail: 'HTTP replay burst detected',
          nowMs: 1_700_000_005_000
        }
      })
    ).json();
    expect(warnThreat.actorLevel).toBe('WARN');

    const quarThreat = (
      await app.inject({
        method: 'POST',
        url: '/api/zerotrust/threats',
        payload: {
          threatType: 'VELOCITY_ANOMALY',
          actorId: seed.actorId,
          parcelId: seed.parcelId,
          detail: 'Rapid transfer burst',
          nowMs: 1_700_000_006_000
        }
      })
    ).json();
    expect(quarThreat.parcelLockState).toBe('FROZEN_CONTAINMENT');

    // Outbox poll MUST be blocked by FROZEN_CONTAINMENT
    const blockedPoll = (
      await app.inject({
        method: 'POST',
        url: '/api/outbox/poll',
        payload: { outboxId: 'outbox-http-blocked', nowMs: 1_700_000_006_500 }
      })
    ).json();
    expect(blockedPoll.blockedByContainment).toBe(true);

    // 6. Threat >= 90 AUTO_REVOKE -> revokes actor key & invalidates sessions
    const revokeThreat = (
      await app.inject({
        method: 'POST',
        url: '/api/zerotrust/threats',
        payload: {
          threatType: 'SHADOW_MUTATION',
          actorId: seed.actorId,
          parcelId: seed.parcelId,
          detail: 'Outbox bypass attempt',
          nowMs: 1_700_000_007_000
        }
      })
    ).json();
    expect(revokeThreat.autoRevoked).toBe(true);

    // 7. Single-custodian recovery rejected (403); Dual-custodian recovery succeeds (200)
    const cSingle = (
      await app.inject({
        method: 'POST',
        url: '/api/challenges',
        payload: {
          challengeId: 'http-cust-single',
          sessionId: seed.custodianASessionId,
          actorId: seed.custodianAId,
          nowMs: 1_700_000_008_000
        }
      })
    ).json();
    const singleRecover = await app.inject({
      method: 'POST',
      url: '/api/zerotrust/recover',
      payload: {
        parcelId: seed.parcelId,
        targetActorId: seed.actorId,
        custodians: [
          {
            actorId: seed.custodianAId,
            sessionId: seed.custodianASessionId,
            challengeId: cSingle.challengeId,
            nonce: cSingle.nonce,
            sessionBindingHash: hashIdNonce(seed.custodianAId, cSingle.nonce)
          }
        ],
        reason: 'Single custodian attempt',
        nowMs: 1_700_000_008_100
      }
    });
    expect(singleRecover.statusCode).toBe(403);

    const cA = (
      await app.inject({
        method: 'POST',
        url: '/api/challenges',
        payload: {
          challengeId: 'http-cust-a',
          sessionId: seed.custodianASessionId,
          actorId: seed.custodianAId,
          nowMs: 1_700_000_009_000
        }
      })
    ).json();
    const cB = (
      await app.inject({
        method: 'POST',
        url: '/api/challenges',
        payload: {
          challengeId: 'http-cust-b',
          sessionId: seed.custodianBSessionId,
          actorId: seed.custodianBId,
          nowMs: 1_700_000_009_000
        }
      })
    ).json();
    const dualRecover = await app.inject({
      method: 'POST',
      url: '/api/zerotrust/recover',
      payload: {
        parcelId: seed.parcelId,
        targetActorId: seed.actorId,
        custodians: [
          {
            actorId: seed.custodianAId,
            sessionId: seed.custodianASessionId,
            challengeId: cA.challengeId,
            nonce: cA.nonce,
            sessionBindingHash: hashIdNonce(seed.custodianAId, cA.nonce)
          },
          {
            actorId: seed.custodianBId,
            sessionId: seed.custodianBSessionId,
            challengeId: cB.challengeId,
            nonce: cB.nonce,
            sessionBindingHash: hashIdNonce(seed.custodianBId, cB.nonce)
          }
        ],
        reason: 'Verified dual-custodian sign-off',
        nowMs: 1_700_000_009_100
      }
    });
    expect(dualRecover.statusCode).toBe(200);
    expect(dualRecover.json().recovered).toBe(true);

    // 8. Pre-compromise Layer 5 Alibi Proof STILL VERIFIES even though actorKeyId is COMPROMISED_REVOKED!
    const stateSnap = (await app.inject({ method: 'GET', url: '/api/state' })).json();
    const committedTxId = stateSnap.outbox.find(
      (o: { outbox_id: string }) => o.outbox_id === 'outbox-http-1'
    ).committed_tx_id;
    const alibiOk = (
      await app.inject({
        method: 'POST',
        url: '/api/anchoring/alibi',
        payload: { txId: committedTxId, nowMs: 1_700_000_010_000 }
      })
    ).json();
    expect(alibiOk.verification.valid).toBe(true);
    expect(alibiOk.verification.keyStatusAtVerification).toBe('COMPROMISED_REVOKED');

    // Post-compromise backdated claim MUST FAIL
    const alibiFail = (
      await app.inject({
        method: 'POST',
        url: '/api/anchoring/alibi',
        payload: {
          txId: committedTxId,
          overrideCommitMs: 1_700_000_007_500,
          nowMs: 1_700_000_010_500
        }
      })
    ).json();
    expect(alibiFail.verification.valid).toBe(false);

    // 9. Off-chain evidence CID tamper detection
    const cleanEv = (
      await app.inject({
        method: 'GET',
        url: `/api/evidence/${seed.clearAttributes.deedCid}/verify`
      })
    ).json();
    expect(cleanEv.valid).toBe(true);

    const tamperedEv = (
      await app.inject({
        method: 'POST',
        url: '/api/evidence/tamper',
        payload: {
          evidenceCid: seed.clearAttributes.deedCid,
          forgedContent: 'tampered survey geometry'
        }
      })
    ).json();
    expect(tamperedEv.valid).toBe(false);

    // 10. Full PostgreSQL audit_events hash chain verification
    const chainRes = (
      await app.inject({ method: 'GET', url: '/api/audit/verify-chain' })
    ).json();
    expect(chainRes.valid).toBe(true);
    expect(chainRes.brokenAtSeq).toBeNull();
  });
});
