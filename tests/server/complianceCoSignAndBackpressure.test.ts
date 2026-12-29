import { afterEach, describe, expect, it } from 'vitest';
import { buildServer, type BuiltServer } from '../../server/src/app.js';
import { loadServerConfig } from '../../server/src/config.js';
import { hashIdNonce, signEd25519 } from '../../server/src/crypto/realCrypto.js';
import { EventStore } from '../../src/store/eventStore.js';
import { initializeGenesisWorkbench } from '../../src/store/scenarios.js';

describe('Compliance Guards, Collateral Locks, Dual Co-Sign Invalidation, Monotonic Claims, Auditor Isolation & Backpressure', () => {
  const servers: BuiltServer[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const s = servers.pop();
      if (s) await s.close();
    }
  });

  async function issueChallenge(
    srv: BuiltServer,
    sessionId: string,
    actorId: string
  ) {
    const res = await srv.app.inject({
      method: 'POST',
      url: '/api/challenges',
      payload: { sessionId, actorId }
    });
    expect(res.statusCode).toBe(200);
    return res.json<{ challengeId: string; nonce: string }>();
  }

  it('enforces append-only VOIDED_BY_COURT_ORDER reversal in both EventStore and PostgreSQL backend', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    const initialCount = store.getEvents().length;

    await store.append({
      layer: 'L3_FABRIC_SMR',
      type: 'VOIDED_BY_COURT_ORDER',
      parcelId: ctx.parcelId,
      courtOrderRef: 'HC-KA-2026-991',
      actorId: ctx.actorId,
      reason: 'High Court statutory annulment order'
    });

    expect(store.getEvents().length).toBe(initialCount + 1);
    const pState = store.getProjection().fabricWorldState[ctx.parcelId];
    expect(pState?.lifecycleState).toBe('voided_reversal');
    expect(pState?.courtOrderRef).toBe('HC-KA-2026-991');
    expect((await store.verifyHashChainAndReplayParity()).stateMatchesReplay).toBe(true);

    const srv = await buildServer({
      config: loadServerConfig({
        ...process.env,
        PGLITE_DATA_DIR: 'memory://',
        OUTBOX_POLL_INTERVAL_MS: '0'
      })
    });
    servers.push(srv);

    const courtOrderRef = 'HC-BLR-WRIT-2026-044';
    const chBad = await issueChallenge(srv, srv.seed.actorSessionId, srv.seed.actorId);
    const badRes = await srv.app.inject({
      method: 'POST',
      url: `/api/parcels/${srv.seed.parcelId}/court-reversal`,
      payload: {
        courtOrderRef,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chBad.challengeId,
        nonce: chBad.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chBad.nonce),
        signingKeyId: srv.seed.actorKeyId,
        actorSignature: 'f'.repeat(128),
        reason: 'Invalid sig check'
      }
    });
    expect(badRes.statusCode).toBe(400);

    const validSig = signEd25519(
      {
        action: 'VOIDED_BY_COURT_ORDER',
        parcelId: srv.seed.parcelId,
        courtOrderRef,
        actorId: srv.seed.actorId
      },
      srv.seed.keys.clerk.privateKeyPem
    );
    const chGood = await issueChallenge(srv, srv.seed.actorSessionId, srv.seed.actorId);
    const okRes = await srv.app.inject({
      method: 'POST',
      url: `/api/parcels/${srv.seed.parcelId}/court-reversal`,
      payload: {
        courtOrderRef,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chGood.challengeId,
        nonce: chGood.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chGood.nonce),
        signingKeyId: srv.seed.actorKeyId,
        actorSignature: validSig,
        reason: 'Judicial order voiding fraudulent instrument'
      }
    });
    expect(okRes.statusCode).toBe(200);
    expect(okRes.json<{ lifecycleState: string }>().lifecycleState).toBe('voided_reversal');

    // Audit chain stays intact and append-only; subsequent transfers are blocked
    const chainRes = await srv.app.inject({ method: 'GET', url: '/api/audit/verify-chain' });
    expect(chainRes.json<{ valid: boolean }>().valid).toBe(true);

    const chTx = await issueChallenge(srv, srv.seed.actorSessionId, srv.seed.actorId);
    const txRes = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-after-court-void',
        idempotencyKey: 'idem-after-court-void',
        parcelId: srv.seed.parcelId,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chTx.challengeId,
        nonce: chTx.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chTx.nonce),
        signingKeyId: srv.seed.actorKeyId,
        newOwnerSecret: 'blocked-buyer-secret'
      }
    });
    expect(txRes.statusCode).toBe(409);
    expect(txRes.json<{ error: string }>().error).toBe('ERR_PARCEL_LIFECYCLE_BLOCKED');
  });

  it('blocks transfers & double-pledging on encumbered parcels until collateral lien is cleared', async () => {
    const srv = await buildServer({
      config: loadServerConfig({
        ...process.env,
        PGLITE_DATA_DIR: 'memory://',
        OUTBOX_POLL_INTERVAL_MS: '0'
      })
    });
    servers.push(srv);

    // Seeded PARCEL-KA-202 starts with collateral_locked = TRUE
    const ch1 = await issueChallenge(srv, srv.seed.actorSessionId, srv.seed.actorId);
    const blockedTx = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-ka202-locked',
        idempotencyKey: 'idem-ka202-locked',
        parcelId: srv.seed.secondParcelId,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: ch1.challengeId,
        nonce: ch1.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, ch1.nonce),
        signingKeyId: srv.seed.actorKeyId,
        newOwnerSecret: 'buyer-ka202-secret'
      }
    });
    expect(blockedTx.statusCode).toBe(409);
    expect(blockedTx.json<{ error: string }>().error).toBe('ERR_ENCUMBRANCE_COLLATERAL_LOCKED');

    // Second pledge must fail with ERR_DOUBLE_PLEDGE_FORBIDDEN
    const doublePledge = await srv.app.inject({
      method: 'POST',
      url: `/api/parcels/${srv.seed.secondParcelId}/lien`,
      payload: {
        operation: 'PLACE_LIEN',
        lienHolderDid: 'did:bhumi:rival-lender-99',
        actorId: srv.seed.lenderActorId,
        reason: 'Duplicate pledge attempt'
      }
    });
    expect(doublePledge.statusCode).toBe(409);
    expect(doublePledge.json<{ errorCode: string }>().errorCode).toBe('ERR_DOUBLE_PLEDGE_FORBIDDEN');

    // Wrong lender cannot clear lien
    const wrongClear = await srv.app.inject({
      method: 'POST',
      url: `/api/parcels/${srv.seed.secondParcelId}/lien`,
      payload: {
        operation: 'CLEAR_LIEN',
        lienHolderDid: 'did:bhumi:rival-lender-99',
        actorId: srv.seed.lenderActorId,
        reason: 'Unauthorized release'
      }
    });
    expect(wrongClear.statusCode).toBe(409);
    expect(wrongClear.json<{ errorCode: string }>().errorCode).toBe('ERR_LIEN_HOLDER_MISMATCH');

    // Authorized lien holder clears encumbrance -> transfer now accepted
    const okClear = await srv.app.inject({
      method: 'POST',
      url: `/api/parcels/${srv.seed.secondParcelId}/lien`,
      payload: {
        operation: 'CLEAR_LIEN',
        lienHolderDid: 'did:bhumi:lender-bank-01',
        actorId: srv.seed.lenderActorId,
        reason: 'Loan settled in full'
      }
    });
    expect(okClear.statusCode).toBe(200);
    expect(okClear.json<{ collateralLocked: boolean }>().collateralLocked).toBe(false);

    const ch2 = await issueChallenge(srv, srv.seed.actorSessionId, srv.seed.actorId);
    const unlockedTx = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-ka202-unlocked',
        idempotencyKey: 'idem-ka202-unlocked',
        parcelId: srv.seed.secondParcelId,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: ch2.challengeId,
        nonce: ch2.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, ch2.nonce),
        signingKeyId: srv.seed.actorKeyId,
        newOwnerSecret: 'buyer-ka202-secret-ok'
      }
    });
    expect(unlockedTx.statusCode).toBe(200);
  });

  it('invalidates both co-signatures automatically when agreement terms are edited and blocks transfer until re-ratified', async () => {
    const srv = await buildServer({
      config: loadServerConfig({
        ...process.env,
        PGLITE_DATA_DIR: 'memory://',
        OUTBOX_POLL_INTERVAL_MS: '0'
      })
    });
    servers.push(srv);

    const agreementId = 'agr-ka101-sale-01';
    const initialTerms = { priceInr: 8500000, earnestDepositInr: 500000 };
    const createRes = await srv.app.inject({
      method: 'POST',
      url: '/api/agreements',
      payload: {
        agreementId,
        parcelId: srv.seed.parcelId,
        terms: initialTerms,
        partyAId: srv.seed.actorId,
        partyAKeyId: srv.seed.actorKeyId,
        partyBId: srv.seed.citizenActorId,
        partyBKeyId: srv.seed.citizenKeyId
      }
    });
    expect(createRes.statusCode).toBe(200);
    const created = createRes.json<{ termsDigest: string; revision: number }>();

    // Party A and Party B co-sign revision 1
    const sigA1 = signEd25519(
      {
        agreementId,
        parcelId: srv.seed.parcelId,
        termsDigest: created.termsDigest,
        revision: 1
      },
      srv.seed.keys.clerk.privateKeyPem
    );
    const sigB1 = signEd25519(
      {
        agreementId,
        parcelId: srv.seed.parcelId,
        termsDigest: created.termsDigest,
        revision: 1
      },
      srv.seed.keys.citizenIdemix.privateKeyPem
    );

    await srv.app.inject({
      method: 'POST',
      url: `/api/agreements/${agreementId}/cosign`,
      payload: { signerId: srv.seed.actorId, signatureHex: sigA1 }
    });
    const ratify1 = await srv.app.inject({
      method: 'POST',
      url: `/api/agreements/${agreementId}/cosign`,
      payload: { signerId: srv.seed.citizenActorId, signatureHex: sigB1 }
    });
    expect(ratify1.json<{ status: string }>().status).toBe('RATIFIED');

    // Editing terms clears BOTH prior signatures -> INVALIDATED_ON_EDIT
    const editRes = await srv.app.inject({
      method: 'PATCH',
      url: `/api/agreements/${agreementId}/terms`,
      payload: {
        editorId: srv.seed.actorId,
        updatedTerms: { priceInr: 9100000, earnestDepositInr: 750000 }
      }
    });
    expect(editRes.statusCode).toBe(200);
    const edited = editRes.json<{
      status: string;
      revision: number;
      termsDigest: string;
      partyASigned: boolean;
      partyBSigned: boolean;
    }>();
    expect(edited.status).toBe('INVALIDATED_ON_EDIT');
    expect(edited.revision).toBe(2);
    expect(edited.partyASigned).toBe(false);
    expect(edited.partyBSigned).toBe(false);

    // Transfer referencing invalidated agreement MUST be rejected (409 ERR_DUAL_COSIGN_REQUIRED)
    const chBlocked = await issueChallenge(srv, srv.seed.actorSessionId, srv.seed.actorId);
    const blockedTx = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-agr-invalidated',
        idempotencyKey: 'idem-agr-invalidated',
        parcelId: srv.seed.parcelId,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chBlocked.challengeId,
        nonce: chBlocked.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chBlocked.nonce),
        signingKeyId: srv.seed.actorKeyId,
        newOwnerSecret: 'buyer-secret-v2',
        agreementId
      }
    });
    expect(blockedTx.statusCode).toBe(409);
    expect(blockedTx.json<{ error: string }>().error).toBe('ERR_DUAL_COSIGN_REQUIRED');

    // Both parties re-sign revision 2 -> transfer now succeeds
    const sigA2 = signEd25519(
      {
        agreementId,
        parcelId: srv.seed.parcelId,
        termsDigest: edited.termsDigest,
        revision: 2
      },
      srv.seed.keys.clerk.privateKeyPem
    );
    const sigB2 = signEd25519(
      {
        agreementId,
        parcelId: srv.seed.parcelId,
        termsDigest: edited.termsDigest,
        revision: 2
      },
      srv.seed.keys.citizenIdemix.privateKeyPem
    );
    await srv.app.inject({
      method: 'POST',
      url: `/api/agreements/${agreementId}/cosign`,
      payload: { signerId: srv.seed.actorId, signatureHex: sigA2 }
    });
    const ratify2 = await srv.app.inject({
      method: 'POST',
      url: `/api/agreements/${agreementId}/cosign`,
      payload: { signerId: srv.seed.citizenActorId, signatureHex: sigB2 }
    });
    expect(ratify2.json<{ status: string }>().status).toBe('RATIFIED');

    const chOk = await issueChallenge(srv, srv.seed.actorSessionId, srv.seed.actorId);
    const okTx = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-agr-reratified',
        idempotencyKey: 'idem-agr-reratified',
        parcelId: srv.seed.parcelId,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chOk.challengeId,
        nonce: chOk.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chOk.nonce),
        signingKeyId: srv.seed.actorKeyId,
        newOwnerSecret: 'buyer-secret-v2-ok',
        agreementId
      }
    });
    expect(okTx.statusCode).toBe(200);
  });

  it('enforces monotonic dispute claim stages, AUDITOR read-only isolation without PII, fast pre-commit revocation check, and backpressure observability', async () => {
    const srv = await buildServer({
      config: loadServerConfig({
        ...process.env,
        PGLITE_DATA_DIR: 'memory://',
        OUTBOX_POLL_INTERVAL_MS: '0'
      })
    });
    servers.push(srv);

    // 1. Submit signed dispute claim -> starts PRESENTED -> PROCESSING -> HANDLED -> backward jump blocked
    const ev = await srv.evidence.putEvidence({
      parcelId: srv.seed.parcelId,
      surveyBoundaryGeoJson: {
        type: 'Polygon',
        coordinates: [[77.59, 12.97], [77.591, 12.97], [77.591, 12.971], [77.59, 12.971]]
      },
      parcelAreaSqm: 1200,
      deedTitleText: 'Monotonic claim boundary survey',
      attachmentKind: 'DISASTER_INSPECTION',
      gcProtected: true
    });
    const ts = Date.now();
    const claimId = 'claim-monotonic-01';
    const signable = {
      claimId,
      parcelId: srv.seed.parcelId,
      contractId: 'contract-mono-01',
      claimType: 'LIEN_CLAIM',
      evidenceCid: ev.evidenceCid,
      evidenceDigest: ev.sha256,
      signedTimestampMs: ts,
      actorId: srv.seed.actorId
    };
    const chClaim = await issueChallenge(srv, srv.seed.actorSessionId, srv.seed.actorId);
    const submitClaimRes = await srv.app.inject({
      method: 'POST',
      url: '/api/claims',
      payload: {
        ...signable,
        sessionId: srv.seed.actorSessionId,
        challengeId: chClaim.challengeId,
        nonce: chClaim.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chClaim.nonce),
        signingKeyId: srv.seed.actorKeyId,
        actorSignature: signEd25519(signable, srv.seed.keys.clerk.privateKeyPem),
        reason: 'Boundary objection'
      }
    });
    expect(submitClaimRes.statusCode).toBe(200);

    const step1 = await srv.app.inject({
      method: 'POST',
      url: `/api/claims/${claimId}/stage`,
      payload: {
        toStage: 'PROCESSING',
        actorId: srv.seed.actorId,
        signingKeyId: srv.seed.actorKeyId,
        actorSignature: signEd25519(
          {
            claimId,
            parcelId: srv.seed.parcelId,
            fromStage: 'PRESENTED',
            toStage: 'PROCESSING',
            actorId: srv.seed.actorId
          },
          srv.seed.keys.clerk.privateKeyPem
        ),
        reason: 'Assigned to survey officer'
      }
    });
    expect(step1.statusCode).toBe(200);
    expect(step1.json<{ toStage: string }>().toStage).toBe('PROCESSING');

    const step2 = await srv.app.inject({
      method: 'POST',
      url: `/api/claims/${claimId}/stage`,
      payload: {
        toStage: 'HANDLED',
        actorId: srv.seed.actorId,
        signingKeyId: srv.seed.actorKeyId,
        actorSignature: signEd25519(
          {
            claimId,
            parcelId: srv.seed.parcelId,
            fromStage: 'PROCESSING',
            toStage: 'HANDLED',
            actorId: srv.seed.actorId
          },
          srv.seed.keys.clerk.privateKeyPem
        ),
        reason: 'Survey clearance completed'
      }
    });
    expect(step2.statusCode).toBe(200);
    expect(step2.json<{ toStage: string }>().toStage).toBe('HANDLED');

    // Backward jump HANDLED -> PROCESSING MUST be rejected with 409 ERR_MONOTONIC_CLAIM_VIOLATION
    const backward = await srv.app.inject({
      method: 'POST',
      url: `/api/claims/${claimId}/stage`,
      payload: {
        toStage: 'PROCESSING',
        actorId: srv.seed.actorId,
        signingKeyId: srv.seed.actorKeyId,
        actorSignature: signEd25519(
          {
            claimId,
            parcelId: srv.seed.parcelId,
            fromStage: 'HANDLED',
            toStage: 'PROCESSING',
            actorId: srv.seed.actorId
          },
          srv.seed.keys.clerk.privateKeyPem
        ),
        reason: 'Illegal regression'
      }
    });
    expect(backward.statusCode).toBe(409);
    expect(backward.json<{ errorCode: string }>().errorCode).toBe('ERR_MONOTONIC_CLAIM_VIOLATION');

    // 2. AUDITOR read-only isolation (403 on write, DID/VC lookup returns zero raw PII)
    const chAud = await issueChallenge(srv, srv.seed.auditorSessionId, srv.seed.auditorActorId);
    const audWrite = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-aud-denied',
        idempotencyKey: 'idem-aud-denied',
        parcelId: srv.seed.parcelId,
        actorId: srv.seed.auditorActorId,
        sessionId: srv.seed.auditorSessionId,
        challengeId: chAud.challengeId,
        nonce: chAud.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.auditorActorId, chAud.nonce),
        signingKeyId: srv.seed.auditorKeyId,
        newOwnerSecret: 'aud-forbidden'
      }
    });
    expect(audWrite.statusCode).toBe(403);

    const lookupRes = await srv.app.inject({
      method: 'GET',
      url: `/api/audit/did-vc-lookup?parcelId=${srv.seed.parcelId}`
    });
    expect(lookupRes.statusCode).toBe(200);
    const lookupJson = lookupRes.json<{
      readOnlyAuditorSafe: boolean;
      didCredentials: unknown[];
      disputeClaims: Array<{ claim_stage: string }>;
    }>();
    expect(lookupJson.readOnlyAuditorSafe).toBe(true);
    expect(lookupJson.didCredentials.length).toBeGreaterThan(0);
    expect(lookupJson.disputeClaims[0]?.claim_stage).toBe('HANDLED');
    expect(JSON.stringify(lookupJson)).not.toContain('GOV-KA-8841');

    // 3. Idempotency conflict counter & WARN>=40 PDP throttling counter observable in /api/state & /metrics
    const threatRes = await srv.app.inject({
      method: 'POST',
      url: '/api/zerotrust/threats',
      payload: {
        threatType: 'REPLAY_BURST',
        parcelId: srv.seed.parcelId,
        actorId: srv.seed.actorId,
        detail: 'Simulated replay burst for WARN>=40 containment'
      }
    });
    expect(threatRes.statusCode).toBe(200);
    const baseTime = Date.now();
    const chWarn1 = await issueChallenge(srv, srv.seed.actorSessionId, srv.seed.actorId);
    const warnFirst = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      headers: { 'idempotency-key': 'idem-throttle-hdr-1' },
      payload: {
        outboxId: 'outbox-warn-1',
        idempotencyKey: 'idem-warn-1',
        parcelId: srv.seed.parcelId,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chWarn1.challengeId,
        nonce: chWarn1.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chWarn1.nonce),
        signingKeyId: srv.seed.actorKeyId,
        newOwnerSecret: 'warn-secret-1',
        nowMs: baseTime + 100
      }
    });
    expect([200, 403, 409]).toContain(warnFirst.statusCode);

    // Same idempotency-key with different body triggers 409 conflict counter
    const idemMismatch = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      headers: { 'idempotency-key': 'idem-throttle-hdr-1' },
      payload: {
        outboxId: 'outbox-warn-mismatch',
        idempotencyKey: 'idem-warn-mismatch',
        parcelId: srv.seed.parcelId,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chWarn1.challengeId,
        nonce: chWarn1.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chWarn1.nonce),
        signingKeyId: srv.seed.actorKeyId,
        newOwnerSecret: 'different-secret'
      }
    });
    expect(idemMismatch.statusCode).toBe(409);

    // Rapid second transfer within 250ms under WARN>=40 risk score triggers 429 PDP cooldown throttle
    const chWarn2 = await issueChallenge(srv, srv.seed.actorSessionId, srv.seed.actorId);
    const throttled = await srv.app.inject({
      method: 'POST',
      url: '/api/transfers',
      payload: {
        outboxId: 'outbox-warn-2',
        idempotencyKey: 'idem-warn-2',
        parcelId: srv.seed.parcelId,
        actorId: srv.seed.actorId,
        sessionId: srv.seed.actorSessionId,
        challengeId: chWarn2.challengeId,
        nonce: chWarn2.nonce,
        sessionBindingHash: hashIdNonce(srv.seed.actorId, chWarn2.nonce),
        signingKeyId: srv.seed.actorKeyId,
        newOwnerSecret: 'warn-secret-2',
        nowMs: baseTime + 150
      }
    });
    expect(throttled.statusCode).toBe(429);

    const stateRes = await srv.app.inject({ method: 'GET', url: '/api/state' });
    const stateJson = stateRes.json<{
      backpressureMetrics: {
        pdpThrottledTotal: number;
        idempotencyConflictsTotal: number;
      };
    }>();
    expect(stateJson.backpressureMetrics.pdpThrottledTotal).toBeGreaterThanOrEqual(1);
    expect(stateJson.backpressureMetrics.idempotencyConflictsTotal).toBeGreaterThanOrEqual(1);

    const metricsJsonRes = await srv.app.inject({ method: 'GET', url: '/metrics' });
    expect(metricsJsonRes.statusCode).toBe(200);
    const metricsJson = metricsJsonRes.json<{
      pdpThrottledTotal: number;
      idempotencyConflictsTotal: number;
    }>();
    expect(metricsJson.pdpThrottledTotal).toBeGreaterThanOrEqual(1);
    expect(metricsJson.idempotencyConflictsTotal).toBeGreaterThanOrEqual(1);

    const promRes = await srv.app.inject({
      method: 'GET',
      url: '/metrics',
      headers: { accept: 'text/plain' }
    });
    expect(promRes.statusCode).toBe(200);
    expect(promRes.body).toContain('bhumi_chitra_pdp_throttled_total');
    expect(promRes.body).toContain('bhumi_chitra_idempotency_conflicts_total');

    // 4. Fast pre-commit signing-key revocation check inside LedgerAdapter
    await srv.pool.withTransaction(async (txClient) => {
      await txClient.query(
        "UPDATE custody_keys SET status = 'COMPROMISED_REVOKED' WHERE key_id = $1",
        [srv.seed.actorKeyId]
      );
      const preCommitFail = await srv.ledger.commitTransaction(txClient, {
        outboxId: 'outbox-revoked-precommit',
        idempotencyKey: 'idem-revoked-precommit',
        signingKeyId: srv.seed.actorKeyId,
        actorId: srv.seed.actorId,
        readSet: [{ parcelId: srv.seed.parcelId, version: 1 }],
        writeSet: {
          parcelId: srv.seed.parcelId,
          nextVersion: 2,
          ownerCommitment: 'c'.repeat(64),
          payloadHash: 'd'.repeat(64),
          evidenceCid: ev.evidenceCid,
          nullifierHex: 'e'.repeat(64)
        },
        endorsements: [],
        nowMs: Date.now()
      });
      expect(preCommitFail.committed).toBe(false);
      expect(preCommitFail.detail).toContain('ERR_KEY_REVOKED_OR_EXPIRED');
    });
  });
});
