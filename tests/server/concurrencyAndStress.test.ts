import { afterEach, describe, expect, it } from 'vitest';
import {
  anchorCommittedBlocksToLayer5,
  generateServerAlibiProof,
  verifyServerAlibiProof
} from '../../server/src/anchoring/merkleAnchorService.js';
import { buildServer, type BuiltServer } from '../../server/src/app.js';
import {
  generateEd25519KeyPair,
  hashIdNonce,
  sha256Canonical,
  sha256Hex
} from '../../server/src/crypto/realCrypto.js';
import { verifyAuditEventChain } from '../../server/src/fabric/auditRepository.js';
import { persistDeedAndOutboxAtomically } from '../../server/src/fabric/outboxRepository.js';
import { PgOutboxRelayWorker } from '../../server/src/fabric/outboxWorker.js';
import {
  executeServerDualCustodianRecovery,
  recordThreatAndContain,
  submitServerStepUpAttestation
} from '../../server/src/zerotrust/containmentService.js';
import {
  evaluateServerPdp,
  issueServerChallenge,
  openServerSession
} from '../../server/src/zerotrust/pdpService.js';
import {
  computeServerAttrCommitment,
  computeServerDeedCommitment,
  deriveSalt,
  deriveServerNullifier,
  SERVER_ALL_ATTR_KEYS
} from '../../server/src/zk/selectiveDisclosure.js';

describe('Concurrency, Multi-Worker Outbox, Periodic Layer 5 Anchoring & Containment Stress Tests', () => {
  let srv: BuiltServer | null = null;

  afterEach(async () => {
    if (srv) {
      await srv.close();
      srv = null;
    }
  });

  function makeDeedInput(
    parcelId: string,
    seed: BuiltServer['seed'],
    suffix: string
  ) {
    const ownerSecret = `sec-${suffix}`;
    const salt = `salt-${suffix}`;
    const ownerSecretHash = sha256Hex(`OWNER_SECRET:${ownerSecret}`);
    const attrs = { ...seed.clearAttributes, parcelId };
    const attrCommitments: Record<string, string> = {};
    for (const k of SERVER_ALL_ATTR_KEYS) {
      attrCommitments[k] = computeServerAttrCommitment(
        k,
        attrs[k],
        deriveSalt(salt, k)
      );
    }
    const attributeRoot = sha256Canonical(attrCommitments);
    const commitment = computeServerDeedCommitment({
      parcelId,
      ownerSecretHash,
      attributeRoot,
      blindingSalt: salt
    });
    const nullifier = deriveServerNullifier({
      ownerSecret,
      parcelId,
      epoch: 2,
      commitmentHex: commitment
    });
    return {
      ownerSecretHash,
      attributeRoot,
      attrCommitments,
      attrs,
      commitment,
      nullifier,
      salt
    };
  }

  it('processes 10 concurrent parcel outbox jobs across 3 parallel PgOutboxRelayWorkers with zero duplicate commits', async () => {
    srv = await buildServer({ nowMs: 1_700_000_000_000 });
    const { pool, ledger, seed } = srv;

    const jobCount = 10;
    for (let i = 1; i <= jobCount; i++) {
      const parcelId = `PARCEL-STRESS-${i}`;
      await pool.query(
        `INSERT INTO parcels
          (parcel_id, version, owner_commitment, current_deed_id, survey_cid, payload_sha256, lock_state, updated_at_ms)
         VALUES ($1, 1, $2, NULL, $3, $4, 'UNLOCKED', $5)`,
        [
          parcelId,
          sha256Hex(`INIT:${parcelId}`),
          seed.clearAttributes.deedCid,
          sha256Hex(`HASH:${parcelId}`),
          1_700_000_000_100 + i
        ]
      );

      const d = makeDeedInput(parcelId, seed, `stress-${i}`);
      await persistDeedAndOutboxAtomically(pool, {
        outboxId: `outbox-stress-${i}`,
        idempotencyKey: `idem-stress-${i}`,
        parcelId,
        newDeedId: `deed-stress-${i}`,
        ownerSecretHash: d.ownerSecretHash,
        attributeRoot: d.attributeRoot,
        blindingSalt: d.salt,
        epoch: 2,
        attributeCommitments: d.attrCommitments,
        attributes: d.attrs,
        evidenceCid: seed.clearAttributes.deedCid,
        evidenceSha256: sha256Hex(`HASH:${parcelId}`),
        actorId: seed.actorId,
        signingKeyId: seed.actorKeyId,
        newOwnerCommitment: d.commitment,
        nullifierHex: d.nullifier,
        nowMs: 1_700_000_000_200 + i
      });
    }

    const workers = [
      new PgOutboxRelayWorker({ workerId: 'stress-w1' }),
      new PgOutboxRelayWorker({ workerId: 'stress-w2' }),
      new PgOutboxRelayWorker({ workerId: 'stress-w3' })
    ];

    const txIds: string[] = [];
    for (let round = 0; round < 5; round++) {
      const outcomes = await Promise.all(
        workers.map((w, idx) =>
          w.pollNext(pool, ledger, {
            endorsers: seed.endorsers,
            nowMs: 1_700_000_010_000 + round * 100 + idx
          })
        )
      );
      for (const o of outcomes) {
        if (o.processed && o.finalStatus === 'COMMITTED') {
          txIds.push(o.outboxId!);
        }
      }
    }

    expect(txIds).toHaveLength(jobCount);
    expect(new Set(txIds).size).toBe(jobCount);

    for (let i = 1; i <= jobCount; i++) {
      const p = await ledger.queryParcel(`PARCEL-STRESS-${i}`);
      expect(p?.version).toBe(2);
    }

    const chain = await verifyAuditEventChain(pool);
    expect(chain.valid).toBe(true);
    expect(chain.brokenAtSeq).toBeNull();
  });

  it('enforces MVCC_READ_CONFLICT across 5 concurrent transfers racing on the same parcel version', async () => {
    srv = await buildServer({ nowMs: 1_700_000_000_000 });
    const { pool, ledger, seed } = srv;
    const worker = new PgOutboxRelayWorker({ workerId: 'race-worker' });

    const raceIds: string[] = [];
    for (let i = 1; i <= 5; i++) {
      const outboxId = `outbox-5way-${i}`;
      raceIds.push(outboxId);
      const d = makeDeedInput(seed.parcelId, seed, `5way-${i}`);
      await persistDeedAndOutboxAtomically(pool, {
        outboxId,
        idempotencyKey: `idem-5way-${i}`,
        parcelId: seed.parcelId,
        newDeedId: `deed-5way-${i}`,
        ownerSecretHash: d.ownerSecretHash,
        attributeRoot: d.attributeRoot,
        blindingSalt: d.salt,
        epoch: 2,
        attributeCommitments: d.attrCommitments,
        attributes: d.attrs,
        evidenceCid: seed.clearAttributes.deedCid,
        evidenceSha256: 'a'.repeat(64),
        actorId: seed.actorId,
        signingKeyId: seed.actorKeyId,
        newOwnerCommitment: d.commitment,
        nullifierHex: d.nullifier,
        nowMs: 1_700_000_001_000 + i
      });
      const endorsed = await worker.endorseOnly(
        pool,
        ledger,
        outboxId,
        seed.endorsers,
        1_700_000_002_000 + i
      );
      expect(endorsed.ok).toBe(true);
    }

    const results = await Promise.all(
      raceIds.map((id, idx) =>
        worker.commitEndorsed(pool, ledger, id, 1_700_000_003_000 + idx)
      )
    );

    const committed = results.filter((r) => r.finalStatus === 'COMMITTED');
    const conflicts = results.filter((r) => r.finalStatus === 'MVCC_CONFLICT');
    expect(committed).toHaveLength(1);
    expect(conflicts).toHaveLength(4);
    expect((await ledger.queryParcel(seed.parcelId))?.version).toBe(2);
  });

  it('preserves Layer 5 alibi proofs across periodic Merkle anchoring, key rotations, and compromise revocations', async () => {
    srv = await buildServer({ nowMs: 1_700_000_000_000 });
    const { app, pool, ledger, seed } = srv;
    const worker = new PgOutboxRelayWorker({ workerId: 'alibi-worker' });

    // Epoch 1 transfer signed by v1 key -> committed & anchored at t+2000
    const d1 = makeDeedInput(seed.parcelId, seed, 'ep1');
    await persistDeedAndOutboxAtomically(pool, {
      outboxId: 'outbox-ep1',
      idempotencyKey: 'idem-ep1',
      parcelId: seed.parcelId,
      newDeedId: 'deed-ep1',
      ownerSecretHash: d1.ownerSecretHash,
      attributeRoot: d1.attributeRoot,
      blindingSalt: d1.salt,
      epoch: 2,
      attributeCommitments: d1.attrCommitments,
      attributes: d1.attrs,
      evidenceCid: seed.clearAttributes.deedCid,
      evidenceSha256: 'b'.repeat(64),
      actorId: seed.actorId,
      signingKeyId: seed.actorKeyId,
      newOwnerCommitment: d1.commitment,
      nullifierHex: d1.nullifier,
      nowMs: 1_700_000_001_000
    });
    await worker.processOutboxById(pool, ledger, 'outbox-ep1', {
      endorsers: seed.endorsers,
      nowMs: 1_700_000_001_500
    });
    await anchorCommittedBlocksToLayer5(pool, 1_700_000_002_000);

    // Rotate key v1 -> v2 at t+3000
    await app.inject({
      method: 'POST',
      url: '/api/custody/keys/rotate',
      payload: {
        oldKeyId: seed.actorKeyId,
        newKeyId: 'key-clerk-x509-v2',
        nowMs: 1_700_000_003_000
      }
    });

    // Epoch 2 transfer signed by v2 key -> committed & anchored at t+5000
    const d2 = makeDeedInput(seed.parcelId, seed, 'ep2');
    await persistDeedAndOutboxAtomically(pool, {
      outboxId: 'outbox-ep2',
      idempotencyKey: 'idem-ep2',
      parcelId: seed.parcelId,
      newDeedId: 'deed-ep2',
      ownerSecretHash: d2.ownerSecretHash,
      attributeRoot: d2.attributeRoot,
      blindingSalt: d2.salt,
      epoch: 3,
      attributeCommitments: d2.attrCommitments,
      attributes: d2.attrs,
      evidenceCid: seed.clearAttributes.deedCid,
      evidenceSha256: 'c'.repeat(64),
      actorId: seed.actorId,
      signingKeyId: 'key-clerk-x509-v2',
      newOwnerCommitment: d2.commitment,
      nullifierHex: d2.nullifier,
      nowMs: 1_700_000_004_000
    });
    await worker.processOutboxById(pool, ledger, 'outbox-ep2', {
      endorsers: seed.endorsers,
      nowMs: 1_700_000_004_500
    });
    await anchorCommittedBlocksToLayer5(pool, 1_700_000_005_000);

    // Compromise & revoke v2 key at t+7000
    await app.inject({
      method: 'POST',
      url: '/api/custody/keys/revoke',
      payload: {
        keyId: 'key-clerk-x509-v2',
        reason: 'Key v2 compromise detected',
        compromisedAtMs: 1_700_000_007_000,
        nowMs: 1_700_000_007_000
      }
    });

    const outboxRows = (await pool.query<{ outbox_id: string; committed_tx_id: string }>(
      'SELECT outbox_id, committed_tx_id FROM outbox_events'
    )).rows;
    const tx1 = outboxRows.find((r) => r.outbox_id === 'outbox-ep1')!.committed_tx_id;
    const tx2 = outboxRows.find((r) => r.outbox_id === 'outbox-ep2')!.committed_tx_id;

    // Both historical anchored deeds MUST verify despite ROTATED and COMPROMISED_REVOKED statuses
    const alibi1 = await verifyServerAlibiProof(
      pool,
      await generateServerAlibiProof(pool, tx1),
      1_700_000_008_000
    );
    expect(alibi1.valid).toBe(true);
    expect(alibi1.keyStatusAtVerification).toBe('ROTATED');

    const proof2 = await generateServerAlibiProof(pool, tx2);
    const alibi2 = await verifyServerAlibiProof(pool, proof2, 1_700_000_008_100);
    expect(alibi2.valid).toBe(true);
    expect(alibi2.keyStatusAtVerification).toBe('COMPROMISED_REVOKED');

    // Post-compromise backdated claim MUST FAIL
    const forgedAlibi = await verifyServerAlibiProof(
      pool,
      { ...proof2, commitMs: 1_700_000_007_500 },
      1_700_000_008_200
    );
    expect(forgedAlibi.valid).toBe(false);
  });

  it('escalates risk 40 -> 70 -> 90, blocks concurrent outbox workers, and resumes after dual-custodian recovery', async () => {
    srv = await buildServer({ nowMs: 1_700_000_000_000 });
    const { pool, ledger, seed } = srv;

    // 1. Score >= 40 WARN blocks PDP until step-up attestation
    await recordThreatAndContain(pool, {
      threatType: 'REPLAY_BURST',
      actorId: seed.actorId,
      parcelId: seed.parcelId,
      detail: 'Replay burst #1',
      nowMs: 1_700_000_001_000
    });

    const chalWarn = await issueServerChallenge(pool, {
      challengeId: 'stress-warn-c1',
      sessionId: seed.actorSessionId,
      actorId: seed.actorId,
      nowMs: 1_700_000_001_500
    });
    const blockedWarn = await evaluateServerPdp(pool, {
      actorId: seed.actorId,
      sessionId: seed.actorSessionId,
      challengeId: chalWarn.challengeId,
      nonce: chalWarn.nonce,
      sessionBindingHash: hashIdNonce(seed.actorId, chalWarn.nonce),
      action: 'SUBMIT_DEED_TRANSFER',
      parcelId: seed.parcelId,
      nowMs: 1_700_000_001_600
    });
    expect(blockedWarn.allowed).toBe(false);

    const chalStep = await issueServerChallenge(pool, {
      challengeId: 'stress-step-c2',
      sessionId: seed.actorSessionId,
      actorId: seed.actorId,
      nowMs: 1_700_000_002_000
    });
    const stepOk = await submitServerStepUpAttestation(pool, {
      actorId: seed.actorId,
      sessionId: seed.actorSessionId,
      challengeId: chalStep.challengeId,
      nonce: chalStep.nonce,
      sessionBindingHash: hashIdNonce(seed.actorId, chalStep.nonce),
      hardwareTokenAssertion: 'FIDO2-STRESS-OK',
      nowMs: 1_700_000_002_100
    });
    expect(stepOk.accepted).toBe(true);

    // Queue outbox record before quarantine
    const dPending = makeDeedInput(seed.parcelId, seed, 'pending-contain');
    await persistDeedAndOutboxAtomically(pool, {
      outboxId: 'outbox-contain-resume',
      idempotencyKey: 'idem-contain-resume',
      parcelId: seed.parcelId,
      newDeedId: 'deed-contain-resume',
      ownerSecretHash: dPending.ownerSecretHash,
      attributeRoot: dPending.attributeRoot,
      blindingSalt: dPending.salt,
      epoch: 2,
      attributeCommitments: dPending.attrCommitments,
      attributes: dPending.attrs,
      evidenceCid: seed.clearAttributes.deedCid,
      evidenceSha256: 'd'.repeat(64),
      actorId: seed.actorId,
      signingKeyId: seed.actorKeyId,
      newOwnerCommitment: dPending.commitment,
      nullifierHex: dPending.nullifier,
      nowMs: 1_700_000_002_500
    });

    // 2. Score >= 70 QUARANTINE -> FROZEN_CONTAINMENT blocks concurrent relay workers
    await recordThreatAndContain(pool, {
      threatType: 'VELOCITY_ANOMALY',
      actorId: seed.actorId,
      parcelId: seed.parcelId,
      detail: 'Velocity burst',
      nowMs: 1_700_000_003_000
    });
    const w1 = new PgOutboxRelayWorker({ workerId: 'contain-w1' });
    const w2 = new PgOutboxRelayWorker({ workerId: 'contain-w2' });
    const blockedResults = await Promise.all([
      w1.processOutboxById(pool, ledger, 'outbox-contain-resume', {
        endorsers: seed.endorsers,
        nowMs: 1_700_000_003_500
      }),
      w2.processOutboxById(pool, ledger, 'outbox-contain-resume', {
        endorsers: seed.endorsers,
        nowMs: 1_700_000_003_600
      })
    ]);
    expect(blockedResults.some((r) => r.blockedByContainment)).toBe(true);
    expect((await ledger.queryParcel(seed.parcelId))?.version).toBe(1);

    // 3. Score >= 90 AUTO_REVOKE -> revokes actorKeyId & invalidates sessions
    const autoRev = await recordThreatAndContain(pool, {
      threatType: 'SHADOW_MUTATION',
      actorId: seed.actorId,
      parcelId: seed.parcelId,
      detail: 'Shadow bypass attempt',
      nowMs: 1_700_000_004_000
    });
    expect(autoRev.autoRevoked).toBe(true);

    // 4. Dual-custodian recovery unfreezes parcel; then a fresh active signer resumes cleanly
    const cA = await issueServerChallenge(pool, {
      challengeId: 'stress-dual-a',
      sessionId: seed.custodianASessionId,
      actorId: seed.custodianAId,
      nowMs: 1_700_000_005_000
    });
    const cB = await issueServerChallenge(pool, {
      challengeId: 'stress-dual-b',
      sessionId: seed.custodianBSessionId,
      actorId: seed.custodianBId,
      nowMs: 1_700_000_005_000
    });
    const rec = await executeServerDualCustodianRecovery(pool, {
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
      reason: 'Stress test dual-custodian recovery',
      nowMs: 1_700_000_005_500
    });
    expect(rec.recovered).toBe(true);
    expect((await ledger.queryParcel(seed.parcelId))?.lock_state).toBe('UNLOCKED');

    // Provision replacement active key for resumed operations
    const replacementMat = generateEd25519KeyPair();
    await pool.query(
      `INSERT INTO custody_keys
        (key_id, owner_actor_id, org_msp_id, msp_identity_type, custody_role, actor_role, public_key_pem, public_key_digest, status, valid_from_ms)
       VALUES ('key-clerk-replacement', $1, 'RegistrarOrgMSP', 'X509_MSP', 'PRIMARY_SIGNER', 'REGISTRAR', $2, $3, 'ACTIVE', $4)`,
      [
        seed.actorId,
        replacementMat.publicKeyPem,
        replacementMat.publicKeyDigest,
        1_700_000_006_000
      ]
    );
    await openServerSession(pool, {
      sessionId: 'sess-clerk-replacement',
      actorId: seed.actorId,
      keyId: 'key-clerk-replacement',
      actorRole: 'REGISTRAR',
      mspIdentityType: 'X509_MSP',
      nowMs: 1_700_000_006_100
    });

    const dResumed = makeDeedInput(seed.parcelId, seed, 'resumed-ok');
    await persistDeedAndOutboxAtomically(pool, {
      outboxId: 'outbox-resumed-ok',
      idempotencyKey: 'idem-resumed-ok',
      parcelId: seed.parcelId,
      newDeedId: 'deed-resumed-ok',
      ownerSecretHash: dResumed.ownerSecretHash,
      attributeRoot: dResumed.attributeRoot,
      blindingSalt: dResumed.salt,
      epoch: 3,
      attributeCommitments: dResumed.attrCommitments,
      attributes: dResumed.attrs,
      evidenceCid: seed.clearAttributes.deedCid,
      evidenceSha256: 'e'.repeat(64),
      actorId: seed.actorId,
      signingKeyId: 'key-clerk-replacement',
      newOwnerCommitment: dResumed.commitment,
      nullifierHex: dResumed.nullifier,
      nowMs: 1_700_000_006_500
    });
    const resumedCommit = await w1.processOutboxById(pool, ledger, 'outbox-resumed-ok', {
      endorsers: seed.endorsers,
      nowMs: 1_700_000_007_000
    });
    expect(resumedCommit.finalStatus).toBe('COMMITTED');
    expect((await ledger.queryParcel(seed.parcelId))?.version).toBe(2);
  });
});
