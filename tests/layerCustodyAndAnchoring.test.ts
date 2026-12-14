import { describe, expect, it } from 'vitest';
import { hashIdNonce, sha256Hex } from '../src/crypto/hash';
import {
  buildMerkleTree,
  generateMerkleInclusionProof,
  verifyMerkleInclusionProof
} from '../src/crypto/merkle';
import { inspectArchitectureLayers } from '../src/layers/architectureModel';
import {
  addThresholdCustodyApproval,
  revokeCompromisedKey,
  rotateCustodyKey,
  simulateOffChainEvidenceTamper
} from '../src/layers/layer4KeyCustody';
import {
  anchorCommittedBlocks,
  generateAlibiProof,
  verifyAlibiProof
} from '../src/layers/layer5Anchoring';
import { executeOrchestratedTransfer } from '../src/layers/orchestrator';
import { EventStore } from '../src/store/eventStore';
import { initializeGenesisWorkbench } from '../src/store/scenarios';
import { evaluateZeroTrustInteraction, issueSessionChallenge } from '../src/zerotrust/pdpPep';

describe('Layer 1–5 Architecture, Key Custody/Rotation & Layer 5 Merkle Alibi Proofs', () => {
  it('models L1–L5 boundaries and detects off-chain CID/SHA-256 evidence tampering', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);

    const layersBefore = inspectArchitectureLayers(store.getProjection());
    expect(layersBefore).toHaveLength(5);
    expect(layersBefore.map((l) => l.layerNumber)).toEqual([1, 2, 3, 4, 5]);

    await simulateOffChainEvidenceTamper(
      store,
      ctx.bundle.attributes.deedCid,
      'forged boundary polygon coordinates'
    );
    const layersAfter = inspectArchitectureLayers(store.getProjection());
    expect(layersAfter[0]?.invariantStatus).toContain('tampered');
  });

  it('enforces M-of-N threshold approval for key rotation and blocks rotated key from new operations', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    // Rotating with unmet threshold quorum throws
    await expect(
      rotateCustodyKey(store, {
        oldKeyId: ctx.actorKeyId,
        newKeyId: 'key-clerk-x509-v2',
        proposalId: 'prop-rot-1'
      })
    ).rejects.toThrow(/Threshold quorum not met/);

    // Add 2-of-2 custodian approvals
    await addThresholdCustodyApproval(store, {
      proposalId: 'prop-rot-1',
      action: 'ROTATE_KEY',
      targetId: ctx.actorKeyId,
      requiredApprovals: 2,
      custodianId: ctx.custodianAId,
      custodianKeyId: 'key-custodian-a-v1'
    });
    await addThresholdCustodyApproval(store, {
      proposalId: 'prop-rot-1',
      action: 'ROTATE_KEY',
      targetId: ctx.actorKeyId,
      requiredApprovals: 2,
      custodianId: ctx.custodianBId,
      custodianKeyId: 'key-custodian-b-v1'
    });

    const newKey = await rotateCustodyKey(store, {
      oldKeyId: ctx.actorKeyId,
      newKeyId: 'key-clerk-x509-v2',
      proposalId: 'prop-rot-1'
    });
    expect(newKey.status).toBe('ACTIVE');
    expect(store.getProjection().custodyKeys[ctx.actorKeyId]?.status).toBe('ROTATED');

    // Old session bound to rotated key cannot authorize new interactions
    const chal = await issueSessionChallenge(store, {
      challengeId: 'chal-after-rot',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: 'rot'
    });
    const pdpAfterRot = await evaluateZeroTrustInteraction(store, {
      actorId: ctx.actorId,
      sessionId: ctx.actorSessionId,
      challengeId: chal.challengeId,
      nonce: chal.nonce,
      sessionBindingHash: await hashIdNonce(ctx.actorId, chal.nonce),
      action: 'SUBMIT_DEED_TRANSFER',
      parcelId: ctx.parcelId
    });
    expect(pdpAfterRot.allowed).toBe(false);
    expect(pdpAfterRot.keyStatusChecked).toBe('ROTATED');
  });

  it('verifies binary Merkle inclusion proofs and fails on single-hash tampering', async () => {
    const leaves = [
      await sha256Hex('block-1'),
      await sha256Hex('block-2'),
      await sha256Hex('block-3')
    ];
    const tree = await buildMerkleTree(leaves);
    const proof = generateMerkleInclusionProof(tree, 1);

    const validTrace = await verifyMerkleInclusionProof(leaves[1]!, tree.root, proof);
    expect(validTrace.valid).toBe(true);

    const tamperedLeafTrace = await verifyMerkleInclusionProof(
      await sha256Hex('block-2-tampered'),
      tree.root,
      proof
    );
    expect(tamperedLeafTrace.valid).toBe(false);
  });

  it('Post-Compromise Alibi Test: pre-compromise Layer 5 anchored deed remains provable after key compromise/revocation while post-compromise claims fail', async () => {
    const store = new EventStore();
    const ctx = await initializeGenesisWorkbench(store);
    store.advanceTick(1);

    // 1. Commit deed transfer at tick 2
    const chal = await issueSessionChallenge(store, {
      challengeId: 'chal-alibi-1',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: 'alibi-1'
    });
    const transfer = await executeOrchestratedTransfer(store, {
      outboxId: 'outbox-alibi-1',
      idempotencyKey: 'idem-alibi-1',
      parcelId: ctx.parcelId,
      actorId: ctx.actorId,
      signingKeyId: ctx.actorKeyId,
      sessionId: ctx.actorSessionId,
      challengeId: chal.challengeId,
      nonce: chal.nonce,
      sessionBindingHash: await hashIdNonce(ctx.actorId, chal.nonce),
      ownerSecret: ctx.ownerSecret,
      bundle: ctx.bundle,
      audienceRole: 'BUYER',
      proverMspId: 'CitizenIdemixMSP',
      proverMspType: 'IDEMIX_MSP',
      proverOu: 'citizen-edge',
      newOwnerCommitment: await sha256Hex('OWNER:alibi-buyer')
    });
    expect(transfer.accepted).toBe(true);

    // 2. Anchor committed blocks in Layer 5 at tick 3
    store.advanceTick(1);
    const anchor = await anchorCommittedBlocks(store);
    expect(anchor.anchoredAtTick).toBe(3);

    const txId = transfer.outboxRecord!.committed_tx_id!;
    const alibiProof = await generateAlibiProof(store, txId);

    // 3. Key is compromised & revoked later at tick 6
    store.advanceTick(3);
    await revokeCompromisedKey(store, {
      keyId: ctx.actorKeyId,
      compromisedAtTick: 6,
      reason: 'HSM signing key exfiltration detected at tick 6'
    });
    expect(store.getProjection().custodyKeys[ctx.actorKeyId]?.status).toBe(
      'COMPROMISED_REVOKED'
    );

    // 4. Verify pre-compromise alibi proof at tick 7 -> MUST PASS
    store.advanceTick(1);
    const validAlibi = await verifyAlibiProof(store, alibiProof);
    expect(validAlibi.valid).toBe(true);
    expect(validAlibi.keyStatusAtVerification).toBe('COMPROMISED_REVOKED');
    expect(validAlibi.checks.every((c) => c.passed)).toBe(true);

    // 5. Forged post-compromise claim (commitTick >= compromisedAtTick) MUST FAIL alibi verification
    const postCompromiseClaim = {
      ...alibiProof,
      alibiId: 'alibi-forged-post-compromise',
      commitTick: 6
    };
    const rejectedAlibi = await verifyAlibiProof(store, postCompromiseClaim);
    expect(rejectedAlibi.valid).toBe(false);
    expect(rejectedAlibi.failureReason).toContain('Causal timeline violation');

    // 6. New PDP attempt using compromised key MUST BE DENIED
    const chalPostComp = await issueSessionChallenge(store, {
      challengeId: 'chal-post-comp',
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: 'pc'
    });
    const pdpDenied = await evaluateZeroTrustInteraction(store, {
      actorId: ctx.actorId,
      sessionId: ctx.actorSessionId,
      challengeId: chalPostComp.challengeId,
      nonce: chalPostComp.nonce,
      sessionBindingHash: await hashIdNonce(ctx.actorId, chalPostComp.nonce),
      action: 'SUBMIT_DEED_TRANSFER',
      parcelId: ctx.parcelId
    });
    expect(pdpDenied.allowed).toBe(false);
  });
});
