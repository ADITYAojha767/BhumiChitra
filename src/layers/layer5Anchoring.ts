import { sha256Canonical } from '../crypto/hash';
import {
  buildMerkleTree,
  generateMerkleInclusionProof,
  verifyMerkleInclusionProof
} from '../crypto/merkle';
import type {
  AlibiProof,
  AlibiVerificationResult,
  ExternalMerkleAnchor
} from '../domain/types';
import type { EventStore } from '../store/eventStore';

/**
 * Layer 5 External Immutable Merkle Anchor:
 * Batches committed Layer 3 Fabric block hashes into a Merkle tree and publishes
 * an external anchor checkpoint decoupled from Layer 3 SMR and Layer 4 key lifecycle.
 */
export async function anchorCommittedBlocks(
  store: EventStore,
  params?: {
    readonly fromBlockNumber?: number;
    readonly toBlockNumber?: number;
  }
): Promise<ExternalMerkleAnchor> {
  const state = store.getProjection();
  if (state.fabricBlocks.length === 0) {
    throw new Error('No committed Layer 3 Fabric blocks available to anchor.');
  }

  const lastAnchoredBlock =
    state.layer5Anchors[state.layer5Anchors.length - 1]?.toBlockNumber ?? 0;
  const fromBlock = params?.fromBlockNumber ?? lastAnchoredBlock + 1;
  const maxBlock = state.fabricBlocks[state.fabricBlocks.length - 1]!.blockNumber;
  const toBlock = params?.toBlockNumber ?? maxBlock;

  const targetBlocks = state.fabricBlocks.filter(
    (b) => b.blockNumber >= fromBlock && b.blockNumber <= toBlock
  );
  if (targetBlocks.length === 0) {
    throw new Error(
      `No unanchored blocks found in range [${fromBlock}..${toBlock}].`
    );
  }

  const blockHashes = targetBlocks.map((b) => b.blockHash);
  const tree = await buildMerkleTree(blockHashes);
  const tick = store.getLogicalTick();
  const prevAnchorHash =
    state.layer5Anchors[state.layer5Anchors.length - 1]?.anchorHash ??
    '0000000000000000000000000000000000000000000000000000000000000000';
  const anchorId = `l5-anchor-${state.layer5Anchors.length + 1}-b${fromBlock}-${toBlock}`;
  const anchorHash = await sha256Canonical({
    anchorId,
    fromBlockNumber: fromBlock,
    toBlockNumber: toBlock,
    merkleRoot: tree.root,
    prevAnchorHash,
    anchoredAtTick: tick
  });

  const anchor: ExternalMerkleAnchor = {
    anchorId,
    fromBlockNumber: fromBlock,
    toBlockNumber: toBlock,
    blockHashes,
    merkleRoot: tree.root,
    prevAnchorHash,
    anchorHash,
    anchoredAtTick: tick
  };

  await store.append({
    type: 'LAYER5_MERKLE_ANCHOR_COMMITTED',
    layer: 'L5_MERKLE_ANCHOR',
    anchor
  });

  return anchor;
}

/**
 * Generate a self-contained Layer 5 elapsed-time & alibi proof for a committed Layer 3 transaction.
 */
export async function generateAlibiProof(
  store: EventStore,
  txId: string
): Promise<AlibiProof> {
  const state = store.getProjection();
  const block = state.fabricBlocks.find((b) =>
    b.transactions.some((tx) => tx.txId === txId)
  );
  if (!block) {
    throw new Error(`Committed transaction ${txId} not found in Layer 3 blocks.`);
  }
  const tx = block.transactions.find((t) => t.txId === txId)!;

  const anchor = state.layer5Anchors.find(
    (a) =>
      block.blockNumber >= a.fromBlockNumber &&
      block.blockNumber <= a.toBlockNumber
  );
  if (!anchor) {
    throw new Error(
      `Block #${block.blockNumber} (tx ${txId}) has not yet been anchored in Layer 5.`
    );
  }

  const leafIndex = block.blockNumber - anchor.fromBlockNumber;
  const tree = await buildMerkleTree(anchor.blockHashes);
  const inclusionProof = generateMerkleInclusionProof(tree, leafIndex);

  return {
    alibiId: `alibi-${txId}-${anchor.anchorId}`,
    txId: tx.txId,
    parcelId: tx.parcelId,
    blockNumber: block.blockNumber,
    blockHash: block.blockHash,
    commitTick: tx.committedAtTick,
    signingKeyId: tx.signingKeyId,
    anchorId: anchor.anchorId,
    merkleRoot: anchor.merkleRoot,
    anchoredAtTick: anchor.anchoredAtTick,
    inclusionProof
  };
}

/**
 * Verify a Layer 5 elapsed-time & alibi proof independently of current Layer 4 key status:
 * A deed committed & anchored BEFORE key compromise/rotation remains cryptographically valid
 * (`commitTick <= anchoredAtTick < compromisedAtTick` or `< revokedAtTick`).
 */
export async function verifyAlibiProof(
  store: EventStore,
  proof: AlibiProof
): Promise<AlibiVerificationResult> {
  const state = store.getProjection();
  const nowTick = store.getLogicalTick();
  const checks: { name: string; passed: boolean; detail: string }[] = [];

  const anchor = state.layer5Anchors.find((a) => a.anchorId === proof.anchorId);
  const anchorPresent = Boolean(anchor && anchor.merkleRoot === proof.merkleRoot);
  checks.push({
    name: 'External Layer 5 Anchor Lookup',
    passed: anchorPresent,
    detail: anchorPresent
      ? `Anchor ${proof.anchorId} found (anchoredAtTick=${anchor!.anchoredAtTick}).`
      : `Anchor ${proof.anchorId} missing or merkleRoot mismatch.`
  });

  const merkleTrace = await verifyMerkleInclusionProof(
    proof.blockHash,
    proof.merkleRoot,
    proof.inclusionProof
  );
  checks.push({
    name: 'Merkle Inclusion Proof (BlockHash -> MerkleRoot)',
    passed: merkleTrace.valid,
    detail: merkleTrace.valid
      ? `Verified across ${merkleTrace.steps.length} Merkle tree level(s) -> root ${proof.merkleRoot.slice(0, 14)}...`
      : `Computed root ${merkleTrace.computedRoot.slice(0, 14)}... != expected ${proof.merkleRoot.slice(0, 14)}...`
  });

  const key = state.custodyKeys[proof.signingKeyId];
  const keyStatusAtVerification = key ? key.status : 'MISSING';

  let causalTimelineValid = false;
  let timelineDetail = '';

  if (!key) {
    timelineDetail = `Signing key ${proof.signingKeyId} absent from Layer 4 custody timeline.`;
  } else {
    const committedWhileActive = proof.commitTick >= key.validFromTick;
    const anchoredAfterOrAtCommit = proof.commitTick <= proof.anchoredAtTick;
    const preCompromise =
      key.compromisedAtTick === undefined ||
      proof.anchoredAtTick < key.compromisedAtTick;
    const preRevoke =
      key.revokedAtTick === undefined ||
      proof.anchoredAtTick < key.revokedAtTick;
    const preExpiry =
      key.expiresAtTick === undefined ||
      proof.commitTick <= key.expiresAtTick;

    causalTimelineValid =
      committedWhileActive &&
      anchoredAfterOrAtCommit &&
      preCompromise &&
      preRevoke &&
      preExpiry;

    if (causalTimelineValid) {
      timelineDetail =
        key.status === 'COMPROMISED_REVOKED' || key.status === 'ROTATED'
          ? `Alibi holds: committed at tick ${proof.commitTick}, anchored at tick ${proof.anchoredAtTick} BEFORE key became ${key.status} at tick ${key.compromisedAtTick ?? key.revokedAtTick ?? key.rotatedAtTick}.`
          : `Key ${key.keyId} ACTIVE and causal timeline valid (commitTick=${proof.commitTick} <= anchoredAtTick=${proof.anchoredAtTick}).`;
    } else {
      timelineDetail = `Causal timeline violation: commitTick=${proof.commitTick}, anchoredAtTick=${proof.anchoredAtTick}, keyStatus=${key.status} (compromisedAt=${key.compromisedAtTick ?? 'n/a'}, revokedAt=${key.revokedAtTick ?? 'n/a'}).`;
    }
  }

  checks.push({
    name: 'Causal Elapsed-Time & Pre-Compromise Alibi Check',
    passed: causalTimelineValid,
    detail: timelineDetail
  });

  const valid = checks.every((c) => c.passed);
  const firstFailure = checks.find((c) => !c.passed);

  const result: AlibiVerificationResult = {
    alibiId: proof.alibiId,
    txId: proof.txId,
    parcelId: proof.parcelId,
    valid,
    keyStatusAtVerification,
    failureReason: valid ? null : firstFailure?.detail ?? 'Alibi verification failed.',
    checks,
    verifiedAtTick: nowTick
  };

  await store.append(
    {
      type: 'LAYER5_ALIBI_PROOF_CHECKED',
      layer: 'L5_MERKLE_ANCHOR',
      result
    },
    { parcelId: proof.parcelId }
  );

  return result;
}
