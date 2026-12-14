import {
  buildServerMerkleTree,
  generateServerMerkleProof,
  sha256Canonical,
  verifyServerMerkleProof,
  type MerkleProofStep
} from '../crypto/realCrypto.js';
import type { DatabasePool } from '../db/dbPool.js';
import { appendAuditEvent } from '../fabric/auditRepository.js';

export interface ServerAnchorRow {
  readonly anchor_id: string;
  readonly from_block_number: number;
  readonly to_block_number: number;
  readonly block_hashes: readonly string[];
  readonly merkle_root: string;
  readonly prev_anchor_hash: string;
  readonly anchor_hash: string;
  readonly anchored_at_ms: number;
}

export interface ServerAlibiProof {
  readonly alibiId: string;
  readonly txId: string;
  readonly parcelId: string;
  readonly blockNumber: number;
  readonly blockHash: string;
  readonly commitMs: number;
  readonly signingKeyId: string;
  readonly anchorId: string;
  readonly merkleRoot: string;
  readonly anchoredAtMs: number;
  readonly inclusionProof: readonly MerkleProofStep[];
}

export interface ServerAlibiVerification {
  readonly valid: boolean;
  readonly keyStatusAtVerification: string;
  readonly failureReason: string | null;
  readonly checks: readonly {
    readonly name: string;
    readonly passed: boolean;
    readonly detail: string;
  }[];
}

export async function anchorCommittedBlocksToLayer5(
  pool: DatabasePool,
  nowMs = Date.now()
): Promise<ServerAnchorRow> {
  return pool.withTransaction(async (client) => {
    const prevAnchorRes = await client.query<{
      to_block_number: number;
      anchor_hash: string;
    }>(
      'SELECT to_block_number, anchor_hash FROM merkle_anchors ORDER BY to_block_number DESC LIMIT 1'
    );
    const prevAnchor = prevAnchorRes.rows[0];
    const fromBlock = prevAnchor ? Number(prevAnchor.to_block_number) + 1 : 1;

    const blocksRes = await client.query<{
      block_number: number;
      block_hash: string;
    }>(
      'SELECT block_number, block_hash FROM fabric_blocks WHERE block_number >= $1 ORDER BY block_number ASC',
      [fromBlock]
    );
    if (blocksRes.rows.length === 0) {
      throw new Error('No unanchored Layer 3 blocks available.');
    }

    const toBlock = Number(
      blocksRes.rows[blocksRes.rows.length - 1]!.block_number
    );
    const blockHashes = blocksRes.rows.map((r) => r.block_hash);
    const tree = buildServerMerkleTree(blockHashes);
    const prevAnchorHash =
      prevAnchor?.anchor_hash ??
      '0000000000000000000000000000000000000000000000000000000000000000';
    const anchorId = `l5-anchor-b${fromBlock}-${toBlock}-${nowMs}`;
    const anchorHash = sha256Canonical({
      anchorId,
      fromBlock,
      toBlock,
      merkleRoot: tree.root,
      prevAnchorHash,
      nowMs
    });

    await client.query(
      `INSERT INTO merkle_anchors
        (anchor_id, from_block_number, to_block_number, block_hashes, merkle_root, prev_anchor_hash, anchor_hash, anchored_at_ms)
       VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8)`,
      [
        anchorId,
        fromBlock,
        toBlock,
        JSON.stringify(blockHashes),
        tree.root,
        prevAnchorHash,
        anchorHash,
        nowMs
      ]
    );

    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L5_MERKLE_ANCHOR',
      eventType: 'LAYER5_MERKLE_ANCHOR_COMMITTED',
      payload: {
        anchorId,
        fromBlock,
        toBlock,
        merkleRoot: tree.root
      },
      nowMs
    });

    return {
      anchor_id: anchorId,
      from_block_number: fromBlock,
      to_block_number: toBlock,
      block_hashes: blockHashes,
      merkle_root: tree.root,
      prev_anchor_hash: prevAnchorHash,
      anchor_hash: anchorHash,
      anchored_at_ms: nowMs
    };
  });
}

export async function generateServerAlibiProof(
  pool: DatabasePool,
  txId: string
): Promise<ServerAlibiProof> {
  const blocksRes = await pool.query<{
    block_number: number;
    block_hash: string;
    transactions: readonly {
      txId: string;
      parcelId: string;
      signingKeyId: string;
      committedAtMs: number;
    }[];
  }>('SELECT block_number, block_hash, transactions FROM fabric_blocks ORDER BY block_number ASC');

  let matchedBlock: (typeof blocksRes.rows)[number] | undefined;
  let matchedTx: (typeof blocksRes.rows)[number]['transactions'][number] | undefined;
  for (const blk of blocksRes.rows) {
    const tx = blk.transactions.find((t) => t.txId === txId);
    if (tx) {
      matchedBlock = blk;
      matchedTx = tx;
      break;
    }
  }
  if (!matchedBlock || !matchedTx) {
    throw new Error(`Committed transaction ${txId} not found in fabric_blocks`);
  }

  const blockNum = Number(matchedBlock.block_number);
  const anchorRes = await pool.query<ServerAnchorRow>(
    'SELECT * FROM merkle_anchors WHERE from_block_number <= $1 AND to_block_number >= $1 LIMIT 1',
    [blockNum]
  );
  const anchor = anchorRes.rows[0];
  if (!anchor) {
    throw new Error(`Block #${blockNum} is not yet anchored in merkle_anchors`);
  }

  const tree = buildServerMerkleTree(anchor.block_hashes);
  const leafIndex = blockNum - Number(anchor.from_block_number);
  const inclusionProof = generateServerMerkleProof(tree, leafIndex);

  return {
    alibiId: `alibi-${txId}-${anchor.anchor_id}`,
    txId,
    parcelId: matchedTx.parcelId,
    blockNumber: blockNum,
    blockHash: matchedBlock.block_hash,
    commitMs: Number(matchedTx.committedAtMs),
    signingKeyId: matchedTx.signingKeyId,
    anchorId: anchor.anchor_id,
    merkleRoot: anchor.merkle_root,
    anchoredAtMs: Number(anchor.anchored_at_ms),
    inclusionProof
  };
}

export async function verifyServerAlibiProof(
  pool: DatabasePool,
  proof: ServerAlibiProof,
  nowMs = Date.now()
): Promise<ServerAlibiVerification> {
  const checks: { name: string; passed: boolean; detail: string }[] = [];

  const anchorRes = await pool.query<{
    merkle_root: string;
    anchored_at_ms: string | number;
  }>('SELECT merkle_root, anchored_at_ms FROM merkle_anchors WHERE anchor_id = $1', [
    proof.anchorId
  ]);
  const anchor = anchorRes.rows[0];
  const anchorExists = Boolean(anchor && anchor.merkle_root === proof.merkleRoot);
  checks.push({
    name: 'PostgreSQL External Merkle Anchor Lookup',
    passed: anchorExists,
    detail: anchorExists
      ? `Anchor ${proof.anchorId} found at anchoredAtMs=${Number(anchor!.anchored_at_ms)}.`
      : 'Anchor missing or root mismatch.'
  });

  const merkleCheck = verifyServerMerkleProof(
    proof.blockHash,
    proof.merkleRoot,
    proof.inclusionProof
  );
  checks.push({
    name: 'Domain-Separated Merkle Inclusion Proof',
    passed: merkleCheck.valid,
    detail: merkleCheck.valid
      ? `BlockHash included in MerkleRoot ${proof.merkleRoot.slice(0, 14)}...`
      : `Computed root ${merkleCheck.computedRoot.slice(0, 14)}... != ${proof.merkleRoot.slice(0, 14)}...`
  });

  const keyRes = await pool.query<{
    status: string;
    valid_from_ms: string | number;
    compromised_at_ms: string | number | null;
    revoked_at_ms: string | number | null;
    expires_at_ms: string | number | null;
  }>(
    'SELECT status, valid_from_ms, compromised_at_ms, revoked_at_ms, expires_at_ms FROM custody_keys WHERE key_id = $1',
    [proof.signingKeyId]
  );
  const key = keyRes.rows[0];
  const keyStatus = key?.status ?? 'MISSING';

  let causalOk = false;
  let causalDetail = '';
  if (!key) {
    causalDetail = `Signing key ${proof.signingKeyId} missing.`;
  } else {
    const validFrom = Number(key.valid_from_ms);
    const compAt =
      key.compromised_at_ms !== null ? Number(key.compromised_at_ms) : null;
    const revAt = key.revoked_at_ms !== null ? Number(key.revoked_at_ms) : null;

    causalOk =
      proof.commitMs >= validFrom &&
      proof.commitMs <= proof.anchoredAtMs &&
      (compAt === null || proof.anchoredAtMs < compAt) &&
      (revAt === null || proof.anchoredAtMs < revAt);

    causalDetail = causalOk
      ? `Alibi verified: commitMs (${proof.commitMs}) <= anchoredAtMs (${proof.anchoredAtMs}) before key became ${keyStatus} (${compAt ?? revAt ?? 'active'}).`
      : `Causal timeline failed: commitMs=${proof.commitMs}, anchoredAtMs=${proof.anchoredAtMs}, compromisedAt=${compAt ?? 'n/a'}.`;
  }

  checks.push({
    name: 'Causal Elapsed-Time & Pre-Compromise Alibi Check',
    passed: causalOk,
    detail: causalDetail
  });

  const valid = checks.every((c) => c.passed);
  const firstFail = checks.find((c) => !c.passed);

  await pool.withTransaction(async (client) => {
    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L5_MERKLE_ANCHOR',
      eventType: 'LAYER5_ALIBI_PROOF_CHECKED',
      parcelId: proof.parcelId,
      payload: {
        alibiId: proof.alibiId,
        txId: proof.txId,
        valid,
        keyStatusAtVerification: keyStatus
      },
      nowMs
    });
  });

  return {
    valid,
    keyStatusAtVerification: keyStatus,
    failureReason: valid ? null : firstFail?.detail ?? 'Alibi verification failed.',
    checks
  };
}
