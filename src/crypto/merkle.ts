import { sha256Hex } from './hash';
import type { MerkleProofStep } from '../domain/types';

export interface MerkleTree {
  readonly rawLeafHashes: readonly string[];
  readonly domainLeafHashes: readonly string[];
  readonly levels: readonly (readonly string[])[];
  readonly root: string;
}

export interface MerkleVerificationTrace {
  readonly valid: boolean;
  readonly computedRoot: string;
  readonly expectedRoot: string;
  readonly steps: readonly {
    readonly level: number;
    readonly position: 'left' | 'right';
    readonly siblingHash: string;
    readonly currentHash: string;
    readonly nextHash: string;
  }[];
}

async function hashLeaf(rawLeafHash: string): Promise<string> {
  return sha256Hex(`LEAF:${rawLeafHash}`);
}

async function hashNode(leftHash: string, rightHash: string): Promise<string> {
  return sha256Hex(`NODE:${leftHash}:${rightHash}`);
}

/**
 * Build a deterministic domain-separated binary Merkle tree over committed Layer 3 block hashes.
 */
export async function buildMerkleTree(rawLeafHashes: readonly string[]): Promise<MerkleTree> {
  if (rawLeafHashes.length === 0) {
    throw new Error('Cannot build Merkle tree with zero leaves');
  }

  const domainLeafHashes = await Promise.all(rawLeafHashes.map((leaf) => hashLeaf(leaf)));
  const levels: string[][] = [domainLeafHashes];
  let currentLevel = domainLeafHashes;

  while (currentLevel.length > 1) {
    const nextLevel: string[] = [];
    for (let i = 0; i < currentLevel.length; i += 2) {
      const left = currentLevel[i]!;
      const right = currentLevel[i + 1] ?? left;
      nextLevel.push(await hashNode(left, right));
    }
    levels.push(nextLevel);
    currentLevel = nextLevel;
  }

  const root = currentLevel[0]!;
  return {
    rawLeafHashes: [...rawLeafHashes],
    domainLeafHashes,
    levels,
    root
  };
}

/**
 * Generate a Merkle inclusion proof for the leaf at `leafIndex`.
 */
export function generateMerkleInclusionProof(
  tree: MerkleTree,
  leafIndex: number
): MerkleProofStep[] {
  if (leafIndex < 0 || leafIndex >= tree.rawLeafHashes.length) {
    throw new Error(`Leaf index ${leafIndex} out of bounds (0..${tree.rawLeafHashes.length - 1})`);
  }

  const proof: MerkleProofStep[] = [];
  let idx = leafIndex;

  for (let levelIndex = 0; levelIndex < tree.levels.length - 1; levelIndex++) {
    const level = tree.levels[levelIndex]!;
    const isRightChild = idx % 2 === 1;
    const siblingIndex = isRightChild ? idx - 1 : idx + 1;
    const siblingHash = level[siblingIndex] ?? level[idx]!;
    proof.push({
      level: levelIndex,
      position: isRightChild ? 'left' : 'right',
      siblingHash
    });
    idx = Math.floor(idx / 2);
  }

  return proof;
}

/**
 * Verify a Merkle inclusion proof and return a step-by-step glass-box verification trace.
 */
export async function verifyMerkleInclusionProof(
  rawLeafHash: string,
  expectedRoot: string,
  proof: readonly MerkleProofStep[]
): Promise<MerkleVerificationTrace> {
  let currentHash = await hashLeaf(rawLeafHash);
  const steps: {
    level: number;
    position: 'left' | 'right';
    siblingHash: string;
    currentHash: string;
    nextHash: string;
  }[] = [];

  for (const step of proof) {
    const left = step.position === 'left' ? step.siblingHash : currentHash;
    const right = step.position === 'left' ? currentHash : step.siblingHash;
    const nextHash = await hashNode(left, right);
    steps.push({
      level: step.level,
      position: step.position,
      siblingHash: step.siblingHash,
      currentHash,
      nextHash
    });
    currentHash = nextHash;
  }

  return {
    valid: currentHash === expectedRoot,
    computedRoot: currentHash,
    expectedRoot,
    steps
  };
}
