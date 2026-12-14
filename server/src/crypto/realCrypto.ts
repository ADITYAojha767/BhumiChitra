import {
  createCipheriv,
  createDecipheriv,
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  verify as cryptoVerify
} from 'node:crypto';

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const parts = keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
  return `{${parts.join(',')}}`;
}

export function sha256Bytes(input: string | Uint8Array): Buffer {
  return createHash('sha256').update(input).digest();
}

export function sha256Hex(input: string | Uint8Array): string {
  return sha256Bytes(input).toString('hex');
}

export function sha256Canonical(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

export function randomNonceHex(byteLength = 32): string {
  return randomBytes(byteLength).toString('hex');
}

export function hashIdNonce(actorId: string, nonce: string): string {
  return sha256Hex(`${actorId}||${nonce}`);
}

function encodeBase32Lower(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | (bytes[i] ?? 0);
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31] ?? '';
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31] ?? '';
  }
  return out;
}

/**
 * Deterministic CIDv1-style multibase base32 identifier (`bafy...`) using SHA-256 multihash.
 */
export function cidFromBytes(input: string | Uint8Array): string {
  const digest = sha256Bytes(input);
  const multihash = Buffer.alloc(4 + digest.length);
  multihash[0] = 0x01;
  multihash[1] = 0x55;
  multihash[2] = 0x12;
  multihash[3] = 0x20;
  digest.copy(multihash, 4);
  return `b${encodeBase32Lower(multihash)}`;
}

export function cidFromCanonical(value: unknown): string {
  return cidFromBytes(canonicalJson(value));
}

export interface Ed25519KeyPairMaterial {
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
  readonly publicKeyDigest: string;
}

/**
 * Generate a real Ed25519 signing keypair using node:crypto.
 */
export function generateEd25519KeyPair(): Ed25519KeyPairMaterial {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const publicKeyDigest = sha256Hex(publicKeyPem);
  return { publicKeyPem, privateKeyPem, publicKeyDigest };
}

/**
 * Real Ed25519 signature over canonicalized JSON payload.
 */
export function signEd25519(payload: unknown, privateKeyPem: string): string {
  const data = Buffer.from(canonicalJson(payload), 'utf8');
  return cryptoSign(null, data, privateKeyPem).toString('hex');
}

/**
 * Real Ed25519 signature verification against stored SPKI PEM public key.
 */
export function verifyEd25519(
  payload: unknown,
  signatureHex: string,
  publicKeyPem: string
): boolean {
  try {
    const data = Buffer.from(canonicalJson(payload), 'utf8');
    const sig = Buffer.from(signatureHex, 'hex');
    return cryptoVerify(null, data, publicKeyPem, sig);
  } catch {
    return false;
  }
}

export interface MerkleProofStep {
  readonly level: number;
  readonly position: 'left' | 'right';
  readonly siblingHash: string;
}

export interface ServerMerkleTree {
  readonly rawLeafHashes: readonly string[];
  readonly domainLeafHashes: readonly string[];
  readonly levels: readonly (readonly string[])[];
  readonly root: string;
}

export function buildServerMerkleTree(
  rawLeafHashes: readonly string[]
): ServerMerkleTree {
  if (rawLeafHashes.length === 0) {
    throw new Error('Cannot build Merkle tree with zero leaves');
  }

  const domainLeafHashes = rawLeafHashes.map((h) => sha256Hex(`LEAF:${h}`));
  const levels: string[][] = [domainLeafHashes];
  let current = domainLeafHashes;

  while (current.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i]!;
      const right = current[i + 1] ?? left;
      next.push(sha256Hex(`NODE:${left}:${right}`));
    }
    levels.push(next);
    current = next;
  }

  return {
    rawLeafHashes: [...rawLeafHashes],
    domainLeafHashes,
    levels,
    root: current[0]!
  };
}

export function generateServerMerkleProof(
  tree: ServerMerkleTree,
  leafIndex: number
): MerkleProofStep[] {
  if (leafIndex < 0 || leafIndex >= tree.rawLeafHashes.length) {
    throw new Error(`Leaf index ${leafIndex} out of bounds`);
  }
  const proof: MerkleProofStep[] = [];
  let idx = leafIndex;
  for (let level = 0; level < tree.levels.length - 1; level++) {
    const nodes = tree.levels[level]!;
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    proof.push({
      level,
      position: isRight ? 'left' : 'right',
      siblingHash: nodes[siblingIdx] ?? nodes[idx]!
    });
    idx = Math.floor(idx / 2);
  }
  return proof;
}

export function verifyServerMerkleProof(
  rawLeafHash: string,
  expectedRoot: string,
  proof: readonly MerkleProofStep[]
): {
  readonly valid: boolean;
  readonly computedRoot: string;
  readonly expectedRoot: string;
} {
  let current = sha256Hex(`LEAF:${rawLeafHash}`);
  for (const step of proof) {
    const left = step.position === 'left' ? step.siblingHash : current;
    const right = step.position === 'left' ? current : step.siblingHash;
    current = sha256Hex(`NODE:${left}:${right}`);
  }
  return {
    valid: current === expectedRoot,
    computedRoot: current,
    expectedRoot
  };
}

export interface Aes256GcmEnvelope {
  readonly alg: 'AES-256-GCM';
  readonly keyId: string;
  readonly ivHex: string;
  readonly authTagHex: string;
  readonly ciphertextHex: string;
  readonly aad: string;
}

export function parseAes256KeyHex(keyHex: string): Buffer {
  const clean = keyHex.trim();
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error(
      'EVIDENCE_ENCRYPTION_KEY_HEX must be a 64-character hexadecimal string (256-bit AES key).'
    );
  }
  return Buffer.from(clean, 'hex');
}

export function encryptAes256Gcm(
  plaintextUtf8: string,
  key32Bytes: Buffer,
  opts: { readonly keyId: string; readonly aad: string }
): Aes256GcmEnvelope {
  if (key32Bytes.length !== 32) {
    throw new Error(`AES-256-GCM requires a 32-byte key (got ${key32Bytes.length}).`);
  }
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key32Bytes, iv);
  cipher.setAAD(Buffer.from(opts.aad, 'utf8'));
  const encrypted = Buffer.concat([
    cipher.update(plaintextUtf8, 'utf8'),
    cipher.final()
  ]);
  const authTag = cipher.getAuthTag();
  return {
    alg: 'AES-256-GCM',
    keyId: opts.keyId,
    ivHex: iv.toString('hex'),
    authTagHex: authTag.toString('hex'),
    ciphertextHex: encrypted.toString('hex'),
    aad: opts.aad
  };
}

export function decryptAes256Gcm(
  envelope: Aes256GcmEnvelope,
  key32Bytes: Buffer,
  expectedAad: string
): string {
  if (envelope.alg !== 'AES-256-GCM') {
    throw new Error(`Unsupported cipher algorithm: ${String(envelope.alg)}`);
  }
  if (key32Bytes.length !== 32) {
    throw new Error(`AES-256-GCM requires a 32-byte key (got ${key32Bytes.length}).`);
  }
  if (envelope.aad !== expectedAad) {
    throw new Error(
      `AES-256-GCM AAD mismatch: expected '${expectedAad}', got '${envelope.aad}'.`
    );
  }
  const iv = Buffer.from(envelope.ivHex, 'hex');
  const authTag = Buffer.from(envelope.authTagHex, 'hex');
  const ciphertext = Buffer.from(envelope.ciphertextHex, 'hex');

  const decipher = createDecipheriv('aes-256-gcm', key32Bytes, iv);
  decipher.setAAD(Buffer.from(expectedAad, 'utf8'));
  decipher.setAuthTag(authTag);

  const decrypted = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final()
  ]);
  return decrypted.toString('utf8');
}
