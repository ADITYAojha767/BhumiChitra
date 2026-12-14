const textEncoder = new TextEncoder();

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

/**
 * Deterministically serialize any JSON-compatible value with sorted object keys.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const entries = keys
    .filter((k) => record[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${canonicalJson(record[k])}`);
  return `{${entries.join(',')}}`;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i] ?? 0;
    out += b.toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0) {
    throw new Error(`Invalid hex string length: ${hex.length}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function encodeBase32Lower(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | (bytes[i] ?? 0);
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31] ?? '';
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31] ?? '';
  }
  return output;
}

/**
 * Compute raw SHA-256 bytes using isomorphic Web Crypto API (works in Node 24+ and browsers).
 */
export async function sha256Bytes(input: string | Uint8Array): Promise<Uint8Array> {
  const data = typeof input === 'string' ? textEncoder.encode(input) : input;
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer);
  return new Uint8Array(digest);
}

/**
 * Compute lowercase SHA-256 hex digest of a string or byte buffer.
 */
export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  return bytesToHex(await sha256Bytes(input));
}

/**
 * Compute SHA-256 hex digest of a canonicalized JSON structure.
 */
export async function sha256Canonical(value: unknown): Promise<string> {
  return sha256Hex(canonicalJson(value));
}

/**
 * Compute a deterministic CIDv1-style content identifier (`bafy...`) from raw bytes or canonical JSON.
 * Prefix layout: CIDv1 (0x01) + raw/dag-json codec (0x55) + sha2-256 multihash (0x12, 0x20) + 32-byte digest.
 */
export async function cidFromBytes(input: string | Uint8Array): Promise<string> {
  const digest = await sha256Bytes(input);
  const multihash = new Uint8Array(4 + digest.length);
  multihash[0] = 0x01;
  multihash[1] = 0x55;
  multihash[2] = 0x12;
  multihash[3] = 0x20;
  multihash.set(digest, 4);
  return `b${encodeBase32Lower(multihash)}`;
}

export async function cidFromCanonical(value: unknown): Promise<string> {
  return cidFromBytes(canonicalJson(value));
}

/**
 * Compute Zero Trust continuous session binding digest: Hash(ID || nonce).
 */
export async function hashIdNonce(actorId: string, nonce: string): Promise<string> {
  return sha256Hex(`${actorId}||${nonce}`);
}

/**
 * Short display helper for cryptographic digests in glass-box inspectors.
 */
export function shortDigest(digest: string, head = 10, tail = 6): string {
  if (digest.length <= head + tail + 3) {
    return digest;
  }
  return `${digest.slice(0, head)}...${digest.slice(-tail)}`;
}
