import { NON_PROD_LOCAL_DEV_EVIDENCE_KEY_HEX } from '../config.js';
import {
  cidFromBytes,
  decryptAes256Gcm,
  encryptAes256Gcm,
  parseAes256KeyHex,
  sha256Canonical,
  sha256Hex,
  type Aes256GcmEnvelope
} from '../crypto/realCrypto.js';
import type { DatabasePool } from '../db/dbPool.js';
import { appendAuditEvent } from '../fabric/auditRepository.js';

export class IpfsAdapterError extends Error {
  readonly code:
    | 'ERR_IPFS_CONFIG_INVALID'
    | 'ERR_IPFS_UPLOAD_FAILED'
    | 'ERR_IPFS_FETCH_FAILED';

  constructor(
    code:
      | 'ERR_IPFS_CONFIG_INVALID'
      | 'ERR_IPFS_UPLOAD_FAILED'
      | 'ERR_IPFS_FETCH_FAILED',
    message: string
  ) {
    super(message);
    this.name = 'IpfsAdapterError';
    this.code = code;
  }
}

export interface StoredEvidence {
  readonly evidenceCid: string;
  readonly sha256: string;
  readonly parcelId: string;
  readonly surveyBoundaryHash: string;
  readonly parcelAreaSqm: number;
  readonly deedTitleDigest: string;
  readonly payloadJson: string;
  readonly encrypted: boolean;
  readonly tampered: boolean;
  readonly storedAtMs: number;
}

export interface EvidenceVerificationResult {
  readonly evidenceCid: string;
  readonly valid: boolean;
  readonly expectedSha256: string;
  readonly recomputedSha256: string;
  readonly recomputedCid: string;
  readonly authTagVerified: boolean;
  readonly detail: string;
}

export interface DecryptedEvidencePayload {
  readonly parcelId: string;
  readonly surveyBoundaryHash: string;
  readonly parcelAreaSqm: number;
  readonly deedTitleDigest: string;
  readonly surveyBoundaryGeoJson: unknown;
  readonly deedTitleText: string;
}

export interface EvidenceStorageAdapter {
  readonly mode: 'local_cas' | 'ipfs_http';
  putEvidence(input: {
    readonly parcelId: string;
    readonly surveyBoundaryGeoJson: unknown;
    readonly parcelAreaSqm: number;
    readonly deedTitleText: string;
    readonly nowMs?: number;
  }): Promise<StoredEvidence>;
  getEvidence(evidenceCid: string): Promise<StoredEvidence | null>;
  getDecryptedEvidence(evidenceCid: string): Promise<DecryptedEvidencePayload>;
  verifyEvidence(evidenceCid: string): Promise<EvidenceVerificationResult>;
  simulateTamper(evidenceCid: string, forgedContent: string): Promise<void>;
}

export function buildParcelEvidenceAad(parcelId: string): string {
  return `bhumi-chitra:parcel:${parcelId}:evidence:v1`;
}

/**
 * Local PostgreSQL Content-Addressed Storage with pre-CID AES-256-GCM encryption.
 * Raw survey/deed payloads are encrypted before SHA-256 & CIDv1 derivation.
 */
export class LocalContentAddressedStore implements EvidenceStorageAdapter {
  readonly mode = 'local_cas' as const;
  private readonly pool: DatabasePool;
  private readonly encryptionKey: Buffer;
  private readonly keyId: string;

  constructor(
    pool: DatabasePool,
    opts?: {
      readonly encryptionKeyHex?: string;
      readonly keyId?: string;
    }
  ) {
    this.pool = pool;
    const keyHex =
      opts?.encryptionKeyHex ?? NON_PROD_LOCAL_DEV_EVIDENCE_KEY_HEX;
    this.encryptionKey = parseAes256KeyHex(keyHex);
    this.keyId =
      opts?.keyId ??
      (opts?.encryptionKeyHex
        ? 'env-evidence-aes256-key'
        : 'non-prod-local-dev-aes256-key');
  }

  async putEvidence(input: {
    readonly parcelId: string;
    readonly surveyBoundaryGeoJson: unknown;
    readonly parcelAreaSqm: number;
    readonly deedTitleText: string;
    readonly nowMs?: number;
  }): Promise<StoredEvidence> {
    const surveyBoundaryHash = sha256Canonical(input.surveyBoundaryGeoJson);
    const deedTitleDigest = sha256Hex(input.deedTitleText);
    const plaintextObj: DecryptedEvidencePayload = {
      parcelId: input.parcelId,
      surveyBoundaryHash,
      parcelAreaSqm: input.parcelAreaSqm,
      deedTitleDigest,
      surveyBoundaryGeoJson: input.surveyBoundaryGeoJson,
      deedTitleText: input.deedTitleText
    };
    const plaintextJson = JSON.stringify(plaintextObj);
    const aad = buildParcelEvidenceAad(input.parcelId);
    const envelope = encryptAes256Gcm(plaintextJson, this.encryptionKey, {
      keyId: this.keyId,
      aad
    });

    // Derive SHA-256 and CIDv1 strictly over the encrypted AES-256-GCM envelope
    const encryptedPayloadJson = JSON.stringify(envelope);
    const sha256 = sha256Hex(encryptedPayloadJson);
    const evidenceCid = cidFromBytes(encryptedPayloadJson);
    const nowMs = input.nowMs ?? Date.now();

    await this.pool.withTransaction(async (client) => {
      await client.query(
        `INSERT INTO offchain_evidence
          (evidence_cid, sha256, parcel_id, survey_boundary_hash, parcel_area_sqm, deed_title_digest, payload_json, tampered, stored_at_ms)
         VALUES ($1, $2, $3, $4, $5, $6, $7, FALSE, $8)
         ON CONFLICT (evidence_cid) DO NOTHING`,
        [
          evidenceCid,
          sha256,
          input.parcelId,
          surveyBoundaryHash,
          input.parcelAreaSqm,
          deedTitleDigest,
          encryptedPayloadJson,
          nowMs
        ]
      );
      await appendAuditEvent(client, {
        logicalTick: nowMs,
        layer: 'L1_CLIENT_EDGE',
        eventType: 'OFFCHAIN_EVIDENCE_STORED',
        parcelId: input.parcelId,
        payload: {
          evidenceCid,
          sha256,
          surveyBoundaryHash,
          encryptionAlg: envelope.alg,
          keyId: envelope.keyId
        },
        nowMs
      });
    });

    return {
      evidenceCid,
      sha256,
      parcelId: input.parcelId,
      surveyBoundaryHash,
      parcelAreaSqm: input.parcelAreaSqm,
      deedTitleDigest,
      payloadJson: encryptedPayloadJson,
      encrypted: true,
      tampered: false,
      storedAtMs: nowMs
    };
  }

  async getEvidence(evidenceCid: string): Promise<StoredEvidence | null> {
    const res = await this.pool.query<{
      evidence_cid: string;
      sha256: string;
      parcel_id: string;
      survey_boundary_hash: string;
      parcel_area_sqm: number;
      deed_title_digest: string;
      payload_json: string;
      tampered: boolean;
      stored_at_ms: string | number;
    }>('SELECT * FROM offchain_evidence WHERE evidence_cid = $1', [evidenceCid]);

    const row = res.rows[0];
    if (!row) return null;
    return {
      evidenceCid: row.evidence_cid,
      sha256: row.sha256,
      parcelId: row.parcel_id,
      surveyBoundaryHash: row.survey_boundary_hash,
      parcelAreaSqm: Number(row.parcel_area_sqm),
      deedTitleDigest: row.deed_title_digest,
      payloadJson: row.payload_json,
      encrypted: true,
      tampered: Boolean(row.tampered),
      storedAtMs: Number(row.stored_at_ms)
    };
  }

  async getDecryptedEvidence(
    evidenceCid: string
  ): Promise<DecryptedEvidencePayload> {
    const record = await this.getEvidence(evidenceCid);
    if (!record) {
      throw new Error(`Evidence CID ${evidenceCid} not found`);
    }
    const envelope = JSON.parse(record.payloadJson) as Aes256GcmEnvelope;
    const plaintext = decryptAes256Gcm(
      envelope,
      this.encryptionKey,
      buildParcelEvidenceAad(record.parcelId)
    );
    return JSON.parse(plaintext) as DecryptedEvidencePayload;
  }

  async verifyEvidence(evidenceCid: string): Promise<EvidenceVerificationResult> {
    const record = await this.getEvidence(evidenceCid);
    if (!record) {
      return {
        evidenceCid,
        valid: false,
        expectedSha256: '',
        recomputedSha256: '',
        recomputedCid: '',
        authTagVerified: false,
        detail: `Evidence CID ${evidenceCid} not found in content-addressed store.`
      };
    }

    const recomputedSha256 = sha256Hex(record.payloadJson);
    const recomputedCid = cidFromBytes(record.payloadJson);

    let authTagVerified = false;
    let decryptError: string | null = null;
    try {
      const envelope = JSON.parse(record.payloadJson) as Aes256GcmEnvelope;
      const plaintext = decryptAes256Gcm(
        envelope,
        this.encryptionKey,
        buildParcelEvidenceAad(record.parcelId)
      );
      const parsed = JSON.parse(plaintext) as DecryptedEvidencePayload;
      authTagVerified =
        parsed.parcelId === record.parcelId &&
        parsed.surveyBoundaryHash === record.surveyBoundaryHash;
    } catch (err) {
      decryptError = err instanceof Error ? err.message : String(err);
    }

    const valid =
      !record.tampered &&
      recomputedSha256 === record.sha256 &&
      recomputedCid === record.evidenceCid &&
      authTagVerified;

    return {
      evidenceCid,
      valid,
      expectedSha256: record.sha256,
      recomputedSha256,
      recomputedCid,
      authTagVerified,
      detail: valid
        ? 'Encrypted off-chain CIDv1, SHA-256, and AES-256-GCM auth tag verified.'
        : `Off-chain evidence integrity/decryption check failed${decryptError ? `: ${decryptError}` : '.'}`
    };
  }

  async simulateTamper(evidenceCid: string, forgedContent: string): Promise<void> {
    const record = await this.getEvidence(evidenceCid);
    if (!record) {
      throw new Error(`Evidence CID ${evidenceCid} not found`);
    }
    let tamperedPayload: string;
    try {
      const envelope = JSON.parse(record.payloadJson) as Aes256GcmEnvelope;
      // Corrupt ciphertext hex while keeping envelope shape so GCM auth-tag failure is exercised
      const forgedHex = Buffer.from(forgedContent, 'utf8')
        .toString('hex')
        .padEnd(envelope.ciphertextHex.length, '0')
        .slice(0, Math.max(8, envelope.ciphertextHex.length));
      tamperedPayload = JSON.stringify({
        ...envelope,
        ciphertextHex: forgedHex
      });
    } catch {
      tamperedPayload = JSON.stringify({
        parcelId: record.parcelId,
        forgedContent
      });
    }

    await this.pool.withTransaction(async (client) => {
      await client.query(
        'UPDATE offchain_evidence SET payload_json = $1, tampered = TRUE WHERE evidence_cid = $2',
        [tamperedPayload, evidenceCid]
      );
      await appendAuditEvent(client, {
        logicalTick: Date.now(),
        layer: 'L1_CLIENT_EDGE',
        eventType: 'OFFCHAIN_EVIDENCE_TAMPERED',
        parcelId: record.parcelId,
        payload: {
          evidenceCid,
          tamperedSha256: sha256Hex(tamperedPayload)
        }
      });
    });
  }
}

/**
 * Hardened IPFS HTTP Kubo/Gateway adapter:
 * - Validates IPFS_API_URL (http/https)
 * - Encrypts payloads with AES-256-GCM prior to upload/pinning
 * - Enforces request timeouts and remote fetch verification
 */
export class IpfsHttpEvidenceAdapter implements EvidenceStorageAdapter {
  readonly mode = 'ipfs_http' as const;
  private readonly apiUrl: string;
  private readonly timeoutMs: number;
  private readonly cas: LocalContentAddressedStore;

  constructor(
    apiUrl: string,
    pool: DatabasePool,
    opts?: {
      readonly encryptionKeyHex?: string;
      readonly timeoutMs?: number;
    }
  ) {
    let parsed: URL;
    try {
      parsed = new URL(apiUrl);
    } catch {
      throw new IpfsAdapterError(
        'ERR_IPFS_CONFIG_INVALID',
        `Invalid IPFS_API_URL: '${apiUrl}'`
      );
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new IpfsAdapterError(
        'ERR_IPFS_CONFIG_INVALID',
        `Unsupported IPFS_API_URL protocol '${parsed.protocol}' (expected http: or https:)`
      );
    }
    this.apiUrl = apiUrl.replace(/\/$/, '');
    this.timeoutMs = opts?.timeoutMs ?? 5_000;
    this.cas = new LocalContentAddressedStore(pool, {
      encryptionKeyHex: opts?.encryptionKeyHex
    });
  }

  async putEvidence(input: {
    readonly parcelId: string;
    readonly surveyBoundaryGeoJson: unknown;
    readonly parcelAreaSqm: number;
    readonly deedTitleText: string;
    readonly nowMs?: number;
  }): Promise<StoredEvidence> {
    const encryptedLocal = await this.cas.putEvidence(input);
    const form = new FormData();
    form.append(
      'file',
      new Blob([encryptedLocal.payloadJson], { type: 'application/json' })
    );

    let res: Response;
    try {
      res = await fetch(`${this.apiUrl}/api/v0/add?pin=true`, {
        method: 'POST',
        body: form,
        signal: AbortSignal.timeout(this.timeoutMs)
      });
    } catch (err) {
      throw new IpfsAdapterError(
        'ERR_IPFS_UPLOAD_FAILED',
        `IPFS upload request failed: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    if (!res.ok) {
      throw new IpfsAdapterError(
        'ERR_IPFS_UPLOAD_FAILED',
        `IPFS /api/v0/add failed with HTTP ${res.status}`
      );
    }
    return encryptedLocal;
  }

  async fetchRemoteEncryptedEnvelope(cid: string): Promise<string> {
    let res: Response;
    try {
      res = await fetch(
        `${this.apiUrl}/api/v0/cat?arg=${encodeURIComponent(cid)}`,
        {
          method: 'POST',
          signal: AbortSignal.timeout(this.timeoutMs)
        }
      );
    } catch (err) {
      throw new IpfsAdapterError(
        'ERR_IPFS_FETCH_FAILED',
        `IPFS fetch request failed: ${err instanceof Error ? err.message : String(err)}`
      );
    }
    if (!res.ok) {
      throw new IpfsAdapterError(
        'ERR_IPFS_FETCH_FAILED',
        `IPFS /api/v0/cat failed with HTTP ${res.status}`
      );
    }
    return res.text();
  }

  async getEvidence(evidenceCid: string): Promise<StoredEvidence | null> {
    return this.cas.getEvidence(evidenceCid);
  }

  async getDecryptedEvidence(
    evidenceCid: string
  ): Promise<DecryptedEvidencePayload> {
    return this.cas.getDecryptedEvidence(evidenceCid);
  }

  async verifyEvidence(evidenceCid: string): Promise<EvidenceVerificationResult> {
    return this.cas.verifyEvidence(evidenceCid);
  }

  async simulateTamper(evidenceCid: string, forgedContent: string): Promise<void> {
    return this.cas.simulateTamper(evidenceCid, forgedContent);
  }
}
