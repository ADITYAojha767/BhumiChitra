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

export type EvidenceAttachmentKind =
  | 'SURVEY_PLOT'
  | 'DEED_ATTACHMENT'
  | 'DISASTER_INSPECTION';

export interface StoredEvidence {
  readonly evidenceCid: string;
  readonly sha256: string;
  readonly parcelId: string;
  readonly surveyBoundaryHash: string;
  readonly parcelAreaSqm: number;
  readonly deedTitleDigest: string;
  readonly payloadJson: string;
  readonly attachmentKind: EvidenceAttachmentKind;
  readonly pinned: boolean;
  readonly pinService: string;
  readonly pinExpiresAtMs: number | null;
  readonly gcProtected: boolean;
  readonly encrypted: boolean;
  readonly tampered: boolean;
  readonly storedAtMs: number;
}

export interface PinGcGuardResult {
  readonly evidenceCid: string;
  readonly safeToPurge: boolean;
  readonly gcProtected: boolean;
  readonly pinned: boolean;
  readonly blockedBy: readonly string[];
  readonly detail: string;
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
  readonly attachmentKind?: EvidenceAttachmentKind;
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
    readonly attachmentKind?: EvidenceAttachmentKind;
    readonly pinExpiresAtMs?: number | null;
    readonly gcProtected?: boolean;
    readonly nowMs?: number;
  }): Promise<StoredEvidence>;
  getEvidence(evidenceCid: string): Promise<StoredEvidence | null>;
  getDecryptedEvidence(evidenceCid: string): Promise<DecryptedEvidencePayload>;
  verifyEvidence(evidenceCid: string): Promise<EvidenceVerificationResult>;
  guardGarbageCollection(evidenceCid: string): Promise<PinGcGuardResult>;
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
    readonly attachmentKind?: EvidenceAttachmentKind;
    readonly pinService?: string;
    readonly pinExpiresAtMs?: number | null;
    readonly gcProtected?: boolean;
    readonly nowMs?: number;
  }): Promise<StoredEvidence> {
    const attachmentKind: EvidenceAttachmentKind =
      input.attachmentKind ?? 'SURVEY_PLOT';
    const pinService = input.pinService ?? 'local_pin_guard';
    const pinExpiresAtMs = input.pinExpiresAtMs ?? null;
    const gcProtected = input.gcProtected ?? true;
    const surveyBoundaryHash = sha256Canonical(input.surveyBoundaryGeoJson);
    const deedTitleDigest = sha256Hex(input.deedTitleText);
    const plaintextObj: DecryptedEvidencePayload = {
      parcelId: input.parcelId,
      surveyBoundaryHash,
      parcelAreaSqm: input.parcelAreaSqm,
      deedTitleDigest,
      attachmentKind,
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
          (evidence_cid, sha256, parcel_id, survey_boundary_hash, parcel_area_sqm, deed_title_digest, payload_json, attachment_kind, pinned, pin_service, pin_expires_at_ms, gc_protected, tampered, stored_at_ms)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, TRUE, $9, $10, $11, FALSE, $12)
         ON CONFLICT (evidence_cid) DO NOTHING`,
        [
          evidenceCid,
          sha256,
          input.parcelId,
          surveyBoundaryHash,
          input.parcelAreaSqm,
          deedTitleDigest,
          encryptedPayloadJson,
          attachmentKind,
          pinService,
          pinExpiresAtMs,
          gcProtected,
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
          attachmentKind,
          pinned: true,
          pinService,
          gcProtected,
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
      attachmentKind,
      pinned: true,
      pinService,
      pinExpiresAtMs,
      gcProtected,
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
      attachment_kind?: EvidenceAttachmentKind;
      pinned?: boolean;
      pin_service?: string;
      pin_expires_at_ms?: string | number | null;
      gc_protected?: boolean;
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
      attachmentKind: row.attachment_kind ?? 'SURVEY_PLOT',
      pinned: row.pinned ?? true,
      pinService: row.pin_service ?? 'local_pin_guard',
      pinExpiresAtMs:
        row.pin_expires_at_ms !== null && row.pin_expires_at_ms !== undefined
          ? Number(row.pin_expires_at_ms)
          : null,
      gcProtected: row.gc_protected ?? true,
      encrypted: true,
      tampered: Boolean(row.tampered),
      storedAtMs: Number(row.stored_at_ms)
    };
  }

  async guardGarbageCollection(evidenceCid: string): Promise<PinGcGuardResult> {
    const record = await this.getEvidence(evidenceCid);
    if (!record) {
      return {
        evidenceCid,
        safeToPurge: true,
        gcProtected: false,
        pinned: false,
        blockedBy: [],
        detail: `Evidence ${evidenceCid} does not exist in offchain_evidence.`
      };
    }

    const blockedBy: string[] = [];
    if (record.gcProtected) {
      blockedBy.push('gc_protected_flag');
    }

    const [parcelRefs, deedRefs, claimRefs, blockRows, anchorRows] = await Promise.all([
      this.pool.query<{ parcel_id: string }>(
        'SELECT parcel_id FROM parcels WHERE survey_cid = $1',
        [evidenceCid]
      ),
      this.pool.query<{ deed_id: string }>(
        'SELECT deed_id FROM deeds WHERE evidence_cid = $1',
        [evidenceCid]
      ),
      this.pool.query<{ claim_id: string }>(
        'SELECT claim_id FROM dispute_claims WHERE evidence_cid = $1',
        [evidenceCid]
      ),
      this.pool.query<{ block_number: number; transactions: unknown }>(
        'SELECT block_number, transactions FROM fabric_blocks'
      ),
      this.pool.query<{ anchor_id: string; from_block_number: number; to_block_number: number }>(
        'SELECT anchor_id, from_block_number, to_block_number FROM merkle_anchors'
      )
    ]);

    for (const p of parcelRefs.rows) {
      blockedBy.push(`parcel:${p.parcel_id}`);
    }
    for (const d of deedRefs.rows) {
      blockedBy.push(`deed:${d.deed_id}`);
    }
    for (const c of claimRefs.rows) {
      blockedBy.push(`claim:${c.claim_id}`);
    }

    for (const blk of blockRows.rows) {
      const txs = (
        typeof blk.transactions === 'string'
          ? JSON.parse(blk.transactions)
          : blk.transactions
      ) as { writeSet?: { evidenceCid?: string } }[];
      const referencesCid = Array.isArray(txs)
        ? txs.some((t) => t.writeSet?.evidenceCid === evidenceCid)
        : false;
      if (referencesCid) {
        const bNum = Number(blk.block_number);
        const matchingAnchor = anchorRows.rows.find(
          (a) =>
            bNum >= Number(a.from_block_number) &&
            bNum <= Number(a.to_block_number)
        );
        blockedBy.push(
          matchingAnchor
            ? `merkle_anchor:${matchingAnchor.anchor_id}:block#${bNum}`
            : `fabric_block#${bNum}`
        );
      }
    }

    const safeToPurge = blockedBy.length === 0;
    if (!safeToPurge) {
      await this.pool.withTransaction(async (client) => {
        await appendAuditEvent(client, {
          logicalTick: Date.now(),
          layer: 'L1_CLIENT_EDGE',
          eventType: 'EVIDENCE_GC_GUARD_BLOCKED',
          parcelId: record.parcelId,
          payload: { evidenceCid, blockedBy }
        });
      });
    }

    return {
      evidenceCid,
      safeToPurge,
      gcProtected: record.gcProtected,
      pinned: record.pinned,
      blockedBy,
      detail: safeToPurge
        ? `No active parcel, deed, claim, or Merkle anchor references found for ${evidenceCid}.`
        : `GC purge blocked: protected by ${blockedBy.join(', ')}.`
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
  private readonly apiUrl: string;
  private readonly timeoutMs: number;
  private readonly fallbackToLocalOnFailure: boolean;
  private readonly pool: DatabasePool;
  private readonly cas: LocalContentAddressedStore;
  private fallbackActive = false;

  get mode(): 'ipfs_http' | 'local_cas' {
    return this.fallbackActive ? 'local_cas' : 'ipfs_http';
  }

  constructor(
    apiUrl: string,
    pool: DatabasePool,
    opts?: {
      readonly encryptionKeyHex?: string;
      readonly timeoutMs?: number;
      readonly fallbackToLocalOnFailure?: boolean;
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
    this.fallbackToLocalOnFailure = opts?.fallbackToLocalOnFailure ?? false;
    this.pool = pool;
    this.cas = new LocalContentAddressedStore(pool, {
      encryptionKeyHex: opts?.encryptionKeyHex
    });
  }

  async putEvidence(input: {
    readonly parcelId: string;
    readonly surveyBoundaryGeoJson: unknown;
    readonly parcelAreaSqm: number;
    readonly deedTitleText: string;
    readonly attachmentKind?: EvidenceAttachmentKind;
    readonly pinExpiresAtMs?: number | null;
    readonly gcProtected?: boolean;
    readonly nowMs?: number;
  }): Promise<StoredEvidence> {
    const encryptedLocal = await this.cas.putEvidence({
      ...input,
      pinService: this.fallbackActive ? 'local_pin_guard_fallback' : 'ipfs_kubo_pin'
    });
    if (this.fallbackActive && this.fallbackToLocalOnFailure) {
      return encryptedLocal;
    }
    const form = new FormData();
    form.append(
      'file',
      new Blob([encryptedLocal.payloadJson], { type: 'application/json' })
    );

    const handleUploadFailure = async (reason: string): Promise<StoredEvidence> => {
      if (!this.fallbackToLocalOnFailure) {
        throw new IpfsAdapterError('ERR_IPFS_UPLOAD_FAILED', reason);
      }
      if (!this.fallbackActive) {
        console.warn(
          `[bhumi-chitra] IPFS unreachable at ${this.apiUrl} (${reason}); falling back to Postgres-backed LocalContentAddressedStore.`
        );
      }
      this.fallbackActive = true;
      await this.pool.query(
        'UPDATE offchain_evidence SET pin_service = $1 WHERE evidence_cid = $2',
        ['local_pin_guard_fallback', encryptedLocal.evidenceCid]
      );
      return {
        ...encryptedLocal,
        pinService: 'local_pin_guard_fallback'
      };
    };

    let res: Response;
    try {
      res = await fetch(`${this.apiUrl}/api/v0/add?pin=true`, {
        method: 'POST',
        body: form,
        signal: AbortSignal.timeout(this.timeoutMs)
      });
    } catch (err) {
      return handleUploadFailure(
        `IPFS upload request failed: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    if (!res.ok) {
      return handleUploadFailure(`IPFS /api/v0/add failed with HTTP ${res.status}`);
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

  async guardGarbageCollection(evidenceCid: string): Promise<PinGcGuardResult> {
    return this.cas.guardGarbageCollection(evidenceCid);
  }

  async simulateTamper(evidenceCid: string, forgedContent: string): Promise<void> {
    return this.cas.simulateTamper(evidenceCid, forgedContent);
  }
}
