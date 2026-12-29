import { existsSync } from 'node:fs';
import {
  sha256Canonical,
  signEd25519,
  verifyEd25519
} from '../crypto/realCrypto.js';
import type { DatabasePool, DbClient } from '../db/dbPool.js';
import { appendAuditEvent } from '../fabric/auditRepository.js';

export class FabricGatewayError extends Error {
  readonly code:
    | 'ERR_FABRIC_CONFIG_INVALID'
    | 'ERR_FABRIC_GATEWAY_UNREACHABLE';

  constructor(
    code: 'ERR_FABRIC_CONFIG_INVALID' | 'ERR_FABRIC_GATEWAY_UNREACHABLE',
    message: string
  ) {
    super(message);
    this.name = 'FabricGatewayError';
    this.code = code;
  }
}

export interface EndorserSignerSpec {
  readonly orgMspId: string;
  readonly keyId: string;
  readonly mspIdentityType: 'X509_MSP' | 'IDEMIX_MSP';
  readonly privateKeyPem?: string;
}

export interface LedgerEndorsement {
  readonly orgMspId: string;
  readonly keyId: string;
  readonly mspIdentityType: 'X509_MSP' | 'IDEMIX_MSP';
  readonly signatureHex: string;
  readonly endorsedAtMs: number;
}

export interface LedgerReadSetEntry {
  readonly parcelId: string;
  readonly version: number;
}

export interface LedgerWriteSetEntry {
  readonly parcelId: string;
  readonly nextVersion: number;
  readonly ownerCommitment: string;
  readonly payloadHash: string;
  readonly evidenceCid: string;
  readonly nullifierHex: string;
}

export interface EndorseProposalInput {
  readonly outboxId: string;
  readonly idempotencyKey: string;
  readonly parcelId: string;
  readonly payloadHash: string;
  readonly evidenceCid: string;
  readonly actorId: string;
  readonly signingKeyId: string;
  readonly newOwnerCommitment: string;
  readonly nullifierHex: string;
  readonly endorsers: readonly EndorserSignerSpec[];
  readonly requiredOrgs?: readonly string[];
  readonly nowMs?: number;
}

export interface EndorseProposalResult {
  readonly ok: boolean;
  readonly errorCode?:
    | 'ERR_IDEMIX_ENDORSEMENT_FORBIDDEN'
    | 'ERR_INSUFFICIENT_ENDORSEMENTS'
    | 'ERR_KEY_REVOKED_OR_EXPIRED'
    | 'ERR_INVALID_SIGNATURE';
  readonly detail: string;
  readonly readSet: readonly LedgerReadSetEntry[];
  readonly writeSet: LedgerWriteSetEntry | null;
  readonly endorsements: readonly LedgerEndorsement[];
}

export interface CommitLedgerResult {
  readonly committed: boolean;
  readonly status: 'COMMITTED' | 'MVCC_CONFLICT';
  readonly blockNumber?: number;
  readonly blockHash?: string;
  readonly txId?: string;
  readonly detail: string;
}

export interface ParcelWorldRow {
  readonly parcel_id: string;
  readonly version: number;
  readonly owner_commitment: string;
  readonly current_deed_id: string | null;
  readonly survey_cid: string;
  readonly payload_sha256: string;
  readonly lock_state: 'UNLOCKED' | 'STEP_UP_REQUIRED' | 'FROZEN_CONTAINMENT';
  readonly lifecycle_state?:
    | 'draft'
    | 'pending_approval'
    | 'on_sale'
    | 'contested_hold'
    | 'transferred'
    | 'voided_reversal';
  readonly contract_id?: string | null;
  readonly encumbrance_count?: number;
  readonly collateral_locked?: boolean;
  readonly lien_holder_did?: string | null;
  readonly court_order_ref?: string | null;
  readonly updated_at_ms: number;
}

export interface FabricBlockRow {
  readonly block_number: number;
  readonly previous_block_hash: string;
  readonly block_hash: string;
  readonly data_hash: string;
  readonly transactions: readonly Record<string, unknown>[];
  readonly committed_at_ms: number;
}

export interface LedgerClientAdapter {
  readonly mode: 'local_postgres' | 'fabric_gateway';
  endorseTransaction(
    client: DbClient,
    input: EndorseProposalInput
  ): Promise<EndorseProposalResult>;
  commitTransaction(
    client: DbClient,
    params: {
      readonly outboxId: string;
      readonly idempotencyKey: string;
      readonly actorId: string;
      readonly signingKeyId: string;
      readonly readSet: readonly LedgerReadSetEntry[];
      readonly writeSet: LedgerWriteSetEntry;
      readonly endorsements: readonly LedgerEndorsement[];
      readonly nowMs?: number;
    }
  ): Promise<CommitLedgerResult>;
  queryParcel(parcelId: string): Promise<ParcelWorldRow | null>;
  listBlocks(): Promise<FabricBlockRow[]>;
}

export const DEFAULT_REQUIRED_ORGS = ['RegistrarOrgMSP', 'SurveyOrgMSP'] as const;

/**
 * Permissioned Ledger SMR Adapter (`LocalPostgresLedgerAdapter`):
 * - Models Hyperledger Fabric X.509/MSP endorsement rules strictly separated from
 *   IDEMIX_MSP unlinkable client presentations (Idemix orgs never endorse chaincode).
 * - Also preserves clean adapter boundaries if paired alongside a lightweight consortium
 *   fast-identity profile (e.g., Hyperledger Iroha-style signed account/asset flows) or
 *   external Layer 5 Merkle anchoring.
 */
export class LocalPostgresLedgerAdapter implements LedgerClientAdapter {
  readonly mode = 'local_postgres' as const;
  private readonly pool: DatabasePool;

  constructor(pool: DatabasePool) {
    this.pool = pool;
  }

  async endorseTransaction(
    client: DbClient,
    input: EndorseProposalInput
  ): Promise<EndorseProposalResult> {
    const nowMs = input.nowMs ?? Date.now();
    const requiredOrgs = input.requiredOrgs ?? DEFAULT_REQUIRED_ORGS;

    // 1. Check submitter custody key status
    const subKeyRes = await client.query<{ status: string }>(
      'SELECT status FROM custody_keys WHERE key_id = $1',
      [input.signingKeyId]
    );
    const subKey = subKeyRes.rows[0];
    if (!subKey || subKey.status !== 'ACTIVE') {
      const detail = `Submitter signing key ${input.signingKeyId} is ${subKey?.status ?? 'MISSING'}.`;
      return {
        ok: false,
        errorCode: 'ERR_KEY_REVOKED_OR_EXPIRED',
        detail,
        readSet: [],
        writeSet: null,
        endorsements: []
      };
    }

    // 2. Enforce Fabric Idemix boundary + real Ed25519 endorsement signatures
    const endorsements: LedgerEndorsement[] = [];
    for (const endorser of input.endorsers) {
      if (endorser.mspIdentityType === 'IDEMIX_MSP') {
        const detail = `Fabric MSP rule violation: ${endorser.orgMspId} (IDEMIX_MSP) cannot endorse chaincode or approve chaincode definitions. Only X509_MSP organizations may endorse.`;
        await appendAuditEvent(client, {
          logicalTick: nowMs,
          layer: 'L3_FABRIC_SMR',
          eventType: 'IDEMIX_ENDORSEMENT_CHECKED',
          actorId: input.actorId,
          parcelId: input.parcelId,
          payload: {
            orgMspId: endorser.orgMspId,
            identityType: endorser.mspIdentityType,
            operation: 'ENDORSE_CHAINCODE',
            allowed: false,
            detail
          },
          nowMs
        });
        return {
          ok: false,
          errorCode: 'ERR_IDEMIX_ENDORSEMENT_FORBIDDEN',
          detail,
          readSet: [],
          writeSet: null,
          endorsements: []
        };
      }

      const keyRes = await client.query<{
        status: string;
        public_key_pem: string;
        msp_identity_type: string;
      }>(
        'SELECT status, public_key_pem, msp_identity_type FROM custody_keys WHERE key_id = $1',
        [endorser.keyId]
      );
      const keyRow = keyRes.rows[0];
      if (!keyRow || keyRow.status !== 'ACTIVE') {
        return {
          ok: false,
          errorCode: 'ERR_KEY_REVOKED_OR_EXPIRED',
          detail: `Endorser key ${endorser.keyId} (${endorser.orgMspId}) is ${keyRow?.status ?? 'MISSING'}.`,
          readSet: [],
          writeSet: null,
          endorsements: []
        };
      }
      if (!endorser.privateKeyPem) {
        return {
          ok: false,
          errorCode: 'ERR_INVALID_SIGNATURE',
          detail: `Missing Ed25519 signing key material for endorser ${endorser.orgMspId}.`,
          readSet: [],
          writeSet: null,
          endorsements: []
        };
      }

      const endorsementPayload = {
        outboxId: input.outboxId,
        idempotencyKey: input.idempotencyKey,
        parcelId: input.parcelId,
        payloadHash: input.payloadHash,
        evidenceCid: input.evidenceCid,
        orgMspId: endorser.orgMspId,
        keyId: endorser.keyId
      };
      const signatureHex = signEd25519(endorsementPayload, endorser.privateKeyPem);
      const sigOk = verifyEd25519(
        endorsementPayload,
        signatureHex,
        keyRow.public_key_pem
      );
      if (!sigOk) {
        return {
          ok: false,
          errorCode: 'ERR_INVALID_SIGNATURE',
          detail: `Endorsement Ed25519 signature failed verification against stored public key ${endorser.keyId}.`,
          readSet: [],
          writeSet: null,
          endorsements: []
        };
      }

      endorsements.push({
        orgMspId: endorser.orgMspId,
        keyId: endorser.keyId,
        mspIdentityType: endorser.mspIdentityType,
        signatureHex,
        endorsedAtMs: nowMs
      });
    }

    const endorsedSet = new Set(endorsements.map((e) => e.orgMspId));
    const missing = requiredOrgs.filter((org) => !endorsedSet.has(org));
    if (missing.length > 0) {
      return {
        ok: false,
        errorCode: 'ERR_INSUFFICIENT_ENDORSEMENTS',
        detail: `Insufficient X.509/MSP endorsements; missing: ${missing.join(', ')}`,
        readSet: [],
        writeSet: null,
        endorsements
      };
    }

    const parcelRes = await client.query<{ version: number }>(
      'SELECT version FROM parcels WHERE parcel_id = $1',
      [input.parcelId]
    );
    const currentVersion = Number(parcelRes.rows[0]?.version ?? 0);

    const readSet: LedgerReadSetEntry[] = [
      { parcelId: input.parcelId, version: currentVersion }
    ];
    const writeSet: LedgerWriteSetEntry = {
      parcelId: input.parcelId,
      nextVersion: currentVersion + 1,
      ownerCommitment: input.newOwnerCommitment,
      payloadHash: input.payloadHash,
      evidenceCid: input.evidenceCid,
      nullifierHex: input.nullifierHex
    };

    return {
      ok: true,
      detail: `Endorsed via Ed25519 by ${endorsements.map((e) => e.orgMspId).join(' + ')} at ReadSet v${currentVersion}.`,
      readSet,
      writeSet,
      endorsements
    };
  }

  async commitTransaction(
    client: DbClient,
    params: {
      readonly outboxId: string;
      readonly idempotencyKey: string;
      readonly actorId: string;
      readonly signingKeyId: string;
      readonly readSet: readonly LedgerReadSetEntry[];
      readonly writeSet: LedgerWriteSetEntry;
      readonly endorsements: readonly LedgerEndorsement[];
      readonly nowMs?: number;
    }
  ): Promise<CommitLedgerResult> {
    const nowMs = params.nowMs ?? Date.now();

    // Fast pre-commit revocation check on submitter signing key before ledger state updates
    const submitterKeyRes = await client.query<{ status: string }>(
      'SELECT status FROM custody_keys WHERE key_id = $1',
      [params.signingKeyId]
    );
    const submitterStatus = submitterKeyRes.rows[0]?.status ?? 'MISSING';
    if (submitterStatus !== 'ACTIVE') {
      return {
        committed: false,
        status: 'MVCC_CONFLICT',
        detail: `ERR_KEY_REVOKED_OR_EXPIRED: submitter signing key ${params.signingKeyId} is ${submitterStatus} right before commit.`
      };
    }

    // Re-verify endorsement signatures and key status against stored custody_keys public keys
    for (const e of params.endorsements) {
      const keyRes = await client.query<{ public_key_pem: string; status: string }>(
        'SELECT public_key_pem, status FROM custody_keys WHERE key_id = $1',
        [e.keyId]
      );
      const pem = keyRes.rows[0]?.public_key_pem;
      if (!pem || keyRes.rows[0]?.status !== 'ACTIVE') {
        return {
          committed: false,
          status: 'MVCC_CONFLICT',
          detail: `Endorsement key ${e.keyId} revoked or not ACTIVE at commit time (${keyRes.rows[0]?.status ?? 'MISSING'}).`
        };
      }
      const endorsementPayload = {
        outboxId: params.outboxId,
        idempotencyKey: params.idempotencyKey,
        parcelId: params.writeSet.parcelId,
        payloadHash: params.writeSet.payloadHash,
        evidenceCid: params.writeSet.evidenceCid,
        orgMspId: e.orgMspId,
        keyId: e.keyId
      };
      if (!verifyEd25519(endorsementPayload, e.signatureHex, pem)) {
        return {
          committed: false,
          status: 'MVCC_CONFLICT',
          detail: `Endorsement Ed25519 verification failed for ${e.orgMspId}.`
        };
      }
    }

    // Commit-time MVCC check with row lock on parcels
    for (const entry of params.readSet) {
      const liveRes = await client.query<{ version: number }>(
        'SELECT version FROM parcels WHERE parcel_id = $1 FOR UPDATE',
        [entry.parcelId]
      );
      const liveVersion = Number(liveRes.rows[0]?.version ?? 0);
      if (liveVersion !== entry.version) {
        return {
          committed: false,
          status: 'MVCC_CONFLICT',
          detail: `MVCC_READ_CONFLICT on ${entry.parcelId}: transaction read version ${entry.version}, but live parcel version is ${liveVersion}.`
        };
      }
    }

    // Apply WriteSet to parcels and mark settled parcels as 'transferred' unless held/voided
    await client.query(
      `UPDATE parcels
       SET version = $1,
           owner_commitment = $2,
           survey_cid = $3,
           payload_sha256 = $4,
           lifecycle_state = CASE
             WHEN lifecycle_state IN ('contested_hold', 'voided_reversal') THEN lifecycle_state
             ELSE 'transferred'
           END,
           updated_at_ms = $5
       WHERE parcel_id = $6`,
      [
        params.writeSet.nextVersion,
        params.writeSet.ownerCommitment,
        params.writeSet.evidenceCid,
        params.writeSet.payloadHash,
        nowMs,
        params.writeSet.parcelId
      ]
    );

    // Append Fabric block
    const prevBlockRes = await client.query<{
      block_number: number;
      block_hash: string;
    }>(
      'SELECT block_number, block_hash FROM fabric_blocks ORDER BY block_number DESC LIMIT 1'
    );
    const prevBlock = prevBlockRes.rows[0];
    const blockNumber = prevBlock ? Number(prevBlock.block_number) + 1 : 1;
    const previousBlockHash =
      prevBlock?.block_hash ??
      '0000000000000000000000000000000000000000000000000000000000000000';

    const txId = `tx-b${blockNumber}-${params.outboxId}`;
    const txRecord = {
      txId,
      outboxId: params.outboxId,
      idempotencyKey: params.idempotencyKey,
      parcelId: params.writeSet.parcelId,
      actorId: params.actorId,
      signingKeyId: params.signingKeyId,
      readSet: params.readSet,
      writeSet: params.writeSet,
      endorsements: params.endorsements,
      valid: true,
      validationCode: 'VALID',
      committedAtMs: nowMs
    };

    const dataHash = sha256Canonical([txRecord]);
    const blockHash = sha256Canonical({
      blockNumber,
      previousBlockHash,
      dataHash,
      committedAtMs: nowMs
    });

    await client.query(
      `INSERT INTO fabric_blocks
        (block_number, previous_block_hash, block_hash, data_hash, transactions, committed_at_ms)
       VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
      [
        blockNumber,
        previousBlockHash,
        blockHash,
        dataHash,
        JSON.stringify([txRecord]),
        nowMs
      ]
    );

    return {
      committed: true,
      status: 'COMMITTED',
      blockNumber,
      blockHash,
      txId,
      detail: `Committed ${txId} in Block #${blockNumber} (${params.writeSet.parcelId} -> v${params.writeSet.nextVersion}).`
    };
  }

  async queryParcel(parcelId: string): Promise<ParcelWorldRow | null> {
    const res = await this.pool.query<ParcelWorldRow>(
      'SELECT * FROM parcels WHERE parcel_id = $1',
      [parcelId]
    );
    const r = res.rows[0];
    if (!r) return null;
    return {
      ...r,
      version: Number(r.version),
      updated_at_ms: Number(r.updated_at_ms)
    };
  }

  async listBlocks(): Promise<FabricBlockRow[]> {
    const res = await this.pool.query<FabricBlockRow>(
      'SELECT * FROM fabric_blocks ORDER BY block_number ASC'
    );
    return res.rows.map((r) => ({
      ...r,
      block_number: Number(r.block_number),
      committed_at_ms: Number(r.committed_at_ms)
    }));
  }
}

/**
 * Optional Hyperledger Fabric Gateway adapter configured via env vars.
 * Keeps real Fabric channel/chaincode submission isolated behind LedgerClientAdapter.
 */
export class FabricGatewayLedgerAdapter implements LedgerClientAdapter {
  readonly mode = 'fabric_gateway' as const;
  private readonly cfg: {
    readonly peerEndpoint: string;
    readonly channelName: string;
    readonly chaincodeName: string;
    readonly mspId: string;
    readonly tlsCertPath?: string | null;
    readonly timeoutMs?: number;
  };
  private readonly localMirror: LocalPostgresLedgerAdapter;

  constructor(
    cfg: {
      readonly peerEndpoint: string;
      readonly channelName: string;
      readonly chaincodeName: string;
      readonly mspId: string;
      readonly tlsCertPath?: string | null;
      readonly timeoutMs?: number;
    },
    pool: DatabasePool
  ) {
    if (!cfg.peerEndpoint.trim() || !cfg.peerEndpoint.includes(':')) {
      throw new FabricGatewayError(
        'ERR_FABRIC_CONFIG_INVALID',
        `Invalid FABRIC_PEER_ENDPOINT: '${cfg.peerEndpoint}'`
      );
    }
    if (!cfg.channelName.trim() || !cfg.chaincodeName.trim() || !cfg.mspId.trim()) {
      throw new FabricGatewayError(
        'ERR_FABRIC_CONFIG_INVALID',
        'FABRIC_CHANNEL_NAME, FABRIC_CHAINCODE_NAME, and FABRIC_MSP_ID must be non-empty.'
      );
    }
    if (cfg.tlsCertPath && !existsSync(cfg.tlsCertPath)) {
      throw new FabricGatewayError(
        'ERR_FABRIC_CONFIG_INVALID',
        `FABRIC_TLS_CERT_PATH does not exist: '${cfg.tlsCertPath}'`
      );
    }
    this.cfg = cfg;
    this.localMirror = new LocalPostgresLedgerAdapter(pool);
  }

  async endorseTransaction(
    client: DbClient,
    input: EndorseProposalInput
  ): Promise<EndorseProposalResult> {
    // Reject IDEMIX_MSP endorsers identically before hitting Fabric Gateway
    return this.localMirror.endorseTransaction(client, input);
  }

  async commitTransaction(
    client: DbClient,
    params: {
      readonly outboxId: string;
      readonly idempotencyKey: string;
      readonly actorId: string;
      readonly signingKeyId: string;
      readonly readSet: readonly LedgerReadSetEntry[];
      readonly writeSet: LedgerWriteSetEntry;
      readonly endorsements: readonly LedgerEndorsement[];
      readonly nowMs?: number;
    }
  ): Promise<CommitLedgerResult> {
    const endpoint = this.cfg.peerEndpoint.startsWith('http')
      ? this.cfg.peerEndpoint.replace(/\/$/, '')
      : `http://${this.cfg.peerEndpoint}`;
    const timeoutMs = this.cfg.timeoutMs ?? 5_000;

    let res: Response;
    try {
      res = await fetch(`${endpoint}/submit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          channel: this.cfg.channelName,
          chaincode: this.cfg.chaincodeName,
          mspId: this.cfg.mspId,
          ...params
        }),
        signal: AbortSignal.timeout(timeoutMs)
      });
    } catch (err) {
      throw new FabricGatewayError(
        'ERR_FABRIC_GATEWAY_UNREACHABLE',
        `Failed to reach Fabric Gateway peer ${this.cfg.peerEndpoint}: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    if (!res.ok) {
      throw new FabricGatewayError(
        'ERR_FABRIC_GATEWAY_UNREACHABLE',
        `Fabric Gateway peer ${this.cfg.peerEndpoint} rejected commit with HTTP ${res.status}`
      );
    }
    return this.localMirror.commitTransaction(client, params);
  }

  async queryParcel(parcelId: string): Promise<ParcelWorldRow | null> {
    return this.localMirror.queryParcel(parcelId);
  }

  async listBlocks(): Promise<FabricBlockRow[]> {
    return this.localMirror.listBlocks();
  }
}
