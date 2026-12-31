import type { FastifyInstance } from 'fastify';
import type { EvidenceStorageAdapter } from '../adapters/evidenceStorageAdapter.js';
import type { LedgerClientAdapter } from '../adapters/ledgerAdapter.js';
import {
  anchorCommittedBlocksToLayer5,
  generateServerAlibiProof,
  verifyServerAlibiProof,
  type ServerAlibiProof
} from '../anchoring/merkleAnchorService.js';
import {
  cosignParcelAgreement,
  createParcelAgreement,
  editParcelAgreementTerms,
  executeCourtOrderedReversal,
  placeOrClearLienLock,
  resolveDidAndVerifyCredentials,
  transitionDisputeClaimStage,
  type ServerClaimStage
} from '../domain/complianceGuards.js';
import {
  fileSignedDisputeClaim,
  isTransferPermittedForLifecycle,
  transitionParcelLifecycle,
  type ServerDisputeClaimType,
  type ServerParcelLifecycleState
} from '../domain/registryLifecycle.js';
import {
  generateEd25519KeyPair,
  sha256Canonical,
  sha256Hex
} from '../crypto/realCrypto.js';
import type { DatabasePool } from '../db/dbPool.js';
import { appendAuditEvent, verifyAuditEventChain } from '../fabric/auditRepository.js';
import {
  listOutboxEvents,
  persistDeedAndOutboxAtomically
} from '../fabric/outboxRepository.js';
import { PgOutboxRelayWorker } from '../fabric/outboxWorker.js';
import {
  extractIdempotencyKey,
  withRouteIdempotency
} from '../http/idempotency.js';
import type { SeededBackendContext } from '../seed/bootstrap.js';
import {
  collectServerMetrics,
  formatPrometheusMetrics
} from '../telemetry/metrics.js';
import {
  createRuntimeCounters,
  type RuntimeTelemetryCounters
} from '../telemetry/runtimeCounters.js';
import {
  executeServerDualCustodianRecovery,
  recordThreatAndContain,
  submitServerStepUpAttestation,
  type ServerThreatType
} from '../zerotrust/containmentService.js';
import {
  evaluateServerPdp,
  issueServerChallenge,
  type ServerZeroTrustAction
} from '../zerotrust/pdpService.js';
import {
  buildSignedServerPresentation,
  computeServerAttrCommitment,
  computeServerDeedCommitment,
  deriveSalt,
  deriveServerNullifier,
  evaluateServerIdemixBoundary,
  SERVER_ALL_ATTR_KEYS,
  SERVER_ROLE_MASKS,
  verifyAndRecordSelectiveDisclosure,
  type ServerAttrKey,
  type ServerDisclosureRole,
  type ServerPresentationPayload
} from '../zk/selectiveDisclosure.js';

export interface RouteDeps {
  readonly pool: DatabasePool;
  readonly ledger: LedgerClientAdapter;
  readonly evidence: EvidenceStorageAdapter;
  readonly seed: SeededBackendContext;
  readonly counters?: RuntimeTelemetryCounters;
  readonly startedAtMs?: number;
  readonly probeRateLimitMax?: number;
  readonly probeRateLimitTimeWindow?: string | number;
}

export function registerApiRoutes(app: FastifyInstance, deps: RouteDeps): void {
  const { pool, ledger, evidence, seed } = deps;
  const counters = deps.counters ?? createRuntimeCounters();
  const startedAtMs = deps.startedAtMs ?? Date.now();
  const probeRateLimitMax = deps.probeRateLimitMax ?? 600;
  const probeRateLimitTimeWindow = deps.probeRateLimitTimeWindow ?? '1 minute';
  const probeRateLimitConfig =
    probeRateLimitMax === 0
      ? false
      : {
          max: probeRateLimitMax,
          timeWindow: probeRateLimitTimeWindow
        };

  app.get(
    '/healthz',
    { config: { rateLimit: probeRateLimitConfig } },
    async () => {
      return {
        ok: true,
        service: 'bhumi-chitra',
        dbEngine: pool.engine,
        uptimeSeconds: Number(((Date.now() - startedAtMs) / 1000).toFixed(2))
      };
    }
  );

  app.get(
    '/readyz',
    { config: { rateLimit: probeRateLimitConfig } },
    async (_req, reply) => {
      try {
        await pool.query('SELECT 1 AS ready');
        const chain = await verifyAuditEventChain(pool);
        if (!chain.valid) {
          reply.code(503);
          return {
            ready: false,
            reason: `Audit chain broken at seq=${chain.brokenAtSeq}`
          };
        }
        return {
          ready: true,
          dbEngine: pool.engine,
          ledgerMode: ledger.mode,
          evidenceMode: evidence.mode,
          eventCount: chain.eventCount
        };
      } catch (err) {
        reply.code(503);
        return {
          ready: false,
          reason: err instanceof Error ? err.message : String(err)
        };
      }
    }
  );

  app.get(
    '/metrics',
    { config: { rateLimit: probeRateLimitConfig } },
    async (req, reply) => {
      const metrics = await collectServerMetrics(pool, startedAtMs, counters);
      const accept = String(req.headers.accept ?? '');
      if (accept.includes('text/plain')) {
        reply.type('text/plain; version=0.0.4; charset=utf-8');
        return formatPrometheusMetrics(metrics);
      }
      return metrics;
    }
  );

  app.get('/api/health', async (_req, reply) => {
    reply.header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
    reply.header('Pragma', 'no-cache');
    const chain = await verifyAuditEventChain(pool);
    return {
      ok: true,
      dbEngine: pool.engine,
      ledgerMode: ledger.mode,
      evidenceMode: evidence.mode,
      auditChainValid: chain.valid,
      eventCount: chain.eventCount
    };
  });

const SENSITIVE_PII_FIELDS = new Set([
  'ownerLegalName',
  'ownerGovId',
  'taxPayerTin',
  'assessedValuationInr',
  'newOwnerLegalName'
]);

function redactAuditPayload(payload: unknown): unknown {
  if (!payload || typeof payload !== 'object') return payload;
  if (Array.isArray(payload)) return payload.map(redactAuditPayload);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(payload as Record<string, unknown>)) {
    out[k] = SENSITIVE_PII_FIELDS.has(k)
      ? '[REDACTED_BY_POLICY]'
      : redactAuditPayload(v);
  }
  return out;
}

function resolveStateRole(
  roleRaw: unknown,
  readOnlyRaw: unknown
): ServerDisclosureRole {
  if (String(readOnlyRaw ?? '').toLowerCase() === 'true') {
    return 'AUDITOR';
  }
  const cand = String(roleRaw ?? '').toUpperCase();
  if (
    cand === 'AUDITOR' ||
    cand === 'BUYER' ||
    cand === 'LENDER' ||
    cand === 'TAX_AUTHORITY' ||
    cand === 'REGISTRAR'
  ) {
    return cand;
  }
  return 'REGISTRAR';
}

  app.get<{
    Querystring: { readonly role?: string; readonly readOnly?: string };
  }>('/api/state', async (req, reply) => {
    reply.header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
    reply.header('Pragma', 'no-cache');
    const activeViewRole = resolveStateRole(
      req.query.role ?? req.headers['x-bhumi-role'],
      req.query.readOnly
    );
    const isRestrictedView = activeViewRole !== 'REGISTRAR';
    const [
      parcels,
      deeds,
      offchainEvidenceRows,
      disputeClaimsRows,
      outbox,
      blocks,
      riskStates,
      keys,
      revocations,
      sessions,
      anchors,
      nullifiers,
      auditEvents,
      chainCheck
    ] = await Promise.all([
      pool.query('SELECT * FROM parcels ORDER BY parcel_id ASC'),
      pool.query('SELECT * FROM deeds ORDER BY created_at_ms DESC'),
      pool.query(
        'SELECT evidence_cid, sha256, parcel_id, survey_boundary_hash, parcel_area_sqm, deed_title_digest, attachment_kind, pinned, pin_service, gc_protected, tampered, stored_at_ms FROM offchain_evidence ORDER BY stored_at_ms ASC'
      ),
      pool.query('SELECT * FROM dispute_claims ORDER BY created_at_ms DESC'),
      listOutboxEvents(pool),
      ledger.listBlocks(),
      pool.query('SELECT * FROM zero_trust_risk_states ORDER BY entity_key ASC'),
      pool.query(
        'SELECT key_id, owner_actor_id, org_msp_id, msp_identity_type, custody_role, actor_role, public_key_digest, status, valid_from_ms, rotated_at_ms, revoked_at_ms, compromised_at_ms, successor_key_id, revocation_reason FROM custody_keys ORDER BY key_id ASC'
      ),
      pool.query('SELECT * FROM revocations ORDER BY revoked_at_ms DESC'),
      pool.query(
        'SELECT session_id, actor_id, key_id, actor_role, msp_identity_type, active, step_up_verified_at_ms, invalidated_reason, created_at_ms FROM zero_trust_sessions ORDER BY created_at_ms ASC'
      ),
      pool.query('SELECT * FROM merkle_anchors ORDER BY to_block_number DESC'),
      pool.query('SELECT * FROM spent_nullifiers ORDER BY spent_at_ms DESC'),
      pool.query('SELECT * FROM audit_events ORDER BY seq DESC LIMIT 80'),
      verifyAuditEventChain(pool)
    ]);

    const offChainEvidence = await Promise.all(
      offchainEvidenceRows.rows.map(async (row) => {
        const cid = String(row.evidence_cid);
        let surveyBoundaryGeoJson: unknown = null;
        let deedTitleText: string | null = null;
        if (!Boolean(row.tampered)) {
          try {
            const dec = await evidence.getDecryptedEvidence(cid);
            surveyBoundaryGeoJson = dec.surveyBoundaryGeoJson;
            deedTitleText = dec.deedTitleText;
          } catch {
            // Keep null if decryption fails (e.g., tampered ciphertext)
          }
        }
        return {
          evidence_cid: cid,
          sha256: String(row.sha256),
          parcel_id: String(row.parcel_id),
          survey_boundary_hash: String(row.survey_boundary_hash),
          parcel_area_sqm: Number(row.parcel_area_sqm),
          deed_title_digest: String(row.deed_title_digest),
          attachment_kind: String(row.attachment_kind ?? 'SURVEY_PLOT'),
          pinned: row.pinned !== undefined ? Boolean(row.pinned) : true,
          pin_service: String(row.pin_service ?? 'local_pin_guard'),
          gc_protected: row.gc_protected !== undefined ? Boolean(row.gc_protected) : true,
          tampered: Boolean(row.tampered),
          stored_at_ms: Number(row.stored_at_ms),
          surveyBoundaryGeoJson,
          deedTitleText: isRestrictedView ? null : deedTitleText
        };
      })
    );

    const allowedAttrSet = new Set<string>(
      SERVER_ROLE_MASKS[activeViewRole].allowed
    );
    const sanitizedDeeds = isRestrictedView
      ? deeds.rows.map((d) => {
          const rawAttrs =
            (d.attributes as Record<string, unknown> | null) ?? {};
          const filteredAttrs: Record<string, unknown> = {};
          for (const key of Object.keys(rawAttrs)) {
            if (allowedAttrSet.has(key)) {
              filteredAttrs[key] = rawAttrs[key];
            }
          }
          return {
            ...d,
            owner_secret_hash: '[REDACTED]',
            blinding_salt: '[REDACTED]',
            attributes: filteredAttrs
          };
        })
      : deeds.rows;

    const sanitizedAuditEvents = isRestrictedView
      ? auditEvents.rows.map((ev) => ({
          ...ev,
          payload: redactAuditPayload(ev.payload)
        }))
      : auditEvents.rows;

    const metricsSnap = await collectServerMetrics(pool, startedAtMs, counters);
    return {
      dbEngine: pool.engine,
      ledgerMode: ledger.mode,
      evidenceMode: evidence.mode,
      activeViewRole,
      seedActorId: seed.actorId,
      seedParcelId: seed.parcelId,
      roleSessions: seed.roleSessions,
      sessions: sessions.rows,
      parcels: parcels.rows,
      deeds: sanitizedDeeds,
      disputeClaims: disputeClaimsRows.rows,
      offChainEvidence,
      outbox,
      blocks,
      riskStates: riskStates.rows,
      custodyKeys: keys.rows,
      revocations: revocations.rows,
      anchors: anchors.rows,
      spentNullifiers: nullifiers.rows,
      auditEvents: sanitizedAuditEvents,
      auditChain: chainCheck,
      backpressureMetrics: {
        rateLimitRejectionsTotal: metricsSnap.rateLimitRejectionsTotal,
        pdpThrottledTotal: metricsSnap.pdpThrottledTotal,
        idempotencyReplaysTotal: metricsSnap.idempotencyReplaysTotal,
        idempotencyConflictsTotal: metricsSnap.idempotencyConflictsTotal,
        outboxDepthTotal: metricsSnap.outboxDepthTotal,
        retryBackoffTotal: metricsSnap.outboxDepthByStatus.RETRY_BACKOFF ?? 0,
        mvccConflictsTotal: metricsSnap.mvccConflictsTotal
      }
    };
  });

  app.post<{
    Body: {
      readonly role: 'REGISTRAR' | 'BUYER' | 'LENDER' | 'AUDITOR';
      readonly ttlMs?: number;
      readonly nowMs?: number;
    };
  }>('/api/sessions/switch', async (req, reply) => {
    const binding = seed.roleSessions[req.body.role];
    if (!binding) {
      reply.code(400);
      return { error: `Unknown role ${String(req.body.role)}` };
    }
    const nowMs = req.body.nowMs ?? Date.now();
    const sessRes = await pool.query<{ active: boolean; invalidated_reason: string | null }>(
      'SELECT active, invalidated_reason FROM zero_trust_sessions WHERE session_id = $1',
      [binding.sessionId]
    );
    const keyRes = await pool.query<{ status: string }>(
      'SELECT status FROM custody_keys WHERE key_id = $1',
      [binding.keyId]
    );
    const keyStatus = String(keyRes.rows[0]?.status ?? 'MISSING');
    const sessionActive = Boolean(sessRes.rows[0]?.active ?? false);

    const chal = await issueServerChallenge(pool, {
      challengeId: `role-chal-${binding.role.toLowerCase()}-${nowMs}-${Math.random().toString(16).slice(2, 8)}`,
      sessionId: binding.sessionId,
      actorId: binding.actorId,
      ttlMs: req.body.ttlMs,
      nowMs
    });

    await pool.withTransaction(async (client) => {
      await appendAuditEvent(client, {
        logicalTick: nowMs,
        layer: 'L2_ZERO_TRUST_OUTBOX',
        eventType: 'ROLE_SESSION_SWITCHED',
        actorId: binding.actorId,
        payload: {
          role: binding.role,
          sessionId: binding.sessionId,
          mspIdentityType: binding.mspIdentityType,
          keyStatus,
          sessionActive
        },
        nowMs
      });
    });

    return {
      role: binding.role,
      actorId: binding.actorId,
      keyId: binding.keyId,
      sessionId: binding.sessionId,
      mspIdentityType: binding.mspIdentityType,
      keyStatus,
      sessionActive,
      challengeId: chal.challengeId,
      nonce: chal.nonce,
      issuedAtMs: chal.issuedAtMs,
      expiresAtMs: chal.expiresAtMs
    };
  });

  app.post<{
    Body: {
      readonly parcelId: string;
      readonly surveyBoundaryGeoJson: unknown;
      readonly parcelAreaSqm: number;
      readonly deedTitleText: string;
      readonly attachmentKind?: 'SURVEY_PLOT' | 'DEED_ATTACHMENT' | 'DISASTER_INSPECTION';
      readonly gcProtected?: boolean;
      readonly nowMs?: number;
    };
  }>(
    '/api/evidence',
    {
      schema: {
        body: {
          type: 'object',
          required: ['parcelId', 'surveyBoundaryGeoJson', 'parcelAreaSqm', 'deedTitleText'],
          properties: {
            parcelId: { type: 'string', minLength: 1, maxLength: 128 },
            parcelAreaSqm: { type: 'number', minimum: 1 },
            deedTitleText: { type: 'string', minLength: 1, maxLength: 512 },
            attachmentKind: {
              type: 'string',
              enum: ['SURVEY_PLOT', 'DEED_ATTACHMENT', 'DISASTER_INSPECTION']
            },
            gcProtected: { type: 'boolean' },
            nowMs: { type: 'number' }
          }
        }
      }
    },
    async (req, reply) => {
      const idemKey = extractIdempotencyKey(req);
      return withRouteIdempotency(pool, req, reply, '/api/evidence', idemKey, async () => {
        const stored = await evidence.putEvidence({
          parcelId: req.body.parcelId,
          surveyBoundaryGeoJson: req.body.surveyBoundaryGeoJson,
          parcelAreaSqm: Number(req.body.parcelAreaSqm),
          deedTitleText: req.body.deedTitleText,
          attachmentKind: req.body.attachmentKind,
          gcProtected: req.body.gcProtected,
          nowMs: req.body.nowMs
        });
        return {
          statusCode: 200,
          body: {
            evidenceCid: stored.evidenceCid,
            sha256: stored.sha256,
            surveyBoundaryHash: stored.surveyBoundaryHash,
            parcelAreaSqm: stored.parcelAreaSqm,
            deedTitleDigest: stored.deedTitleDigest,
            attachmentKind: stored.attachmentKind,
            pinned: stored.pinned,
            pinService: stored.pinService,
            gcProtected: stored.gcProtected,
            encrypted: stored.encrypted,
            storedAtMs: stored.storedAtMs
          }
        };
      });
    }
  );

  app.post<{
    Body: {
      readonly parcelId: string;
      readonly actorId: string;
      readonly sessionId: string;
      readonly challengeId: string;
      readonly nonce: string;
      readonly sessionBindingHash: string;
      readonly ownerDid: string;
      readonly ownerLegalName?: string;
      readonly surveyAreaSqm: number;
      readonly zoningClass?: string;
      readonly ownershipClaim?: string;
      readonly assessedValuationInr?: number;
      readonly evidenceCid: string;
      readonly evidenceSha256: string;
      readonly surveyBoundaryHash: string;
      readonly ownerSecret?: string;
      readonly nowMs?: number;
    };
  }>(
    '/api/parcels',
    {
      schema: {
        body: {
          type: 'object',
          required: [
            'parcelId',
            'actorId',
            'sessionId',
            'challengeId',
            'nonce',
            'sessionBindingHash',
            'ownerDid',
            'surveyAreaSqm',
            'evidenceCid',
            'evidenceSha256',
            'surveyBoundaryHash'
          ],
          properties: {
            parcelId: { type: 'string', minLength: 1, maxLength: 128 },
            actorId: { type: 'string', minLength: 1 },
            sessionId: { type: 'string', minLength: 1 },
            challengeId: { type: 'string', minLength: 1 },
            nonce: { type: 'string', minLength: 1 },
            sessionBindingHash: { type: 'string', minLength: 32 },
            ownerDid: { type: 'string', minLength: 3 },
            surveyAreaSqm: { type: 'number', minimum: 1 },
            evidenceCid: { type: 'string', minLength: 10 },
            evidenceSha256: { type: 'string', minLength: 64, maxLength: 64 },
            surveyBoundaryHash: { type: 'string', minLength: 64, maxLength: 64 }
          }
        }
      }
    },
    async (req, reply) => {
      const idemKey = extractIdempotencyKey(req);
      return withRouteIdempotency<Record<string, unknown>>(pool, req, reply, '/api/parcels', idemKey, async () => {
        const nowMs = req.body.nowMs ?? Date.now();
        const pdp = await evaluateServerPdp(pool, {
          actorId: req.body.actorId,
          sessionId: req.body.sessionId,
          challengeId: req.body.challengeId,
          nonce: req.body.nonce,
          sessionBindingHash: req.body.sessionBindingHash,
          action: 'REGISTER_PARCEL',
          parcelId: req.body.parcelId,
          nowMs
        });

        if (!pdp.allowed) {
          return { statusCode: 403, body: { accepted: false, pdp } };
        }

        const existing = await ledger.queryParcel(req.body.parcelId);
        if (existing) {
          return {
            statusCode: 409,
            body: { accepted: false, error: `Parcel ${req.body.parcelId} already exists` }
          };
        }

        const parcelId = req.body.parcelId.trim();
        const deedId = `deed-${parcelId.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}-v1`;
        const blindingSalt = `salt-${parcelId.toLowerCase()}-genesis`;
        const ownerSecret = req.body.ownerSecret ?? `owner-secret-${parcelId}`;
        const ownerSecretHash = sha256Hex(`OWNER_SECRET:${ownerSecret}`);
        const attrs = {
          parcelId,
          surveyBoundaryHash: req.body.surveyBoundaryHash,
          parcelAreaSqm: Number(req.body.surveyAreaSqm),
          zoningClass: req.body.zoningClass ?? 'RESIDENTIAL_R2',
          ownershipClaim: req.body.ownershipClaim ?? 'FREEHOLD_CLEAR_TITLE',
          ownerLegalName: req.body.ownerLegalName ?? req.body.ownerDid,
          ownerGovId: req.body.ownerDid,
          lienFreeStatus: true,
          encumbranceCount: 0,
          taxClearanceValid: true,
          taxPayerTin: `TIN-${parcelId}`,
          assessedValuationInr: req.body.assessedValuationInr ?? 12500000,
          deedCid: req.body.evidenceCid
        };

        const attrCommitments: Record<string, string> = {};
        for (const k of SERVER_ALL_ATTR_KEYS) {
          attrCommitments[k] = computeServerAttrCommitment(
            k,
            attrs[k],
            deriveSalt(blindingSalt, k)
          );
        }
        const attributeRoot = sha256Canonical(attrCommitments);
        const commitmentHex = computeServerDeedCommitment({
          parcelId,
          ownerSecretHash,
          attributeRoot,
          blindingSalt
        });

        let blockNumber = 1;
        let blockHash = '';

        await pool.withTransaction(async (client) => {
          await client.query(
            `INSERT INTO parcels
              (parcel_id, version, owner_commitment, current_deed_id, survey_cid, payload_sha256, lock_state, updated_at_ms)
             VALUES ($1, 1, $2, $3, $4, $5, 'UNLOCKED', $6)`,
            [
              parcelId,
              commitmentHex,
              deedId,
              req.body.evidenceCid,
              req.body.evidenceSha256,
              nowMs
            ]
          );

          await client.query(
            `INSERT INTO deeds
              (deed_id, parcel_id, commitment_hex, owner_secret_hash, attribute_root, blinding_salt, epoch, attribute_commitments, attributes, evidence_cid, evidence_sha256, status, created_at_ms)
             VALUES ($1, $2, $3, $4, $5, $6, 1, $7::jsonb, $8::jsonb, $9, $10, 'ACTIVE', $11)`,
            [
              deedId,
              parcelId,
              commitmentHex,
              ownerSecretHash,
              attributeRoot,
              blindingSalt,
              JSON.stringify(attrCommitments),
              JSON.stringify(attrs),
              req.body.evidenceCid,
              req.body.evidenceSha256,
              nowMs
            ]
          );

          const prevBlockRes = await client.query<{
            block_number: number;
            block_hash: string;
          }>(
            'SELECT block_number, block_hash FROM fabric_blocks ORDER BY block_number DESC LIMIT 1'
          );
          const prevBlock = prevBlockRes.rows[0];
          blockNumber = prevBlock ? Number(prevBlock.block_number) + 1 : 1;
          const previousBlockHash =
            prevBlock?.block_hash ??
            '0000000000000000000000000000000000000000000000000000000000000000';

          const sessKeyRes = await client.query<{ key_id: string }>(
            'SELECT key_id FROM zero_trust_sessions WHERE session_id = $1',
            [req.body.sessionId]
          );
          const signingKeyId = sessKeyRes.rows[0]?.key_id ?? seed.actorKeyId;

          const txRecord = {
            txId: `tx-b${blockNumber}-reg-${parcelId}`,
            parcelId,
            signingKeyId,
            actorId: req.body.actorId,
            ownerDid: req.body.ownerDid,
            evidenceCid: req.body.evidenceCid,
            commitmentHex,
            valid: true,
            validationCode: 'VALID',
            committedAtMs: nowMs
          };
          const dataHash = sha256Canonical([txRecord]);
          blockHash = sha256Canonical({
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

          await appendAuditEvent(client, {
            logicalTick: nowMs,
            layer: 'L3_FABRIC_SMR',
            eventType: 'PARCEL_REGISTERED',
            actorId: req.body.actorId,
            parcelId,
            payload: {
              deedId,
              ownerDid: req.body.ownerDid,
              evidenceCid: req.body.evidenceCid,
              commitmentHex,
              blockNumber,
              blockHash
            },
            nowMs
          });
        });

        return {
          statusCode: 200,
          body: {
            accepted: true,
            pdp,
            parcelId,
            deedId,
            commitmentHex,
            evidenceCid: req.body.evidenceCid,
            blockNumber,
            blockHash
          }
        };
      });
    }
  );

  app.post<{
    Body: {
      readonly challengeId?: string;
      readonly sessionId: string;
      readonly actorId: string;
      readonly ttlMs?: number;
      readonly nowMs?: number;
    };
  }>('/api/challenges', async (req) => {
    const challengeId =
      req.body.challengeId ?? `chal-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`;
    return issueServerChallenge(pool, {
      challengeId,
      sessionId: req.body.sessionId,
      actorId: req.body.actorId,
      ttlMs: req.body.ttlMs,
      nowMs: req.body.nowMs
    });
  });

  app.post<{
    Body: {
      readonly actorId: string;
      readonly sessionId: string;
      readonly challengeId: string;
      readonly nonce: string;
      readonly sessionBindingHash: string;
      readonly action: ServerZeroTrustAction;
      readonly parcelId?: string;
      readonly requestSignatureHex?: string;
      readonly nowMs?: number;
    };
  }>('/api/zerotrust/pdp', async (req) => {
    return evaluateServerPdp(pool, req.body);
  });

  app.post<{
    Body: {
      readonly threatType: ServerThreatType;
      readonly actorId: string;
      readonly parcelId?: string;
      readonly weightOverride?: number;
      readonly detail: string;
      readonly nowMs?: number;
    };
  }>('/api/zerotrust/threats', async (req) => {
    return recordThreatAndContain(pool, req.body);
  });

  app.post<{
    Body: {
      readonly actorId: string;
      readonly sessionId: string;
      readonly challengeId: string;
      readonly nonce: string;
      readonly sessionBindingHash: string;
      readonly hardwareTokenAssertion: string;
      readonly nowMs?: number;
    };
  }>('/api/zerotrust/step-up', async (req) => {
    return submitServerStepUpAttestation(pool, req.body);
  });

  app.post<{
    Body: {
      readonly parcelId: string;
      readonly targetActorId: string;
      readonly custodians: readonly {
        readonly actorId: string;
        readonly sessionId: string;
        readonly challengeId: string;
        readonly nonce: string;
        readonly sessionBindingHash: string;
        readonly requestSignatureHex?: string;
      }[];
      readonly reason: string;
      readonly nowMs?: number;
    };
  }>('/api/zerotrust/recover', async (req, reply) => {
    const res = await executeServerDualCustodianRecovery(pool, req.body);
    if (!res.recovered) {
      reply.code(403);
    }
    return res;
  });

  app.post<{
    Body: {
      readonly presentation: ServerPresentationPayload;
      readonly challengeId?: string;
      readonly consumeNullifier?: boolean;
      readonly nowMs?: number;
    };
  }>('/api/zk/verify', async (req, reply) => {
    const trace = await verifyAndRecordSelectiveDisclosure(pool, req.body.presentation, {
      challengeId: req.body.challengeId,
      consumeNullifier: req.body.consumeNullifier,
      nowMs: req.body.nowMs
    });
    if (!trace.verified) {
      reply.code(422);
    }
    return trace;
  });

  app.post<{
    Body: {
      readonly audienceRole: ServerDisclosureRole;
      readonly parcelId?: string;
      readonly tamperAttribute?: boolean;
      readonly leakUnauthorizedKey?: boolean;
      readonly replayNullifier?: boolean;
    };
  }>('/api/zk/simulate-presentation', async (req) => {
    const nowMs = Date.now();
    const targetParcelId = req.body.parcelId ?? seed.parcelId;
    const useEncumbered = targetParcelId === seed.secondParcelId;
    let attrs = useEncumbered ? seed.encumberedAttributes : seed.clearAttributes;
    let deedId = useEncumbered ? seed.encumberedDeedId : seed.clearDeedId;
    let commitmentHex = useEncumbered
      ? seed.encumberedCommitmentHex
      : seed.clearCommitmentHex;
    let salt = useEncumbered ? 'salt-ka-202-genesis' : seed.blindingSalt;
    let ownerSecret = useEncumbered ? 'owner-secret-ka-202' : seed.ownerSecret;
    let epoch = 1;

    if (targetParcelId !== seed.parcelId && targetParcelId !== seed.secondParcelId) {
      const deedRes = await pool.query<{
        deed_id: string;
        commitment_hex: string;
        blinding_salt: string;
        epoch: number;
        attributes: typeof seed.clearAttributes;
      }>(
        'SELECT deed_id, commitment_hex, blinding_salt, epoch, attributes FROM deeds WHERE parcel_id = $1 ORDER BY created_at_ms DESC LIMIT 1',
        [targetParcelId]
      );
      const latest = deedRes.rows[0];
      if (latest) {
        deedId = latest.deed_id;
        commitmentHex = latest.commitment_hex;
        salt = latest.blinding_salt;
        epoch = Number(latest.epoch);
        attrs = latest.attributes;
        ownerSecret = `owner-secret-${targetParcelId}`;
      }
    }

    const chal = await issueServerChallenge(pool, {
      challengeId: `zk-sim-chal-${nowMs}-${Math.random().toString(16).slice(2, 7)}`,
      sessionId: seed.citizenSessionId,
      actorId: seed.citizenActorId,
      nowMs
    });

    const includeKeys: ServerAttrKey[] | undefined = req.body.leakUnauthorizedKey
      ? [...SERVER_ALL_ATTR_KEYS]
      : undefined;

    let pres = buildSignedServerPresentation({
      presentationId: `pres-api-${nowMs}`,
      deedId,
      attributes: attrs,
      blindingSalt: salt,
      ownerSecret,
      commitmentHex,
      epoch,
      audienceRole: req.body.audienceRole,
      proverActorId: seed.citizenActorId,
      proverKeyId: seed.citizenKeyId,
      proverMspId: 'CitizenIdemixMSP',
      proverMspType: 'IDEMIX_MSP',
      proverOu: 'citizen-edge',
      sessionNonce: chal.nonce,
      privateKeyPem: seed.keys.citizenIdemix.privateKeyPem,
      includeKeys
    });

    if (req.body.tamperAttribute) {
      pres = {
        ...pres,
        disclosedAttributes: pres.disclosedAttributes.map((d) =>
          d.key === 'parcelAreaSqm' ? { ...d, value: 999999 } : d
        )
      };
    }

    const trace = await verifyAndRecordSelectiveDisclosure(pool, pres, {
      challengeId: chal.challengeId,
      consumeNullifier: req.body.replayNullifier ?? false,
      nowMs
    });

    return { presentation: pres, trace };
  });

  app.post<{
    Body: {
      readonly orgMspId: string;
      readonly identityType: 'X509_MSP' | 'IDEMIX_MSP';
      readonly operation:
        | 'ENDORSE_CHAINCODE'
        | 'APPROVE_CHAINCODE_DEFINITION'
        | 'CLIENT_PRESENTATION';
    };
  }>('/api/zk/idemix-boundary', async (req, reply) => {
    const res = await evaluateServerIdemixBoundary(pool, req.body);
    if (!res.allowed) {
      reply.code(403);
    }
    return res;
  });

  app.post<{
    Body: {
      readonly outboxId: string;
      readonly idempotencyKey: string;
      readonly parcelId: string;
      readonly actorId: string;
      readonly sessionId: string;
      readonly challengeId: string;
      readonly nonce: string;
      readonly sessionBindingHash: string;
      readonly signingKeyId: string;
      readonly newOwnerSecret: string;
      readonly newOwnerLegalName?: string;
      readonly nowMs?: number;
    };
  }>(
    '/api/transfers',
    {
      schema: {
        body: {
          type: 'object',
          required: [
            'outboxId',
            'idempotencyKey',
            'parcelId',
            'actorId',
            'sessionId',
            'challengeId',
            'nonce',
            'sessionBindingHash',
            'signingKeyId',
            'newOwnerSecret'
          ],
          properties: {
            outboxId: { type: 'string', minLength: 1, maxLength: 128 },
            idempotencyKey: { type: 'string', minLength: 1, maxLength: 128 },
            parcelId: { type: 'string', minLength: 1, maxLength: 128 },
            actorId: { type: 'string', minLength: 1 },
            sessionId: { type: 'string', minLength: 1 },
            challengeId: { type: 'string', minLength: 1 },
            nonce: { type: 'string', minLength: 1 },
            sessionBindingHash: { type: 'string', minLength: 32 },
            signingKeyId: { type: 'string', minLength: 1 },
            newOwnerSecret: { type: 'string', minLength: 1 }
          }
        }
      }
    },
    async (req, reply) => {
      const idemKey = extractIdempotencyKey(req);
      return withRouteIdempotency<Record<string, unknown>>(pool, req, reply, '/api/transfers', idemKey, async () => {
        const nowMs = req.body.nowMs ?? Date.now();
        const pdp = await evaluateServerPdp(pool, {
          actorId: req.body.actorId,
          sessionId: req.body.sessionId,
          challengeId: req.body.challengeId,
          nonce: req.body.nonce,
          sessionBindingHash: req.body.sessionBindingHash,
          action: 'SUBMIT_DEED_TRANSFER',
          parcelId: req.body.parcelId,
          nowMs
        });

        if (!pdp.allowed) {
          if (pdp.throttled) counters.pdpThrottledTotal += 1;
          return {
            statusCode: pdp.throttled ? 429 : 403,
            body: { accepted: false, pdp }
          };
        }

        const parcel = await ledger.queryParcel(req.body.parcelId);
        if (!parcel) {
          return {
            statusCode: 404,
            body: { accepted: false, error: 'Parcel not found' }
          };
        }

        if (Boolean(parcel.collateral_locked) || Number(parcel.encumbrance_count ?? 0) > 0) {
          return {
            statusCode: 409,
            body: {
              accepted: false,
              error: 'ERR_ENCUMBRANCE_COLLATERAL_LOCKED',
              encumbranceCount: Number(parcel.encumbrance_count ?? 0),
              lienHolderDid: parcel.lien_holder_did ?? null,
              detail: `Parcel ${req.body.parcelId} carries an active encumbrance/collateral lock and cannot be transferred until cleared.`
            }
          };
        }

        const agreementId = (req.body as { readonly agreementId?: string }).agreementId;
        if (agreementId) {
          const agRes = await pool.query<{
            status: string;
            revision: number;
            party_a_signature: string | null;
            party_b_signature: string | null;
          }>(
            'SELECT status, revision, party_a_signature, party_b_signature FROM parcel_agreements WHERE agreement_id = $1 AND parcel_id = $2',
            [agreementId, req.body.parcelId]
          );
          const ag = agRes.rows[0];
          if (
            !ag ||
            ag.status !== 'RATIFIED' ||
            !ag.party_a_signature ||
            !ag.party_b_signature
          ) {
            return {
              statusCode: 409,
              body: {
                accepted: false,
                error: 'ERR_DUAL_COSIGN_REQUIRED',
                agreementStatus: ag?.status ?? 'MISSING',
                detail: `Dual-party ratified agreement required before transfer (current status: ${ag?.status ?? 'MISSING'}).`
              }
            };
          }
        }

        const lifecycleState = parcel.lifecycle_state ?? 'on_sale';
        if (!isTransferPermittedForLifecycle(lifecycleState)) {
          return {
            statusCode: 409,
            body: {
              accepted: false,
              error: 'ERR_PARCEL_LIFECYCLE_BLOCKED',
              lifecycleState,
              detail: `Transfer denied while parcel ${req.body.parcelId} is in lifecycle state '${lifecycleState}'.`
            }
          };
        }

        const currentDeedRes = await pool.query<{
          epoch: number;
          attributes: typeof seed.clearAttributes;
        }>(
          'SELECT epoch, attributes FROM deeds WHERE parcel_id = $1 ORDER BY created_at_ms DESC LIMIT 1',
          [req.body.parcelId]
        );
        const currentDeed = currentDeedRes.rows[0];
        const baseAttrs = currentDeed?.attributes ?? seed.clearAttributes;
        const nextEpoch = Number(currentDeed?.epoch ?? 1) + 1;

        const blindingSalt = `salt-${req.body.outboxId}`;
        const ownerSecretHash = sha256Hex(`OWNER_SECRET:${req.body.newOwnerSecret}`);
        const newAttrs = {
          ...baseAttrs,
          parcelId: req.body.parcelId,
          ownerLegalName: req.body.newOwnerLegalName ?? 'Meera Krishnan',
          deedCid: parcel.survey_cid
        };
        const attrCommitments: Record<string, string> = {};
        for (const k of SERVER_ALL_ATTR_KEYS) {
          attrCommitments[k] = computeServerAttrCommitment(
            k,
            newAttrs[k],
            deriveSalt(blindingSalt, k)
          );
        }
        const attributeRoot = sha256Canonical(attrCommitments);
        const newCommitment = computeServerDeedCommitment({
          parcelId: req.body.parcelId,
          ownerSecretHash,
          attributeRoot,
          blindingSalt
        });
        const nullifierHex = deriveServerNullifier({
          ownerSecret: req.body.newOwnerSecret,
          parcelId: req.body.parcelId,
          epoch: nextEpoch,
          commitmentHex: newCommitment
        });

        const persisted = await persistDeedAndOutboxAtomically(pool, {
          outboxId: req.body.outboxId,
          idempotencyKey: req.body.idempotencyKey,
          parcelId: req.body.parcelId,
          newDeedId: `deed-${req.body.outboxId}`,
          ownerSecretHash,
          attributeRoot,
          blindingSalt,
          epoch: nextEpoch,
          attributeCommitments: attrCommitments,
          attributes: newAttrs,
          evidenceCid: parcel.survey_cid,
          evidenceSha256: parcel.payload_sha256,
          actorId: req.body.actorId,
          signingKeyId: req.body.signingKeyId,
          newOwnerCommitment: newCommitment,
          nullifierHex,
          nowMs
        });

        return { statusCode: 200, body: { accepted: true, pdp, ...persisted } };
      }, counters);
    }
  );

  app.post<{
    Body: {
      readonly workerId?: string;
      readonly outboxId?: string;
      readonly batchSize?: number;
      readonly concurrency?: number;
      readonly crashAfterPhase?: 'DISPATCHING' | 'ENDORSED' | 'ORDERED';
      readonly transientOrdererFailure?: boolean;
      readonly useIdemixEndorser?: boolean;
      readonly nowMs?: number;
    };
  }>('/api/outbox/poll', async (req) => {
    const worker = new PgOutboxRelayWorker({
      workerId: req.body?.workerId ?? 'api-relay-worker'
    });
    const endorsers = req.body?.useIdemixEndorser
      ? [
          {
            orgMspId: 'CitizenIdemixMSP',
            keyId: seed.citizenKeyId,
            mspIdentityType: 'IDEMIX_MSP' as const
          }
        ]
      : seed.endorsers;

    if (req.body?.outboxId) {
      return worker.processOutboxById(pool, ledger, req.body.outboxId, {
        crashAfterPhase: req.body.crashAfterPhase,
        transientOrdererFailure: req.body.transientOrdererFailure,
        endorsers,
        nowMs: req.body.nowMs
      });
    }
    if (req.body?.batchSize) {
      return worker.pollBatch(pool, ledger, {
        batchSize: req.body.batchSize,
        concurrency: req.body.concurrency,
        faults: {
          crashAfterPhase: req.body.crashAfterPhase,
          transientOrdererFailure: req.body.transientOrdererFailure,
          endorsers,
          nowMs: req.body.nowMs
        }
      });
    }
    return worker.pollNext(pool, ledger, {
      crashAfterPhase: req.body?.crashAfterPhase,
      transientOrdererFailure: req.body?.transientOrdererFailure,
      endorsers,
      nowMs: req.body?.nowMs
    });
  });

  app.get('/api/evidence/:cid/verify', async (req) => {
    const { cid } = req.params as { cid: string };
    return evidence.verifyEvidence(cid);
  });

  app.post<{
    Body: { readonly evidenceCid: string; readonly forgedContent: string };
  }>('/api/evidence/tamper', async (req) => {
    await evidence.simulateTamper(req.body.evidenceCid, req.body.forgedContent);
    return evidence.verifyEvidence(req.body.evidenceCid);
  });

  app.post<{
    Body: {
      readonly oldKeyId: string;
      readonly newKeyId: string;
      readonly nowMs?: number;
    };
  }>('/api/custody/keys/rotate', async (req) => {
    const nowMs = req.body.nowMs ?? Date.now();
    const newMat = generateEd25519KeyPair();

    await pool.withTransaction(async (client) => {
      const oldRes = await client.query<{
        owner_actor_id: string;
        org_msp_id: string;
        msp_identity_type: string;
        custody_role: string;
        actor_role: string;
      }>(
        'SELECT owner_actor_id, org_msp_id, msp_identity_type, custody_role, actor_role FROM custody_keys WHERE key_id = $1 FOR UPDATE',
        [req.body.oldKeyId]
      );
      const oldKey = oldRes.rows[0];
      if (!oldKey) {
        throw new Error(`Key ${req.body.oldKeyId} not found`);
      }

      await client.query(
        `UPDATE custody_keys
         SET status = 'ROTATED', rotated_at_ms = $1, successor_key_id = $2
         WHERE key_id = $3`,
        [nowMs, req.body.newKeyId, req.body.oldKeyId]
      );

      await client.query(
        `INSERT INTO custody_keys
          (key_id, owner_actor_id, org_msp_id, msp_identity_type, custody_role, actor_role, public_key_pem, public_key_digest, status, valid_from_ms)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'ACTIVE', $9)`,
        [
          req.body.newKeyId,
          oldKey.owner_actor_id,
          oldKey.org_msp_id,
          oldKey.msp_identity_type,
          oldKey.custody_role,
          oldKey.actor_role,
          newMat.publicKeyPem,
          newMat.publicKeyDigest,
          nowMs
        ]
      );

      await appendAuditEvent(client, {
        logicalTick: nowMs,
        layer: 'L4_KEY_CUSTODY_MSP',
        eventType: 'CUSTODY_KEY_ROTATED',
        actorId: oldKey.owner_actor_id,
        payload: { oldKeyId: req.body.oldKeyId, newKeyId: req.body.newKeyId },
        nowMs
      });
    });

    return {
      rotated: true,
      oldKeyId: req.body.oldKeyId,
      newKeyId: req.body.newKeyId,
      publicKeyDigest: newMat.publicKeyDigest
    };
  });

  app.post<{
    Body: {
      readonly keyId: string;
      readonly reason: string;
      readonly compromisedAtMs?: number;
      readonly nowMs?: number;
    };
  }>('/api/custody/keys/revoke', async (req) => {
    const nowMs = req.body.nowMs ?? Date.now();
    const compromisedAtMs = req.body.compromisedAtMs ?? nowMs;

    await pool.withTransaction(async (client) => {
      const keyRes = await client.query<{ owner_actor_id: string }>(
        'SELECT owner_actor_id FROM custody_keys WHERE key_id = $1 FOR UPDATE',
        [req.body.keyId]
      );
      const row = keyRes.rows[0];
      if (!row) {
        throw new Error(`Key ${req.body.keyId} not found`);
      }

      await client.query(
        `UPDATE custody_keys
         SET status = 'COMPROMISED_REVOKED', compromised_at_ms = COALESCE(compromised_at_ms, $1), revoked_at_ms = $2, revocation_reason = $3
         WHERE key_id = $4`,
        [compromisedAtMs, nowMs, req.body.reason, req.body.keyId]
      );

      await client.query(
        `INSERT INTO revocations
          (revocation_id, key_id, actor_id, reason, compromised_at_ms, revoked_at_ms, triggered_by)
         VALUES ($1, $2, $3, $4, $5, $6, 'OPERATOR_REVOCATION')`,
        [
          `rev-${req.body.keyId}-${nowMs}`,
          req.body.keyId,
          row.owner_actor_id,
          req.body.reason,
          compromisedAtMs,
          nowMs
        ]
      );

      await client.query(
        `UPDATE zero_trust_sessions
         SET active = FALSE, invalidated_reason = $1
         WHERE actor_id = $2 AND active = TRUE`,
        [req.body.reason, row.owner_actor_id]
      );

      await appendAuditEvent(client, {
        logicalTick: nowMs,
        layer: 'L4_KEY_CUSTODY_MSP',
        eventType: 'CUSTODY_KEY_REVOKED',
        actorId: row.owner_actor_id,
        payload: { keyId: req.body.keyId, compromisedAtMs, reason: req.body.reason },
        nowMs
      });
    });

    return { revoked: true, keyId: req.body.keyId, compromisedAtMs };
  });

  app.post<{
    Body: { readonly nowMs?: number };
  }>('/api/anchoring/anchor', async (req) => {
    return anchorCommittedBlocksToLayer5(pool, req.body?.nowMs ?? Date.now());
  });

  app.post<{
    Body: { readonly txId: string; readonly nowMs?: number; readonly overrideCommitMs?: number };
  }>('/api/anchoring/alibi', async (req) => {
    let proof: ServerAlibiProof = await generateServerAlibiProof(
      pool,
      req.body.txId
    );
    if (req.body.overrideCommitMs !== undefined) {
      proof = { ...proof, commitMs: req.body.overrideCommitMs };
    }
    const verification = await verifyServerAlibiProof(
      pool,
      proof,
      req.body.nowMs ?? Date.now()
    );
    return { proof, verification };
  });

  app.get('/api/audit/verify-chain', async () => {
    return verifyAuditEventChain(pool);
  });

  app.get<{ Params: { readonly cid: string } }>(
    '/api/evidence/:cid/gc-guard',
    async (req) => {
      return evidence.guardGarbageCollection(req.params.cid);
    }
  );

  app.post<{
    Params: { readonly parcelId: string };
    Body: {
      readonly toState: ServerParcelLifecycleState;
      readonly actorId: string;
      readonly sessionId: string;
      readonly challengeId: string;
      readonly nonce: string;
      readonly sessionBindingHash: string;
      readonly signingKeyId?: string;
      readonly actorSignature?: string;
      readonly contractId?: string;
      readonly reason: string;
      readonly nowMs?: number;
    };
  }>('/api/parcels/:parcelId/lifecycle', async (req, reply) => {
    const nowMs = req.body.nowMs ?? Date.now();
    const pdp = await evaluateServerPdp(pool, {
      actorId: req.body.actorId,
      sessionId: req.body.sessionId,
      challengeId: req.body.challengeId,
      nonce: req.body.nonce,
      sessionBindingHash: req.body.sessionBindingHash,
      action: 'SUBMIT_DEED_TRANSFER',
      parcelId: req.params.parcelId,
      nowMs
    });
    if (!pdp.allowed) {
      reply.code(403);
      return { accepted: false, pdp };
    }

    const res = await transitionParcelLifecycle(pool, {
      parcelId: req.params.parcelId,
      toState: req.body.toState,
      actorId: req.body.actorId,
      signingKeyId: req.body.signingKeyId,
      actorSignature: req.body.actorSignature,
      contractId: req.body.contractId,
      reason: req.body.reason,
      nowMs
    });
    if (!res.accepted) {
      reply.code(res.errorCode === 'ERR_PARCEL_NOT_FOUND' ? 404 : 409);
    }
    return res;
  });

  app.post<{
    Body: {
      readonly claimId: string;
      readonly parcelId: string;
      readonly contractId: string;
      readonly claimType: ServerDisputeClaimType;
      readonly evidenceCid: string;
      readonly evidenceDigest: string;
      readonly signedTimestampMs: number;
      readonly actorId: string;
      readonly sessionId: string;
      readonly challengeId: string;
      readonly nonce: string;
      readonly sessionBindingHash: string;
      readonly signingKeyId: string;
      readonly actorSignature: string;
      readonly reason?: string;
      readonly nowMs?: number;
    };
  }>('/api/claims', async (req, reply) => {
    const nowMs = req.body.nowMs ?? Date.now();
    const pdp = await evaluateServerPdp(pool, {
      actorId: req.body.actorId,
      sessionId: req.body.sessionId,
      challengeId: req.body.challengeId,
      nonce: req.body.nonce,
      sessionBindingHash: req.body.sessionBindingHash,
      action: 'SUBMIT_DEED_TRANSFER',
      parcelId: req.body.parcelId,
      nowMs
    });
    if (!pdp.allowed) {
      reply.code(403);
      return { accepted: false, pdp };
    }

    const res = await fileSignedDisputeClaim(pool, {
      ...req.body,
      nowMs
    });
    if (!res.accepted) {
      reply.code(res.errorCode === 'ERR_PARCEL_NOT_FOUND' ? 404 : 400);
    }
    return res;
  });

  app.post<{
    Params: { readonly parcelId: string };
    Body: {
      readonly courtOrderRef: string;
      readonly actorId: string;
      readonly sessionId: string;
      readonly challengeId: string;
      readonly nonce: string;
      readonly sessionBindingHash: string;
      readonly signingKeyId: string;
      readonly actorSignature: string;
      readonly reason: string;
      readonly nowMs?: number;
    };
  }>('/api/parcels/:parcelId/court-reversal', async (req, reply) => {
    const nowMs = req.body.nowMs ?? Date.now();
    const pdp = await evaluateServerPdp(pool, {
      actorId: req.body.actorId,
      sessionId: req.body.sessionId,
      challengeId: req.body.challengeId,
      nonce: req.body.nonce,
      sessionBindingHash: req.body.sessionBindingHash,
      action: 'SUBMIT_DEED_TRANSFER',
      parcelId: req.params.parcelId,
      nowMs
    });
    if (!pdp.allowed) {
      reply.code(pdp.throttled ? 429 : 403);
      return { accepted: false, pdp };
    }
    const res = await executeCourtOrderedReversal(pool, {
      parcelId: req.params.parcelId,
      ...req.body,
      nowMs
    });
    if (!res.accepted) {
      reply.code(res.errorCode === 'ERR_PARCEL_NOT_FOUND' ? 404 : 400);
    }
    return res;
  });

  app.post<{
    Params: { readonly parcelId: string };
    Body: {
      readonly operation: 'PLACE_LIEN' | 'CLEAR_LIEN';
      readonly lienHolderDid: string;
      readonly actorId: string;
      readonly reason: string;
      readonly nowMs?: number;
    };
  }>('/api/parcels/:parcelId/lien', async (req, reply) => {
    const res = await placeOrClearLienLock(pool, {
      parcelId: req.params.parcelId,
      ...req.body
    });
    if (!res.accepted) {
      reply.code(res.errorCode === 'ERR_PARCEL_NOT_FOUND' ? 404 : 409);
    }
    return res;
  });

  app.post<{
    Body: {
      readonly agreementId: string;
      readonly parcelId: string;
      readonly terms: Record<string, unknown>;
      readonly partyAId: string;
      readonly partyAKeyId: string;
      readonly partyBId: string;
      readonly partyBKeyId: string;
      readonly nowMs?: number;
    };
  }>('/api/agreements', async (req, reply) => {
    const res = await createParcelAgreement(pool, req.body);
    if (!res.accepted) {
      reply.code(res.errorCode === 'ERR_PARCEL_NOT_FOUND' ? 404 : 400);
    }
    return res;
  });

  app.post<{
    Params: { readonly agreementId: string };
    Body: {
      readonly signerId: string;
      readonly signatureHex: string;
      readonly nowMs?: number;
    };
  }>('/api/agreements/:agreementId/cosign', async (req, reply) => {
    const res = await cosignParcelAgreement(pool, {
      agreementId: req.params.agreementId,
      ...req.body
    });
    if (!res.accepted) {
      reply.code(res.errorCode === 'ERR_AGREEMENT_NOT_FOUND' ? 404 : 400);
    }
    return res;
  });

  app.patch<{
    Params: { readonly agreementId: string };
    Body: {
      readonly editorId: string;
      readonly updatedTerms: Record<string, unknown>;
      readonly nowMs?: number;
    };
  }>('/api/agreements/:agreementId/terms', async (req, reply) => {
    const res = await editParcelAgreementTerms(pool, {
      agreementId: req.params.agreementId,
      ...req.body
    });
    if (!res.accepted) {
      reply.code(404);
    }
    return res;
  });

  app.post<{
    Params: { readonly claimId: string };
    Body: {
      readonly toStage: ServerClaimStage;
      readonly actorId: string;
      readonly signingKeyId: string;
      readonly actorSignature: string;
      readonly reason: string;
      readonly nowMs?: number;
    };
  }>('/api/claims/:claimId/stage', async (req, reply) => {
    const res = await transitionDisputeClaimStage(pool, {
      claimId: req.params.claimId,
      ...req.body
    });
    if (!res.accepted) {
      reply.code(
        res.errorCode === 'ERR_CLAIM_NOT_FOUND'
          ? 404
          : res.errorCode === 'ERR_MONOTONIC_CLAIM_VIOLATION'
            ? 409
            : 400
      );
    }
    return res;
  });

  app.get<{
    Querystring: { readonly parcelId?: string; readonly actorId?: string };
  }>('/api/audit/did-vc-lookup', async (req) => {
    return resolveDidAndVerifyCredentials(pool, {
      parcelId: req.query.parcelId,
      actorId: req.query.actorId
    });
  });
}
