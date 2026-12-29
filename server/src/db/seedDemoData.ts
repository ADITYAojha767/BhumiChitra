import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  LocalContentAddressedStore,
  IpfsHttpEvidenceAdapter,
  type EvidenceStorageAdapter
} from '../adapters/evidenceStorageAdapter.js';
import { anchorCommittedBlocksToLayer5 } from '../anchoring/merkleAnchorService.js';
import { loadServerConfig, type ServerConfig } from '../config.js';
import {
  sha256Canonical,
  sha256Hex,
  signEd25519
} from '../crypto/realCrypto.js';
import { appendAuditEvent } from '../fabric/auditRepository.js';
import {
  seedBackendGenesis,
  type SeededBackendContext
} from '../seed/bootstrap.js';
import {
  computeServerAttrCommitment,
  computeServerDeedCommitment,
  deriveSalt,
  SERVER_ALL_ATTR_KEYS,
  type ServerDeedAttributes
} from '../zk/selectiveDisclosure.js';
import { createDatabasePool, type DatabasePool } from './dbPool.js';
import { runMigrations } from './migrator.js';

export interface SeedDemoDataResult {
  readonly seededParcels: readonly string[];
  readonly skippedParcels: readonly string[];
  readonly totalParcels: number;
  readonly totalDeeds: number;
  readonly totalBlocks: number;
  readonly totalOutboxEvents: number;
  readonly totalDisputeClaims: number;
  readonly totalAgreements: number;
  readonly totalEvidence: number;
  readonly totalAnchors: number;
  readonly totalAuditEvents: number;
  readonly seededAtMs: number;
}

interface DemoParcelSpec {
  readonly parcelId: string;
  readonly version: number;
  readonly lockState: 'UNLOCKED' | 'STEP_UP_REQUIRED' | 'FROZEN_CONTAINMENT';
  readonly lifecycleState:
    | 'draft'
    | 'pending_approval'
    | 'on_sale'
    | 'contested_hold'
    | 'transferred'
    | 'voided_reversal';
  readonly contractId: string | null;
  readonly encumbranceCount: number;
  readonly collateralLocked: boolean;
  readonly lienHolderDid: string | null;
  readonly courtOrderRef: string | null;
  readonly coordinates: readonly [number, number][];
  readonly parcelAreaSqm: number;
  readonly zoningClass: string;
  readonly ownershipClaim: 'FREEHOLD_CLEAR_TITLE' | 'MORTGAGED_TITLE';
  readonly syntheticOwnerLabel: string;
  readonly syntheticRegId: string;
  readonly syntheticTaxId: string;
  readonly assessedValuationInr: number;
  readonly deedTitleText: string;
  readonly attachmentKind: 'SURVEY_PLOT' | 'DEED_ATTACHMENT' | 'DISASTER_INSPECTION';
  readonly claim?: {
    readonly claimId: string;
    readonly claimType:
      | 'BOUNDARY_DISPUTE'
      | 'LIEN_CLAIM'
      | 'TITLE_CONTEST'
      | 'INSPECTION_DAMAGE_CLAIM';
    readonly claimStage: 'PRESENTED' | 'PROCESSING' | 'HANDLED' | 'CANCELED';
    readonly status: 'OPEN' | 'UNDER_REVIEW' | 'RESOLVED' | 'VOIDED';
    readonly detail: string;
  };
  readonly agreement?: {
    readonly agreementId: string;
    readonly terms: Record<string, unknown>;
    readonly ratifyBoth: boolean;
  };
  readonly commitTransferBlock?: boolean;
}

const DEMO_PARCEL_SPECS: readonly DemoParcelSpec[] = [
  {
    parcelId: 'PARCEL-KA-303',
    version: 1,
    lockState: 'UNLOCKED',
    lifecycleState: 'on_sale',
    contractId: 'contract-demo-ka-303',
    encumbranceCount: 0,
    collateralLocked: false,
    lienHolderDid: null,
    courtOrderRef: null,
    coordinates: [
      [77.6052, 12.9718],
      [77.6061, 12.9718],
      [77.6061, 12.9726],
      [77.6052, 12.9726]
    ],
    parcelAreaSqm: 1640,
    zoningClass: 'COMMERCIAL_C2',
    ownershipClaim: 'FREEHOLD_CLEAR_TITLE',
    syntheticOwnerLabel: 'Synthetic Holder Demo-303',
    syntheticRegId: 'SYN-REG-KA-303',
    syntheticTaxId: 'TIN-SYN-303',
    assessedValuationInr: 18900000,
    deedTitleText: 'Synthetic Freehold Commercial Plot Survey & Deed PARCEL-KA-303',
    attachmentKind: 'DEED_ATTACHMENT'
  },
  {
    parcelId: 'PARCEL-KA-404',
    version: 1,
    lockState: 'STEP_UP_REQUIRED',
    lifecycleState: 'contested_hold',
    contractId: 'contract-demo-ka-404',
    encumbranceCount: 1,
    collateralLocked: true,
    lienHolderDid: 'did:bhumi:lender-bank-01',
    courtOrderRef: null,
    coordinates: [
      [77.5892, 12.9756],
      [77.5902, 12.9756],
      [77.5902, 12.9764],
      [77.5892, 12.9764]
    ],
    parcelAreaSqm: 2150,
    zoningClass: 'MIXED_M1',
    ownershipClaim: 'MORTGAGED_TITLE',
    syntheticOwnerLabel: 'Synthetic Holder Demo-404',
    syntheticRegId: 'SYN-REG-KA-404',
    syntheticTaxId: 'TIN-SYN-404',
    assessedValuationInr: 24500000,
    deedTitleText: 'Synthetic Contested & Collateral-Locked Plot Survey PARCEL-KA-404',
    attachmentKind: 'DISASTER_INSPECTION',
    claim: {
      claimId: 'claim-demo-404-presented',
      claimType: 'BOUNDARY_DISPUTE',
      claimStage: 'PRESENTED',
      status: 'OPEN',
      detail: 'Synthetic boundary setback objection presented for verification'
    }
  },
  {
    parcelId: 'PARCEL-KA-505',
    version: 2,
    lockState: 'UNLOCKED',
    lifecycleState: 'transferred',
    contractId: 'contract-demo-ka-505',
    encumbranceCount: 0,
    collateralLocked: false,
    lienHolderDid: null,
    courtOrderRef: null,
    coordinates: [
      [77.5924, 12.9672],
      [77.5933, 12.9672],
      [77.5933, 12.968],
      [77.5924, 12.968]
    ],
    parcelAreaSqm: 1420,
    zoningClass: 'RESIDENTIAL_R2',
    ownershipClaim: 'FREEHOLD_CLEAR_TITLE',
    syntheticOwnerLabel: 'Synthetic Transferee Demo-505',
    syntheticRegId: 'SYN-REG-KA-505',
    syntheticTaxId: 'TIN-SYN-505',
    assessedValuationInr: 16200000,
    deedTitleText: 'Synthetic Co-Signed & Settled Transfer Plot PARCEL-KA-505',
    attachmentKind: 'SURVEY_PLOT',
    agreement: {
      agreementId: 'agr-demo-ka-505',
      terms: {
        considerationInr: 16200000,
        surveyVerified: true,
        escrowChannel: 'bhumi-escrow-demo'
      },
      ratifyBoth: true
    },
    claim: {
      claimId: 'claim-demo-505-processing',
      claimType: 'LIEN_CLAIM',
      claimStage: 'PROCESSING',
      status: 'UNDER_REVIEW',
      detail: 'Synthetic historical lien clearance verification under review'
    },
    commitTransferBlock: true
  },
  {
    parcelId: 'PARCEL-KA-606',
    version: 1,
    lockState: 'UNLOCKED',
    lifecycleState: 'voided_reversal',
    contractId: 'contract-demo-ka-606',
    encumbranceCount: 0,
    collateralLocked: false,
    lienHolderDid: null,
    courtOrderRef: 'SYN-COURT-ORDER-2026-606',
    coordinates: [
      [77.6085, 12.9772],
      [77.6094, 12.9772],
      [77.6094, 12.978],
      [77.6085, 12.978]
    ],
    parcelAreaSqm: 1180,
    zoningClass: 'RESIDENTIAL_R1',
    ownershipClaim: 'FREEHOLD_CLEAR_TITLE',
    syntheticOwnerLabel: 'Synthetic Reversal Record Demo-606',
    syntheticRegId: 'SYN-REG-KA-606',
    syntheticTaxId: 'TIN-SYN-606',
    assessedValuationInr: 12100000,
    deedTitleText: 'Synthetic Statutory Court-Order Reversal Plot PARCEL-KA-606',
    attachmentKind: 'DEED_ATTACHMENT',
    claim: {
      claimId: 'claim-demo-606-handled',
      claimType: 'TITLE_CONTEST',
      claimStage: 'HANDLED',
      status: 'RESOLVED',
      detail: 'Synthetic title contest resolved via append-only statutory reversal'
    }
  },
  {
    parcelId: 'PARCEL-KA-707',
    version: 1,
    lockState: 'UNLOCKED',
    lifecycleState: 'pending_approval',
    contractId: 'contract-demo-ka-707',
    encumbranceCount: 0,
    collateralLocked: false,
    lienHolderDid: null,
    courtOrderRef: null,
    coordinates: [
      [77.5978, 12.9822],
      [77.5987, 12.9822],
      [77.5987, 12.983],
      [77.5978, 12.983]
    ],
    parcelAreaSqm: 1890,
    zoningClass: 'TECH_ZONE_T1',
    ownershipClaim: 'FREEHOLD_CLEAR_TITLE',
    syntheticOwnerLabel: 'Synthetic Co-Sign Pending Demo-707',
    syntheticRegId: 'SYN-REG-KA-707',
    syntheticTaxId: 'TIN-SYN-707',
    assessedValuationInr: 21400000,
    deedTitleText: 'Synthetic Pending Dual-Party Co-Sign Plot PARCEL-KA-707',
    attachmentKind: 'SURVEY_PLOT',
    agreement: {
      agreementId: 'agr-demo-ka-707',
      terms: {
        considerationInr: 21400000,
        surveyVerified: true,
        awaitingCounterpartyCoSign: true
      },
      ratifyBoth: false
    }
  },
  {
    parcelId: 'PARCEL-KA-808',
    version: 2,
    lockState: 'UNLOCKED',
    lifecycleState: 'transferred',
    contractId: 'contract-demo-ka-808',
    encumbranceCount: 0,
    collateralLocked: false,
    lienHolderDid: null,
    courtOrderRef: null,
    coordinates: [
      [77.6032, 12.9668],
      [77.6041, 12.9668],
      [77.6041, 12.9676],
      [77.6032, 12.9676]
    ],
    parcelAreaSqm: 2480,
    zoningClass: 'GREEN_BELT_G1',
    ownershipClaim: 'FREEHOLD_CLEAR_TITLE',
    syntheticOwnerLabel: 'Synthetic Anchored Deed Demo-808',
    syntheticRegId: 'SYN-REG-KA-808',
    syntheticTaxId: 'TIN-SYN-808',
    assessedValuationInr: 27900000,
    deedTitleText: 'Synthetic Layer-5 Anchored Transfer Plot PARCEL-KA-808',
    attachmentKind: 'DEED_ATTACHMENT',
    commitTransferBlock: true
  }
];

function buildDeedCommitment(
  attrs: ServerDeedAttributes,
  secHash: string,
  salt: string
) {
  const attrCommitments: Record<string, string> = {};
  for (const k of SERVER_ALL_ATTR_KEYS) {
    attrCommitments[k] = computeServerAttrCommitment(
      k,
      attrs[k],
      deriveSalt(salt, k)
    );
  }
  const attributeRoot = sha256Canonical(attrCommitments);
  const commitmentHex = computeServerDeedCommitment({
    parcelId: attrs.parcelId,
    ownerSecretHash: secHash,
    attributeRoot,
    blindingSalt: salt
  });
  return { attrCommitments, attributeRoot, commitmentHex };
}

/**
 * Idempotent synthetic demo seeder for Bhumi Chitra.
 * Safe to invoke multiple times without duplicating parcels, deeds, outbox rows, blocks, or claims.
 * Contains strictly synthetic non-PII demonstration data.
 */
export async function seedDemoData(
  pool: DatabasePool,
  evidenceStore: EvidenceStorageAdapter,
  seedCtx: SeededBackendContext,
  opts?: { readonly nowMs?: number }
): Promise<SeedDemoDataResult> {
  const keyBoundsRes = await pool.query<{ max_valid: string | number | null }>(
    'SELECT COALESCE(MAX(valid_from_ms), 0) AS max_valid FROM custody_keys'
  );
  const minValidMs = Number(keyBoundsRes.rows[0]?.max_valid ?? 0);
  const nowMs = Math.max(opts?.nowMs ?? Date.now(), minValidMs);

  const seededParcels: string[] = [];
  const skippedParcels: string[] = [];
  let newBlocksInserted = false;

  for (let i = 0; i < DEMO_PARCEL_SPECS.length; i++) {
    const spec = DEMO_PARCEL_SPECS[i]!;
    const existsRes = await pool.query<{ parcel_id: string }>(
      'SELECT parcel_id FROM parcels WHERE parcel_id = $1',
      [spec.parcelId]
    );
    if (existsRes.rows[0]) {
      skippedParcels.push(spec.parcelId);
      continue;
    }

    const stamp = nowMs + i * 25;
    const ev = await evidenceStore.putEvidence({
      parcelId: spec.parcelId,
      surveyBoundaryGeoJson: {
        type: 'Polygon',
        coordinates: [...spec.coordinates]
      },
      parcelAreaSqm: spec.parcelAreaSqm,
      deedTitleText: spec.deedTitleText,
      attachmentKind: spec.attachmentKind,
      gcProtected: true,
      nowMs: stamp
    });

    const attrs: ServerDeedAttributes = {
      parcelId: spec.parcelId,
      surveyBoundaryHash: ev.surveyBoundaryHash,
      parcelAreaSqm: spec.parcelAreaSqm,
      zoningClass: spec.zoningClass,
      ownershipClaim: spec.ownershipClaim,
      ownerLegalName: spec.syntheticOwnerLabel,
      ownerGovId: spec.syntheticRegId,
      lienFreeStatus: spec.encumbranceCount === 0,
      encumbranceCount: spec.encumbranceCount,
      taxClearanceValid: true,
      taxPayerTin: spec.syntheticTaxId,
      assessedValuationInr: spec.assessedValuationInr,
      deedCid: ev.evidenceCid
    };

    const saltV1 = `salt-demo-${spec.parcelId.toLowerCase()}-v1`;
    const secretHashV1 = sha256Hex(`OWNER_SECRET:syn-${spec.parcelId}-v1`);
    const commV1 = buildDeedCommitment(attrs, secretHashV1, saltV1);
    const deedV1Id = `deed-demo-${spec.parcelId.toLowerCase()}-v1`;

    const isTransferredV2 = Boolean(spec.commitTransferBlock);
    const saltV2 = `salt-demo-${spec.parcelId.toLowerCase()}-v2`;
    const secretHashV2 = sha256Hex(`OWNER_SECRET:syn-${spec.parcelId}-v2`);
    const commV2 = isTransferredV2
      ? buildDeedCommitment(attrs, secretHashV2, saltV2)
      : null;
    const deedV2Id = `deed-demo-${spec.parcelId.toLowerCase()}-v2`;

    const activeCommitmentHex = commV2 ? commV2.commitmentHex : commV1.commitmentHex;
    const activeDeedId = commV2 ? deedV2Id : deedV1Id;

    await pool.withTransaction(async (client) => {
      await client.query(
        `INSERT INTO parcels
          (parcel_id, version, owner_commitment, current_deed_id, survey_cid, payload_sha256,
           lock_state, lifecycle_state, contract_id, encumbrance_count, collateral_locked,
           lien_holder_did, court_order_ref, updated_at_ms)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
         ON CONFLICT (parcel_id) DO NOTHING`,
        [
          spec.parcelId,
          spec.version,
          activeCommitmentHex,
          activeDeedId,
          ev.evidenceCid,
          ev.sha256,
          spec.lockState,
          spec.lifecycleState,
          spec.contractId,
          spec.encumbranceCount,
          spec.collateralLocked,
          spec.lienHolderDid,
          spec.courtOrderRef,
          stamp
        ]
      );

      await client.query(
        `INSERT INTO deeds
          (deed_id, parcel_id, commitment_hex, owner_secret_hash, attribute_root, blinding_salt,
           epoch, attribute_commitments, attributes, evidence_cid, evidence_sha256, status, created_at_ms)
         VALUES ($1, $2, $3, $4, $5, $6, 1, $7::jsonb, $8::jsonb, $9, $10, $11, $12)
         ON CONFLICT (deed_id) DO NOTHING`,
        [
          deedV1Id,
          spec.parcelId,
          commV1.commitmentHex,
          secretHashV1,
          commV1.attributeRoot,
          saltV1,
          JSON.stringify(commV1.attrCommitments),
          JSON.stringify(attrs),
          ev.evidenceCid,
          ev.sha256,
          isTransferredV2 ? 'TRANSFERRED' : 'ACTIVE',
          stamp
        ]
      );

      if (commV2) {
        await client.query(
          `INSERT INTO deeds
            (deed_id, parcel_id, commitment_hex, owner_secret_hash, attribute_root, blinding_salt,
             epoch, attribute_commitments, attributes, evidence_cid, evidence_sha256, status, created_at_ms)
           VALUES ($1, $2, $3, $4, $5, $6, 2, $7::jsonb, $8::jsonb, $9, $10, 'ACTIVE', $11)
           ON CONFLICT (deed_id) DO NOTHING`,
          [
            deedV2Id,
            spec.parcelId,
            commV2.commitmentHex,
            secretHashV2,
            commV2.attributeRoot,
            saltV2,
            JSON.stringify(commV2.attrCommitments),
            JSON.stringify(attrs),
            ev.evidenceCid,
            ev.sha256,
            stamp + 5
          ]
        );

        const outboxId = `outbox-demo-${spec.parcelId.toLowerCase()}-v2`;
        const idemKey = `idem-demo-${spec.parcelId.toLowerCase()}-v2`;
        const nullifierHex = sha256Hex(`NULLIFIER:${outboxId}:${spec.parcelId}`);

        const topBlkRes = await client.query<{
          block_number: number;
          block_hash: string;
        }>(
          'SELECT block_number, block_hash FROM fabric_blocks ORDER BY block_number DESC LIMIT 1'
        );
        const nextBlockNum = Number(topBlkRes.rows[0]?.block_number ?? 0) + 1;
        const prevBlockHash =
          topBlkRes.rows[0]?.block_hash ??
          '0000000000000000000000000000000000000000000000000000000000000000';

        const endorsements = seedCtx.endorsers.map((end) => {
          const payload = {
            outboxId,
            idempotencyKey: idemKey,
            parcelId: spec.parcelId,
            payloadHash: ev.sha256,
            evidenceCid: ev.evidenceCid,
            orgMspId: end.orgMspId,
            keyId: end.keyId
          };
          return {
            orgMspId: end.orgMspId,
            keyId: end.keyId,
            mspIdentityType: end.mspIdentityType,
            signatureHex: signEd25519(
              payload,
              end.privateKeyPem ?? seedCtx.keys.registrarEndorser.privateKeyPem
            ),
            endorsedAtMs: stamp + 5
          };
        });

        const txId = `tx-demo-${spec.parcelId.toLowerCase()}-v2`;
        const txEntry = {
          txId,
          outboxId,
          parcelId: spec.parcelId,
          signingKeyId: seedCtx.actorKeyId,
          committedAtMs: stamp + 5,
          readSet: [{ parcelId: spec.parcelId, version: 1 }],
          writeSet: {
            parcelId: spec.parcelId,
            nextVersion: 2,
            ownerCommitment: commV2.commitmentHex,
            payloadHash: ev.sha256,
            evidenceCid: ev.evidenceCid,
            nullifierHex
          },
          endorsements
        };
        const dataHash = sha256Canonical([txEntry]);
        const blockHash = sha256Canonical({
          blockNumber: nextBlockNum,
          previousBlockHash: prevBlockHash,
          dataHash,
          committedAtMs: stamp + 5
        });

        await client.query(
          `INSERT INTO fabric_blocks
            (block_number, previous_block_hash, block_hash, data_hash, transactions, committed_at_ms)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
          [nextBlockNum, prevBlockHash, blockHash, dataHash, JSON.stringify([txEntry]), stamp + 5]
        );
        newBlocksInserted = true;

        await client.query(
          `INSERT INTO spent_nullifiers
            (nullifier_hex, parcel_id, deed_id, commitment_hex, presentation_id, spent_at_ms)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (nullifier_hex) DO NOTHING`,
          [nullifierHex, spec.parcelId, deedV2Id, commV2.commitmentHex, `pres-${outboxId}`, stamp + 5]
        );

        await client.query(
          `INSERT INTO outbox_events
            (outbox_id, idempotency_key, parcel_id, deed_id, payload_hash, evidence_cid,
             actor_id, signing_key_id, new_owner_commitment, nullifier_hex, attempt_count, max_attempts,
             status, read_set, write_set, endorsements, ordered_tx_id, committed_block_number, committed_tx_id,
             created_at_ms, updated_at_ms)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 1, 3, 'COMMITTED', $11::jsonb, $12::jsonb, $13::jsonb, $14, $15, $16, $17, $18)
           ON CONFLICT (outbox_id) DO NOTHING`,
          [
            outboxId,
            idemKey,
            spec.parcelId,
            deedV2Id,
            ev.sha256,
            ev.evidenceCid,
            seedCtx.actorId,
            seedCtx.actorKeyId,
            commV2.commitmentHex,
            nullifierHex,
            JSON.stringify(txEntry.readSet),
            JSON.stringify(txEntry.writeSet),
            JSON.stringify(endorsements),
            txId,
            nextBlockNum,
            txId,
            stamp + 5,
            stamp + 5
          ]
        );
      }

      if (spec.agreement) {
        const termsDigest = sha256Canonical(spec.agreement.terms);
        const signable = {
          agreementId: spec.agreement.agreementId,
          parcelId: spec.parcelId,
          termsDigest,
          revision: 1
        };
        const sigA = signEd25519(signable, seedCtx.keys.clerk.privateKeyPem);
        const sigB = spec.agreement.ratifyBoth
          ? signEd25519(signable, seedCtx.keys.citizenIdemix.privateKeyPem)
          : null;
        const agStatus = sigB ? 'RATIFIED' : 'AWAITING_SIGNATURES';
        await client.query(
          `INSERT INTO parcel_agreements
            (agreement_id, parcel_id, terms_json, terms_digest, party_a_id, party_a_key_id, party_a_signature,
             party_b_id, party_b_key_id, party_b_signature, revision, status, updated_at_ms)
           VALUES ($1, $2, $3::jsonb, $4, $5, $6, $7, $8, $9, $10, 1, $11, $12)
           ON CONFLICT (agreement_id) DO NOTHING`,
          [
            spec.agreement.agreementId,
            spec.parcelId,
            JSON.stringify(spec.agreement.terms),
            termsDigest,
            seedCtx.actorId,
            seedCtx.actorKeyId,
            sigA,
            seedCtx.citizenActorId,
            seedCtx.citizenKeyId,
            sigB,
            agStatus,
            stamp + 6
          ]
        );
      }

      if (spec.claim) {
        const claimSignable = {
          claimId: spec.claim.claimId,
          parcelId: spec.parcelId,
          contractId: spec.contractId ?? `contract-${spec.parcelId}`,
          claimType: spec.claim.claimType,
          evidenceCid: ev.evidenceCid,
          evidenceDigest: ev.sha256,
          signedTimestampMs: stamp + 7,
          actorId: seedCtx.actorId
        };
        const claimSig = signEd25519(claimSignable, seedCtx.keys.clerk.privateKeyPem);
        await client.query(
          `INSERT INTO dispute_claims
            (claim_id, parcel_id, contract_id, claim_type, evidence_cid, evidence_digest,
             signed_timestamp_ms, actor_id, actor_signature, status, claim_stage, created_at_ms)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
           ON CONFLICT (claim_id) DO NOTHING`,
          [
            spec.claim.claimId,
            spec.parcelId,
            claimSignable.contractId,
            spec.claim.claimType,
            ev.evidenceCid,
            ev.sha256,
            claimSignable.signedTimestampMs,
            seedCtx.actorId,
            claimSig,
            spec.claim.status,
            spec.claim.claimStage,
            stamp + 7
          ]
        );
      }

      await appendAuditEvent(client, {
        logicalTick: stamp + 8,
        layer: 'L3_FABRIC_SMR',
        eventType: 'DEMO_PARCEL_SEEDED',
        actorId: seedCtx.actorId,
        parcelId: spec.parcelId,
        payload: {
          parcelId: spec.parcelId,
          lifecycleState: spec.lifecycleState,
          collateralLocked: spec.collateralLocked,
          courtOrderRef: spec.courtOrderRef,
          claimStage: spec.claim?.claimStage ?? null
        },
        nowMs: stamp + 8
      });
    });

    seededParcels.push(spec.parcelId);
  }

  // Anchor unanchored committed blocks into Layer 5 when new demo blocks were seeded
  if (newBlocksInserted) {
    await anchorCommittedBlocksToLayer5(pool, nowMs + DEMO_PARCEL_SPECS.length * 25 + 50);
  }

  const [pRes, dRes, bRes, oRes, cRes, aRes, eRes, mRes, evRes] = await Promise.all([
    pool.query<{ c: string | number }>('SELECT COUNT(*)::int AS c FROM parcels'),
    pool.query<{ c: string | number }>('SELECT COUNT(*)::int AS c FROM deeds'),
    pool.query<{ c: string | number }>('SELECT COUNT(*)::int AS c FROM fabric_blocks'),
    pool.query<{ c: string | number }>('SELECT COUNT(*)::int AS c FROM outbox_events'),
    pool.query<{ c: string | number }>('SELECT COUNT(*)::int AS c FROM dispute_claims'),
    pool.query<{ c: string | number }>('SELECT COUNT(*)::int AS c FROM parcel_agreements'),
    pool.query<{ c: string | number }>('SELECT COUNT(*)::int AS c FROM offchain_evidence'),
    pool.query<{ c: string | number }>('SELECT COUNT(*)::int AS c FROM merkle_anchors'),
    pool.query<{ c: string | number }>('SELECT COUNT(*)::int AS c FROM audit_events')
  ]);

  return {
    seededParcels,
    skippedParcels,
    totalParcels: Number(pRes.rows[0]?.c ?? 0),
    totalDeeds: Number(dRes.rows[0]?.c ?? 0),
    totalBlocks: Number(bRes.rows[0]?.c ?? 0),
    totalOutboxEvents: Number(oRes.rows[0]?.c ?? 0),
    totalDisputeClaims: Number(cRes.rows[0]?.c ?? 0),
    totalAgreements: Number(aRes.rows[0]?.c ?? 0),
    totalEvidence: Number(eRes.rows[0]?.c ?? 0),
    totalAnchors: Number(mRes.rows[0]?.c ?? 0),
    totalAuditEvents: Number(evRes.rows[0]?.c ?? 0),
    seededAtMs: nowMs
  };
}

export async function runSeedDemoCli(
  env: NodeJS.ProcessEnv = process.env
): Promise<SeedDemoDataResult> {
  const config: ServerConfig = loadServerConfig({
    ...env,
    OUTBOX_POLL_INTERVAL_MS: '0'
  });
  const pool = createDatabasePool({
    databaseUrl: config.databaseUrl,
    pgliteDataDir: config.pgliteDataDir
  });
  try {
    await runMigrations(pool);
    const evidence: EvidenceStorageAdapter = config.ipfsApiUrl
      ? new IpfsHttpEvidenceAdapter(config.ipfsApiUrl, pool, {
          encryptionKeyHex: config.evidenceEncryptionKeyHex,
          timeoutMs: config.adapterTimeoutMs
        })
      : new LocalContentAddressedStore(pool, {
          encryptionKeyHex: config.evidenceEncryptionKeyHex
        });
    const seedCtx = await seedBackendGenesis(
      pool,
      evidence,
      undefined,
      config.pgliteDataDir
    );
    return await seedDemoData(pool, evidence, seedCtx);
  } finally {
    await pool.close();
  }
}

const isMainModule =
  Boolean(process.argv[1]) &&
  import.meta.url === pathToFileURL(resolve(process.argv[1]!)).href;

if (isMainModule) {
  runSeedDemoCli()
    .then((summary) => {
      console.log(JSON.stringify(summary, null, 2));
      process.exit(0);
    })
    .catch((err) => {
      console.error('Bhumi Chitra demo seeding failed:', err);
      process.exit(1);
    });
}
