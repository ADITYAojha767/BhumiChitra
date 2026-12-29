import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  IpfsHttpEvidenceAdapter,
  LocalContentAddressedStore,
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
  };
  readonly agreement?: {
    readonly agreementId: string;
    readonly terms: Record<string, unknown>;
    readonly ratifyBoth: boolean;
  };
  readonly commitTransferBlock?: boolean;
}

const BENGALURU_ZONES = [
  'Koramangala',
  'Indiranagar',
  'Jayanagar',
  'Malleswaram',
  'Whitefield',
  'HSR Layout',
  'Sadashivanagar',
  'Rajajinagar',
  'Yelahanka',
  'Electronic City'
] as const;

const SYNTHETIC_DEMO_NAMES = [
  'Aarav Nair',
  'Divya Shetty',
  'Rohan Kulkarni',
  'Kavya Deshmukh',
  'Siddharth Iyengar',
  'Neha Gowda',
  'Pranav Joshi',
  'Meera Krishnan',
  'Karthik Bhat',
  'Sneha Pai',
  'Arjun Menon',
  'Priya Kamath',
  'Varun Alva',
  'Deepika Murthy',
  'Nikhil Prabhu',
  'Shreya Shenoy',
  'Aditi Rao',
  'Vikramaditya Vernekar',
  'Harish Gowda',
  'Tanvi Acharya'
] as const;

const ZONING_CLASSES = [
  'RESIDENTIAL_R1',
  'RESIDENTIAL_R2',
  'COMMERCIAL_C1',
  'COMMERCIAL_C2',
  'MIXED_M1',
  'TECH_ZONE_T1'
] as const;

/**
 * Deterministically builds 99 synthetic Bengaluru parcels (`PARCEL-KA-102`..`PARCEL-KA-200`)
 * pairing with genesis `PARCEL-KA-101` so `PARCEL-KA-101`..`PARCEL-KA-200` (100 parcels) exist.
 */
function buildBengaluruDemoSpecs(): readonly DemoParcelSpec[] {
  const specs: DemoParcelSpec[] = [];

  for (let idx = 1; idx < 100; idx++) {
    const num = 101 + idx; // 102..200
    const parcelId = `PARCEL-KA-${num}`;
    const row = Math.floor(idx / 10);
    const col = idx % 10;
    const baseLon = Number((77.575 + col * 0.0042).toFixed(5));
    const baseLat = Number((12.952 + row * 0.0036).toFixed(5));
    const coordinates: [number, number][] = [
      [baseLon, baseLat],
      [Number((baseLon + 0.0012).toFixed(5)), baseLat],
      [Number((baseLon + 0.0012).toFixed(5)), Number((baseLat + 0.001).toFixed(5))],
      [baseLon, Number((baseLat + 0.001).toFixed(5))]
    ];

    const zone = BENGALURU_ZONES[idx % BENGALURU_ZONES.length]!;
    const syntheticOwnerLabel =
      SYNTHETIC_DEMO_NAMES[idx % SYNTHETIC_DEMO_NAMES.length]!;
    const zoningClass = ZONING_CLASSES[idx % ZONING_CLASSES.length]!;
    const parcelAreaSqm = 850 + ((idx * 137) % 1800);
    const assessedValuationInr = 9_500_000 + ((idx * 1_450_000) % 24_000_000);

    const isCourtVoided = num % 15 === 0;
    const isContestedHold = !isCourtVoided && num % 10 === 0;
    const isTransferred = !isCourtVoided && !isContestedHold && num % 6 === 0;
    const isPendingApproval =
      !isCourtVoided && !isContestedHold && !isTransferred && num % 9 === 0;
    const hasCollateralLock = isContestedHold || (!isCourtVoided && !isTransferred && num % 11 === 0);

    const lifecycleState: DemoParcelSpec['lifecycleState'] = isCourtVoided
      ? 'voided_reversal'
      : isContestedHold
        ? 'contested_hold'
        : isTransferred
          ? 'transferred'
          : isPendingApproval
            ? 'pending_approval'
            : 'on_sale';

    const lockState: DemoParcelSpec['lockState'] = isContestedHold
      ? 'STEP_UP_REQUIRED'
      : 'UNLOCKED';

    let claim: DemoParcelSpec['claim'];
    if (isCourtVoided) {
      claim = {
        claimId: `claim-demo-${num}-handled`,
        claimType: 'TITLE_CONTEST',
        claimStage: 'HANDLED',
        status: 'RESOLVED'
      };
    } else if (isContestedHold) {
      claim = {
        claimId: `claim-demo-${num}-presented`,
        claimType: 'BOUNDARY_DISPUTE',
        claimStage: 'PRESENTED',
        status: 'OPEN'
      };
    } else if (isTransferred && num % 18 === 0) {
      claim = {
        claimId: `claim-demo-${num}-processing`,
        claimType: 'LIEN_CLAIM',
        claimStage: 'PROCESSING',
        status: 'UNDER_REVIEW'
      };
    }

    let agreement: DemoParcelSpec['agreement'];
    if (isTransferred) {
      agreement = {
        agreementId: `agr-demo-ka-${num}`,
        terms: {
          parcelId,
          zone,
          considerationInr: assessedValuationInr,
          escrowChannel: 'bhumi-escrow-demo'
        },
        ratifyBoth: true
      };
    } else if (isPendingApproval) {
      agreement = {
        agreementId: `agr-demo-ka-${num}`,
        terms: {
          parcelId,
          zone,
          considerationInr: assessedValuationInr,
          awaitingCounterpartyCoSign: true
        },
        ratifyBoth: false
      };
    }

    specs.push({
      parcelId,
      version: isTransferred ? 2 : 1,
      lockState,
      lifecycleState,
      contractId: `contract-demo-ka-${num}`,
      encumbranceCount: hasCollateralLock ? 1 : 0,
      collateralLocked: hasCollateralLock,
      lienHolderDid: hasCollateralLock ? 'did:bhumi:lender-bank-01' : null,
      courtOrderRef: isCourtVoided ? `SYN-COURT-ORDER-2026-${num}` : null,
      coordinates,
      parcelAreaSqm,
      zoningClass,
      ownershipClaim: hasCollateralLock ? 'MORTGAGED_TITLE' : 'FREEHOLD_CLEAR_TITLE',
      syntheticOwnerLabel,
      syntheticRegId: `SYN-REG-KA-${num}`,
      syntheticTaxId: `TIN-SYN-${num}`,
      assessedValuationInr,
      deedTitleText: `Synthetic Bengaluru Demo Plot · ${zone} · ${parcelId}`,
      attachmentKind: isContestedHold
        ? 'DISASTER_INSPECTION'
        : isTransferred || isCourtVoided
          ? 'DEED_ATTACHMENT'
          : 'SURVEY_PLOT',
      claim,
      agreement,
      commitTransferBlock: isTransferred
    });
  }

  return specs;
}

const DEMO_PARCEL_SPECS: readonly DemoParcelSpec[] = buildBengaluruDemoSpecs();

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

async function fetchDemoTotals(
  pool: DatabasePool,
  seededParcels: readonly string[],
  skippedParcels: readonly string[],
  seededAtMs: number
): Promise<SeedDemoDataResult> {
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
    seededAtMs
  };
}

/**
 * Idempotent synthetic demo seeder for Bhumi Chitra (`PARCEL-KA-101`..`PARCEL-KA-200`).
 * Safe to invoke repeatedly without duplicating parcels, deeds, outbox rows, blocks, or claims.
 * Contains strictly synthetic non-PII demonstration data.
 */
export async function seedDemoData(
  pool: DatabasePool,
  evidenceStore: EvidenceStorageAdapter,
  seedCtx: SeededBackendContext,
  opts?: { readonly nowMs?: number }
): Promise<SeedDemoDataResult> {
  const [keyBoundsRes, existingRows] = await Promise.all([
    pool.query<{ max_valid: string | number | null }>(
      'SELECT COALESCE(MAX(valid_from_ms), 0) AS max_valid FROM custody_keys'
    ),
    pool.query<{ parcel_id: string }>('SELECT parcel_id FROM parcels')
  ]);

  const minValidMs = Number(keyBoundsRes.rows[0]?.max_valid ?? 0);
  const nowMs = Math.max(opts?.nowMs ?? Date.now(), minValidMs);
  const existingIds = new Set(existingRows.rows.map((r) => String(r.parcel_id)));

  const seededParcels: string[] = [];
  const skippedParcels: string[] = [];
  const missingSpecs: DemoParcelSpec[] = [];

  for (const spec of DEMO_PARCEL_SPECS) {
    if (existingIds.has(spec.parcelId)) {
      skippedParcels.push(spec.parcelId);
    } else {
      missingSpecs.push(spec);
    }
  }

  if (missingSpecs.length === 0) {
    return fetchDemoTotals(pool, seededParcels, skippedParcels, nowMs);
  }

  // Encrypt and store missing off-chain evidence envelopes before database batch transaction
  const prepared: Array<{
    readonly spec: DemoParcelSpec;
    readonly stamp: number;
    readonly ev: Awaited<ReturnType<EvidenceStorageAdapter['putEvidence']>>;
    readonly attrs: ServerDeedAttributes;
    readonly saltV1: string;
    readonly secretHashV1: string;
    readonly commV1: ReturnType<typeof buildDeedCommitment>;
    readonly deedV1Id: string;
    readonly saltV2: string;
    readonly secretHashV2: string;
    readonly commV2: ReturnType<typeof buildDeedCommitment> | null;
    readonly deedV2Id: string;
  }> = [];

  for (let i = 0; i < missingSpecs.length; i++) {
    const spec = missingSpecs[i]!;
    const stamp = nowMs + i * 10;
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

    prepared.push({
      spec,
      stamp,
      ev,
      attrs,
      saltV1,
      secretHashV1,
      commV1,
      deedV1Id,
      saltV2,
      secretHashV2,
      commV2,
      deedV2Id
    });
  }

  let newBlocksInserted = false;

  await pool.withTransaction(async (client) => {
    const topBlkRes = await client.query<{
      block_number: number;
      block_hash: string;
    }>(
      'SELECT block_number, block_hash FROM fabric_blocks ORDER BY block_number DESC LIMIT 1'
    );
    let nextBlockNum = Number(topBlkRes.rows[0]?.block_number ?? 0) + 1;
    let prevBlockHash =
      topBlkRes.rows[0]?.block_hash ??
      '0000000000000000000000000000000000000000000000000000000000000000';

    for (const item of prepared) {
      const { spec, stamp, ev, attrs, commV1, commV2 } = item;
      const activeCommitmentHex = commV2 ? commV2.commitmentHex : commV1.commitmentHex;
      const activeDeedId = commV2 ? item.deedV2Id : item.deedV1Id;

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
          item.deedV1Id,
          spec.parcelId,
          commV1.commitmentHex,
          item.secretHashV1,
          commV1.attributeRoot,
          item.saltV1,
          JSON.stringify(commV1.attrCommitments),
          JSON.stringify(attrs),
          ev.evidenceCid,
          ev.sha256,
          commV2 ? 'TRANSFERRED' : 'ACTIVE',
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
            item.deedV2Id,
            spec.parcelId,
            commV2.commitmentHex,
            item.secretHashV2,
            commV2.attributeRoot,
            item.saltV2,
            JSON.stringify(commV2.attrCommitments),
            JSON.stringify(attrs),
            ev.evidenceCid,
            ev.sha256,
            stamp + 2
          ]
        );

        const outboxId = `outbox-demo-${spec.parcelId.toLowerCase()}-v2`;
        const idemKey = `idem-demo-${spec.parcelId.toLowerCase()}-v2`;
        const nullifierHex = sha256Hex(`NULLIFIER:${outboxId}:${spec.parcelId}`);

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
            endorsedAtMs: stamp + 2
          };
        });

        const txId = `tx-demo-${spec.parcelId.toLowerCase()}-v2`;
        const txEntry = {
          txId,
          outboxId,
          parcelId: spec.parcelId,
          signingKeyId: seedCtx.actorKeyId,
          committedAtMs: stamp + 2,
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
          committedAtMs: stamp + 2
        });

        await client.query(
          `INSERT INTO fabric_blocks
            (block_number, previous_block_hash, block_hash, data_hash, transactions, committed_at_ms)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
          [nextBlockNum, prevBlockHash, blockHash, dataHash, JSON.stringify([txEntry]), stamp + 2]
        );

        await client.query(
          `INSERT INTO spent_nullifiers
            (nullifier_hex, parcel_id, deed_id, commitment_hex, presentation_id, spent_at_ms)
           VALUES ($1, $2, $3, $4, $5, $6)
           ON CONFLICT (nullifier_hex) DO NOTHING`,
          [nullifierHex, spec.parcelId, item.deedV2Id, commV2.commitmentHex, `pres-${outboxId}`, stamp + 2]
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
            item.deedV2Id,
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
            stamp + 2,
            stamp + 2
          ]
        );

        prevBlockHash = blockHash;
        nextBlockNum += 1;
        newBlocksInserted = true;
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
            stamp + 3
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
          signedTimestampMs: stamp + 4,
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
            stamp + 4
          ]
        );
      }

      seededParcels.push(spec.parcelId);
    }

    await appendAuditEvent(client, {
      logicalTick: nowMs + prepared.length * 10 + 5,
      layer: 'L3_FABRIC_SMR',
      eventType: 'DEMO_DATASET_SEEDED',
      actorId: seedCtx.actorId,
      parcelId: seededParcels[0] ?? seedCtx.parcelId,
      payload: {
        seededCount: seededParcels.length,
        firstParcel: seededParcels[0] ?? null,
        lastParcel: seededParcels[seededParcels.length - 1] ?? null,
        syntheticDataset: 'BENGALURU_100_PLOTS_V1'
      },
      nowMs: nowMs + prepared.length * 10 + 5
    });
  });

  if (newBlocksInserted) {
    await anchorCommittedBlocksToLayer5(pool, nowMs + prepared.length * 10 + 25);
  }

  return fetchDemoTotals(pool, seededParcels, skippedParcels, nowMs);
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
