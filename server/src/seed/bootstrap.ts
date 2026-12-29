import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import {
  LocalContentAddressedStore,
  type EvidenceStorageAdapter
} from '../adapters/evidenceStorageAdapter.js';
import type { EndorserSignerSpec } from '../adapters/ledgerAdapter.js';
import {
  generateEd25519KeyPair,
  sha256Canonical,
  sha256Hex,
  type Ed25519KeyPairMaterial
} from '../crypto/realCrypto.js';
import type { DatabasePool } from '../db/dbPool.js';
import { appendAuditEvent } from '../fabric/auditRepository.js';
import { openServerSession } from '../zerotrust/pdpService.js';
import {
  computeServerAttrCommitment,
  computeServerDeedCommitment,
  deriveSalt,
  SERVER_ALL_ATTR_KEYS,
  type ServerDeedAttributes
} from '../zk/selectiveDisclosure.js';

export interface RoleSessionBinding {
  readonly role: 'REGISTRAR' | 'BUYER' | 'LENDER' | 'AUDITOR';
  readonly actorId: string;
  readonly keyId: string;
  readonly sessionId: string;
  readonly mspIdentityType: 'X509_MSP' | 'IDEMIX_MSP';
}

export interface SeededBackendContext {
  readonly parcelId: string;
  readonly secondParcelId: string;
  readonly clearDeedId: string;
  readonly encumberedDeedId: string;
  readonly ownerSecret: string;
  readonly blindingSalt: string;
  readonly clearAttributes: ServerDeedAttributes;
  readonly encumberedAttributes: ServerDeedAttributes;
  readonly clearCommitmentHex: string;
  readonly encumberedCommitmentHex: string;
  readonly actorId: string;
  readonly actorKeyId: string;
  readonly actorSessionId: string;
  readonly citizenActorId: string;
  readonly citizenKeyId: string;
  readonly citizenSessionId: string;
  readonly lenderActorId: string;
  readonly lenderKeyId: string;
  readonly lenderSessionId: string;
  readonly auditorActorId: string;
  readonly auditorKeyId: string;
  readonly auditorSessionId: string;
  readonly custodianAId: string;
  readonly custodianAKeyId: string;
  readonly custodianASessionId: string;
  readonly custodianBId: string;
  readonly custodianBKeyId: string;
  readonly custodianBSessionId: string;
  readonly roleSessions: Readonly<Record<string, RoleSessionBinding>>;
  readonly endorsers: readonly EndorserSignerSpec[];
  readonly keys: {
    readonly registrarEndorser: Ed25519KeyPairMaterial;
    readonly surveyEndorser: Ed25519KeyPairMaterial;
    readonly clerk: Ed25519KeyPairMaterial;
    readonly citizenIdemix: Ed25519KeyPairMaterial;
    readonly lender: Ed25519KeyPairMaterial;
    readonly auditor: Ed25519KeyPairMaterial;
    readonly custodianA: Ed25519KeyPairMaterial;
    readonly custodianB: Ed25519KeyPairMaterial;
  };
}

function loadOrCreateDevKeystore(
  pgliteDataDir: string
): SeededBackendContext['keys'] {
  const createFresh = (): SeededBackendContext['keys'] => ({
    registrarEndorser: generateEd25519KeyPair(),
    surveyEndorser: generateEd25519KeyPair(),
    clerk: generateEd25519KeyPair(),
    citizenIdemix: generateEd25519KeyPair(),
    lender: generateEd25519KeyPair(),
    auditor: generateEd25519KeyPair(),
    custodianA: generateEd25519KeyPair(),
    custodianB: generateEd25519KeyPair()
  });

  if (pgliteDataDir === 'memory://') {
    return createFresh();
  }

  const keystorePath = resolve(dirname(resolve(pgliteDataDir)), 'dev-keystore.json');
  if (existsSync(keystorePath)) {
    try {
      const parsed = JSON.parse(
        readFileSync(keystorePath, 'utf8')
      ) as SeededBackendContext['keys'];
      if (parsed.registrarEndorser?.privateKeyPem && parsed.lender && parsed.auditor) {
        return parsed;
      }
    } catch {
      // Regenerate keystore if corrupt
    }
  }

  const fresh = createFresh();
  mkdirSync(dirname(keystorePath), { recursive: true });
  writeFileSync(keystorePath, JSON.stringify(fresh, null, 2), 'utf8');
  return fresh;
}

export async function seedBackendGenesis(
  pool: DatabasePool,
  evidenceStore: EvidenceStorageAdapter,
  nowMs = 1_700_000_000_000,
  pgliteDataDir = 'memory://'
): Promise<SeededBackendContext> {
  const keys = loadOrCreateDevKeystore(pgliteDataDir);

  const actorId = 'actor:registrar-clerk-01';
  const actorKeyId = 'key-clerk-x509-v1';
  const actorSessionId = 'sess-clerk-01';

  const citizenActorId = 'actor:citizen-prover-01';
  const citizenKeyId = 'key-citizen-idemix-v1';
  const citizenSessionId = 'sess-citizen-01';

  const lenderActorId = 'actor:lender-bank-01';
  const lenderKeyId = 'key-lender-x509-v1';
  const lenderSessionId = 'sess-lender-01';

  const auditorActorId = 'actor:auditor-gov-01';
  const auditorKeyId = 'key-auditor-x509-v1';
  const auditorSessionId = 'sess-auditor-01';

  const custodianAId = 'custodian:alpha';
  const custodianAKeyId = 'key-custodian-a-v1';
  const custodianASessionId = 'sess-custodian-a';

  const custodianBId = 'custodian:beta';
  const custodianBKeyId = 'key-custodian-b-v1';
  const custodianBSessionId = 'sess-custodian-b';

  const keyEntries = [
    {
      keyId: 'key-registrar-x509-v1',
      ownerActorId: 'org:registrar-endorser',
      orgMspId: 'RegistrarOrgMSP',
      mspType: 'X509_MSP',
      custodyRole: 'MSP_CA_ADMIN',
      actorRole: 'REGISTRAR',
      mat: keys.registrarEndorser
    },
    {
      keyId: 'key-survey-x509-v1',
      ownerActorId: 'org:survey-endorser',
      orgMspId: 'SurveyOrgMSP',
      mspType: 'X509_MSP',
      custodyRole: 'ANCHOR_WITNESS',
      actorRole: 'REGISTRAR',
      mat: keys.surveyEndorser
    },
    {
      keyId: actorKeyId,
      ownerActorId: actorId,
      orgMspId: 'RegistrarOrgMSP',
      mspType: 'X509_MSP',
      custodyRole: 'PRIMARY_SIGNER',
      actorRole: 'REGISTRAR',
      mat: keys.clerk
    },
    {
      keyId: citizenKeyId,
      ownerActorId: citizenActorId,
      orgMspId: 'CitizenIdemixMSP',
      mspType: 'IDEMIX_MSP',
      custodyRole: 'PRIMARY_SIGNER',
      actorRole: 'BUYER',
      mat: keys.citizenIdemix
    },
    {
      keyId: lenderKeyId,
      ownerActorId: lenderActorId,
      orgMspId: 'LenderOrgMSP',
      mspType: 'X509_MSP',
      custodyRole: 'PRIMARY_SIGNER',
      actorRole: 'LENDER',
      mat: keys.lender
    },
    {
      keyId: auditorKeyId,
      ownerActorId: auditorActorId,
      orgMspId: 'AuditorOrgMSP',
      mspType: 'X509_MSP',
      custodyRole: 'ANCHOR_WITNESS',
      actorRole: 'AUDITOR',
      mat: keys.auditor
    },
    {
      keyId: custodianAKeyId,
      ownerActorId: custodianAId,
      orgMspId: 'CustodianOrgMSP',
      mspType: 'X509_MSP',
      custodyRole: 'CUSTODIAN_A',
      actorRole: 'CUSTODIAN',
      mat: keys.custodianA
    },
    {
      keyId: custodianBKeyId,
      ownerActorId: custodianBId,
      orgMspId: 'CustodianOrgMSP',
      mspType: 'X509_MSP',
      custodyRole: 'CUSTODIAN_B',
      actorRole: 'CUSTODIAN',
      mat: keys.custodianB
    }
  ] as const;

  const existingKeysRes = await pool.query<{ cnt: string | number }>(
    'SELECT COUNT(*) AS cnt FROM custody_keys'
  );
  const alreadySeededKeys = Number(existingKeysRes.rows[0]?.cnt ?? 0) > 0;

  if (!alreadySeededKeys) {
    await pool.withTransaction(async (client) => {
      for (const k of keyEntries) {
        await client.query(
          `INSERT INTO custody_keys
            (key_id, owner_actor_id, org_msp_id, msp_identity_type, custody_role, actor_role, public_key_pem, public_key_digest, status, valid_from_ms)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'ACTIVE', $9)
           ON CONFLICT (key_id) DO NOTHING`,
          [
            k.keyId,
            k.ownerActorId,
            k.orgMspId,
            k.mspType,
            k.custodyRole,
            k.actorRole,
            k.mat.publicKeyPem,
            k.mat.publicKeyDigest,
            nowMs
          ]
        );
      }
    });

    await openServerSession(pool, {
      sessionId: actorSessionId,
      actorId,
      keyId: actorKeyId,
      actorRole: 'REGISTRAR',
      mspIdentityType: 'X509_MSP',
      nowMs
    });
    await openServerSession(pool, {
      sessionId: citizenSessionId,
      actorId: citizenActorId,
      keyId: citizenKeyId,
      actorRole: 'BUYER',
      mspIdentityType: 'IDEMIX_MSP',
      nowMs
    });
    await openServerSession(pool, {
      sessionId: lenderSessionId,
      actorId: lenderActorId,
      keyId: lenderKeyId,
      actorRole: 'LENDER',
      mspIdentityType: 'X509_MSP',
      nowMs
    });
    await openServerSession(pool, {
      sessionId: auditorSessionId,
      actorId: auditorActorId,
      keyId: auditorKeyId,
      actorRole: 'AUDITOR',
      mspIdentityType: 'X509_MSP',
      nowMs
    });
    await openServerSession(pool, {
      sessionId: custodianASessionId,
      actorId: custodianAId,
      keyId: custodianAKeyId,
      actorRole: 'CUSTODIAN',
      mspIdentityType: 'X509_MSP',
      nowMs
    });
    await openServerSession(pool, {
      sessionId: custodianBSessionId,
      actorId: custodianBId,
      keyId: custodianBKeyId,
      actorRole: 'CUSTODIAN',
      mspIdentityType: 'X509_MSP',
      nowMs
    });
  }

  const parcelId = 'PARCEL-KA-101';
  const secondParcelId = 'PARCEL-KA-202';
  const ownerSecret = 'owner-secret-ka-101-kaveri';
  const blindingSalt = 'salt-ka-101-genesis';
  const ownerSecretHash = sha256Hex(`OWNER_SECRET:${ownerSecret}`);
  const clearDeedId = 'deed-ka-101-v1';
  const encumberedDeedId = 'deed-ka-202-v1';

  const existingParcelsRes = await pool.query<{ cnt: string | number }>(
    'SELECT COUNT(*) AS cnt FROM parcels'
  );
  const alreadyHasParcels = Number(existingParcelsRes.rows[0]?.cnt ?? 0) > 0;

  let clearAttributes: ServerDeedAttributes;
  let encumberedAttributes: ServerDeedAttributes;
  let clearCommitmentHex: string;
  let encumberedCommitmentHex: string;

  const buildDeedCommitment = (
    attrs: ServerDeedAttributes,
    secHash: string,
    salt: string
  ) => {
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
  };

  if (!alreadyHasParcels) {
    const fallbackEncKey = process.env.EVIDENCE_ENCRYPTION_KEY_HEX?.trim() || undefined;
    const localFallbackCas = new LocalContentAddressedStore(
      pool,
      fallbackEncKey ? { encryptionKeyHex: fallbackEncKey } : undefined
    );
    const putGenesisEvidence = async (input: {
      readonly parcelId: string;
      readonly surveyBoundaryGeoJson: unknown;
      readonly parcelAreaSqm: number;
      readonly deedTitleText: string;
      readonly nowMs: number;
    }) => {
      try {
        return await evidenceStore.putEvidence(input);
      } catch (err) {
        console.warn(
          `[bhumi-chitra] Evidence adapter unavailable during genesis seed (${err instanceof Error ? err.message : String(err)}); using LocalContentAddressedStore fallback.`
        );
        return localFallbackCas.putEvidence(input);
      }
    };

    const ev1 = await putGenesisEvidence({
      parcelId,
      surveyBoundaryGeoJson: {
        type: 'Polygon',
        coordinates: [
          [77.5946, 12.9716],
          [77.5952, 12.9716],
          [77.5952, 12.9721],
          [77.5946, 12.9721]
        ]
      },
      parcelAreaSqm: 1250,
      deedTitleText: 'Bhumi Chitra Clear Freehold Title Deed PARCEL-KA-101',
      nowMs
    });

    const ev2 = await putGenesisEvidence({
      parcelId: secondParcelId,
      surveyBoundaryGeoJson: {
        type: 'Polygon',
        coordinates: [
          [77.601, 12.98],
          [77.602, 12.98],
          [77.602, 12.981],
          [77.601, 12.981]
        ]
      },
      parcelAreaSqm: 980,
      deedTitleText: 'Bhumi Chitra Encumbered Deed PARCEL-KA-202',
      nowMs
    });

    clearAttributes = {
      parcelId,
      surveyBoundaryHash: ev1.surveyBoundaryHash,
      parcelAreaSqm: 1250,
      zoningClass: 'RESIDENTIAL_R2',
      ownershipClaim: 'FREEHOLD_CLEAR_TITLE',
      ownerLegalName: 'Ananya Rao',
      ownerGovId: 'GOV-ID-8842-KA',
      lienFreeStatus: true,
      encumbranceCount: 0,
      taxClearanceValid: true,
      taxPayerTin: 'TIN-KA-99201',
      assessedValuationInr: 14500000,
      deedCid: ev1.evidenceCid
    };

    encumberedAttributes = {
      parcelId: secondParcelId,
      surveyBoundaryHash: ev2.surveyBoundaryHash,
      parcelAreaSqm: 980,
      zoningClass: 'COMMERCIAL_C1',
      ownershipClaim: 'MORTGAGED_TITLE',
      ownerLegalName: 'Vikram Hegde',
      ownerGovId: 'GOV-ID-4410-KA',
      lienFreeStatus: false,
      encumbranceCount: 1,
      taxClearanceValid: true,
      taxPayerTin: 'TIN-KA-55120',
      assessedValuationInr: 22000000,
      deedCid: ev2.evidenceCid
    };

    const c1 = buildDeedCommitment(clearAttributes, ownerSecretHash, blindingSalt);
    const c2 = buildDeedCommitment(
      encumberedAttributes,
      sha256Hex('OWNER_SECRET:owner-secret-ka-202'),
      'salt-ka-202-genesis'
    );
    clearCommitmentHex = c1.commitmentHex;
    encumberedCommitmentHex = c2.commitmentHex;

    await pool.withTransaction(async (client) => {
      await client.query(
        `INSERT INTO parcels
          (parcel_id, version, owner_commitment, current_deed_id, survey_cid, payload_sha256, lock_state, updated_at_ms)
         VALUES ($1, 1, $2, $3, $4, $5, 'UNLOCKED', $6)
         ON CONFLICT (parcel_id) DO NOTHING`,
        [parcelId, c1.commitmentHex, clearDeedId, ev1.evidenceCid, ev1.sha256, nowMs]
      );
      await client.query(
        `INSERT INTO parcels
          (parcel_id, version, owner_commitment, current_deed_id, survey_cid, payload_sha256, lock_state, encumbrance_count, collateral_locked, lien_holder_did, updated_at_ms)
         VALUES ($1, 1, $2, $3, $4, $5, 'UNLOCKED', 1, TRUE, 'did:bhumi:lender-bank-01', $6)
         ON CONFLICT (parcel_id) DO NOTHING`,
        [
          secondParcelId,
          c2.commitmentHex,
          encumberedDeedId,
          ev2.evidenceCid,
          ev2.sha256,
          nowMs
        ]
      );

      await client.query(
        `INSERT INTO deeds
          (deed_id, parcel_id, commitment_hex, owner_secret_hash, attribute_root, blinding_salt, epoch, attribute_commitments, attributes, evidence_cid, evidence_sha256, status, created_at_ms)
         VALUES ($1, $2, $3, $4, $5, $6, 1, $7::jsonb, $8::jsonb, $9, $10, 'ACTIVE', $11)
         ON CONFLICT (deed_id) DO NOTHING`,
        [
          clearDeedId,
          parcelId,
          c1.commitmentHex,
          ownerSecretHash,
          c1.attributeRoot,
          blindingSalt,
          JSON.stringify(c1.attrCommitments),
          JSON.stringify(clearAttributes),
          ev1.evidenceCid,
          ev1.sha256,
          nowMs
        ]
      );
      await client.query(
        `INSERT INTO deeds
          (deed_id, parcel_id, commitment_hex, owner_secret_hash, attribute_root, blinding_salt, epoch, attribute_commitments, attributes, evidence_cid, evidence_sha256, status, created_at_ms)
         VALUES ($1, $2, $3, $4, $5, $6, 1, $7::jsonb, $8::jsonb, $9, $10, 'ACTIVE', $11)
         ON CONFLICT (deed_id) DO NOTHING`,
        [
          encumberedDeedId,
          secondParcelId,
          c2.commitmentHex,
          sha256Hex('OWNER_SECRET:owner-secret-ka-202'),
          c2.attributeRoot,
          'salt-ka-202-genesis',
          JSON.stringify(c2.attrCommitments),
          JSON.stringify(encumberedAttributes),
          ev2.evidenceCid,
          ev2.sha256,
          nowMs
        ]
      );

      const genesisPrev =
        '0000000000000000000000000000000000000000000000000000000000000000';
      const tx1 = {
        txId: 'tx-genesis-ka-101',
        parcelId,
        signingKeyId: 'key-registrar-x509-v1',
        committedAtMs: nowMs
      };
      const dataHash1 = sha256Canonical([tx1]);
      const blockHash1 = sha256Canonical({
        blockNumber: 1,
        previousBlockHash: genesisPrev,
        dataHash: dataHash1,
        committedAtMs: nowMs
      });
      await client.query(
        `INSERT INTO fabric_blocks (block_number, previous_block_hash, block_hash, data_hash, transactions, committed_at_ms)
         VALUES (1, $1, $2, $3, $4::jsonb, $5)`,
        [genesisPrev, blockHash1, dataHash1, JSON.stringify([tx1]), nowMs]
      );
      await appendAuditEvent(client, {
        logicalTick: nowMs,
        layer: 'L3_FABRIC_SMR',
        eventType: 'PARCEL_GENESIS_SEEDED',
        parcelId,
        payload: { blockNumber: 1, blockHash: blockHash1 },
        nowMs
      });
    });
  } else {
    // Load existing seeded deeds cleanly from persistent DB
    const deedsRes = await pool.query<{
      deed_id: string;
      commitment_hex: string;
      attributes: ServerDeedAttributes;
    }>('SELECT deed_id, commitment_hex, attributes FROM deeds WHERE deed_id IN ($1, $2)', [
      clearDeedId,
      encumberedDeedId
    ]);
    const d1 = deedsRes.rows.find((d) => d.deed_id === clearDeedId);
    const d2 = deedsRes.rows.find((d) => d.deed_id === encumberedDeedId);
    clearAttributes = d1?.attributes ?? {
      parcelId,
      surveyBoundaryHash: '0'.repeat(64),
      parcelAreaSqm: 1250,
      zoningClass: 'RESIDENTIAL_R2',
      ownershipClaim: 'FREEHOLD_CLEAR_TITLE',
      ownerLegalName: 'Ananya Rao',
      ownerGovId: 'GOV-ID-8842-KA',
      lienFreeStatus: true,
      encumbranceCount: 0,
      taxClearanceValid: true,
      taxPayerTin: 'TIN-KA-99201',
      assessedValuationInr: 14500000,
      deedCid: 'b' + 'a'.repeat(58)
    };
    encumberedAttributes = d2?.attributes ?? {
      parcelId: secondParcelId,
      surveyBoundaryHash: '0'.repeat(64),
      parcelAreaSqm: 980,
      zoningClass: 'COMMERCIAL_C1',
      ownershipClaim: 'MORTGAGED_TITLE',
      ownerLegalName: 'Vikram Hegde',
      ownerGovId: 'GOV-ID-4410-KA',
      lienFreeStatus: false,
      encumbranceCount: 1,
      taxClearanceValid: true,
      taxPayerTin: 'TIN-KA-55120',
      assessedValuationInr: 22000000,
      deedCid: 'b' + 'a'.repeat(58)
    };
    clearCommitmentHex = d1?.commitment_hex ?? '0'.repeat(64);
    encumberedCommitmentHex = d2?.commitment_hex ?? '0'.repeat(64);
  }

  const endorsers: EndorserSignerSpec[] = [
    {
      orgMspId: 'RegistrarOrgMSP',
      keyId: 'key-registrar-x509-v1',
      mspIdentityType: 'X509_MSP',
      privateKeyPem: keys.registrarEndorser.privateKeyPem
    },
    {
      orgMspId: 'SurveyOrgMSP',
      keyId: 'key-survey-x509-v1',
      mspIdentityType: 'X509_MSP',
      privateKeyPem: keys.surveyEndorser.privateKeyPem
    }
  ];

  const roleSessions: Record<string, RoleSessionBinding> = {
    REGISTRAR: {
      role: 'REGISTRAR',
      actorId,
      keyId: actorKeyId,
      sessionId: actorSessionId,
      mspIdentityType: 'X509_MSP'
    },
    BUYER: {
      role: 'BUYER',
      actorId: citizenActorId,
      keyId: citizenKeyId,
      sessionId: citizenSessionId,
      mspIdentityType: 'IDEMIX_MSP'
    },
    LENDER: {
      role: 'LENDER',
      actorId: lenderActorId,
      keyId: lenderKeyId,
      sessionId: lenderSessionId,
      mspIdentityType: 'X509_MSP'
    },
    AUDITOR: {
      role: 'AUDITOR',
      actorId: auditorActorId,
      keyId: auditorKeyId,
      sessionId: auditorSessionId,
      mspIdentityType: 'X509_MSP'
    }
  };

  return {
    parcelId,
    secondParcelId,
    clearDeedId,
    encumberedDeedId,
    ownerSecret,
    blindingSalt,
    clearAttributes,
    encumberedAttributes,
    clearCommitmentHex,
    encumberedCommitmentHex,
    actorId,
    actorKeyId,
    actorSessionId,
    citizenActorId,
    citizenKeyId,
    citizenSessionId,
    lenderActorId,
    lenderKeyId,
    lenderSessionId,
    auditorActorId,
    auditorKeyId,
    auditorSessionId,
    custodianAId,
    custodianAKeyId,
    custodianASessionId,
    custodianBId,
    custodianBKeyId,
    custodianBSessionId,
    roleSessions,
    endorsers,
    keys
  };
}
