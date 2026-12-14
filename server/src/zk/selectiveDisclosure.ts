import {
  hashIdNonce,
  sha256Canonical,
  sha256Hex,
  signEd25519,
  verifyEd25519
} from '../crypto/realCrypto.js';
import type { DatabasePool } from '../db/dbPool.js';
import { appendAuditEvent } from '../fabric/auditRepository.js';

export type ServerDisclosureRole =
  | 'BUYER'
  | 'REGISTRAR'
  | 'LENDER'
  | 'TAX_AUTHORITY'
  | 'AUDITOR';

export interface ServerDeedAttributes {
  readonly parcelId: string;
  readonly surveyBoundaryHash: string;
  readonly parcelAreaSqm: number;
  readonly zoningClass: string;
  readonly ownershipClaim: string;
  readonly ownerLegalName: string;
  readonly ownerGovId: string;
  readonly lienFreeStatus: boolean;
  readonly encumbranceCount: number;
  readonly taxClearanceValid: boolean;
  readonly taxPayerTin: string;
  readonly assessedValuationInr: number;
  readonly deedCid: string;
}

export type ServerAttrKey = keyof ServerDeedAttributes;

export const SERVER_ALL_ATTR_KEYS: readonly ServerAttrKey[] = [
  'parcelId',
  'surveyBoundaryHash',
  'parcelAreaSqm',
  'zoningClass',
  'ownershipClaim',
  'ownerLegalName',
  'ownerGovId',
  'lienFreeStatus',
  'encumbranceCount',
  'taxClearanceValid',
  'taxPayerTin',
  'assessedValuationInr',
  'deedCid'
];

export const SERVER_ROLE_MASKS: Readonly<
  Record<
    ServerDisclosureRole,
    {
      readonly allowed: readonly ServerAttrKey[];
      readonly lienFreeRequired: boolean;
      readonly taxClearanceRequired: boolean;
    }
  >
> = {
  BUYER: {
    allowed: [
      'parcelId',
      'surveyBoundaryHash',
      'parcelAreaSqm',
      'zoningClass',
      'ownershipClaim',
      'lienFreeStatus',
      'taxClearanceValid',
      'deedCid'
    ],
    lienFreeRequired: true,
    taxClearanceRequired: true
  },
  REGISTRAR: {
    allowed: [
      'parcelId',
      'surveyBoundaryHash',
      'parcelAreaSqm',
      'zoningClass',
      'ownershipClaim',
      'ownerLegalName',
      'lienFreeStatus',
      'encumbranceCount',
      'taxClearanceValid',
      'deedCid'
    ],
    lienFreeRequired: true,
    taxClearanceRequired: true
  },
  LENDER: {
    allowed: [
      'parcelId',
      'surveyBoundaryHash',
      'parcelAreaSqm',
      'ownershipClaim',
      'lienFreeStatus',
      'encumbranceCount',
      'assessedValuationInr',
      'deedCid'
    ],
    lienFreeRequired: true,
    taxClearanceRequired: false
  },
  TAX_AUTHORITY: {
    allowed: [
      'parcelId',
      'parcelAreaSqm',
      'zoningClass',
      'taxClearanceValid',
      'taxPayerTin',
      'assessedValuationInr',
      'deedCid'
    ],
    lienFreeRequired: false,
    taxClearanceRequired: true
  },
  AUDITOR: {
    allowed: [
      'parcelId',
      'surveyBoundaryHash',
      'parcelAreaSqm',
      'lienFreeStatus',
      'encumbranceCount',
      'taxClearanceValid',
      'deedCid'
    ],
    lienFreeRequired: true,
    taxClearanceRequired: true
  }
};

export type ServerZkFailureCode =
  | 'ERR_REPLAY_NULLIFIER_USED'
  | 'ERR_COMMITMENT_MISMATCH'
  | 'ERR_ENCUMBRANCE_PREDICATE_FAILED'
  | 'ERR_UNAUTHORIZED_ATTRIBUTE_LEAK'
  | 'ERR_STALE_SESSION_NONCE'
  | 'ERR_IDEMIX_ENDORSEMENT_FORBIDDEN';

export interface ServerPresentationPayload {
  readonly presentationId: string;
  readonly deedId: string;
  readonly parcelId: string;
  readonly audienceRole: ServerDisclosureRole;
  readonly proverActorId: string;
  readonly proverKeyId: string;
  readonly proverMspId: string;
  readonly proverMspType: 'X509_MSP' | 'IDEMIX_MSP';
  readonly idemixNative: {
    readonly ou: string;
    readonly role: string;
    readonly enrollmentIdHidden: true;
    readonly revocationHandleHidden: true;
    readonly clRandomizer: string;
  };
  readonly commitmentHex: string;
  readonly nullifierHex: string;
  readonly epoch: number;
  readonly sessionNonce: string;
  readonly sessionBindingHash: string;
  readonly disclosedAttributes: readonly {
    readonly key: ServerAttrKey;
    readonly value: string | number | boolean;
    readonly salt: string;
    readonly commitmentHex: string;
  }[];
  readonly signatureHex: string;
}

export function deriveSalt(blindingSalt: string, key: string): string {
  return sha256Hex(`SALT:${blindingSalt}:${key}`);
}

export function computeServerAttrCommitment(
  key: ServerAttrKey,
  value: string | number | boolean,
  salt: string
): string {
  return sha256Canonical({ key, value, salt });
}

export function computeServerDeedCommitment(params: {
  readonly parcelId: string;
  readonly ownerSecretHash: string;
  readonly attributeRoot: string;
  readonly blindingSalt: string;
}): string {
  return sha256Canonical({
    domain: 'BHUMI_CHITRA_PARCEL_COMMITMENT_V1',
    parcelId: params.parcelId,
    ownerSecretHash: params.ownerSecretHash,
    attributeRoot: params.attributeRoot,
    blindingSalt: params.blindingSalt
  });
}

export function deriveServerNullifier(params: {
  readonly ownerSecret: string;
  readonly parcelId: string;
  readonly epoch: number;
  readonly commitmentHex: string;
}): string {
  return sha256Canonical({
    domain: 'BHUMI_CHITRA_NULLIFIER_V1',
    ownerSecret: params.ownerSecret,
    parcelId: params.parcelId,
    epoch: params.epoch,
    commitmentHex: params.commitmentHex
  });
}

export function buildSignedServerPresentation(params: {
  readonly presentationId: string;
  readonly deedId: string;
  readonly attributes: ServerDeedAttributes;
  readonly blindingSalt: string;
  readonly ownerSecret: string;
  readonly commitmentHex: string;
  readonly epoch: number;
  readonly audienceRole: ServerDisclosureRole;
  readonly proverActorId: string;
  readonly proverKeyId: string;
  readonly proverMspId: string;
  readonly proverMspType: 'X509_MSP' | 'IDEMIX_MSP';
  readonly proverOu: string;
  readonly sessionNonce: string;
  readonly privateKeyPem: string;
  readonly includeKeys?: readonly ServerAttrKey[];
}): ServerPresentationPayload {
  const keys = params.includeKeys ?? SERVER_ROLE_MASKS[params.audienceRole].allowed;
  const disclosedAttributes = keys.map((key) => {
    const value = params.attributes[key];
    const salt = deriveSalt(params.blindingSalt, key);
    return {
      key,
      value,
      salt,
      commitmentHex: computeServerAttrCommitment(key, value, salt)
    };
  });

  const nullifierHex = deriveServerNullifier({
    ownerSecret: params.ownerSecret,
    parcelId: params.attributes.parcelId,
    epoch: params.epoch,
    commitmentHex: params.commitmentHex
  });

  const idemixNative = {
    ou: params.proverOu,
    role: params.audienceRole,
    enrollmentIdHidden: true as const,
    revocationHandleHidden: true as const,
    clRandomizer: sha256Hex(`CL:${params.presentationId}:${params.sessionNonce}`)
  };

  const sessionBindingHash = hashIdNonce(params.proverActorId, params.sessionNonce);
  const signableBody = {
    presentationId: params.presentationId,
    deedId: params.deedId,
    parcelId: params.attributes.parcelId,
    audienceRole: params.audienceRole,
    commitmentHex: params.commitmentHex,
    nullifierHex,
    epoch: params.epoch,
    sessionBindingHash,
    idemixNative,
    disclosedAttributes
  };

  const signatureHex = signEd25519(signableBody, params.privateKeyPem);

  return {
    ...signableBody,
    proverActorId: params.proverActorId,
    proverKeyId: params.proverKeyId,
    proverMspId: params.proverMspId,
    proverMspType: params.proverMspType,
    sessionNonce: params.sessionNonce,
    signatureHex
  };
}

export interface ServerZkTraceResult {
  readonly verified: boolean;
  readonly failureCodes: readonly ServerZkFailureCode[];
  readonly assertions: readonly {
    readonly id: string;
    readonly checkName: string;
    readonly passed: boolean;
    readonly failureCode?: ServerZkFailureCode;
    readonly detail: string;
  }[];
  readonly disclosedKeys: readonly ServerAttrKey[];
  readonly withheldKeys: readonly ServerAttrKey[];
}

/**
 * Real PostgreSQL + Ed25519 selective-disclosure verifier.
 */
export async function verifyAndRecordSelectiveDisclosure(
  pool: DatabasePool,
  presentation: ServerPresentationPayload,
  opts: {
    readonly challengeId?: string;
    readonly consumeNullifier?: boolean;
    readonly nowMs?: number;
  } = {}
): Promise<ServerZkTraceResult> {
  const nowMs = opts.nowMs ?? Date.now();
  const mask = SERVER_ROLE_MASKS[presentation.audienceRole];

  return pool.withTransaction(async (client) => {
    const assertions: {
      id: string;
      checkName: string;
      passed: boolean;
      failureCode?: ServerZkFailureCode;
      detail: string;
    }[] = [];
    const failureCodes: ServerZkFailureCode[] = [];
    const fail = (code: ServerZkFailureCode) => {
      if (!failureCodes.includes(code)) failureCodes.push(code);
    };

    // 1. Session Nonce + Hash(ID || nonce) + Ed25519 Proof Signature
    const expectedBinding = hashIdNonce(
      presentation.proverActorId,
      presentation.sessionNonce
    );
    const chalRes = opts.challengeId
      ? await client.query<{
          nonce: string;
          actor_id: string;
          expires_at_ms: string | number;
          consumed: boolean;
        }>(
          'SELECT nonce, actor_id, expires_at_ms, consumed FROM session_challenges WHERE challenge_id = $1 FOR UPDATE',
          [opts.challengeId]
        )
      : await client.query<{
          nonce: string;
          actor_id: string;
          expires_at_ms: string | number;
          consumed: boolean;
        }>(
          'SELECT nonce, actor_id, expires_at_ms, consumed FROM session_challenges WHERE nonce = $1 FOR UPDATE',
          [presentation.sessionNonce]
        );
    const chal = chalRes.rows[0];
    const nonceOk = Boolean(
      chal &&
        !chal.consumed &&
        chal.nonce === presentation.sessionNonce &&
        chal.actor_id === presentation.proverActorId &&
        nowMs <= Number(chal.expires_at_ms) &&
        presentation.sessionBindingHash === expectedBinding
    );

    if (!nonceOk) fail('ERR_STALE_SESSION_NONCE');
    assertions.push({
      id: 'ZK-CHK-1',
      checkName: 'PostgreSQL Session Nonce & Hash(ID || nonce) Binding',
      passed: nonceOk,
      ...(nonceOk ? {} : { failureCode: 'ERR_STALE_SESSION_NONCE' }),
      detail: nonceOk
        ? 'Single-use DB nonce verified and Hash(ID || nonce) matched.'
        : 'Challenge nonce missing, expired, already consumed, or Hash(ID || nonce) mismatch.'
    });

    // 2. Role Disclosure Mask
    const allowedSet = new Set(mask.allowed);
    const leaked = presentation.disclosedAttributes
      .map((a) => a.key)
      .filter((k) => !allowedSet.has(k));
    const maskOk = leaked.length === 0;
    if (!maskOk) fail('ERR_UNAUTHORIZED_ATTRIBUTE_LEAK');
    assertions.push({
      id: 'ZK-CHK-2',
      checkName: `Role Selective Disclosure Mask (${presentation.audienceRole})`,
      passed: maskOk,
      ...(maskOk ? {} : { failureCode: 'ERR_UNAUTHORIZED_ATTRIBUTE_LEAK' }),
      detail: maskOk
        ? `Only ${presentation.audienceRole}-permitted attributes disclosed; Idemix hides Enrollment ID & Revocation Handle.`
        : `Unauthorized attributes leaked: ${leaked.join(', ')}`
    });

    // 3. Deed Commitment + Salted Attributes + Real Ed25519 Signature
    const deedRes = await client.query<{
      deed_id: string;
      parcel_id: string;
      commitment_hex: string;
      owner_secret_hash: string;
      attribute_root: string;
      blinding_salt: string;
      attribute_commitments: Record<ServerAttrKey, string>;
    }>('SELECT * FROM deeds WHERE deed_id = $1', [presentation.deedId]);
    const deed = deedRes.rows[0];

    const keyRes = await client.query<{
      public_key_pem: string;
      status: string;
    }>('SELECT public_key_pem, status FROM custody_keys WHERE key_id = $1', [
      presentation.proverKeyId
    ]);
    const keyRow = keyRes.rows[0];

    let commitmentOk = Boolean(deed && keyRow && keyRow.status === 'ACTIVE');
    let commitmentDetail = commitmentOk
      ? 'Deed commitment, salted attributes, and Ed25519 signature verified.'
      : 'Deed or active signing key missing.';

    if (deed && keyRow) {
      const recomputedRoot = computeServerDeedCommitment({
        parcelId: deed.parcel_id,
        ownerSecretHash: deed.owner_secret_hash,
        attributeRoot: deed.attribute_root,
        blindingSalt: deed.blinding_salt
      });
      if (
        recomputedRoot !== presentation.commitmentHex ||
        deed.commitment_hex !== presentation.commitmentHex ||
        deed.parcel_id !== presentation.parcelId
      ) {
        commitmentOk = false;
        commitmentDetail = 'Deed commitment root mismatch.';
      }

      for (const attr of presentation.disclosedAttributes) {
        const expectedHex = deed.attribute_commitments[attr.key];
        const recomputedAttr = computeServerAttrCommitment(
          attr.key,
          attr.value,
          attr.salt
        );
        if (recomputedAttr !== attr.commitmentHex || recomputedAttr !== expectedHex) {
          commitmentOk = false;
          commitmentDetail = `Tampered attribute or salt for '${attr.key}'.`;
          break;
        }
      }

      const signableBody = {
        presentationId: presentation.presentationId,
        deedId: presentation.deedId,
        parcelId: presentation.parcelId,
        audienceRole: presentation.audienceRole,
        commitmentHex: presentation.commitmentHex,
        nullifierHex: presentation.nullifierHex,
        epoch: presentation.epoch,
        sessionBindingHash: presentation.sessionBindingHash,
        idemixNative: presentation.idemixNative,
        disclosedAttributes: presentation.disclosedAttributes
      };
      if (!verifyEd25519(signableBody, presentation.signatureHex, keyRow.public_key_pem)) {
        commitmentOk = false;
        commitmentDetail = 'Ed25519 presentation signature verification failed.';
      }
    }

    if (!commitmentOk) fail('ERR_COMMITMENT_MISMATCH');
    assertions.push({
      id: 'ZK-CHK-3',
      checkName: 'Deed Commitment, Salted Attributes & Ed25519 Signature',
      passed: commitmentOk,
      ...(commitmentOk ? {} : { failureCode: 'ERR_COMMITMENT_MISMATCH' }),
      detail: commitmentDetail
    });

    // 4. Encumbrance / Tax / Area Predicates
    const attrMap = new Map(
      presentation.disclosedAttributes.map((a) => [a.key, a.value])
    );
    let predOk = true;
    const predErrs: string[] = [];
    if (mask.lienFreeRequired && attrMap.get('lienFreeStatus') !== true) {
      predOk = false;
      predErrs.push('lienFreeStatus !== true');
    }
    if (
      mask.lienFreeRequired &&
      attrMap.has('encumbranceCount') &&
      Number(attrMap.get('encumbranceCount')) > 0
    ) {
      predOk = false;
      predErrs.push('encumbranceCount > 0');
    }
    if (
      mask.taxClearanceRequired &&
      attrMap.get('taxClearanceValid') !== true
    ) {
      predOk = false;
      predErrs.push('taxClearanceValid !== true');
    }
    if (Number(attrMap.get('parcelAreaSqm') ?? 0) <= 0) {
      predOk = false;
      predErrs.push('parcelAreaSqm <= 0');
    }
    if (!predOk) fail('ERR_ENCUMBRANCE_PREDICATE_FAILED');
    assertions.push({
      id: 'ZK-CHK-4',
      checkName: 'Encumbrance, Tax Clearance & Area Predicates',
      passed: predOk,
      ...(predOk ? {} : { failureCode: 'ERR_ENCUMBRANCE_PREDICATE_FAILED' }),
      detail: predOk
        ? 'All role transfer predicates satisfied.'
        : `Predicate failure: ${predErrs.join('; ')}`
    });

    // 5. Persistent spent_nullifiers check
    const spentRes = await client.query<{ spent_at_ms: string | number }>(
      'SELECT spent_at_ms FROM spent_nullifiers WHERE nullifier_hex = $1',
      [presentation.nullifierHex]
    );
    const nullifierFresh = spentRes.rows.length === 0;
    if (!nullifierFresh) fail('ERR_REPLAY_NULLIFIER_USED');
    assertions.push({
      id: 'ZK-CHK-5',
      checkName: 'PostgreSQL Spent-Nullifier Anti-Replay Check',
      passed: nullifierFresh,
      ...(nullifierFresh ? {} : { failureCode: 'ERR_REPLAY_NULLIFIER_USED' }),
      detail: nullifierFresh
        ? 'Nullifier absent from spent_nullifiers table.'
        : 'Nullifier already present in spent_nullifiers (replay blocked).'
    });

    const verified = failureCodes.length === 0;
    if (verified) {
      await client.query(
        'UPDATE session_challenges SET consumed = TRUE WHERE nonce = $1',
        [presentation.sessionNonce]
      );
      if (opts.consumeNullifier !== false) {
        await client.query(
          `INSERT INTO spent_nullifiers
            (nullifier_hex, parcel_id, deed_id, commitment_hex, presentation_id, spent_at_ms)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [
            presentation.nullifierHex,
            presentation.parcelId,
            presentation.deedId,
            presentation.commitmentHex,
            presentation.presentationId,
            nowMs
          ]
        );
      }
    }

    await appendAuditEvent(client, {
      logicalTick: nowMs,
      layer: 'L2_ZERO_TRUST_OUTBOX',
      eventType: verified ? 'ZK_PRESENTATION_VERIFIED' : 'ZK_PRESENTATION_REJECTED',
      actorId: presentation.proverActorId,
      parcelId: presentation.parcelId,
      payload: {
        presentationId: presentation.presentationId,
        audienceRole: presentation.audienceRole,
        verified,
        failureCodes
      },
      nowMs
    });

    const disclosedKeys = presentation.disclosedAttributes.map((d) => d.key);
    const disclosedSet = new Set(disclosedKeys);
    const withheldKeys = SERVER_ALL_ATTR_KEYS.filter((k) => !disclosedSet.has(k));

    return {
      verified,
      failureCodes,
      assertions,
      disclosedKeys,
      withheldKeys
    };
  });
}

export async function evaluateServerIdemixBoundary(
  pool: DatabasePool,
  params: {
    readonly orgMspId: string;
    readonly identityType: 'X509_MSP' | 'IDEMIX_MSP';
    readonly operation:
      | 'ENDORSE_CHAINCODE'
      | 'APPROVE_CHAINCODE_DEFINITION'
      | 'CLIENT_PRESENTATION';
  }
): Promise<{
  readonly allowed: boolean;
  readonly failureCode?: ServerZkFailureCode;
  readonly detail: string;
}> {
  const isEndorsement =
    params.operation === 'ENDORSE_CHAINCODE' ||
    params.operation === 'APPROVE_CHAINCODE_DEFINITION';
  const forbidden = isEndorsement && params.identityType === 'IDEMIX_MSP';
  const result = forbidden
    ? {
        allowed: false,
        failureCode: 'ERR_IDEMIX_ENDORSEMENT_FORBIDDEN' as const,
        detail: `Fabric Idemix constraint: ${params.orgMspId} (IDEMIX_MSP) cannot perform ${params.operation}. Only X509_MSP organizations may endorse chaincode or approve chaincode definitions.`
      }
    : {
        allowed: true,
        detail: `${params.orgMspId} (${params.identityType}) authorized for ${params.operation}.`
      };

  await pool.withTransaction(async (client) => {
    await appendAuditEvent(client, {
      logicalTick: Date.now(),
      layer: 'L3_FABRIC_SMR',
      eventType: 'IDEMIX_ENDORSEMENT_CHECKED',
      payload: { ...params, ...result }
    });
  });

  return result;
}
