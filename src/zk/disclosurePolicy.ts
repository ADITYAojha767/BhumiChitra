import type {
  DisclosureAttributeKey,
  DisclosureRole,
  MspIdentityType,
  ZkFailureCode
} from '../domain/types';
import type { EventStore } from '../store/eventStore';
import { ALL_PARCEL_ATTRIBUTE_KEYS } from './commitments';

export interface RoleDisclosurePolicy {
  readonly role: DisclosureRole;
  readonly description: string;
  readonly allowedAttributes: readonly DisclosureAttributeKey[];
  readonly withheldAttributes: readonly DisclosureAttributeKey[];
  readonly mandatoryPredicates: {
    readonly lienFreeRequired: boolean;
    readonly taxClearanceRequired: boolean;
    readonly positiveAreaRequired: boolean;
  };
}

const BUYER_ALLOWED: readonly DisclosureAttributeKey[] = [
  'parcelId',
  'surveyBoundaryHash',
  'parcelAreaSqm',
  'zoningClass',
  'ownershipClaim',
  'lienFreeStatus',
  'taxClearanceValid',
  'deedCid'
];

const REGISTRAR_ALLOWED: readonly DisclosureAttributeKey[] = [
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
];

const LENDER_ALLOWED: readonly DisclosureAttributeKey[] = [
  'parcelId',
  'surveyBoundaryHash',
  'parcelAreaSqm',
  'ownershipClaim',
  'lienFreeStatus',
  'encumbranceCount',
  'assessedValuationInr',
  'deedCid'
];

const TAX_AUTHORITY_ALLOWED: readonly DisclosureAttributeKey[] = [
  'parcelId',
  'parcelAreaSqm',
  'zoningClass',
  'taxClearanceValid',
  'taxPayerTin',
  'assessedValuationInr',
  'deedCid'
];

const AUDITOR_ALLOWED: readonly DisclosureAttributeKey[] = [
  'parcelId',
  'surveyBoundaryHash',
  'parcelAreaSqm',
  'lienFreeStatus',
  'encumbranceCount',
  'taxClearanceValid',
  'deedCid'
];

function buildWithheld(
  allowed: readonly DisclosureAttributeKey[]
): readonly DisclosureAttributeKey[] {
  const allowedSet = new Set(allowed);
  return ALL_PARCEL_ATTRIBUTE_KEYS.filter((k) => !allowedSet.has(k));
}

export const ROLE_DISCLOSURE_POLICIES: Readonly<
  Record<DisclosureRole, RoleDisclosurePolicy>
> = {
  BUYER: {
    role: 'BUYER',
    description:
      'Receives title validity, boundary hash, zoning, and boolean lien/tax predicates; owner PII, TIN, encumbrance details, and valuation are withheld.',
    allowedAttributes: BUYER_ALLOWED,
    withheldAttributes: buildWithheld(BUYER_ALLOWED),
    mandatoryPredicates: {
      lienFreeRequired: true,
      taxClearanceRequired: true,
      positiveAreaRequired: true
    }
  },
  REGISTRAR: {
    role: 'REGISTRAR',
    description:
      'Receives legal owner name, deed CID, survey geometry, encumbrance count, and tax clearance; government ID, taxpayer TIN, and private valuation are withheld.',
    allowedAttributes: REGISTRAR_ALLOWED,
    withheldAttributes: buildWithheld(REGISTRAR_ALLOWED),
    mandatoryPredicates: {
      lienFreeRequired: true,
      taxClearanceRequired: true,
      positiveAreaRequired: true
    }
  },
  LENDER: {
    role: 'LENDER',
    description:
      'Receives collateral valuation, encumbrance status, and boundary hash; owner legal name, government ID, and taxpayer TIN are withheld.',
    allowedAttributes: LENDER_ALLOWED,
    withheldAttributes: buildWithheld(LENDER_ALLOWED),
    mandatoryPredicates: {
      lienFreeRequired: true,
      taxClearanceRequired: false,
      positiveAreaRequired: true
    }
  },
  TAX_AUTHORITY: {
    role: 'TAX_AUTHORITY',
    description:
      'Receives taxpayer TIN, assessed valuation, parcel area, zoning, and tax clearance; owner PII and lien/survey details are withheld.',
    allowedAttributes: TAX_AUTHORITY_ALLOWED,
    withheldAttributes: buildWithheld(TAX_AUTHORITY_ALLOWED),
    mandatoryPredicates: {
      lienFreeRequired: false,
      taxClearanceRequired: true,
      positiveAreaRequired: true
    }
  },
  AUDITOR: {
    role: 'AUDITOR',
    description:
      'Receives verifiable compliance hashes and lien/tax statuses without owner PII, legal name, government ID, or valuation.',
    allowedAttributes: AUDITOR_ALLOWED,
    withheldAttributes: buildWithheld(AUDITOR_ALLOWED),
    mandatoryPredicates: {
      lienFreeRequired: true,
      taxClearanceRequired: true,
      positiveAreaRequired: true
    }
  }
};

export interface IdemixBoundaryEvaluation {
  readonly allowed: boolean;
  readonly orgMspId: string;
  readonly identityType: MspIdentityType;
  readonly operation: 'ENDORSE_CHAINCODE' | 'APPROVE_CHAINCODE_DEFINITION' | 'CLIENT_PRESENTATION';
  readonly failureCode?: ZkFailureCode;
  readonly detail: string;
}

/**
 * Enforce Hyperledger Fabric Identity Mixer (Idemix) architectural boundary:
 * - Idemix discloses `ou` and `role` via Camenisch-Lysyanskaya signatures while hiding Enrollment ID & Revocation Handle.
 * - Idemix organizations/identities are valid for unlinkable CLIENT_PRESENTATION,
 *   but CANNOT endorse chaincode or approve chaincode definitions (X509_MSP required).
 */
export async function evaluateFabricIdemixBoundary(
  store: EventStore,
  params: {
    readonly orgMspId: string;
    readonly identityType: MspIdentityType;
    readonly operation:
      | 'ENDORSE_CHAINCODE'
      | 'APPROVE_CHAINCODE_DEFINITION'
      | 'CLIENT_PRESENTATION';
    readonly actorId?: string;
  }
): Promise<IdemixBoundaryEvaluation> {
  const isEndorsementOrLifecycle =
    params.operation === 'ENDORSE_CHAINCODE' ||
    params.operation === 'APPROVE_CHAINCODE_DEFINITION';

  const isForbiddenIdemix =
    isEndorsementOrLifecycle && params.identityType === 'IDEMIX_MSP';

  const result: IdemixBoundaryEvaluation = isForbiddenIdemix
    ? {
        allowed: false,
        orgMspId: params.orgMspId,
        identityType: params.identityType,
        operation: params.operation,
        failureCode: 'ERR_IDEMIX_ENDORSEMENT_FORBIDDEN',
        detail: `Fabric MSP rule violation: ${params.orgMspId} (${params.identityType}) cannot perform ${params.operation}. Only X509_MSP organizations may endorse chaincode or approve chaincode definitions.`
      }
    : {
        allowed: true,
        orgMspId: params.orgMspId,
        identityType: params.identityType,
        operation: params.operation,
        detail:
          params.identityType === 'IDEMIX_MSP'
            ? `${params.orgMspId} (IDEMIX_MSP) authorized for unlinkable CLIENT_PRESENTATION (ou/role disclosed; Enrollment ID & Revocation Handle hidden).`
            : `${params.orgMspId} (X509_MSP) authorized for ${params.operation}.`
      };

  await store.append(
    {
      type: 'IDEMIX_ENDORSEMENT_CHECKED',
      layer: 'L3_FABRIC_SMR',
      orgMspId: params.orgMspId,
      identityType: params.identityType,
      operation: params.operation,
      allowed: result.allowed,
      detail: result.detail
    },
    { actorId: params.actorId }
  );

  return result;
}
