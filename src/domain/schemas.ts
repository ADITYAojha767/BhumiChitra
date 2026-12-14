import type {
  DisclosureRole,
  ParcelDeedAttributes,
  VerifiableCredential
} from './types';

export interface SchemaValidationResult {
  readonly valid: boolean;
  readonly errors: readonly string[];
}

const VALID_ROLES: ReadonlySet<DisclosureRole> = new Set([
  'BUYER',
  'REGISTRAR',
  'LENDER',
  'TAX_AUTHORITY',
  'AUDITOR'
]);

const DID_REGEX = /^did:bhumi:[a-z0-9_-]{3,64}$/;
const SHA256_REGEX = /^[0-9a-f]{64}$/;
const CID_REGEX = /^b[a-z2-7]{20,}$/;

export function isValidDid(did: string): boolean {
  return DID_REGEX.test(did);
}

export function isValidSha256Hex(hex: string): boolean {
  return SHA256_REGEX.test(hex);
}

export function isValidCid(cid: string): boolean {
  return CID_REGEX.test(cid);
}

export function validateDisclosureRole(role: string): role is DisclosureRole {
  return VALID_ROLES.has(role as DisclosureRole);
}

export function validateParcelDeedAttributes(
  attrs: ParcelDeedAttributes
): SchemaValidationResult {
  const errors: string[] = [];

  if (!attrs.parcelId || attrs.parcelId.trim().length < 3) {
    errors.push('parcelId must be at least 3 characters');
  }
  if (!isValidSha256Hex(attrs.surveyBoundaryHash)) {
    errors.push('surveyBoundaryHash must be a valid 64-char lowercase SHA-256 hex digest');
  }
  if (!Number.isFinite(attrs.parcelAreaSqm) || attrs.parcelAreaSqm <= 0) {
    errors.push('parcelAreaSqm must be a positive finite number');
  }
  if (!attrs.ownerLegalName.trim()) {
    errors.push('ownerLegalName is required');
  }
  if (!attrs.ownerGovId.trim()) {
    errors.push('ownerGovId is required');
  }
  if (!Number.isInteger(attrs.encumbranceCount) || attrs.encumbranceCount < 0) {
    errors.push('encumbranceCount must be a non-negative integer');
  }
  if (attrs.lienFreeStatus && attrs.encumbranceCount > 0) {
    errors.push('lienFreeStatus cannot be true when encumbranceCount > 0');
  }
  if (!Number.isFinite(attrs.assessedValuationInr) || attrs.assessedValuationInr <= 0) {
    errors.push('assessedValuationInr must be positive');
  }
  if (!isValidCid(attrs.deedCid)) {
    errors.push('deedCid must be a valid CIDv1 multibase string');
  }

  return {
    valid: errors.length === 0,
    errors
  };
}

export function validateVerifiableCredential(
  vc: VerifiableCredential
): SchemaValidationResult {
  const errors: string[] = [];
  if (!isValidDid(vc.issuerDid)) {
    errors.push(`Invalid issuerDid: ${vc.issuerDid}`);
  }
  if (!isValidDid(vc.subjectDid)) {
    errors.push(`Invalid subjectDid: ${vc.subjectDid}`);
  }
  if (!isValidCid(vc.evidenceCid)) {
    errors.push(`Invalid evidenceCid: ${vc.evidenceCid}`);
  }
  if (!isValidSha256Hex(vc.evidenceSha256)) {
    errors.push(`Invalid evidenceSha256: ${vc.evidenceSha256}`);
  }
  if (!isValidSha256Hex(vc.digest)) {
    errors.push(`Invalid VC digest: ${vc.digest}`);
  }
  return {
    valid: errors.length === 0,
    errors
  };
}
