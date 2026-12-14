import { sha256Canonical, sha256Hex } from '../crypto/hash';
import type {
  DisclosureAttributeKey,
  ParcelCommitmentRecord,
  ParcelDeedAttributes
} from '../domain/types';
import type { EventStore } from '../store/eventStore';

export const ALL_PARCEL_ATTRIBUTE_KEYS: readonly DisclosureAttributeKey[] = [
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

export interface RegisteredCommitmentBundle {
  readonly record: ParcelCommitmentRecord;
  readonly attributeSalts: Readonly<Record<DisclosureAttributeKey, string>>;
  readonly attributes: ParcelDeedAttributes;
  readonly ownerSecretHash: string;
}

export async function computeAttributeCommitment(
  key: DisclosureAttributeKey,
  value: string | number | boolean,
  salt: string
): Promise<string> {
  return sha256Canonical({ key, value, salt });
}

export async function computeAttributeRoot(
  attributeCommitments: Readonly<Record<DisclosureAttributeKey, string>>
): Promise<string> {
  return sha256Canonical(attributeCommitments);
}

export async function computeParcelCommitment(params: {
  readonly parcelId: string;
  readonly ownerSecretHash: string;
  readonly attributeRoot: string;
  readonly blindingSalt: string;
}): Promise<string> {
  return sha256Canonical({
    domain: 'BHUMI_CHITRA_PARCEL_COMMITMENT_V1',
    parcelId: params.parcelId,
    ownerSecretHash: params.ownerSecretHash,
    attributeRoot: params.attributeRoot,
    blindingSalt: params.blindingSalt
  });
}

export async function deriveTransferNullifier(params: {
  readonly ownerSecret: string;
  readonly parcelId: string;
  readonly epoch: number;
  readonly commitmentHex: string;
  readonly action: 'TRANSFER' | 'ENCUMBRANCE_CHECK' | 'AUDIT';
}): Promise<string> {
  return sha256Canonical({
    domain: 'BHUMI_CHITRA_NULLIFIER_V1',
    ownerSecret: params.ownerSecret,
    parcelId: params.parcelId,
    epoch: params.epoch,
    commitmentHex: params.commitmentHex,
    action: params.action
  });
}

export async function deriveDeterministicSalt(
  masterSeed: string,
  key: string
): Promise<string> {
  return sha256Hex(`SALT:${masterSeed}:${key}`);
}

export async function registerParcelCommitment(
  store: EventStore,
  params: {
    readonly commitmentId: string;
    readonly ownerSecret: string;
    readonly blindingSalt: string;
    readonly epoch: number;
    readonly attributes: ParcelDeedAttributes;
    readonly actorId?: string;
  }
): Promise<RegisteredCommitmentBundle> {
  const ownerSecretHash = await sha256Hex(`OWNER_SECRET:${params.ownerSecret}`);

  const attributeSalts = {} as Record<DisclosureAttributeKey, string>;
  const attributeCommitments = {} as Record<DisclosureAttributeKey, string>;

  for (const key of ALL_PARCEL_ATTRIBUTE_KEYS) {
    const salt = await deriveDeterministicSalt(params.blindingSalt, key);
    attributeSalts[key] = salt;
    attributeCommitments[key] = await computeAttributeCommitment(
      key,
      params.attributes[key],
      salt
    );
  }

  const attributeRoot = await computeAttributeRoot(attributeCommitments);
  const commitmentHex = await computeParcelCommitment({
    parcelId: params.attributes.parcelId,
    ownerSecretHash,
    attributeRoot,
    blindingSalt: params.blindingSalt
  });

  const record: ParcelCommitmentRecord = {
    commitmentId: params.commitmentId,
    parcelId: params.attributes.parcelId,
    commitmentHex,
    ownerSecretHash,
    attributeRoot,
    blindingSalt: params.blindingSalt,
    epoch: params.epoch,
    attributeCommitments,
    registeredAtTick: store.getLogicalTick(),
    active: true
  };

  await store.append(
    {
      type: 'COMMITMENT_REGISTERED',
      layer: 'L2_ZERO_TRUST_OUTBOX',
      record
    },
    {
      actorId: params.actorId,
      parcelId: params.attributes.parcelId
    }
  );

  return {
    record,
    attributeSalts,
    attributes: params.attributes,
    ownerSecretHash
  };
}
