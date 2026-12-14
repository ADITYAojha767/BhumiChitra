import { sha256Canonical } from '../crypto/hash';
import type {
  FabricBlock,
  FabricEndorsement,
  FabricReadSetEntry,
  FabricTransaction,
  FabricWriteSetEntry,
  MspIdentityType,
  OutboxRecord,
  SmrErrorCode
} from '../domain/types';
import type { EventStore } from '../store/eventStore';
import { evaluateFabricIdemixBoundary } from '../zk/disclosurePolicy';

export interface EndorserSpec {
  readonly orgMspId: string;
  readonly keyId: string;
  readonly mspIdentityType: MspIdentityType;
}

export interface EndorsementOutcome {
  readonly ok: boolean;
  readonly endorsements: readonly FabricEndorsement[];
  readonly readSet: readonly FabricReadSetEntry[];
  readonly writeSet: FabricWriteSetEntry | null;
  readonly errorCode?: SmrErrorCode;
  readonly detail: string;
}

export const DEFAULT_REQUIRED_ENDORSEMENT_ORGS = [
  'RegistrarOrgMSP',
  'SurveyOrgMSP'
] as const;

/**
 * Seed initial Layer 3 Fabric world-state parcel record at genesis.
 */
export async function seedFabricParcelGenesis(
  store: EventStore,
  params: {
    readonly parcelId: string;
    readonly ownerCommitment: string;
    readonly payloadHash: string;
    readonly evidenceCid: string;
  }
): Promise<FabricBlock> {
  const state = store.getProjection();
  const prevBlock = state.fabricBlocks[state.fabricBlocks.length - 1];
  const blockNumber = state.fabricBlocks.length + 1;
  const previousBlockHash = prevBlock
    ? prevBlock.blockHash
    : '0000000000000000000000000000000000000000000000000000000000000000';
  const tick = store.getLogicalTick();
  const txId = `tx-genesis-${params.parcelId}-${blockNumber}`;

  const tx: FabricTransaction = {
    txId,
    outboxId: `genesis-${params.parcelId}`,
    idempotencyKey: `genesis-${params.parcelId}`,
    parcelId: params.parcelId,
    actorId: 'system:genesis',
    signingKeyId: 'genesis-key',
    readSet: [],
    writeSet: {
      parcelId: params.parcelId,
      nextVersion: 1,
      ownerCommitment: params.ownerCommitment,
      payloadHash: params.payloadHash,
      evidenceCid: params.evidenceCid,
      nullifierHex: 'genesis-nullifier'
    },
    endorsements: [],
    valid: true,
    validationCode: 'VALID',
    committedAtTick: tick
  };

  const dataHash = await sha256Canonical([tx]);
  const blockHash = await sha256Canonical({
    blockNumber,
    previousBlockHash,
    dataHash,
    committedAtTick: tick
  });

  const block: FabricBlock = {
    blockNumber,
    previousBlockHash,
    blockHash,
    dataHash,
    transactions: [tx],
    committedAtTick: tick
  };

  await store.append(
    {
      type: 'PARCEL_GENESIS_SEEDED',
      layer: 'L3_FABRIC_SMR',
      parcelId: params.parcelId,
      version: 1,
      ownerCommitment: params.ownerCommitment,
      payloadHash: params.payloadHash,
      evidenceCid: params.evidenceCid,
      txId,
      block
    },
    { parcelId: params.parcelId }
  );

  return block;
}

/**
 * Layer 3 Endorsement Simulation:
 * - Enforces Hyperledger Fabric Idemix constraint (IDEMIX_MSP cannot endorse chaincode).
 * - Checks key custody lifecycle status if key is registered in L4.
 * - Captures current parcel version into ReadSet and builds proposed WriteSet.
 */
export async function endorseOutboxTransaction(
  store: EventStore,
  record: OutboxRecord,
  endorsers: readonly EndorserSpec[],
  requiredOrgs: readonly string[] = DEFAULT_REQUIRED_ENDORSEMENT_ORGS
): Promise<EndorsementOutcome> {
  const state = store.getProjection();
  const tick = store.getLogicalTick();

  // Check submitting actor's signing key if registered in L4 custody registry
  const submitterKey = state.custodyKeys[record.signing_key_id];
  if (submitterKey && submitterKey.status !== 'ACTIVE') {
    const detail = `Submitter key ${record.signing_key_id} is ${submitterKey.status}; endorsement refused.`;
    await store.append(
      {
        type: 'FABRIC_TX_ENDORSEMENT_REJECTED',
        layer: 'L3_FABRIC_SMR',
        outbox_id: record.outbox_id,
        error_code: 'ERR_KEY_REVOKED_OR_EXPIRED',
        detail
      },
      { actorId: record.actor_id, parcelId: record.parcel_id }
    );
    return {
      ok: false,
      endorsements: [],
      readSet: [],
      writeSet: null,
      errorCode: 'ERR_KEY_REVOKED_OR_EXPIRED',
      detail
    };
  }

  const endorsements: FabricEndorsement[] = [];
  for (const endorser of endorsers) {
    const boundary = await evaluateFabricIdemixBoundary(store, {
      orgMspId: endorser.orgMspId,
      identityType: endorser.mspIdentityType,
      operation: 'ENDORSE_CHAINCODE',
      actorId: record.actor_id
    });

    if (!boundary.allowed) {
      await store.append(
        {
          type: 'FABRIC_TX_ENDORSEMENT_REJECTED',
          layer: 'L3_FABRIC_SMR',
          outbox_id: record.outbox_id,
          error_code: 'ERR_IDEMIX_ENDORSEMENT_FORBIDDEN',
          detail: boundary.detail
        },
        { actorId: record.actor_id, parcelId: record.parcel_id }
      );
      return {
        ok: false,
        endorsements: [],
        readSet: [],
        writeSet: null,
        errorCode: 'ERR_IDEMIX_ENDORSEMENT_FORBIDDEN',
        detail: boundary.detail
      };
    }

    const endorserKey = state.custodyKeys[endorser.keyId];
    if (endorserKey && endorserKey.status !== 'ACTIVE') {
      const detail = `Endorser key ${endorser.keyId} (${endorser.orgMspId}) is ${endorserKey.status}.`;
      await store.append(
        {
          type: 'FABRIC_TX_ENDORSEMENT_REJECTED',
          layer: 'L3_FABRIC_SMR',
          outbox_id: record.outbox_id,
          error_code: 'ERR_KEY_REVOKED_OR_EXPIRED',
          detail
        },
        { actorId: record.actor_id, parcelId: record.parcel_id }
      );
      return {
        ok: false,
        endorsements: [],
        readSet: [],
        writeSet: null,
        errorCode: 'ERR_KEY_REVOKED_OR_EXPIRED',
        detail
      };
    }

    const signatureDigest = await sha256Canonical({
      outboxId: record.outbox_id,
      parcelId: record.parcel_id,
      payloadHash: record.payload_hash,
      orgMspId: endorser.orgMspId,
      keyId: endorser.keyId,
      tick
    });

    endorsements.push({
      orgMspId: endorser.orgMspId,
      keyId: endorser.keyId,
      mspIdentityType: endorser.mspIdentityType,
      signatureDigest,
      endorsedAtTick: tick
    });
  }

  const endorsedOrgs = new Set(endorsements.map((e) => e.orgMspId));
  const missingOrgs = requiredOrgs.filter((org) => !endorsedOrgs.has(org));
  if (missingOrgs.length > 0) {
    const detail = `Insufficient X.509/MSP endorsements. Missing: ${missingOrgs.join(', ')}`;
    await store.append(
      {
        type: 'FABRIC_TX_ENDORSEMENT_REJECTED',
        layer: 'L3_FABRIC_SMR',
        outbox_id: record.outbox_id,
        error_code: 'ERR_INSUFFICIENT_ENDORSEMENTS',
        detail
      },
      { actorId: record.actor_id, parcelId: record.parcel_id }
    );
    return {
      ok: false,
      endorsements,
      readSet: [],
      writeSet: null,
      errorCode: 'ERR_INSUFFICIENT_ENDORSEMENTS',
      detail
    };
  }

  const currentParcel = state.fabricWorldState[record.parcel_id];
  const currentVersion = currentParcel ? currentParcel.version : 0;

  const readSet: FabricReadSetEntry[] = [
    { parcelId: record.parcel_id, version: currentVersion }
  ];
  const writeSet: FabricWriteSetEntry = {
    parcelId: record.parcel_id,
    nextVersion: currentVersion + 1,
    ownerCommitment: record.new_owner_commitment,
    payloadHash: record.payload_hash,
    evidenceCid: record.evidence_cid,
    nullifierHex: record.nullifier_hex
  };

  await store.append(
    {
      type: 'FABRIC_TX_ENDORSED',
      layer: 'L3_FABRIC_SMR',
      outbox_id: record.outbox_id,
      read_set: readSet,
      write_set: writeSet,
      endorsements
    },
    { actorId: record.actor_id, parcelId: record.parcel_id }
  );

  return {
    ok: true,
    endorsements,
    readSet,
    writeSet,
    detail: `Endorsed by ${endorsements.map((e) => e.orgMspId).join(' + ')} at ReadSet version ${currentVersion}.`
  };
}

/**
 * Layer 3 Ordering Service step: moves endorsed outbox tx into ORDERED state.
 */
export async function orderOutboxTransaction(
  store: EventStore,
  record: OutboxRecord
): Promise<string> {
  const orderedTxId = await sha256Canonical({
    outboxId: record.outbox_id,
    idempotencyKey: record.idempotency_key,
    parcelId: record.parcel_id,
    readSet: record.read_set,
    writeSet: record.write_set,
    tick: store.getLogicalTick()
  });

  await store.append(
    {
      type: 'FABRIC_TX_ORDERED',
      layer: 'L3_FABRIC_SMR',
      outbox_id: record.outbox_id,
      ordered_tx_id: orderedTxId
    },
    { actorId: record.actor_id, parcelId: record.parcel_id }
  );

  return orderedTxId;
}

export interface CommitResult {
  readonly committed: boolean;
  readonly status: 'COMMITTED' | 'MVCC_CONFLICT' | 'IDEMPOTENT_ALREADY_COMMITTED';
  readonly block?: FabricBlock;
  readonly detail: string;
}

/**
 * Layer 3 Commit-Time MVCC Validation & Block Persistence.
 */
export async function commitOrderedOutboxTransaction(
  store: EventStore,
  outboxId: string
): Promise<CommitResult> {
  const state = store.getProjection();
  const record = state.outboxRecords[outboxId];
  if (!record || !record.write_set) {
    throw new Error(`Outbox record ${outboxId} is missing WriteSet for commit`);
  }

  // Idempotency guard on Fabric ledger
  const existingCommit = state.committedIdempotencyKeys[record.idempotency_key];
  if (existingCommit) {
    await store.append(
      {
        type: 'OUTBOX_IDEMPOTENT_RECONCILED',
        layer: 'L2_ZERO_TRUST_OUTBOX',
        outbox_id: record.outbox_id,
        idempotency_key: record.idempotency_key,
        committed_block_number: existingCommit.blockNumber,
        committed_tx_id: existingCommit.txId
      },
      { actorId: record.actor_id, parcelId: record.parcel_id }
    );
    return {
      committed: true,
      status: 'IDEMPOTENT_ALREADY_COMMITTED',
      detail: `Idempotency key ${record.idempotency_key} already committed in block #${existingCommit.blockNumber}.`
    };
  }

  // MVCC ReadSet validation against live World State version
  for (const readEntry of record.read_set) {
    const liveParcel = state.fabricWorldState[readEntry.parcelId];
    const liveVersion = liveParcel ? liveParcel.version : 0;
    if (liveVersion !== readEntry.version) {
      const detail = `MVCC_READ_CONFLICT on ${readEntry.parcelId}: tx read version ${readEntry.version}, but live World State is at version ${liveVersion}.`;
      await store.append(
        {
          type: 'FABRIC_TX_MVCC_CONFLICT',
          layer: 'L3_FABRIC_SMR',
          outbox_id: record.outbox_id,
          parcel_id: readEntry.parcelId,
          expected_version: readEntry.version,
          actual_version: liveVersion,
          detail
        },
        { actorId: record.actor_id, parcelId: record.parcel_id }
      );
      return {
        committed: false,
        status: 'MVCC_CONFLICT',
        detail
      };
    }
  }

  const tick = store.getLogicalTick();
  const prevBlock = state.fabricBlocks[state.fabricBlocks.length - 1];
  const blockNumber = state.fabricBlocks.length + 1;
  const previousBlockHash = prevBlock
    ? prevBlock.blockHash
    : '0000000000000000000000000000000000000000000000000000000000000000';
  const txId = record.ordered_tx_id ?? `tx-${blockNumber}-${record.outbox_id}`;

  const tx: FabricTransaction = {
    txId,
    outboxId: record.outbox_id,
    idempotencyKey: record.idempotency_key,
    parcelId: record.parcel_id,
    actorId: record.actor_id,
    signingKeyId: record.signing_key_id,
    readSet: record.read_set,
    writeSet: record.write_set,
    endorsements: record.endorsements,
    valid: true,
    validationCode: 'VALID',
    committedAtTick: tick
  };

  const dataHash = await sha256Canonical([tx]);
  const blockHash = await sha256Canonical({
    blockNumber,
    previousBlockHash,
    dataHash,
    committedAtTick: tick
  });

  const block: FabricBlock = {
    blockNumber,
    previousBlockHash,
    blockHash,
    dataHash,
    transactions: [tx],
    committedAtTick: tick
  };

  await store.append(
    {
      type: 'FABRIC_BLOCK_COMMITTED',
      layer: 'L3_FABRIC_SMR',
      outbox_id: record.outbox_id,
      idempotency_key: record.idempotency_key,
      block
    },
    { actorId: record.actor_id, parcelId: record.parcel_id }
  );

  return {
    committed: true,
    status: 'COMMITTED',
    block,
    detail: `Committed tx ${txId} in Block #${blockNumber} (parcel ${record.parcel_id} -> v${record.write_set.nextVersion}).`
  };
}
