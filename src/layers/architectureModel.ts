import type { ArchitectureLayerId } from '../domain/types';
import type { WorkbenchState } from '../store/projections';

export interface LayerBoundaryInspection {
  readonly layerId: ArchitectureLayerId;
  readonly layerNumber: 1 | 2 | 3 | 4 | 5;
  readonly title: string;
  readonly boundaryContract: string;
  readonly metricsSummary: string;
  readonly invariantStatus: string;
}

/**
 * Derive live Layer 1–5 architecture boundary inspection directly from the EventStore projection.
 */
export function inspectArchitectureLayers(
  state: WorkbenchState
): readonly LayerBoundaryInspection[] {
  const keys = Object.values(state.custodyKeys);
  const activeKeys = keys.filter((k) => k.status === 'ACTIVE').length;
  const revokedKeys = keys.filter((k) => k.status === 'COMPROMISED_REVOKED').length;
  const rotatedKeys = keys.filter((k) => k.status === 'ROTATED').length;

  const outboxList = Object.values(state.outboxRecords);
  const committedOutbox = outboxList.filter((o) => o.status === 'COMMITTED').length;
  const mvccConflicts = outboxList.filter((o) => o.status === 'MVCC_CONFLICT').length;
  const frozenParcels = Object.values(state.parcelLockStates).filter(
    (s) => s === 'FROZEN_CONTAINMENT'
  ).length;

  const idemixBlockedEndorsements = state.idemixBoundaryChecks.filter(
    (c) => !c.allowed
  ).length;
  const tamperedEvidence = Object.values(state.offChainEvidence).filter(
    (e) => e.tampered
  ).length;

  return [
    {
      layerId: 'L1_CLIENT_EDGE',
      layerNumber: 1,
      title: 'Layer 1 — Client / Role Edge',
      boundaryContract:
        'Assembles DIDs/VCs, off-chain CID/SHA-256 evidence, Hash(ID || nonce) challenge responses, and Idemix unlinkable presentations (ou/role disclosed; Enrollment ID & Revocation Handle hidden).',
      metricsSummary: `${Object.keys(state.didDocuments).length} DIDs · ${Object.keys(state.verifiableCredentials).length} VCs · ${Object.keys(state.offChainEvidence).length} Evidence CIDs`,
      invariantStatus:
        tamperedEvidence > 0
          ? `${tamperedEvidence} tampered off-chain artifact(s) flagged`
          : 'All off-chain CIDs integrity-clean'
    },
    {
      layerId: 'L2_ZERO_TRUST_OUTBOX',
      layerNumber: 2,
      title: 'Layer 2 — Zero-Trust Gateway, ZK Verifier & Outbox',
      boundaryContract:
        'Enforces NIST SP 800-207 continuous PDP/PEP, threat scoring (40/70/90), custom ZK commitments/nullifiers/masks, and atomic Transactional Outbox delivery.',
      metricsSummary: `${state.pdpDecisions.length} PDP checks · ${state.zkTraces.length} ZK traces · ${Object.keys(state.spentNullifiers).length} spent nullifiers · ${outboxList.length} outbox`,
      invariantStatus:
        frozenParcels > 0
          ? `${frozenParcels} parcel(s) in FROZEN_CONTAINMENT`
          : 'Zero-Trust gateway nominal'
    },
    {
      layerId: 'L3_FABRIC_SMR',
      layerNumber: 3,
      title: 'Layer 3 — Hyperledger Fabric SMR',
      boundaryContract:
        'Permissioned SMR execution: X.509/MSP endorsement & chaincode lifecycle approval only (Idemix endorsement rejected), ReadSet/WriteSet simulation, ordering, and MVCC commit validation.',
      metricsSummary: `${state.fabricBlocks.length} blocks · ${Object.keys(state.fabricWorldState).length} parcels · ${committedOutbox} committed · ${mvccConflicts} MVCC conflicts`,
      invariantStatus:
        idemixBlockedEndorsements > 0
          ? `Idemix boundary enforced (${idemixBlockedEndorsements} blocked)`
          : 'X.509/MSP endorsement policy active'
    },
    {
      layerId: 'L4_KEY_CUSTODY_MSP',
      layerNumber: 4,
      title: 'Layer 4 — Key Custody, MSP Identity & Revocation',
      boundaryContract:
        'Split/threshold M-of-N key custody, key rotation with historical validity windows, compromise revocation, and dual-custodian recovery.',
      metricsSummary: `${activeKeys} active · ${rotatedKeys} rotated · ${revokedKeys} compromised/revoked · ${Object.keys(state.thresholdProposals).length} threshold proposals`,
      invariantStatus:
        revokedKeys > 0
          ? `${revokedKeys} compromised key(s) blocked from new ops`
          : 'All custody keys healthy'
    },
    {
      layerId: 'L5_MERKLE_ANCHOR',
      layerNumber: 5,
      title: 'Layer 5 — External Immutable Merkle Anchor',
      boundaryContract:
        'Decoupled external Merkle root checkpoints over committed Layer 3 block hashes; supports elapsed-time & alibi proofs after Layer 4 key rotation or compromise (arXiv:2103.03209v1).',
      metricsSummary: `${state.layer5Anchors.length} Merkle anchors · ${state.alibiVerifications.length} alibi checks`,
      invariantStatus:
        state.layer5Anchors.length > 0
          ? `Latest root: ${state.layer5Anchors[state.layer5Anchors.length - 1]!.merkleRoot.slice(0, 14)}...`
          : 'Awaiting first Merkle checkpoint'
    }
  ];
}
