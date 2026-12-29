import { pathToFileURL } from 'node:url';
import { buildServer } from './app.js';
import { loadServerConfig } from './config.js';
import { hashIdNonce, sha256Canonical, sha256Hex } from './crypto/realCrypto.js';
import { anchorCommittedBlocksToLayer5, generateServerAlibiProof, verifyServerAlibiProof } from './anchoring/merkleAnchorService.js';
import { persistDeedAndOutboxAtomically } from './fabric/outboxRepository.js';
import { PgOutboxRelayWorker } from './fabric/outboxWorker.js';
import { collectServerMetrics } from './telemetry/metrics.js';
import { recordThreatAndContain } from './zerotrust/containmentService.js';

export interface HighLoadBenchmarkReport {
  readonly elapsedMs: number;
  readonly sustainedTransfersSubmitted: number;
  readonly sustainedCommitted: number;
  readonly transfersPerSec: number;
  readonly latencyMs: {
    readonly p50Ms: number;
    readonly p95Ms: number;
    readonly maxMs: number;
  };
  readonly mvccRaceContenders: number;
  readonly mvccRaceWinners: number;
  readonly mvccRaceConflicts: number;
  readonly deadLettersVerified: number;
  readonly containmentBlockedOutbox: boolean;
  readonly rateLimitSaturationRequests: number;
  readonly rateLimitAcceptedCount: number;
  readonly rateLimitDropoffCount: number;
  readonly layer5AnchoredBlocks: number;
  readonly alibiVerified: boolean;
  readonly duplicateBlockTxIds: number;
  readonly committedBlocksTotal: number;
}

function percentile(sortedAsc: readonly number[], p: number): number {
  if (sortedAsc.length === 0) return 0;
  const idx = Math.min(
    sortedAsc.length - 1,
    Math.max(0, Math.ceil((p / 100) * sortedAsc.length) - 1)
  );
  return Number((sortedAsc[idx] ?? 0).toFixed(2));
}

export async function runHighLoadBenchmark(opts?: {
  readonly parcelCount?: number;
  readonly mvccContenders?: number;
  readonly workerConcurrency?: number;
}): Promise<HighLoadBenchmarkReport> {
  const startedMs = Date.now();
  const parcelCount = opts?.parcelCount ?? 24;
  const mvccContenders = opts?.mvccContenders ?? 8;
  const workerConcurrency = opts?.workerConcurrency ?? 4;

  const cfg = loadServerConfig({
    ...process.env,
    PGLITE_DATA_DIR: 'memory://',
    OUTBOX_POLL_INTERVAL_MS: '0',
    OUTBOX_JITTER_MS: '0',
    RATE_LIMIT_MAX_REQUESTS: '300'
  });
  const srv = await buildServer({ config: cfg });

  try {
    const regSwitch = await srv.app.inject({
      method: 'POST',
      url: '/api/sessions/switch',
      payload: { role: 'REGISTRAR' }
    });
    const regSess = regSwitch.json<{
      actorId: string;
      sessionId: string;
      keyId: string;
    }>();

    // 1. Register N parcels and submit N parallel transfers
    const batchParcelIds: string[] = [];
    for (let i = 1; i <= parcelCount; i++) {
      const parcelId = `BENCH-PARCEL-${String(i).padStart(3, '0')}`;
      batchParcelIds.push(parcelId);

      const ev = await srv.evidence.putEvidence({
        parcelId,
        surveyBoundaryGeoJson: {
          type: 'Polygon',
          coordinates: [
            [77.59 + i * 0.001, 12.97],
            [77.591 + i * 0.001, 12.97],
            [77.591 + i * 0.001, 12.971],
            [77.59 + i * 0.001, 12.971]
          ]
        },
        parcelAreaSqm: 1000 + i * 25,
        deedTitleText: `Benchmark Plot ${parcelId}`
      });

      const chalRes = await srv.app.inject({
        method: 'POST',
        url: '/api/challenges',
        payload: { sessionId: regSess.sessionId, actorId: regSess.actorId }
      });
      const chal = chalRes.json<{ challengeId: string; nonce: string }>();

      const regRes = await srv.app.inject({
        method: 'POST',
        url: '/api/parcels',
        payload: {
          parcelId,
          actorId: regSess.actorId,
          sessionId: regSess.sessionId,
          challengeId: chal.challengeId,
          nonce: chal.nonce,
          sessionBindingHash: hashIdNonce(regSess.actorId, chal.nonce),
          ownerDid: `did:bhumichitra:bench:${i}`,
          ownerLegalName: `Bench Holder ${i}`,
          surveyAreaSqm: 1000 + i * 25,
          evidenceCid: ev.evidenceCid,
          evidenceSha256: ev.sha256,
          surveyBoundaryHash: ev.surveyBoundaryHash
        }
      });
      if (regRes.statusCode !== 200) {
        throw new Error(`Failed registering ${parcelId}: ${regRes.payload}`);
      }
    }

    const transferLatenciesMs: number[] = [];
    await Promise.all(
      batchParcelIds.map(async (parcelId, idx) => {
        const t0 = performance.now();
        const outboxId = `bench-tx-${idx + 1}`;
        await persistDeedAndOutboxAtomically(srv.pool, {
          outboxId,
          idempotencyKey: `idem-${outboxId}`,
          parcelId,
          newDeedId: `deed-${outboxId}`,
          ownerSecretHash: sha256Hex(`OWNER_SECRET:bench-${idx}`),
          attributeRoot: sha256Canonical({ parcelId, idx }),
          blindingSalt: `salt-${outboxId}`,
          epoch: 2,
          attributeCommitments: {},
          attributes: { ...srv.seed.clearAttributes, parcelId },
          evidenceCid: srv.seed.clearAttributes.deedCid,
          evidenceSha256: sha256Hex(`EV:${parcelId}`),
          actorId: srv.seed.actorId,
          signingKeyId: srv.seed.actorKeyId,
          newOwnerCommitment: sha256Hex(`COMMIT:${outboxId}`),
          nullifierHex: sha256Hex(`NULLIFIER:${outboxId}`)
        });
        transferLatenciesMs.push(performance.now() - t0);
      })
    );

    const relayWorker = new PgOutboxRelayWorker({
      workerId: 'bench-relay',
      jitterMs: 5
    });
    const relayStart = performance.now();
    const batchSummary = await relayWorker.pollBatch(srv.pool, srv.ledger, {
      batchSize: parcelCount + 5,
      concurrency: workerConcurrency,
      faults: { endorsers: srv.seed.endorsers }
    });
    const relayElapsedSec = Math.max(0.001, (performance.now() - relayStart) / 1000);
    const sortedLatencies = [...transferLatenciesMs].sort((a, b) => a - b);

    // 2. Concurrent MVCC race on PARCEL-KA-101
    const raceIds: string[] = [];
    for (let c = 0; c < mvccContenders; c++) {
      const outboxId = `bench-mvcc-${c}`;
      raceIds.push(outboxId);
      await persistDeedAndOutboxAtomically(srv.pool, {
        outboxId,
        idempotencyKey: `idem-${outboxId}`,
        parcelId: srv.seed.parcelId,
        newDeedId: `deed-${outboxId}`,
        ownerSecretHash: sha256Hex(`OWNER_SECRET:mvcc-${c}`),
        attributeRoot: sha256Canonical({ mvcc: c }),
        blindingSalt: `salt-${outboxId}`,
        epoch: 2,
        attributeCommitments: {},
        attributes: srv.seed.clearAttributes,
        evidenceCid: srv.seed.clearAttributes.deedCid,
        evidenceSha256: sha256Hex(`EV-MVCC:${c}`),
        actorId: srv.seed.actorId,
        signingKeyId: srv.seed.actorKeyId,
        newOwnerCommitment: sha256Hex(`COMMIT:${outboxId}`),
        nullifierHex: sha256Hex(`NULLIFIER:${outboxId}`)
      });
    }

    await Promise.all(
      raceIds.map((id) =>
        relayWorker.endorseOnly(srv.pool, srv.ledger, id, srv.seed.endorsers)
      )
    );
    const raceCommits = await Promise.all(
      raceIds.map((id) => relayWorker.commitEndorsed(srv.pool, srv.ledger, id))
    );
    const mvccRaceWinners = raceCommits.filter(
      (r) => r.finalStatus === 'COMMITTED'
    ).length;
    const mvccRaceConflicts = raceCommits.filter(
      (r) => r.finalStatus === 'MVCC_CONFLICT'
    ).length;

    // 3. Layer 5 Merkle anchoring & alibi check
    const anchorRes = await anchorCommittedBlocksToLayer5(srv.pool, Date.now());
    const blocks = await srv.ledger.listBlocks();
    const txIdSet = new Set<string>();
    let duplicateBlockTxIds = 0;
    for (const b of blocks) {
      const txs = b.transactions as { txId: string }[];
      for (const t of txs) {
        if (txIdSet.has(t.txId)) duplicateBlockTxIds += 1;
        txIdSet.add(t.txId);
      }
    }

    const firstAnchorBlock = blocks[1];
    const targetTxId = (firstAnchorBlock?.transactions as { txId: string }[])?.[0]?.txId;
    const alibi = targetTxId
      ? await verifyServerAlibiProof(
          srv.pool,
          await generateServerAlibiProof(srv.pool, targetTxId),
          Date.now()
        )
      : { valid: false };

    // 4. Exhaust retries -> DEAD_LETTER
    const dlqId = 'bench-dlq-01';
    const dlqWorker = new PgOutboxRelayWorker({
      workerId: 'bench-dlq-worker',
      baseBackoffMs: 1,
      jitterMs: 0
    });
    await persistDeedAndOutboxAtomically(srv.pool, {
      outboxId: dlqId,
      idempotencyKey: `idem-${dlqId}`,
      parcelId: batchParcelIds[0]!,
      newDeedId: `deed-${dlqId}`,
      ownerSecretHash: sha256Hex('OWNER_SECRET:dlq'),
      attributeRoot: sha256Canonical({ dlq: true }),
      blindingSalt: `salt-${dlqId}`,
      epoch: 3,
      attributeCommitments: {},
      attributes: srv.seed.clearAttributes,
      evidenceCid: srv.seed.clearAttributes.deedCid,
      evidenceSha256: sha256Hex('EV:dlq'),
      actorId: srv.seed.actorId,
      signingKeyId: srv.seed.actorKeyId,
      newOwnerCommitment: sha256Hex(`COMMIT:${dlqId}`),
      nullifierHex: sha256Hex(`NULLIFIER:${dlqId}`)
    });
    for (let attempt = 1; attempt <= 3; attempt++) {
      await dlqWorker.processOutboxById(srv.pool, srv.ledger, dlqId, {
        transientOrdererFailure: true,
        endorsers: srv.seed.endorsers,
        nowMs: Date.now() + attempt * 1000
      });
    }

    // 5. Replay flood triggering quarantine and blocking dispatch
    await recordThreatAndContain(srv.pool, {
      threatType: 'REPLAY_BURST',
      actorId: 'actor:bench-attacker',
      parcelId: srv.seed.secondParcelId,
      weightOverride: 75,
      detail: 'High-load replay flood simulation'
    });
    const quarantinedOutboxId = 'bench-blocked-01';
    await persistDeedAndOutboxAtomically(srv.pool, {
      outboxId: quarantinedOutboxId,
      idempotencyKey: `idem-${quarantinedOutboxId}`,
      parcelId: srv.seed.secondParcelId,
      newDeedId: `deed-${quarantinedOutboxId}`,
      ownerSecretHash: sha256Hex('OWNER_SECRET:blocked'),
      attributeRoot: sha256Canonical({ blocked: true }),
      blindingSalt: `salt-${quarantinedOutboxId}`,
      epoch: 2,
      attributeCommitments: {},
      attributes: srv.seed.encumberedAttributes,
      evidenceCid: srv.seed.encumberedAttributes.deedCid,
      evidenceSha256: sha256Hex('EV:blocked'),
      actorId: srv.seed.actorId,
      signingKeyId: srv.seed.actorKeyId,
      newOwnerCommitment: sha256Hex(`COMMIT:${quarantinedOutboxId}`),
      nullifierHex: sha256Hex(`NULLIFIER:${quarantinedOutboxId}`)
    });
    const blockedRes = await relayWorker.processOutboxById(
      srv.pool,
      srv.ledger,
      quarantinedOutboxId,
      { endorsers: srv.seed.endorsers }
    );

    const metrics = await collectServerMetrics(srv.pool, startedMs);

    // 6. Saturation wave against a rate-limited server instance measuring graceful 429 drop-offs
    const satCfg = loadServerConfig({
      ...process.env,
      PGLITE_DATA_DIR: 'memory://',
      OUTBOX_POLL_INTERVAL_MS: '0',
      RATE_LIMIT_MAX_REQUESTS: '10',
      RATE_LIMIT_WINDOW_MS: '60000'
    });
    const satSrv = await buildServer({ config: satCfg });
    const satTotal = 25;
    let satAccepted = 0;
    let satDropped = 0;
    try {
      const satResults = await Promise.all(
        Array.from({ length: satTotal }, () =>
          satSrv.app.inject({ method: 'GET', url: '/api/health' })
        )
      );
      for (const r of satResults) {
        if (r.statusCode === 200) satAccepted += 1;
        else if (r.statusCode === 429) satDropped += 1;
      }
    } finally {
      await satSrv.close();
    }

    return {
      elapsedMs: Date.now() - startedMs,
      sustainedTransfersSubmitted: parcelCount,
      sustainedCommitted: batchSummary.committed,
      transfersPerSec: Number((batchSummary.committed / relayElapsedSec).toFixed(2)),
      latencyMs: {
        p50Ms: percentile(sortedLatencies, 50),
        p95Ms: percentile(sortedLatencies, 95),
        maxMs: percentile(sortedLatencies, 100)
      },
      mvccRaceContenders: mvccContenders,
      mvccRaceWinners,
      mvccRaceConflicts,
      deadLettersVerified: metrics.deadLetterTotal,
      containmentBlockedOutbox: blockedRes.blockedByContainment,
      rateLimitSaturationRequests: satTotal,
      rateLimitAcceptedCount: satAccepted,
      rateLimitDropoffCount: satDropped,
      layer5AnchoredBlocks: anchorRes
        ? anchorRes.to_block_number - anchorRes.from_block_number + 1
        : 0,
      alibiVerified: alibi.valid,
      duplicateBlockTxIds,
      committedBlocksTotal: metrics.committedBlocksTotal
    };
  } finally {
    await srv.close();
  }
}

const isEntrypoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntrypoint) {
  runHighLoadBenchmark()
    .then((report) => {
      console.log(JSON.stringify({ benchmark: 'bhumi-chitra-high-load', ...report }, null, 2));
      if (
        report.sustainedCommitted !== report.sustainedTransfersSubmitted ||
        report.mvccRaceWinners !== 1 ||
        report.duplicateBlockTxIds !== 0
      ) {
        process.exitCode = 1;
      }
    })
    .catch((err) => {
      console.error('Benchmark failed:', err);
      process.exitCode = 1;
    });
}
