import { sha256Canonical, sha256Hex } from '../../crypto/hash';
import {
  commitOrderedOutboxTransaction,
  endorseOutboxTransaction,
  orderOutboxTransaction
} from '../../fabric/fabricSmr';
import {
  DEFAULT_X509_ENDORSERS,
  OutboxRelayWorker,
  persistDeedMutationWithOutbox
} from '../../fabric/outbox';
import type { EventStore } from '../../store/eventStore';
import type { WorkbenchBootstrapContext } from '../../store/scenarios';
import {
  digestChip,
  escapeHtml,
  formatOutboxStatusBadge
} from '../html';

export interface OutboxPanelLiveOps {
  readonly selectedParcelId?: string;
  readonly onSubmitTransfer?: (
    parcelId: string,
    newOwnerLegalName: string
  ) => Promise<void>;
  readonly onPollOutbox?: (opts?: {
    readonly crashAfterPhase?: 'DISPATCHING' | 'ENDORSED' | 'ORDERED';
    readonly transientOrdererFailure?: boolean;
    readonly useIdemixEndorser?: boolean;
  }) => Promise<void>;
  readonly onInjectCrash?: (parcelId: string) => Promise<void>;
  readonly onInjectMvccRace?: (parcelId: string) => Promise<void>;
  readonly onInjectEndorseFail?: (parcelId: string) => Promise<void>;
  readonly onInjectBackoff?: (parcelId: string) => Promise<void>;
}

export function renderOutboxFabricPanel(
  container: HTMLElement,
  store: EventStore,
  getCtx: () => WorkbenchBootstrapContext,
  liveOps?: OutboxPanelLiveOps
): void {
  const state = store.getProjection();
  const targetParcelId = liveOps?.selectedParcelId ?? getCtx().parcelId;
  const records = Object.values(state.outboxRecords).sort(
    (a, b) => b.created_at_tick - a.created_at_tick
  );

  const summaryRows = records
    .map(
      (r) => `<tr>
        <td><strong>${escapeHtml(r.parcel_id)}</strong></td>
        <td class="mono">${escapeHtml(r.outbox_id)}</td>
        <td>${formatOutboxStatusBadge(r.status)}</td>
        <td>${escapeHtml(r.last_error_detail ?? (r.committed_block_number ? `Settled in Ledger Block #${r.committed_block_number}` : 'Queued for settlement'))}</td>
      </tr>`
    )
    .join('');

  const technicalOutboxRows = records
    .map(
      (r) => `<tr>
        <td class="mono">${escapeHtml(r.outbox_id)}</td>
        <td class="mono">${escapeHtml(r.idempotency_key)}</td>
        <td class="mono">${escapeHtml(r.parcel_id)}</td>
        <td>${digestChip(r.payload_hash)}</td>
        <td>${digestChip(r.evidence_cid)}</td>
        <td class="mono">${r.attempt_count}/${r.max_attempts}</td>
        <td class="mono">${r.lease_expires_at ?? '—'}</td>
        <td class="mono">${escapeHtml(r.status)}</td>
        <td class="mono">${escapeHtml(r.last_error_detail ?? (r.committed_block_number ? `Block #${r.committed_block_number}` : 'Ready'))}</td>
      </tr>`
    )
    .join('');

  const worldRows = Object.values(state.fabricWorldState)
    .map(
      (p) => `<tr>
        <td class="mono">${escapeHtml(p.parcelId)}</td>
        <td class="mono">v${p.version}</td>
        <td>${digestChip(p.ownerCommitment)}</td>
        <td class="mono">Block #${p.lastBlockNumber}</td>
        <td>${digestChip(p.evidenceCid)}</td>
      </tr>`
    )
    .join('');

  const blockRows = [...state.fabricBlocks]
    .reverse()
    .slice(0, 6)
    .map(
      (b) => `<tr>
        <td class="mono">#${b.blockNumber}</td>
        <td>${digestChip(b.blockHash)}</td>
        <td class="mono">${escapeHtml(b.transactions.map((t) => t.txId).join(', '))}</td>
        <td class="mono">tick ${b.committedAtTick}</td>
      </tr>`
    )
    .join('');

  container.innerHTML = `
    <section class="card" data-testid="panel-outbox">
      <div class="card-header">
        <div>
          <h2>Title Transfer &amp; Settlement Queue</h2>
          <div class="card-subtitle">Atomic deed mutation staging with idempotency, version conflict protection, and crash recovery.</div>
        </div>
        <span class="card-subtitle">${records.length} Transfer(s)</span>
      </div>

      <div class="controls-row">
        <span class="telemetry-chip">Target Parcel: <strong>${escapeHtml(targetParcelId)}</strong></span>
        <label class="check-label" for="transfer-new-owner-input">Transferee:
          <input type="text" id="transfer-new-owner-input" data-testid="transfer-new-owner-input" value="Meera Krishnan" style="padding:6px 10px;border-radius:8px;border:1px solid var(--border-strong);background:var(--surface);color:var(--text);font-size:0.82rem;" />
        </label>
        <button type="button" class="primary" id="outbox-queue-btn" data-testid="outbox-queue-btn">Initiate Title Transfer</button>
        <button type="button" id="outbox-poll-btn" data-testid="outbox-poll-btn">Process Pending Settlements</button>
      </div>

      <div class="table-wrapper" role="region" tabindex="0" aria-label="Title transfer settlement summary">
        <table class="data-table">
          <thead><tr><th scope="col">Parcel</th><th scope="col">Transfer ID</th><th scope="col">Settlement Status</th><th scope="col">Details</th></tr></thead>
          <tbody>${summaryRows || '<tr><td colspan="4" class="card-subtitle">No pending or completed title transfers yet.</td></tr>'}</tbody>
        </table>
      </div>

      <details class="progressive-drawer" data-testid="outbox-crypto-details">
        <summary>Cryptographic Proof &amp; Ledger Details (Outbox State Machine, World State &amp; Blocks)</summary>
        <div class="table-wrapper" role="region" tabindex="0" aria-label="Technical outbox queue" style="margin-top:8px;margin-bottom:12px;">
          <table class="data-table" data-testid="outbox-table">
            <thead>
              <tr>
                <th scope="col">outbox_id</th>
                <th scope="col">idempotency_key</th>
                <th scope="col">parcel_id</th>
                <th scope="col">payload_hash</th>
                <th scope="col">evidence_cid</th>
                <th scope="col">attempts</th>
                <th scope="col">lease_expires_at</th>
                <th scope="col">status</th>
                <th scope="col">diagnostic</th>
              </tr>
            </thead>
            <tbody>${technicalOutboxRows || '<tr><td colspan="9" class="mono">No outbox records yet.</td></tr>'}</tbody>
          </table>
        </div>

        <div class="split-2" style="margin-bottom:0;">
          <div>
            <h3 style="margin:0 0 8px;font-size:0.88rem;">Layer 3 Fabric World State (MVCC Versions)</h3>
            <div class="table-wrapper" role="region" tabindex="0" aria-label="Layer 3 Fabric world state">
              <table class="data-table" data-testid="fabric-world-table">
                <thead><tr><th scope="col">Parcel</th><th scope="col">Version</th><th scope="col">Owner Commitment</th><th scope="col">Block</th><th scope="col">Evidence CID</th></tr></thead>
                <tbody>${worldRows}</tbody>
              </table>
            </div>
          </div>
          <div>
            <h3 style="margin:0 0 8px;font-size:0.88rem;">Committed Fabric Blocks</h3>
            <div class="table-wrapper" role="region" tabindex="0" aria-label="Committed Fabric blocks">
              <table class="data-table" data-testid="fabric-blocks-table">
                <thead><tr><th scope="col">Block</th><th scope="col">Block Hash</th><th scope="col">Transactions</th><th scope="col">Commit Tick</th></tr></thead>
                <tbody>${blockRows}</tbody>
              </table>
            </div>
          </div>
        </div>
      </details>

      <details class="progressive-drawer" data-testid="outbox-fault-drawer">
        <summary>Relay Stepper &amp; SMR Fault Injectors (Crash, MVCC Race, Endorsement Fault, Backoff)</summary>
        <div class="controls-row" style="margin-top:8px;margin-bottom:0;">
          <button type="button" id="outbox-tick-btn" data-testid="outbox-tick-btn">Advance Clock (+5) &amp; Recover</button>
          <button type="button" class="warn" id="outbox-crash-btn" data-testid="outbox-crash-btn">Inject Mid-Dispatch Crash</button>
          <button type="button" class="danger" id="outbox-mvcc-btn" data-testid="outbox-mvcc-btn">Inject Concurrent MVCC Race</button>
          <button type="button" class="danger" id="outbox-endorse-fail-btn" data-testid="outbox-endorse-fail-btn">Inject Idemix Endorsement Fault</button>
          <button type="button" class="warn" id="outbox-backoff-btn" data-testid="outbox-backoff-btn">Inject Orderer Backoff</button>
        </div>
      </details>
    </section>
  `;

  container.querySelector('#outbox-queue-btn')?.addEventListener('click', async () => {
    const newOwnerName =
      container.querySelector<HTMLInputElement>('#transfer-new-owner-input')?.value.trim() ||
      'Meera Krishnan';
    if (liveOps?.onSubmitTransfer) {
      await liveOps.onSubmitTransfer(targetParcelId, newOwnerName);
      return;
    }
    store.advanceTick(1);
    const ctx = getCtx();
    const seq = store.getProjection().lastSeq + 1;
    await persistDeedMutationWithOutbox(store, {
      outbox_id: `outbox-ui-${seq}`,
      idempotency_key: `idem-ui-${seq}`,
      parcel_id: targetParcelId,
      payload_hash: await sha256Canonical({ parcelId: targetParcelId, seq, newOwnerName }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex(`OWNER:ui-${seq}`),
      nullifier_hex: await sha256Hex(`NULLIFIER:ui-${seq}`)
    });
  });

  container.querySelector('#outbox-poll-btn')?.addEventListener('click', async () => {
    if (liveOps?.onPollOutbox) {
      await liveOps.onPollOutbox();
      return;
    }
    const worker = new OutboxRelayWorker({ workerId: 'relay-ui-worker' });
    await worker.pollAndProcessReady(store);
  });

  container.querySelector('#outbox-tick-btn')?.addEventListener('click', async () => {
    if (liveOps?.onPollOutbox) {
      await liveOps.onPollOutbox();
      return;
    }
    store.advanceTick(5);
    const worker = new OutboxRelayWorker({ workerId: 'relay-ui-recovery' });
    await worker.pollAndProcessReady(store);
  });

  container.querySelector('#outbox-crash-btn')?.addEventListener('click', async () => {
    if (liveOps?.onInjectCrash) {
      await liveOps.onInjectCrash(targetParcelId);
      return;
    }
    store.advanceTick(1);
    const ctx = getCtx();
    const seq = store.getProjection().lastSeq + 1;
    const outboxId = `outbox-crash-${seq}`;
    await persistDeedMutationWithOutbox(store, {
      outbox_id: outboxId,
      idempotency_key: `idem-crash-${seq}`,
      parcel_id: ctx.parcelId,
      payload_hash: await sha256Canonical({ parcelId: ctx.parcelId, crash: seq }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex(`OWNER:crash-${seq}`),
      nullifier_hex: await sha256Hex(`NULLIFIER:crash-${seq}`)
    });
    const crashingWorker = new OutboxRelayWorker({
      workerId: 'worker-crash-A',
      leaseDurationTicks: 4
    });
    await crashingWorker.processRecord(store, outboxId, {
      crashAfterPhase: 'DISPATCHING'
    });
  });

  container.querySelector('#outbox-mvcc-btn')?.addEventListener('click', async () => {
    if (liveOps?.onInjectMvccRace) {
      await liveOps.onInjectMvccRace(targetParcelId);
      return;
    }
    store.advanceTick(1);
    const ctx = getCtx();
    const seq = store.getProjection().lastSeq + 1;
    const winId = `outbox-mvcc-win-${seq}`;
    const loseId = `outbox-mvcc-lose-${seq}`;

    await persistDeedMutationWithOutbox(store, {
      outbox_id: winId,
      idempotency_key: `idem-mvcc-win-${seq}`,
      parcel_id: ctx.parcelId,
      payload_hash: await sha256Canonical({ seq, branch: 'winner' }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex(`OWNER:win-${seq}`),
      nullifier_hex: await sha256Hex(`NULLIFIER:win-${seq}`)
    });
    await persistDeedMutationWithOutbox(store, {
      outbox_id: loseId,
      idempotency_key: `idem-mvcc-lose-${seq}`,
      parcel_id: ctx.parcelId,
      payload_hash: await sha256Canonical({ seq, branch: 'loser' }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex(`OWNER:lose-${seq}`),
      nullifier_hex: await sha256Hex(`NULLIFIER:lose-${seq}`)
    });

    await endorseOutboxTransaction(
      store,
      store.getProjection().outboxRecords[winId]!,
      DEFAULT_X509_ENDORSERS
    );
    await endorseOutboxTransaction(
      store,
      store.getProjection().outboxRecords[loseId]!,
      DEFAULT_X509_ENDORSERS
    );
    await orderOutboxTransaction(store, store.getProjection().outboxRecords[winId]!);
    await orderOutboxTransaction(store, store.getProjection().outboxRecords[loseId]!);

    await commitOrderedOutboxTransaction(store, winId);
    await commitOrderedOutboxTransaction(store, loseId);
  });

  container
    .querySelector('#outbox-endorse-fail-btn')
    ?.addEventListener('click', async () => {
      if (liveOps?.onInjectEndorseFail) {
        await liveOps.onInjectEndorseFail(targetParcelId);
        return;
      }
      store.advanceTick(1);
      const ctx = getCtx();
      const seq = store.getProjection().lastSeq + 1;
      const outboxId = `outbox-idemix-err-${seq}`;
      await persistDeedMutationWithOutbox(store, {
        outbox_id: outboxId,
        idempotency_key: `idem-idemix-err-${seq}`,
        parcel_id: ctx.parcelId,
        payload_hash: await sha256Canonical({ seq, fault: 'idemix' }),
        evidence_cid: ctx.bundle.attributes.deedCid,
        actor_id: ctx.actorId,
        signing_key_id: ctx.actorKeyId,
        new_owner_commitment: await sha256Hex(`OWNER:idemix-${seq}`),
        nullifier_hex: await sha256Hex(`NULLIFIER:idemix-${seq}`)
      });
      const worker = new OutboxRelayWorker({ workerId: 'worker-endorse-fault' });
      await worker.processRecord(store, outboxId, {
        customEndorsers: [
          {
            orgMspId: 'CitizenIdemixMSP',
            keyId: 'key-citizen-idemix-v1',
            mspIdentityType: 'IDEMIX_MSP'
          }
        ]
      });
    });

  container.querySelector('#outbox-backoff-btn')?.addEventListener('click', async () => {
    if (liveOps?.onInjectBackoff) {
      await liveOps.onInjectBackoff(targetParcelId);
      return;
    }
    store.advanceTick(1);
    const ctx = getCtx();
    const seq = store.getProjection().lastSeq + 1;
    const outboxId = `outbox-backoff-${seq}`;
    await persistDeedMutationWithOutbox(store, {
      outbox_id: outboxId,
      idempotency_key: `idem-backoff-${seq}`,
      parcel_id: ctx.parcelId,
      payload_hash: await sha256Canonical({ seq, fault: 'backoff' }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex(`OWNER:backoff-${seq}`),
      nullifier_hex: await sha256Hex(`NULLIFIER:backoff-${seq}`)
    });
    const worker = new OutboxRelayWorker({
      workerId: 'worker-backoff',
      baseBackoffTicks: 3
    });
    await worker.processRecord(store, outboxId, {
      transientOrdererFailure: true
    });
  });
}
