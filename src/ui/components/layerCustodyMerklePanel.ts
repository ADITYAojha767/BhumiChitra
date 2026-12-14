import { inspectArchitectureLayers } from '../../layers/architectureModel';
import {
  revokeCompromisedKey,
  rotateCustodyKey
} from '../../layers/layer4KeyCustody';
import {
  anchorCommittedBlocks,
  generateAlibiProof,
  verifyAlibiProof
} from '../../layers/layer5Anchoring';
import type { EventStore } from '../../store/eventStore';
import type { WorkbenchBootstrapContext } from '../../store/scenarios';
import {
  digestChip,
  escapeHtml,
  layerBadge,
  layerClass,
  statusPill
} from '../html';

import type { AlibiVerificationResult } from '../../domain/types';

export interface LayerCustodyLiveOps {
  readonly recentAlibiResults?: readonly AlibiVerificationResult[];
  readonly onAnchor?: () => Promise<void>;
  readonly onRotateKey?: () => Promise<void>;
  readonly onCompromiseKey?: () => Promise<void>;
  readonly onVerifyAlibi?: () => Promise<void>;
}

export function renderLayerCustodyMerklePanel(
  container: HTMLElement,
  store: EventStore,
  getCtx: () => WorkbenchBootstrapContext,
  liveOps?: LayerCustodyLiveOps
): void {
  const state = store.getProjection();
  const layers = inspectArchitectureLayers(state);
  const keys = Object.values(state.custodyKeys);
  const activeCount = keys.filter((k) => k.status === 'ACTIVE').length;
  const revokedCount = keys.filter((k) => k.status === 'COMPROMISED_REVOKED').length;
  const alibis =
    liveOps?.recentAlibiResults && liveOps.recentAlibiResults.length > 0
      ? liveOps.recentAlibiResults
      : state.alibiVerifications;
  const latestAlibi = alibis[alibis.length - 1];

  const layerCards = layers
    .map(
      (l) => `<div class="layer-card ${layerClass(l.layerId)}">
        <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;align-items:center;">
          <span>${layerBadge(l.layerId)} <strong>${escapeHtml(l.title)}</strong></span>
          ${statusPill(l.invariantStatus, 'info')}
        </div>
        <div class="mono" style="margin-top:5px;color:var(--muted);">${escapeHtml(l.boundaryContract)}</div>
        <div class="mono" style="margin-top:4px;">${escapeHtml(l.metricsSummary)}</div>
      </div>`
    )
    .join('');

  const keyRows = keys
    .map(
      (k) => `<tr>
        <td class="mono">${escapeHtml(k.keyId)}</td>
        <td class="mono">${escapeHtml(k.custodyRole)}</td>
        <td class="mono">${escapeHtml(k.mspIdentityType)}</td>
        <td>${statusPill(
          k.status,
          k.status === 'ACTIVE'
            ? 'ok'
            : k.status === 'ROTATED'
              ? 'warn'
              : 'danger'
        )}</td>
        <td class="mono">validFrom=${k.validFromTick}${k.rotatedAtTick !== undefined ? ` rotated=${k.rotatedAtTick}` : ''}${k.compromisedAtTick !== undefined ? ` compromised=${k.compromisedAtTick}` : ''}</td>
      </tr>`
    )
    .join('');

  const anchorRows = [...state.layer5Anchors]
    .reverse()
    .map(
      (a) => `<tr>
        <td class="mono">${escapeHtml(a.anchorId)}</td>
        <td class="mono">Blocks #${a.fromBlockNumber}..#${a.toBlockNumber}</td>
        <td>${digestChip(a.merkleRoot)}</td>
        <td class="mono">tick ${a.anchoredAtTick}</td>
      </tr>`
    )
    .join('');

  const alibiRows = [...alibis]
    .reverse()
    .map(
      (v) => `<tr>
        <td>${digestChip(v.txId)}</td>
        <td>${v.valid ? statusPill('ALIBI_PROVEN', 'ok') : statusPill('ALIBI_REJECTED', 'danger')}</td>
        <td class="mono">${escapeHtml(v.keyStatusAtVerification)}</td>
        <td class="mono">${escapeHtml(v.checks.map((c) => `${c.name}: ${c.passed ? 'PASS' : 'FAIL'}`).join(' | '))}</td>
      </tr>`
    )
    .join('');

  container.innerHTML = `
    <section class="card" data-testid="panel-custody">
      <div class="card-header">
        <div>
          <h2>External Timestamp Anchoring &amp; Key Custody</h2>
          <div class="card-subtitle">Decoupled Layer 5 Merkle checkpoints keep historical deeds provable even after signing keys rotate or are revoked.</div>
        </div>
        <div>
          ${
            latestAlibi
              ? latestAlibi.valid
                ? statusPill('Historical Alibi Verified', 'ok')
                : statusPill('Alibi Rejected', 'danger')
              : statusPill(`${state.layer5Anchors.length} Anchor(s)`, 'info')
          }
        </div>
      </div>

      <div class="kpi-grid" style="margin-bottom:14px;">
        <div class="kpi-card">
          <div class="kpi-label">Active Custody Keys</div>
          <div class="kpi-value">${activeCount}</div>
          <div class="kpi-sub">${revokedCount} Revoked / Compromised</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Layer 5 Anchors</div>
          <div class="kpi-value">${state.layer5Anchors.length}</div>
          <div class="kpi-sub">${state.fabricBlocks.length} Ledger Blocks</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Alibi Checks Run</div>
          <div class="kpi-value">${alibis.length}</div>
          <div class="kpi-sub">${latestAlibi ? `Key now: ${latestAlibi.keyStatusAtVerification}` : 'Ready to verify'}</div>
        </div>
      </div>

      <div class="controls-row">
        <button type="button" class="primary" id="l5-anchor-btn" data-testid="l5-anchor-btn">Anchor Committed Blocks to Layer 5</button>
        <button type="button" id="l5-verify-alibi-btn" data-testid="l5-verify-alibi-btn">Verify Latest Anchored Deed Alibi</button>
      </div>

      <details class="progressive-drawer" data-testid="l5-crypto-details">
        <summary>Cryptographic Proof &amp; Ledger Details (L1–L5 Boundaries, Key Timelines, Merkle Roots &amp; Alibi Checks)</summary>
        <div class="controls-row" style="margin-top:8px;">
          <button type="button" class="warn" id="l4-rotate-key-btn" data-testid="l4-rotate-key-btn">Rotate Primary Signer Key</button>
          <button type="button" class="danger" id="l4-compromise-key-btn" data-testid="l4-compromise-key-btn">Compromise &amp; Revoke Primary Key</button>
        </div>

        ${layerCards}

        <div class="split-2" style="margin-top:12px;">
          <div>
            <h3 style="margin:0 0 8px;font-size:0.88rem;">Layer 4 Custody Keys &amp; Validity Windows</h3>
            <div class="table-wrapper" role="region" tabindex="0" aria-label="Layer 4 custody keys">
              <table class="data-table" data-testid="l4-keys-table">
                <thead><tr><th scope="col">Key ID</th><th scope="col">Custody Role</th><th scope="col">MSP</th><th scope="col">Status</th><th scope="col">Timeline</th></tr></thead>
                <tbody>${keyRows}</tbody>
              </table>
            </div>
          </div>

          <div>
            <h3 style="margin:0 0 8px;font-size:0.88rem;">Layer 5 External Merkle Anchors</h3>
            <div class="table-wrapper" role="region" tabindex="0" aria-label="Layer 5 Merkle anchors">
              <table class="data-table" data-testid="l5-anchors-table">
                <thead><tr><th scope="col">Anchor ID</th><th scope="col">Range</th><th scope="col">Merkle Root</th><th scope="col">Anchor Tick</th></tr></thead>
                <tbody>${anchorRows || '<tr><td colspan="4" class="mono">No Layer 5 Merkle anchors committed yet.</td></tr>'}</tbody>
              </table>
            </div>
          </div>
        </div>

        <h3 style="margin:12px 0 8px;font-size:0.88rem;">Post-Compromise / Post-Rotation Alibi Verifications</h3>
        <div class="table-wrapper" role="region" tabindex="0" aria-label="Layer 5 alibi verifications">
          <table class="data-table" data-testid="l5-alibi-table">
            <thead><tr><th scope="col">Tx ID</th><th scope="col">Alibi Verdict</th><th scope="col">Key Status Now</th><th scope="col">Check Breakdown</th></tr></thead>
            <tbody>${alibiRows || '<tr><td colspan="4" class="mono">No alibi proofs evaluated yet.</td></tr>'}</tbody>
          </table>
        </div>
      </details>
    </section>
  `;

  container.querySelector('#l5-anchor-btn')?.addEventListener('click', async () => {
    if (liveOps?.onAnchor) {
      await liveOps.onAnchor();
      return;
    }
    store.advanceTick(1);
    const st = store.getProjection();
    const lastAnchored =
      st.layer5Anchors[st.layer5Anchors.length - 1]?.toBlockNumber ?? 0;
    const maxBlock = st.fabricBlocks[st.fabricBlocks.length - 1]?.blockNumber ?? 0;
    if (maxBlock > lastAnchored) {
      await anchorCommittedBlocks(store);
    }
  });

  container.querySelector('#l4-rotate-key-btn')?.addEventListener('click', async () => {
    if (liveOps?.onRotateKey) {
      await liveOps.onRotateKey();
      return;
    }
    store.advanceTick(1);
    const c = getCtx();
    const activeForActor = Object.values(store.getProjection().custodyKeys).find(
      (k) => k.ownerActorId === c.actorId && k.status === 'ACTIVE'
    );
    if (activeForActor) {
      await rotateCustodyKey(store, {
        oldKeyId: activeForActor.keyId,
        newKeyId: `${c.actorKeyId}-rot-${store.getProjection().lastSeq + 1}`
      });
    }
  });

  container
    .querySelector('#l4-compromise-key-btn')
    ?.addEventListener('click', async () => {
      if (liveOps?.onCompromiseKey) {
        await liveOps.onCompromiseKey();
        return;
      }
      store.advanceTick(1);
      const c = getCtx();
      const targetKey = store.getProjection().custodyKeys[c.actorKeyId];
      if (targetKey && targetKey.status === 'ACTIVE') {
        await revokeCompromisedKey(store, {
          keyId: targetKey.keyId,
          compromisedAtTick: store.getLogicalTick(),
          reason: 'Operator-triggered HSM compromise & revocation'
        });
      }
    });

  container.querySelector('#l5-verify-alibi-btn')?.addEventListener('click', async () => {
    if (liveOps?.onVerifyAlibi) {
      await liveOps.onVerifyAlibi();
      return;
    }
    store.advanceTick(1);
    const st = store.getProjection();
    const latestAnchor = st.layer5Anchors[st.layer5Anchors.length - 1];
    if (!latestAnchor) {
      return;
    }
    const anchoredBlock = st.fabricBlocks.find(
      (b) => b.blockNumber === latestAnchor.toBlockNumber
    );
    const tx = anchoredBlock?.transactions[0];
    if (!tx) {
      return;
    }
    const proof = await generateAlibiProof(store, tx.txId);
    await verifyAlibiProof(store, proof);
  });
}
