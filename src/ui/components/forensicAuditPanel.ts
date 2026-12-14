import type { ArchitectureLayerId } from '../../domain/types';
import type { EventStore } from '../../store/eventStore';
import { digestChip, escapeHtml, layerBadge } from '../html';

export interface ForensicFilterState {
  layerFilter: ArchitectureLayerId | 'ALL';
  lastParityCheck: string;
}

export function createInitialForensicFilter(): ForensicFilterState {
  return {
    layerFilter: 'ALL',
    lastParityCheck: 'Not run yet'
  };
}

export interface ForensicPanelLiveOps {
  readonly onVerifyChain?: () => Promise<string>;
}

export function renderForensicAuditPanel(
  container: HTMLElement,
  store: EventStore,
  filterState: ForensicFilterState,
  liveOps?: ForensicPanelLiveOps
): void {
  const events = store.getEvents();
  const filtered =
    filterState.layerFilter === 'ALL'
      ? events
      : events.filter((e) => e.layer === filterState.layerFilter);

  const rows = [...filtered]
    .reverse()
    .slice(0, 60)
    .map((ev) => {
      const { seq, logicalTick, prevEventHash, eventHash, layer, type, ...rest } = ev;
      return `<tr>
        <td class="mono">#${seq}</td>
        <td class="mono">t=${logicalTick}</td>
        <td>${layerBadge(layer)}</td>
        <td class="mono">${escapeHtml(type)}</td>
        <td>
          <details class="digest-details">
            <summary>Inspect Hashes &amp; JSON</summary>
            <div style="margin-top:6px;">
              ${digestChip(prevEventHash, 'prev')}
              <div style="margin-top:3px;">${digestChip(eventHash, 'curr')}</div>
              <pre class="json-box">${escapeHtml(JSON.stringify(rest, null, 2))}</pre>
            </div>
          </details>
        </td>
      </tr>`;
    })
    .join('');

  container.innerHTML = `
    <section class="card" data-testid="panel-audit">
      <div class="card-header">
        <div>
          <h2>Chronological Audit &amp; Integrity Log</h2>
          <div class="card-subtitle">Immutable event-sourced history with unbroken hash chaining and genesis replay verification.</div>
        </div>
        <span class="card-subtitle">${filtered.length} Event(s)</span>
      </div>

      <div class="controls-row">
        <label class="check-label" for="audit-layer-filter">Filter by Layer:
          <select id="audit-layer-filter" data-testid="audit-layer-filter">
            <option value="ALL" ${filterState.layerFilter === 'ALL' ? 'selected' : ''}>ALL LAYERS</option>
            <option value="L1_CLIENT_EDGE" ${filterState.layerFilter === 'L1_CLIENT_EDGE' ? 'selected' : ''}>L1_CLIENT_EDGE</option>
            <option value="L2_ZERO_TRUST_OUTBOX" ${filterState.layerFilter === 'L2_ZERO_TRUST_OUTBOX' ? 'selected' : ''}>L2_ZERO_TRUST_OUTBOX</option>
            <option value="L3_FABRIC_SMR" ${filterState.layerFilter === 'L3_FABRIC_SMR' ? 'selected' : ''}>L3_FABRIC_SMR</option>
            <option value="L4_KEY_CUSTODY_MSP" ${filterState.layerFilter === 'L4_KEY_CUSTODY_MSP' ? 'selected' : ''}>L4_KEY_CUSTODY_MSP</option>
            <option value="L5_MERKLE_ANCHOR" ${filterState.layerFilter === 'L5_MERKLE_ANCHOR' ? 'selected' : ''}>L5_MERKLE_ANCHOR</option>
          </select>
        </label>
        <button type="button" class="primary" id="audit-verify-replay-btn" data-testid="audit-verify-replay-btn">Verify Hash Chain &amp; Replay From Genesis</button>
        <span class="mono" data-testid="audit-parity-result">${escapeHtml(filterState.lastParityCheck)}</span>
      </div>

      <div class="table-wrapper" role="region" tabindex="0" aria-label="Chronological audit log">
        <table class="data-table" data-testid="audit-log-table">
          <thead><tr><th scope="col">Seq</th><th scope="col">Tick</th><th scope="col">Layer</th><th scope="col">Event</th><th scope="col">Cryptographic Proof &amp; Payload</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="5" class="mono">No events recorded.</td></tr>'}</tbody>
        </table>
      </div>
    </section>
  `;

  container.querySelector('#audit-layer-filter')?.addEventListener('change', (e) => {
    filterState.layerFilter = (e.target as HTMLSelectElement).value as
      | ArchitectureLayerId
      | 'ALL';
    renderForensicAuditPanel(container, store, filterState, liveOps);
  });

  container
    .querySelector('#audit-verify-replay-btn')
    ?.addEventListener('click', async () => {
      if (liveOps?.onVerifyChain) {
        filterState.lastParityCheck = await liveOps.onVerifyChain();
        renderForensicAuditPanel(container, store, filterState, liveOps);
        return;
      }
      const check = await store.verifyHashChainAndReplayParity();
      filterState.lastParityCheck =
        check.valid && check.stateMatchesReplay
          ? `VERIFIED (${check.eventCount} events · chain unbroken · replay parity 100%)`
          : `FAILED at seq=${check.brokenAtSeq} (replay=${check.stateMatchesReplay})`;
      renderForensicAuditPanel(container, store, filterState, liveOps);
    });
}
