import type { ParcelDeedAttributes, ParcelLockState } from '../../domain/types';
import type { EventStore } from '../../store/eventStore';
import {
  digestChip,
  escapeHtml,
  formatLockStatusBadge,
  renderBhumiChitraLogo,
  statusPill
} from '../html';

export interface NewParcelRegistrationInput {
  readonly parcelId: string;
  readonly surveyAreaSqm: number;
  readonly coordinates: readonly [number, number][];
  readonly ownerDid: string;
  readonly ownerLegalName: string;
  readonly deedTitleText: string;
}

export interface CadastralPanelOptions {
  readonly activeRole?: string;
  readonly parcelAttributes?: Readonly<Record<string, ParcelDeedAttributes>>;
  readonly liveConnected?: boolean;
  readonly onRegisterParcel?: (
    input: NewParcelRegistrationInput
  ) => Promise<{ readonly ok: boolean; readonly message?: string }>;
}

interface PlotPolygonGeometry {
  readonly parcelId: string;
  readonly coords: readonly [number, number][];
  readonly areaSqm: number;
}

function extractParcelCoordinates(
  payloadJson: string | undefined,
  fallbackIndex: number
): readonly [number, number][] {
  if (payloadJson) {
    try {
      const parsed = JSON.parse(payloadJson) as {
        surveyBoundaryGeoJson?: { coordinates?: unknown };
      };
      const raw = parsed.surveyBoundaryGeoJson?.coordinates;
      if (
        Array.isArray(raw) &&
        raw.length >= 3 &&
        Array.isArray(raw[0]) &&
        typeof raw[0][0] === 'number'
      ) {
        return raw as [number, number][];
      }
    } catch {
      // Fallback to deterministic synthetic plot slot
    }
  }
  const x0 = 77.594 + fallbackIndex * 0.008;
  const y0 = 12.971 + fallbackIndex * 0.006;
  return [
    [x0, y0],
    [x0 + 0.002, y0],
    [x0 + 0.002, y0 + 0.002],
    [x0, y0 + 0.002]
  ];
}

function lockClass(lockState: ParcelLockState): string {
  if (lockState === 'FROZEN_CONTAINMENT') return 'lock-frozen';
  if (lockState === 'STEP_UP_REQUIRED') return 'lock-stepup';
  return 'lock-unlocked';
}

export function renderCadastralMapPanel(
  container: HTMLElement,
  store: EventStore,
  selectedParcelId: string,
  searchQuery: string,
  onSelectParcel: (parcelId: string) => void,
  options: CadastralPanelOptions = {}
): void {
  const activeRole = options.activeRole ?? 'REGISTRAR';
  const canRegister = activeRole === 'REGISTRAR';
  const state = store.getProjection();
  const allParcels = Object.values(state.fabricWorldState).sort((a, b) =>
    a.parcelId.localeCompare(b.parcelId)
  );

  const normalizedQuery = searchQuery.trim().toLowerCase();
  const parcels = normalizedQuery
    ? allParcels.filter((p) => {
        const lockState = (
          state.parcelLockStates[p.parcelId] ?? 'UNLOCKED'
        ).toLowerCase();
        const plainLock =
          lockState === 'frozen_containment'
            ? 'containment hold frozen'
            : lockState === 'step_up_required'
              ? 'step-up verification warn'
              : 'verified title unlocked';
        return (
          p.parcelId.toLowerCase().includes(normalizedQuery) ||
          lockState.includes(normalizedQuery) ||
          plainLock.includes(normalizedQuery)
        );
      })
    : allParcels;

  const verifiedCount = allParcels.filter(
    (p) => (state.parcelLockStates[p.parcelId] ?? 'UNLOCKED') === 'UNLOCKED'
  ).length;
  const heldCount = allParcels.length - verifiedCount;
  const pendingSettlements = Object.values(state.outboxRecords).filter(
    (o) =>
      o.status === 'PENDING' ||
      o.status === 'DISPATCHING' ||
      o.status === 'ENDORSED' ||
      o.status === 'ORDERED'
  ).length;

  const plots: PlotPolygonGeometry[] = parcels.map((p, idx) => {
    const evidence = state.offChainEvidence[p.evidenceCid];
    return {
      parcelId: p.parcelId,
      coords: extractParcelCoordinates(evidence?.payloadJson, idx),
      areaSqm: evidence?.parcelAreaSqm ?? 0
    };
  });

  let minLon = Infinity;
  let maxLon = -Infinity;
  let minLat = Infinity;
  let maxLat = -Infinity;
  for (const plot of plots) {
    for (const [lon, lat] of plot.coords) {
      if (lon < minLon) minLon = lon;
      if (lon > maxLon) maxLon = lon;
      if (lat < minLat) minLat = lat;
      if (lat > maxLat) maxLat = lat;
    }
  }
  if (!Number.isFinite(minLon)) {
    minLon = 77.59;
    maxLon = 77.61;
    minLat = 12.97;
    maxLat = 12.99;
  }
  const padLon = Math.max(0.001, (maxLon - minLon) * 0.14);
  const padLat = Math.max(0.001, (maxLat - minLat) * 0.18);
  minLon -= padLon;
  maxLon += padLon;
  minLat -= padLat;
  maxLat += padLat;

  const spanLon = Math.max(0.0001, maxLon - minLon);
  const spanLat = Math.max(0.0001, maxLat - minLat);

  const projectPoint = ([lon, lat]: readonly [number, number]): [number, number] => {
    const x = 18 + ((lon - minLon) / spanLon) * 324;
    const y = 175 - ((lat - minLat) / spanLat) * 155;
    return [Number(x.toFixed(1)), Number(y.toFixed(1))];
  };

  const svgPolygons = plots
    .map((plot) => {
      const world = state.fabricWorldState[plot.parcelId]!;
      const lockState = state.parcelLockStates[plot.parcelId] ?? 'UNLOCKED';
      const selected = plot.parcelId === selectedParcelId;
      const pts = plot.coords.map(projectPoint);
      const pointsAttr = pts.map(([x, y]) => `${x},${y}`).join(' ');
      const cx = pts.reduce((acc, [x]) => acc + x, 0) / pts.length;
      const cy = pts.reduce((acc, [, y]) => acc + y, 0) / pts.length;

      return `<g>
        <polygon
          class="cadastral-parcel-poly ${lockClass(lockState)} ${selected ? 'is-selected' : ''}"
          points="${pointsAttr}"
          data-parcel-poly="${escapeHtml(plot.parcelId)}"
        >
          <title>${escapeHtml(plot.parcelId)} · v${world.version} · ${escapeHtml(lockState)}</title>
        </polygon>
        <text x="${cx.toFixed(1)}" y="${(cy - 3).toFixed(1)}" text-anchor="middle" class="cadastral-svg-label">${escapeHtml(plot.parcelId.replace('PARCEL-', ''))}</text>
        <text x="${cx.toFixed(1)}" y="${(cy + 10).toFixed(1)}" text-anchor="middle" class="cadastral-svg-sub">v${world.version} · ${escapeHtml(lockState === 'FROZEN_CONTAINMENT' ? 'HOLD' : lockState === 'STEP_UP_REQUIRED' ? 'VERIFY' : 'VERIFIED')}</text>
      </g>`;
    })
    .join('');

  const selectorButtons = parcels
    .map((p) => {
      const lockState = state.parcelLockStates[p.parcelId] ?? 'UNLOCKED';
      const selected = p.parcelId === selectedParcelId;
      const ev = state.offChainEvidence[p.evidenceCid];
      return `<button
        type="button"
        class="parcel-selector-btn"
        data-select-parcel="${escapeHtml(p.parcelId)}"
        data-testid="parcel-select-${escapeHtml(p.parcelId)}"
        aria-pressed="${selected ? 'true' : 'false'}"
      >
        <span class="parcel-selector-top">
          <strong>${escapeHtml(p.parcelId)}</strong>
          ${formatLockStatusBadge(lockState)}
        </span>
        <span class="card-subtitle">Title Version v${p.version} · ${ev ? `${ev.parcelAreaSqm.toLocaleString()} sq.m` : 'Surveyed Plot'}</span>
      </button>`;
    })
    .join('');

  const activeParcel =
    parcels.find((p) => p.parcelId === selectedParcelId) ??
    parcels[0] ??
    state.fabricWorldState[selectedParcelId] ??
    null;
  const activeEvidence = activeParcel
    ? state.offChainEvidence[activeParcel.evidenceCid]
    : undefined;
  const activeLock = activeParcel
    ? state.parcelLockStates[activeParcel.parcelId] ?? 'UNLOCKED'
    : 'UNLOCKED';
  const activeCommitment = activeParcel
    ? state.commitments[activeParcel.ownerCommitment]
    : undefined;
  const activeAttrs = activeParcel
    ? options.parcelAttributes?.[activeParcel.parcelId]
    : undefined;

  const ownershipSummary =
    activeAttrs
      ? `${activeAttrs.ownershipClaim === 'MORTGAGED_TITLE' ? 'Mortgaged Commercial Title' : 'Freehold Clear Title'} (${activeAttrs.encumbranceCount} Lien(s))`
      : activeParcel?.parcelId === 'PARCEL-KA-202'
        ? 'Mortgaged Commercial Title (1 Active Lien)'
        : 'Freehold Clear Title (Lien-Free)';

  const ownerDisplay = activeAttrs
    ? activeRole === 'REGISTRAR' || activeRole === 'AUDITOR'
      ? `${activeAttrs.ownerLegalName} (${activeAttrs.ownerGovId})`
      : 'Protected (Withheld by Selective Disclosure)'
    : activeRole === 'REGISTRAR' || activeRole === 'AUDITOR'
      ? 'Ananya Rao'
      : 'Protected (Withheld by Selective Disclosure)';

  container.innerHTML = `
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">Registered Plots</div>
        <div class="kpi-value">${allParcels.length}</div>
        <div class="kpi-sub">${verifiedCount} Verified Title · ${heldCount} On Hold</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Pending Transfers</div>
        <div class="kpi-value">${pendingSettlements}</div>
        <div class="kpi-sub">${Object.keys(state.outboxRecords).length} Total Transfer Records</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Verified Checkpoints</div>
        <div class="kpi-value">${state.layer5Anchors.length}</div>
        <div class="kpi-sub">${state.fabricBlocks.length} Recorded Ledger Blocks</div>
      </div>
    </div>

    <div class="registry-grid">
      <section class="card" aria-label="Interactive Survey Map">
        <div class="card-header">
          <div>
            <h2>Interactive Survey Map</h2>
            <span class="card-subtitle">${parcels.length} of ${allParcels.length} plots shown</span>
          </div>
          <button
            type="button"
            class="primary"
            id="open-register-parcel-btn"
            data-testid="open-register-parcel-btn"
            ${canRegister ? '' : 'disabled aria-disabled="true" title="Switch active role to REGISTRAR to register plots"'}
          >+ Register New Plot</button>
        </div>

        <div class="cadastral-svg-frame">
          <svg class="cadastral-svg" viewBox="0 0 360 195" role="img" aria-label="Interactive survey map showing ${parcels.length} registered plots" data-testid="cadastral-svg-map">
            <line x1="0" y1="48" x2="360" y2="48" class="cadastral-grid-line" />
            <line x1="0" y1="97" x2="360" y2="97" class="cadastral-grid-line" />
            <line x1="0" y1="146" x2="360" y2="146" class="cadastral-grid-line" />
            <line x1="90" y1="0" x2="90" y2="195" class="cadastral-grid-line" />
            <line x1="180" y1="0" x2="180" y2="195" class="cadastral-grid-line" />
            <line x1="270" y1="0" x2="270" y2="195" class="cadastral-grid-line" />
            ${svgPolygons}
          </svg>
        </div>

        <div class="parcel-selector-list" role="group" aria-label="Select land plot">
          ${selectorButtons || '<div class="card-subtitle">No plots match your search filter.</div>'}
        </div>
      </section>

      <section class="card deed-certificate-card" data-testid="cadastral-parcel-inspector" aria-label="Property Title Card">
        <div class="deed-seal-watermark" aria-hidden="true">${renderBhumiChitraLogo(112, { decorative: true, className: 'deed-seal-svg', testId: 'deed-certificate-watermark' })}</div>
        ${
          activeParcel
            ? `<div class="card-header">
                <h2>Property Title Card · ${escapeHtml(activeParcel.parcelId)}</h2>
                ${formatLockStatusBadge(activeLock)}
              </div>

              <dl class="kv-list">
                <div class="kv-row"><dt>Title Status</dt><dd>${activeLock === 'UNLOCKED' ? 'Verified &amp; Good Standing' : activeLock === 'STEP_UP_REQUIRED' ? 'Step-Up Verification Needed' : 'Containment Hold (Transfers Paused)'}</dd></div>
                <div class="kv-row"><dt>Plot Area</dt><dd>${activeEvidence ? `${activeEvidence.parcelAreaSqm.toLocaleString()} sq.m` : activeAttrs ? `${activeAttrs.parcelAreaSqm.toLocaleString()} sq.m` : 'n/a'}</dd></div>
                <div class="kv-row"><dt>Ownership Standing</dt><dd>${escapeHtml(ownershipSummary)}</dd></div>
                <div class="kv-row"><dt>Title Holder (${escapeHtml(activeRole)} View)</dt><dd>${escapeHtml(ownerDisplay)}</dd></div>
                <div class="kv-row"><dt>Record Version</dt><dd>v${activeParcel.version} (Recorded Block #${activeParcel.lastBlockNumber})</dd></div>
                <div class="kv-row"><dt>Survey Document</dt><dd>${activeEvidence?.tampered ? statusPill('Tamper Detected', 'danger') : statusPill('Verified Document', 'ok')}</dd></div>
              </dl>

              <details class="progressive-drawer" data-testid="deed-crypto-details">
                <summary>View Cryptographic Proof</summary>
                <dl class="kv-list" style="margin-top:8px;">
                  <div class="kv-row"><dt>Lock State Code</dt><dd class="mono">${escapeHtml(activeLock)}</dd></div>
                  <div class="kv-row"><dt>Owner Commitment</dt><dd>${digestChip(activeParcel.ownerCommitment)}</dd></div>
                  <div class="kv-row"><dt>Survey / Deed CID</dt><dd>${digestChip(activeParcel.evidenceCid)}</dd></div>
                  <div class="kv-row"><dt>Payload SHA-256</dt><dd>${digestChip(activeParcel.payloadHash)}</dd></div>
                  ${
                    activeCommitment
                      ? `<div class="kv-row"><dt>Attribute Root</dt><dd>${digestChip(activeCommitment.attributeRoot)}</dd></div>`
                      : ''
                  }
                  <div class="kv-row"><dt>Latest Ledger Tx</dt><dd class="mono">${escapeHtml(activeParcel.lastTxId)}</dd></div>
                </dl>
              </details>`
            : '<div class="card-subtitle">Select a plot on the Survey Map to inspect its Property Title Card.</div>'
        }
      </section>
    </div>

    <dialog class="parcel-modal" id="register-parcel-dialog" data-testid="register-parcel-dialog" aria-labelledby="register-parcel-modal-title">
      <div class="modal-header">
        <h3 id="register-parcel-modal-title">Register New Plot</h3>
        <button type="button" id="close-register-parcel-x" aria-label="Close modal">Close</button>
      </div>
      <p class="card-subtitle" style="margin:0 0 14px;">
        Encrypts off-chain survey &amp; deed evidence with AES-256-GCM prior to CIDv1 derivation, then commits the initial owner commitment to the registry ledger under Zero Trust verification.
      </p>
      <form class="modal-form" id="register-parcel-form" data-testid="register-parcel-form">
        <div class="modal-grid-2">
          <label class="modal-field" for="reg-parcel-id">Parcel ID
            <input id="reg-parcel-id" data-testid="reg-parcel-id" required value="PARCEL-KA-305" placeholder="PARCEL-KA-305" />
          </label>
          <label class="modal-field" for="reg-parcel-area">Survey Area (sq.m)
            <input id="reg-parcel-area" data-testid="reg-parcel-area" type="number" min="1" step="1" required value="1850" />
          </label>
        </div>
        <div class="modal-grid-2">
          <label class="modal-field" for="reg-owner-did">Owner DID
            <input id="reg-owner-did" data-testid="reg-owner-did" required value="did:bhumichitra:owner:kaveri-305" />
          </label>
          <label class="modal-field" for="reg-owner-name">Owner Legal Name
            <input id="reg-owner-name" data-testid="reg-owner-name" required value="Meenakshi Sundaram" />
          </label>
        </div>
        <label class="modal-field" for="reg-deed-title">Title Deed Record Description
          <input id="reg-deed-title" data-testid="reg-deed-title" required value="Bhumi Chitra Clear Freehold Deed PARCEL-KA-305" />
        </label>
        <label class="modal-field" for="reg-coordinates">Survey Boundary Polygon Coordinates (JSON [[lon,lat], ...])
          <textarea id="reg-coordinates" data-testid="reg-coordinates" required>[[77.597,12.974],[77.599,12.974],[77.599,12.976],[77.597,12.976]]</textarea>
        </label>
        <div id="reg-form-error" data-testid="reg-form-error" class="card-subtitle" style="color:var(--danger);min-block-size:18px;"></div>
        <div class="modal-actions">
          <button type="button" id="cancel-register-parcel-btn">Cancel</button>
          <button type="submit" class="primary" id="submit-register-parcel-btn" data-testid="submit-register-parcel-btn">Encrypt Evidence &amp; Register Parcel</button>
        </div>
      </form>
    </dialog>
  `;

  container.querySelectorAll<HTMLElement>('[data-select-parcel]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.selectParcel;
      if (id) onSelectParcel(id);
    });
  });

  container.querySelectorAll<SVGElement>('[data-parcel-poly]').forEach((poly) => {
    poly.addEventListener('click', () => {
      const id = poly.dataset.parcelPoly;
      if (id) onSelectParcel(id);
    });
  });

  const dialog = container.querySelector<HTMLDialogElement>('#register-parcel-dialog');
  const openBtn = container.querySelector<HTMLButtonElement>('#open-register-parcel-btn');
  const closeDialog = () => {
    if (!dialog) return;
    if (typeof dialog.close === 'function') {
      dialog.close();
    } else {
      dialog.removeAttribute('open');
    }
  };

  openBtn?.addEventListener('click', () => {
    if (!dialog) return;
    if (typeof dialog.showModal === 'function') {
      dialog.showModal();
    } else {
      dialog.setAttribute('open', '');
    }
  });

  container.querySelector('#close-register-parcel-x')?.addEventListener('click', closeDialog);
  container.querySelector('#cancel-register-parcel-btn')?.addEventListener('click', closeDialog);

  container
    .querySelector<HTMLFormElement>('#register-parcel-form')
    ?.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const errEl = container.querySelector<HTMLElement>('#reg-form-error');
      if (errEl) errEl.textContent = '';

      const parcelId =
        container.querySelector<HTMLInputElement>('#reg-parcel-id')?.value.trim() ?? '';
      const surveyAreaSqm = Number(
        container.querySelector<HTMLInputElement>('#reg-parcel-area')?.value ?? 0
      );
      const ownerDid =
        container.querySelector<HTMLInputElement>('#reg-owner-did')?.value.trim() ?? '';
      const ownerLegalName =
        container.querySelector<HTMLInputElement>('#reg-owner-name')?.value.trim() ?? '';
      const deedTitleText =
        container.querySelector<HTMLInputElement>('#reg-deed-title')?.value.trim() ?? '';
      const rawCoords =
        container.querySelector<HTMLTextAreaElement>('#reg-coordinates')?.value ?? '[]';

      let coordinates: [number, number][];
      try {
        const parsed = JSON.parse(rawCoords) as unknown;
        if (
          !Array.isArray(parsed) ||
          parsed.length < 3 ||
          !Array.isArray(parsed[0]) ||
          typeof parsed[0][0] !== 'number'
        ) {
          throw new Error('Coordinates must be a JSON array of at least 3 [lon, lat] points.');
        }
        coordinates = parsed as [number, number][];
      } catch (err) {
        if (errEl) {
          errEl.textContent = err instanceof Error ? err.message : 'Invalid coordinates JSON.';
        }
        return;
      }

      if (!options.onRegisterParcel) {
        if (errEl) errEl.textContent = 'Parcel registration requires a connected backend.';
        return;
      }

      const submitBtn = container.querySelector<HTMLButtonElement>('#submit-register-parcel-btn');
      if (submitBtn) submitBtn.disabled = true;
      try {
        const result = await options.onRegisterParcel({
          parcelId,
          surveyAreaSqm,
          coordinates,
          ownerDid,
          ownerLegalName,
          deedTitleText
        });
        if (!result.ok) {
          if (errEl) errEl.textContent = result.message ?? 'Parcel registration denied.';
          return;
        }
        closeDialog();
      } finally {
        if (submitBtn) submitBtn.disabled = false;
      }
    });
}
