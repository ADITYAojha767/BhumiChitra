import * as L from 'leaflet';
import type { ParcelDeedAttributes, ParcelLockState } from '../../domain/types';
import type { EventStore } from '../../store/eventStore';
import {
  digestChip,
  escapeHtml,
  formatLockStatusBadge,
  renderBhumiChitraLogo,
  statusPill
} from '../html';

export const LIGHT_OSM_TILE_URL =
  'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png';
export const DARK_OSM_TILE_URL =
  'https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png';

export type MapTheme = 'light' | 'dark';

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
  readonly theme?: MapTheme;
  readonly onRegisterParcel?: (
    input: NewParcelRegistrationInput
  ) => Promise<{ readonly ok: boolean; readonly message?: string }>;
}

export interface PlotPolygonGeometry {
  readonly parcelId: string;
  readonly coords: readonly [number, number][];
  readonly areaSqm: number;
  readonly version: number;
  readonly lockState: ParcelLockState;
}

interface LeafletMapController {
  map: L.Map | null;
  tileLayer: L.TileLayer | null;
  geoJsonLayer: L.GeoJSON | null;
  polygonLayers: Map<string, L.Layer>;
  currentTheme: MapTheme;
  tileMode: 'tiles' | 'fallback';
  loadedTileCount: number;
  tileErrorCount: number;
  lastPlotSignature: string;
  lastSelectedParcelId: string;
  pickLocationMode: boolean;
  selectionHandler: (parcelId: string) => void;
  pickLocationHandler: ((lon: number, lat: number) => void) | null;
  onlineHandler: (() => void) | null;
  offlineHandler: (() => void) | null;
  keydownHandler: ((ev: KeyboardEvent) => void) | null;
}

const mapControllers = new WeakMap<HTMLElement, LeafletMapController>();

export function buildPolygonAroundPoint(
  lon: number,
  lat: number,
  halfWidthLon = 0.00035,
  halfHeightLat = 0.00028
): [number, number][] {
  const minLon = Number((lon - halfWidthLon).toFixed(6));
  const maxLon = Number((lon + halfWidthLon).toFixed(6));
  const minLat = Number((lat - halfHeightLat).toFixed(6));
  const maxLat = Number((lat + halfHeightLat).toFixed(6));
  return [
    [minLon, minLat],
    [maxLon, minLat],
    [maxLon, maxLat],
    [minLon, maxLat]
  ];
}

function parseLonLatPair(text: string): [number, number] | null {
  const cleaned = text.trim();
  if (!cleaned) return null;
  if (cleaned.startsWith('[')) {
    const parsed = JSON.parse(cleaned) as unknown;
    if (
      Array.isArray(parsed) &&
      parsed.length === 2 &&
      typeof parsed[0] === 'number' &&
      typeof parsed[1] === 'number' &&
      Number.isFinite(parsed[0]) &&
      Number.isFinite(parsed[1])
    ) {
      return [parsed[0], parsed[1]];
    }
    return null;
  }
  const parts = cleaned.split(/[\s,]+/).filter(Boolean);
  if (parts.length === 2) {
    const lon = Number(parts[0]);
    const lat = Number(parts[1]);
    if (Number.isFinite(lon) && Number.isFinite(lat)) {
      return [lon, lat];
    }
  }
  return null;
}

export function buildPolygonFromCentroidOrInput(input: {
  readonly rawCoordinates?: string;
  readonly centroidText?: string;
  readonly fallbackIndex?: number;
}): [number, number][] {
  const raw = input.rawCoordinates?.trim() ?? '';
  if (raw.length > 0) {
    const singlePair = parseLonLatPair(raw);
    if (singlePair) {
      return buildPolygonAroundPoint(singlePair[0], singlePair[1]);
    }
    const parsed = JSON.parse(raw) as unknown;
    if (
      Array.isArray(parsed) &&
      parsed.length >= 3 &&
      Array.isArray(parsed[0]) &&
      typeof parsed[0][0] === 'number' &&
      typeof parsed[0][1] === 'number'
    ) {
      return parsed as [number, number][];
    }
    throw new Error(
      'Enter GeoJSON polygon coordinates [[lon,lat], ...] (>= 3 points), a [lon, lat] centroid, or leave blank for default Bengaluru coordinates.'
    );
  }

  const centroidRaw = input.centroidText?.trim() ?? '';
  if (centroidRaw.length > 0) {
    const pair = parseLonLatPair(centroidRaw);
    if (!pair) {
      throw new Error('Center point must be a valid "lon, lat" pair (e.g., 77.5978, 12.9749).');
    }
    return buildPolygonAroundPoint(pair[0], pair[1]);
  }

  const idx = Math.max(0, input.fallbackIndex ?? 0);
  const centerLon = 77.5968 + (idx % 5) * 0.0014;
  const centerLat = 12.9742 + Math.floor(idx / 5) * 0.0011 + (idx % 2) * 0.0007;
  return buildPolygonAroundPoint(centerLon, centerLat);
}

export function extractParcelCoordinates(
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
      if (
        Array.isArray(raw) &&
        raw.length >= 1 &&
        Array.isArray(raw[0]) &&
        Array.isArray(raw[0][0]) &&
        typeof raw[0][0][0] === 'number'
      ) {
        return raw[0] as [number, number][];
      }
    } catch {
      // Fallback to Bengaluru cadastral coordinate slot
    }
  }
  const x0 = 77.5946 + fallbackIndex * 0.0064;
  const y0 = 12.9716 + fallbackIndex * 0.0052;
  return [
    [x0, y0],
    [x0 + 0.0012, y0],
    [x0 + 0.0012, y0 + 0.001],
    [x0, y0 + 0.001]
  ];
}

export function buildParcelGeoJsonCollection(
  plots: readonly PlotPolygonGeometry[]
): GeoJSON.FeatureCollection<GeoJSON.Polygon> {
  return {
    type: 'FeatureCollection',
    features: plots.map((plot) => {
      const ring: [number, number][] = plot.coords.map(([lon, lat]) => [lon, lat]);
      const first = ring[0];
      const last = ring[ring.length - 1];
      if (first && last && (first[0] !== last[0] || first[1] !== last[1])) {
        ring.push([first[0], first[1]]);
      }
      return {
        type: 'Feature',
        id: plot.parcelId,
        properties: {
          parcelId: plot.parcelId,
          areaSqm: plot.areaSqm,
          version: plot.version,
          lockState: plot.lockState
        },
        geometry: {
          type: 'Polygon',
          coordinates: [ring]
        }
      };
    })
  };
}

export function getParcelPolygonStyle(
  lockState: ParcelLockState,
  selected: boolean
): L.PathOptions {
  const isVerified = lockState === 'UNLOCKED';
  const strokeColor = isVerified ? '#10B981' : '#F59E0B';
  return {
    color: strokeColor,
    fillColor: strokeColor,
    fillOpacity: selected ? 0.36 : 0.2,
    weight: selected ? 3.5 : 2.2,
    dashArray: isVerified ? undefined : '6 4',
    opacity: 0.96
  };
}

function lockClass(lockState: ParcelLockState): string {
  if (lockState === 'FROZEN_CONTAINMENT') return 'lock-frozen';
  if (lockState === 'STEP_UP_REQUIRED') return 'lock-stepup';
  return 'lock-unlocked';
}

function lockPlainLabel(lockState: ParcelLockState): string {
  if (lockState === 'FROZEN_CONTAINMENT') return 'Containment Hold';
  if (lockState === 'STEP_UP_REQUIRED') return 'Step-Up Verification';
  return 'Verified Title';
}

export function getTileConfigForTheme(theme: MapTheme): {
  readonly url: string;
  readonly attribution: string;
  readonly subdomains: string | string[];
  readonly maxZoom: number;
  readonly className: string;
} {
  if (theme === 'dark') {
    return {
      url: DARK_OSM_TILE_URL,
      attribution: '&copy; OpenStreetMap contributors',
      subdomains: 'abc',
      maxZoom: 19,
      className: 'cadastral-dark-tile-layer'
    };
  }
  return {
    url: LIGHT_OSM_TILE_URL,
    attribution: '&copy; OpenStreetMap contributors',
    subdomains: 'abc',
    maxZoom: 19,
    className: 'cadastral-light-tile-layer'
  };
}

function isInteractiveBrowserDom(): boolean {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return false;
  }
  if (typeof navigator !== 'undefined' && /jsdom/i.test(navigator.userAgent)) {
    return false;
  }
  return true;
}

function updateWrapperFallbackUi(
  container: HTMLElement,
  controller: LeafletMapController
): void {
  const wrapper = container.querySelector<HTMLElement>('[data-testid="cadastral-map-wrapper"]');
  const notice = container.querySelector<HTMLElement>('[data-testid="map-tile-fallback-notice"]');
  const tileCfg = getTileConfigForTheme(controller.currentTheme);
  if (wrapper) {
    wrapper.setAttribute('data-map-mode', controller.tileMode);
    wrapper.setAttribute('data-map-tile-theme', controller.currentTheme);
    wrapper.setAttribute('data-map-tile-url', tileCfg.url);
  }
  if (notice) {
    notice.hidden = controller.tileMode !== 'fallback';
  }
}

function attachTileLayerForTheme(
  container: HTMLElement,
  controller: LeafletMapController,
  theme: MapTheme
): void {
  controller.currentTheme = theme;
  const tileCfg = getTileConfigForTheme(theme);

  if (!controller.map) {
    updateWrapperFallbackUi(container, controller);
    return;
  }

  if (controller.tileLayer) {
    controller.map.removeLayer(controller.tileLayer);
    controller.tileLayer = null;
  }

  controller.loadedTileCount = 0;
  controller.tileErrorCount = 0;

  if (typeof navigator !== 'undefined' && navigator.onLine === false) {
    controller.tileMode = 'fallback';
    updateWrapperFallbackUi(container, controller);
    return;
  }

  const nextLayer = L.tileLayer(tileCfg.url, {
    attribution: tileCfg.attribution,
    subdomains: tileCfg.subdomains,
    maxZoom: tileCfg.maxZoom,
    className: tileCfg.className
  });

  nextLayer.on('tileload', () => {
    controller.loadedTileCount += 1;
    if (controller.tileMode !== 'tiles') {
      controller.tileMode = 'tiles';
      updateWrapperFallbackUi(container, controller);
    }
  });

  nextLayer.on('tileerror', () => {
    controller.tileErrorCount += 1;
    if (controller.loadedTileCount === 0 && controller.tileErrorCount >= 2) {
      controller.tileMode = 'fallback';
      updateWrapperFallbackUi(container, controller);
    }
  });

  nextLayer.addTo(controller.map);
  controller.tileLayer = nextLayer;
  updateWrapperFallbackUi(container, controller);
}

export function syncCadastralMapTheme(
  container: HTMLElement | null,
  theme: MapTheme
): void {
  if (!container) return;
  const wrapper = container.querySelector<HTMLElement>('[data-testid="cadastral-map-wrapper"]');
  const controller = mapControllers.get(container);
  if (!controller) {
    if (wrapper) {
      wrapper.setAttribute('data-map-tile-theme', theme);
      wrapper.setAttribute('data-map-tile-url', getTileConfigForTheme(theme).url);
    }
    return;
  }
  if (controller.currentTheme !== theme) {
    attachTileLayerForTheme(container, controller, theme);
  }
}

export function invalidateCadastralMapSize(container: HTMLElement | null): void {
  if (!container) return;
  const controller = mapControllers.get(container);
  if (controller?.map) {
    controller.map.invalidateSize({ animate: false });
  }
}

export function fitAllPlotsOnMap(container: HTMLElement | null): void {
  if (!container) return;
  const wrapper = container.querySelector<HTMLElement>('[data-testid="cadastral-map-wrapper"]');
  if (wrapper) {
    wrapper.setAttribute('data-map-last-action', 'fit-all');
    wrapper.removeAttribute('data-map-focused-parcel');
  }
  const controller = mapControllers.get(container);
  if (!controller?.map || !controller.geoJsonLayer) return;
  controller.map.closePopup();
  const bounds = controller.geoJsonLayer.getBounds();
  if (bounds.isValid()) {
    if (typeof controller.map.flyToBounds === 'function') {
      controller.map.flyToBounds(bounds, {
        padding: [46, 46],
        maxZoom: 15,
        duration: 0.55
      });
    } else {
      controller.map.fitBounds(bounds, { padding: [46, 46], maxZoom: 15 });
    }
  }
}

function focusParcelOnMap(
  container: HTMLElement,
  controller: LeafletMapController | undefined,
  parcelId: string
): void {
  const wrapper = container.querySelector<HTMLElement>('[data-testid="cadastral-map-wrapper"]');
  if (wrapper && parcelId) {
    wrapper.setAttribute('data-map-last-action', 'focus-parcel');
    wrapper.setAttribute('data-map-focused-parcel', parcelId);
  }
  if (!controller?.map || !parcelId) return;
  const layer = controller.polygonLayers.get(parcelId);
  if (!layer) return;
  if (typeof (layer as L.Polygon).getBounds === 'function') {
    const pBounds = (layer as L.Polygon).getBounds();
    if (pBounds.isValid()) {
      if (typeof controller.map.flyToBounds === 'function') {
        controller.map.flyToBounds(pBounds, {
          padding: [68, 68],
          maxZoom: 16,
          duration: 0.55
        });
      } else {
        controller.map.panTo(pBounds.getCenter(), { animate: true });
      }
    }
  }
  if (typeof (layer as L.Polygon).openPopup === 'function') {
    (layer as L.Polygon).openPopup();
  }
}

export function destroyCadastralMap(container: HTMLElement | null): void {
  if (!container) return;
  const controller = mapControllers.get(container);
  if (!controller) return;
  if (typeof window !== 'undefined') {
    if (controller.onlineHandler) {
      window.removeEventListener('online', controller.onlineHandler);
    }
    if (controller.offlineHandler) {
      window.removeEventListener('offline', controller.offlineHandler);
    }
    if (controller.keydownHandler) {
      window.removeEventListener('keydown', controller.keydownHandler);
    }
  }
  if (controller.geoJsonLayer) {
    controller.geoJsonLayer.remove();
    controller.geoJsonLayer = null;
  }
  if (controller.tileLayer) {
    controller.tileLayer.remove();
    controller.tileLayer = null;
  }
  if (controller.map) {
    controller.map.remove();
    controller.map = null;
  }
  controller.polygonLayers.clear();
  mapControllers.delete(container);
}

function renderFallbackSvgMarkup(
  plots: readonly PlotPolygonGeometry[],
  selectedParcelId: string,
  includeParcelPolyAttr: boolean
): string {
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

  const polygons = plots
    .map((plot) => {
      const selected = plot.parcelId === selectedParcelId;
      const pts = plot.coords.map(projectPoint);
      const pointsAttr = pts.map(([x, y]) => `${x},${y}`).join(' ');
      const cx = pts.reduce((acc, [x]) => acc + x, 0) / pts.length;
      const cy = pts.reduce((acc, [, y]) => acc + y, 0) / pts.length;
      const polyDataAttr = includeParcelPolyAttr
        ? `data-parcel-poly="${escapeHtml(plot.parcelId)}"`
        : `data-fallback-parcel-poly="${escapeHtml(plot.parcelId)}"`;

      return `<g>
        <polygon
          class="cadastral-parcel-poly ${lockClass(plot.lockState)} ${selected ? 'is-selected' : ''}"
          points="${pointsAttr}"
          ${polyDataAttr}
        >
          <title>${escapeHtml(plot.parcelId)} · v${plot.version} · ${plot.areaSqm.toLocaleString()} sq.m</title>
        </polygon>
        <text x="${cx.toFixed(1)}" y="${(cy - 3).toFixed(1)}" text-anchor="middle" class="cadastral-svg-label">${escapeHtml(plot.parcelId.replace('PARCEL-', ''))}</text>
        <text x="${cx.toFixed(1)}" y="${(cy + 10).toFixed(1)}" text-anchor="middle" class="cadastral-svg-sub">v${plot.version} · ${escapeHtml(lockPlainLabel(plot.lockState))}</text>
      </g>`;
    })
    .join('');

  return `<svg class="cadastral-svg" viewBox="0 0 360 195" role="img" aria-label="Survey coordinate grid showing ${plots.length} registered plots" data-testid="cadastral-svg-map">
    <line x1="0" y1="48" x2="360" y2="48" class="cadastral-grid-line" />
    <line x1="0" y1="97" x2="360" y2="97" class="cadastral-grid-line" />
    <line x1="0" y1="146" x2="360" y2="146" class="cadastral-grid-line" />
    <line x1="90" y1="0" x2="90" y2="195" class="cadastral-grid-line" />
    <line x1="180" y1="0" x2="180" y2="195" class="cadastral-grid-line" />
    <line x1="270" y1="0" x2="270" y2="195" class="cadastral-grid-line" />
    ${polygons}
  </svg>`;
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
  const resolvedTheme: MapTheme =
    options.theme ??
    (document.documentElement.getAttribute('data-theme') === 'dark'
      ? 'dark'
      : 'light');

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
      areaSqm: evidence?.parcelAreaSqm ?? 0,
      version: p.version,
      lockState: state.parcelLockStates[p.parcelId] ?? 'UNLOCKED'
    };
  });

  // One-time scaffold creation so the Leaflet map DOM node persists across selection & filter updates
  let initializedShell = Boolean(
    container.querySelector('[data-testid="cadastral-map-wrapper"]')
  );
  if (!initializedShell) {
    destroyCadastralMap(container);
    container.innerHTML = `
      <div class="kpi-grid" data-slot="kpi-grid"></div>

      <div class="registry-grid">
        <section class="card" aria-label="Interactive Survey Map">
          <div class="card-header">
            <div>
              <h2>Interactive Survey Map</h2>
              <span class="card-subtitle" data-testid="map-plot-count"></span>
            </div>
            <div class="card-actions">
              <button
                type="button"
                id="fit-all-plots-btn"
                data-testid="fit-all-plots-btn"
                aria-label="Fit all survey plots in view"
              >Fit All Plots</button>
              <button
                type="button"
                class="primary"
                id="open-register-parcel-btn"
                data-testid="open-register-parcel-btn"
              >+ Register New Plot</button>
            </div>
          </div>

          <div
            class="cadastral-map-wrapper"
            data-testid="cadastral-map-wrapper"
            data-map-mode="tiles"
            data-map-tile-theme="${resolvedTheme}"
            data-map-tile-url="${escapeHtml(getTileConfigForTheme(resolvedTheme).url)}"
            data-map-focused-parcel="${escapeHtml(selectedParcelId)}"
          >
            <div class="cadastral-leaflet-host" id="cadastral-leaflet-map" data-testid="cadastral-leaflet-map"></div>
            <div class="cadastral-fallback-layer" data-testid="cadastral-fallback-layer"></div>
            <div class="cadastral-map-pick-hint" data-testid="map-pick-hint" hidden>
              Click anywhere on the map to place your plot boundary (ESC to cancel)
            </div>
            <div class="cadastral-map-fallback-notice" data-testid="map-tile-fallback-notice" hidden>
              Offline coordinate grid active (external tiles unavailable)
            </div>
          </div>

          <div class="parcel-selector-list" data-slot="parcel-selector-list" role="group" aria-label="Select land plot"></div>
        </section>

        <section class="card deed-certificate-card" data-testid="cadastral-parcel-inspector" aria-label="Property Title Card"></section>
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
          <div class="modal-grid-2">
            <label class="modal-field" for="reg-centroid">Center Point (Optional lon, lat)
              <input id="reg-centroid" data-testid="reg-centroid" placeholder="e.g. 77.5980, 12.9750" value="" />
            </label>
            <div class="modal-field" style="align-self:end;">
              <button type="button" id="pick-map-location-btn" data-testid="pick-map-location-btn">Pick Location on Map</button>
            </div>
          </div>
          <label class="modal-field" for="reg-coordinates">Survey Boundary Polygon Coordinates (Optional JSON [[lon,lat], ...])
            <textarea id="reg-coordinates" data-testid="reg-coordinates" placeholder="Leave blank for automatic nearby Bengaluru coordinates">[[77.597,12.974],[77.599,12.974],[77.599,12.976],[77.597,12.976]]</textarea>
          </label>
          <div id="reg-form-error" data-testid="reg-form-error" class="card-subtitle" style="color:var(--danger);min-block-size:18px;"></div>
          <div class="modal-actions">
            <button type="button" id="cancel-register-parcel-btn">Cancel</button>
            <button type="submit" class="primary" id="submit-register-parcel-btn" data-testid="submit-register-parcel-btn">Encrypt Evidence &amp; Register Parcel</button>
          </div>
        </form>
      </dialog>
    `;

    const dialog = container.querySelector<HTMLDialogElement>('#register-parcel-dialog');
    const openBtn = container.querySelector<HTMLButtonElement>('#open-register-parcel-btn');
    const centroidInput = container.querySelector<HTMLInputElement>('#reg-centroid');
    const coordsTextarea = container.querySelector<HTMLTextAreaElement>('#reg-coordinates');

    const openDialog = () => {
      if (!dialog) return;
      if (typeof dialog.showModal === 'function') {
        dialog.showModal();
      } else {
        dialog.setAttribute('open', '');
      }
    };

    const closeDialog = () => {
      if (!dialog) return;
      if (typeof dialog.close === 'function') {
        dialog.close();
      } else {
        dialog.removeAttribute('open');
      }
    };

    const setPickMode = (enabled: boolean) => {
      const ctrl = mapControllers.get(container);
      const wrapperEl = container.querySelector<HTMLElement>('[data-testid="cadastral-map-wrapper"]');
      const hintEl = container.querySelector<HTMLElement>('[data-testid="map-pick-hint"]');
      if (ctrl) {
        ctrl.pickLocationMode = enabled;
      }
      if (wrapperEl) {
        wrapperEl.setAttribute('data-map-pick-mode', enabled ? 'true' : 'false');
      }
      if (hintEl) {
        hintEl.hidden = !enabled;
      }
    };

    openBtn?.addEventListener('click', () => {
      setPickMode(false);
      openDialog();
    });

    container.querySelector('#fit-all-plots-btn')?.addEventListener('click', () => {
      fitAllPlotsOnMap(container);
    });

    container.querySelector('#pick-map-location-btn')?.addEventListener('click', () => {
      closeDialog();
      setPickMode(true);
    });

    centroidInput?.addEventListener('input', () => {
      const val = centroidInput.value.trim();
      if (!val || !coordsTextarea) return;
      const pair = parseLonLatPair(val);
      if (pair) {
        coordsTextarea.value = JSON.stringify(buildPolygonAroundPoint(pair[0], pair[1]));
      }
    });

    container.querySelector('#close-register-parcel-x')?.addEventListener('click', () => {
      setPickMode(false);
      closeDialog();
    });
    container.querySelector('#cancel-register-parcel-btn')?.addEventListener('click', () => {
      setPickMode(false);
      closeDialog();
    });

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
        const rawCoords = coordsTextarea?.value ?? '';
        const centroidText = centroidInput?.value ?? '';
        const plotCountHint = Number(
          (
            container as HTMLElement & { __totalPlotCount?: number }
          ).__totalPlotCount ?? 0
        );

        let coordinates: [number, number][];
        try {
          coordinates = buildPolygonFromCentroidOrInput({
            rawCoordinates: rawCoords,
            centroidText,
            fallbackIndex: plotCountHint
          });
        } catch (err) {
          if (errEl) {
            errEl.textContent = err instanceof Error ? err.message : 'Invalid coordinates JSON.';
          }
          return;
        }

        const currentRegCb = (
          container as HTMLElement & { __onRegisterParcel?: CadastralPanelOptions['onRegisterParcel'] }
        ).__onRegisterParcel;
        if (!currentRegCb) {
          if (errEl) errEl.textContent = 'Parcel registration requires a connected backend.';
          return;
        }

        const submitBtn = container.querySelector<HTMLButtonElement>('#submit-register-parcel-btn');
        if (submitBtn) submitBtn.disabled = true;
        try {
          const result = await currentRegCb({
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

    initializedShell = true;
  }

  // Keep latest register callback & plot count attached to container element
  const annotatedContainer = container as HTMLElement & {
    __onRegisterParcel?: CadastralPanelOptions['onRegisterParcel'];
    __totalPlotCount?: number;
  };
  annotatedContainer.__onRegisterParcel = options.onRegisterParcel;
  annotatedContainer.__totalPlotCount = allParcels.length;

  // 1. Update KPI strip
  const kpiGridEl = container.querySelector<HTMLElement>('[data-slot="kpi-grid"]')!;
  kpiGridEl.innerHTML = `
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
  `;

  // 2. Update count & register button authorization
  const countEl = container.querySelector<HTMLElement>('[data-testid="map-plot-count"]');
  if (countEl) {
    countEl.textContent = `${parcels.length} of ${allParcels.length} plots shown`;
  }
  const openRegBtn = container.querySelector<HTMLButtonElement>('#open-register-parcel-btn');
  if (openRegBtn) {
    openRegBtn.disabled = !canRegister;
    if (!canRegister) {
      openRegBtn.setAttribute('aria-disabled', 'true');
      openRegBtn.setAttribute('title', 'Switch active role to REGISTRAR to register plots');
    } else {
      openRegBtn.removeAttribute('aria-disabled');
      openRegBtn.removeAttribute('title');
    }
  }

  // 3. Initialize or reuse persistent Leaflet map controller
  let controller = mapControllers.get(container);
  const mapHost = container.querySelector<HTMLElement>('#cadastral-leaflet-map');
  if (!controller) {
    const startOffline =
      typeof navigator !== 'undefined' && navigator.onLine === false;
    let map: L.Map | null = null;
    if (mapHost && isInteractiveBrowserDom()) {
      try {
        map = L.map(mapHost, {
          center: [12.976, 77.598],
          zoom: 15,
          zoomControl: true,
          preferCanvas: false,
          attributionControl: true
        });
      } catch {
        map = null;
      }
    }

    controller = {
      map,
      tileLayer: null,
      geoJsonLayer: null,
      polygonLayers: new Map(),
      currentTheme: resolvedTheme,
      tileMode: map && !startOffline ? 'tiles' : 'fallback',
      loadedTileCount: 0,
      tileErrorCount: 0,
      lastPlotSignature: '',
      lastSelectedParcelId: selectedParcelId,
      pickLocationMode: false,
      selectionHandler: onSelectParcel,
      pickLocationHandler: (lon: number, lat: number) => {
        const ctrl = mapControllers.get(container);
        if (ctrl) ctrl.pickLocationMode = false;
        const wrapperEl = container.querySelector<HTMLElement>('[data-testid="cadastral-map-wrapper"]');
        const hintEl = container.querySelector<HTMLElement>('[data-testid="map-pick-hint"]');
        wrapperEl?.setAttribute('data-map-pick-mode', 'false');
        if (hintEl) hintEl.hidden = true;

        const cInput = container.querySelector<HTMLInputElement>('#reg-centroid');
        const cArea = container.querySelector<HTMLTextAreaElement>('#reg-coordinates');
        const roundedLon = Number(lon.toFixed(5));
        const roundedLat = Number(lat.toFixed(5));
        if (cInput) cInput.value = `${roundedLon}, ${roundedLat}`;
        if (cArea) cArea.value = JSON.stringify(buildPolygonAroundPoint(roundedLon, roundedLat));

        const dlg = container.querySelector<HTMLDialogElement>('#register-parcel-dialog');
        if (dlg) {
          if (typeof dlg.showModal === 'function') dlg.showModal();
          else dlg.setAttribute('open', '');
        }
      },
      onlineHandler: null,
      offlineHandler: null,
      keydownHandler: null
    };

    if (map) {
      map.on('click', (ev: L.LeafletMouseEvent) => {
        const ctrl = mapControllers.get(container);
        if (ctrl?.pickLocationMode && ctrl.pickLocationHandler) {
          ctrl.pickLocationHandler(ev.latlng.lng, ev.latlng.lat);
        }
      });
    }

    if (typeof window !== 'undefined') {
      const refCtrl = controller;
      refCtrl.offlineHandler = () => {
        refCtrl.tileMode = 'fallback';
        updateWrapperFallbackUi(container, refCtrl);
      };
      refCtrl.onlineHandler = () => {
        if (refCtrl.map) {
          attachTileLayerForTheme(container, refCtrl, refCtrl.currentTheme);
        }
      };
      refCtrl.keydownHandler = (ev: KeyboardEvent) => {
        if (ev.key === 'Escape' && refCtrl.pickLocationMode) {
          refCtrl.pickLocationMode = false;
          const wrapperEl = container.querySelector<HTMLElement>('[data-testid="cadastral-map-wrapper"]');
          const hintEl = container.querySelector<HTMLElement>('[data-testid="map-pick-hint"]');
          wrapperEl?.setAttribute('data-map-pick-mode', 'false');
          if (hintEl) hintEl.hidden = true;
        }
      };
      window.addEventListener('offline', refCtrl.offlineHandler);
      window.addEventListener('online', refCtrl.onlineHandler);
      window.addEventListener('keydown', refCtrl.keydownHandler);
    }

    mapControllers.set(container, controller);
    attachTileLayerForTheme(container, controller, resolvedTheme);
  } else {
    controller.selectionHandler = onSelectParcel;
    if (controller.currentTheme !== resolvedTheme) {
      attachTileLayerForTheme(container, controller, resolvedTheme);
    }
  }

  // 4. Update GeoJSON polygons on Leaflet map
  const geoJsonFeatureCollection = buildParcelGeoJsonCollection(plots);
  const plotSignature = plots
    .map((p) => `${p.parcelId}:${p.version}:${p.lockState}:${p.coords.length}`)
    .join('|');

  let leafletHasRenderedPaths = false;
  if (controller.map) {
    if (controller.geoJsonLayer) {
      controller.map.removeLayer(controller.geoJsonLayer);
      controller.geoJsonLayer = null;
    }
    controller.polygonLayers.clear();

    const geoLayer = L.geoJSON(geoJsonFeatureCollection, {
      style: (feature) => {
        const props = feature?.properties as
          | { parcelId?: string; lockState?: ParcelLockState }
          | undefined;
        const pid = props?.parcelId ?? '';
        const lState = props?.lockState ?? 'UNLOCKED';
        return getParcelPolygonStyle(lState, pid === selectedParcelId);
      },
      onEachFeature: (feature, layer) => {
        const props = feature.properties as {
          parcelId: string;
          areaSqm: number;
          version: number;
          lockState: ParcelLockState;
        };
        const statusText = lockPlainLabel(props.lockState);

        layer.on('click', () => {
          controller?.selectionHandler(props.parcelId);
        });

        layer.on('add', () => {
          const maybeEl = (layer as L.Layer & { getElement?: () => Element | undefined }).getElement?.();
          if (maybeEl) {
            maybeEl.setAttribute('data-parcel-poly', props.parcelId);
          }
        });

        layer.bindTooltip(
          `<strong>${escapeHtml(props.parcelId)}</strong> · v${props.version} · ${props.areaSqm.toLocaleString()} sq.m`,
          {
            sticky: true,
            direction: 'top',
            offset: [0, -8],
            opacity: 0.96,
            className: 'cadastral-leaflet-tooltip'
          }
        );

        layer.bindPopup(
          `<div style="min-width:165px;">
            <strong style="display:block;margin-bottom:4px;">${escapeHtml(props.parcelId)}</strong>
            <div>Title Version: <b>v${props.version}</b></div>
            <div>Survey Area: <b>${props.areaSqm.toLocaleString()} sq.m</b></div>
            <div>Status: <b>${escapeHtml(statusText)}</b></div>
          </div>`,
          {
            maxWidth: 230,
            autoPanPadding: [24, 24]
          }
        );

        controller?.polygonLayers.set(props.parcelId, layer);
      }
    }).addTo(controller.map);

    controller.geoJsonLayer = geoLayer;
    leafletHasRenderedPaths =
      container.querySelectorAll('[data-parcel-poly]').length === plots.length;

    const prevPlotCount = controller.lastPlotSignature
      ? controller.lastPlotSignature.split('|').length
      : 0;
    const plotSetChanged = controller.lastPlotSignature !== plotSignature;
    const newPlotAdded = plotSetChanged && plots.length > prevPlotCount;
    controller.lastPlotSignature = plotSignature;
    const bounds = geoLayer.getBounds();
    if (plotSetChanged && bounds.isValid() && !newPlotAdded) {
      controller.map.fitBounds(bounds, { padding: [46, 46], maxZoom: 15 });
    }

    if (controller.lastSelectedParcelId !== selectedParcelId || newPlotAdded) {
      controller.lastSelectedParcelId = selectedParcelId;
      focusParcelOnMap(container, controller, selectedParcelId);
    }
  }

  // 5. Render fallback SVG coordinate grid underneath (always ready when offline or in headless DOM)
  const fallbackLayerEl = container.querySelector<HTMLElement>(
    '[data-testid="cadastral-fallback-layer"]'
  );
  if (fallbackLayerEl) {
    fallbackLayerEl.innerHTML = renderFallbackSvgMarkup(
      plots,
      selectedParcelId,
      !leafletHasRenderedPaths
    );
    fallbackLayerEl
      .querySelectorAll<SVGElement>('[data-parcel-poly], [data-fallback-parcel-poly]')
      .forEach((poly) => {
        poly.addEventListener('click', () => {
          const id = poly.dataset.parcelPoly ?? poly.dataset.fallbackParcelPoly;
          if (id) onSelectParcel(id);
        });
      });
  }
  updateWrapperFallbackUi(container, controller);

  // 6. Update Property Selector Buttons List
  const listEl = container.querySelector<HTMLElement>(
    '[data-slot="parcel-selector-list"]'
  )!;
  listEl.innerHTML =
    parcels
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
      .join('') ||
    '<div class="card-subtitle">No plots match your search filter.</div>';

  listEl.querySelectorAll<HTMLElement>('[data-select-parcel]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const id = btn.dataset.selectParcel;
      if (id) {
        onSelectParcel(id);
        focusParcelOnMap(container, mapControllers.get(container), id);
      }
    });
  });

  // 7. Update Right-Hand Property Title Card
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
    ? activeRole === 'REGISTRAR'
      ? `${activeAttrs.ownerLegalName} (${activeAttrs.ownerGovId})`
      : activeRole === 'AUDITOR'
        ? 'Protected (Auditor Read-Only · Withheld PII)'
        : 'Protected (Withheld by Selective Disclosure)'
    : activeRole === 'REGISTRAR'
      ? 'Ananya Rao'
      : activeRole === 'AUDITOR'
        ? 'Protected (Auditor Read-Only · Withheld PII)'
        : 'Protected (Withheld by Selective Disclosure)';

  const parcelClaims = activeParcel
    ? Object.values(state.disputeClaims).filter(
        (c) => c.parcelId === activeParcel.parcelId
      )
    : [];
  const openClaimsCount = parcelClaims.filter(
    (c) => c.status === 'OPEN' || c.status === 'UNDER_REVIEW'
  ).length;
  const lifecycleStateLabel = activeParcel?.lifecycleState ?? 'on_sale';
  const collateralLocked = Boolean(activeParcel?.collateralLocked);
  const courtOrderRef = activeParcel?.courtOrderRef;

  const inspectorEl = container.querySelector<HTMLElement>(
    '[data-testid="cadastral-parcel-inspector"]'
  )!;
  inspectorEl.innerHTML = `
    <div class="deed-seal-watermark" aria-hidden="true">${renderBhumiChitraLogo(112, { decorative: true, className: 'deed-seal-svg', testId: 'deed-certificate-watermark' })}</div>
    ${
      activeParcel
        ? `<div class="card-header">
            <h2>Property Title Card · ${escapeHtml(activeParcel.parcelId)}</h2>
            ${formatLockStatusBadge(activeLock)}
          </div>

          <dl class="kv-list">
            <div class="kv-row"><dt>Title Status</dt><dd>${activeLock === 'UNLOCKED' ? 'Verified &amp; Good Standing' : activeLock === 'STEP_UP_REQUIRED' ? 'Step-Up Verification Needed' : 'Containment Hold (Transfers Paused)'}</dd></div>
            <div class="kv-row"><dt>Registry Lifecycle</dt><dd><span class="mono" data-testid="parcel-lifecycle-state">${escapeHtml(lifecycleStateLabel)}</span>${openClaimsCount > 0 ? ` · ${openClaimsCount} Active Claim(s)` : ''}</dd></div>
            ${
              collateralLocked
                ? `<div class="kv-row"><dt>Collateral Guard</dt><dd data-testid="parcel-collateral-lock">${statusPill('Collateral Locked · Non-Transferable', 'warn')}${activeParcel.lienHolderDid ? ` <span class="mono">${escapeHtml(activeParcel.lienHolderDid)}</span>` : ''}</dd></div>`
                : ''
            }
            ${
              courtOrderRef
                ? `<div class="kv-row"><dt>Statutory Reversal</dt><dd data-testid="parcel-court-order">${statusPill(`Voided · ${courtOrderRef}`, 'danger')}</dd></div>`
                : ''
            }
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
              <div class="kv-row"><dt>Pinning &amp; GC</dt><dd class="mono">${activeEvidence?.pinned !== false ? 'Pinned' : 'Unpinned'} · ${activeEvidence?.gcProtected !== false ? 'GC-Protected' : 'Standard'}</dd></div>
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
  `;
}
