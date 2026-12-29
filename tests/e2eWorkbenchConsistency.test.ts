// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  DisabledArchiveAdapter,
  SupabaseEventArchiveAdapter
} from '../src/store/persistenceAdapter';
import { mountBhumiChitraWorkbench } from '../src/ui/app';
import {
  buildParcelGeoJsonCollection,
  buildPolygonFromCentroidOrInput,
  DARK_OSM_TILE_URL,
  getParcelPolygonStyle,
  getTileConfigForTheme,
  LIGHT_OSM_TILE_URL
} from '../src/ui/components/cadastralMapPanel';

describe('End-to-End Bhumi Chitra 3-Page Workbench, Shield Reveal, Dark Charcoal Theme & State Consistency', () => {
  beforeEach(() => {
    globalThis.sessionStorage?.clear();
  });

  it('plays shield-opening launch reveal once per sessionStorage, respects reduced-motion, and enforces 3-page navigation, Simulation Lab drawer & replay parity', async () => {
    const root1 = document.createElement('div');
    document.body.appendChild(root1);

    const firstMount = await mountBhumiChitraWorkbench(root1);

    // First session mount should include the multi-stage choreographed split-shield launch reveal
    const shieldOverlay = root1.querySelector(
      '[data-testid="launch-shield-overlay"]'
    );
    expect(shieldOverlay).toBeTruthy();
    expect(shieldOverlay?.getAttribute('data-intro-stage')).toBe('hold');
    expect(root1.querySelector('[data-testid="shield-half-left"]')).toBeTruthy();
    expect(root1.querySelector('[data-testid="shield-half-right"]')).toBeTruthy();
    expect(root1.querySelector('[data-testid="shield-lock-seam"]')).toBeTruthy();
    expect(globalThis.sessionStorage.getItem('bhumi-chitra:intro-played')).toBe('1');
    firstMount.destroy();
    root1.remove();

    // Second mount in the same sessionStorage session MUST NOT replay intro overlay
    const root = document.createElement('div');
    document.body.appendChild(root);
    const workbench = await mountBhumiChitraWorkbench(root);
    expect(root.querySelector('[data-testid="launch-shield-overlay"]')).toBeNull();
    expect(
      root.querySelector('[data-testid="app-shell"]')?.classList.contains('is-revealed')
    ).toBe(true);

    // Clicking the header logo emblem triggers the multi-stage shield reveal on demand
    (
      root.querySelector('[data-testid="bhumi-chitra-logo-btn"]') as HTMLButtonElement
    ).click();
    const replayedOverlay = root.querySelector(
      '[data-testid="launch-shield-overlay"]'
    ) as HTMLElement;
    expect(replayedOverlay).toBeTruthy();
    expect(replayedOverlay.getAttribute('data-intro-stage')).toBe('hold');

    await vi.waitFor(
      () => {
        expect(replayedOverlay.classList.contains('is-detangling')).toBe(true);
        expect(replayedOverlay.getAttribute('data-intro-stage')).toBe('detangle');
      },
      { timeout: 1200 }
    );
    await vi.waitFor(
      () => {
        expect(replayedOverlay.classList.contains('is-opening')).toBe(true);
        expect(replayedOverlay.getAttribute('data-intro-stage')).toBe('open');
      },
      { timeout: 1500 }
    );
    await vi.waitFor(
      () => {
        expect(replayedOverlay.classList.contains('is-settling')).toBe(true);
        expect(replayedOverlay.getAttribute('data-intro-stage')).toBe('settle');
      },
      { timeout: 1500 }
    );
    await vi.waitFor(
      () => {
        expect(root.querySelector('[data-testid="launch-shield-overlay"]')).toBeNull();
        expect(
          root.querySelector('[data-testid="app-shell"]')?.classList.contains('is-revealed')
        ).toBe(true);
      },
      { timeout: 2600 }
    );

    // Brand logo (46px desktop), footer crest (22px), & Property Title Card official seal (112px) render cleanly
    const brandLogo = root.querySelector('[data-testid="bhumi-chitra-logo"]');
    expect(brandLogo).toBeTruthy();
    expect(brandLogo?.getAttribute('aria-label')).toBe('Bhumi Chitra');
    expect(brandLogo?.getAttribute('width')).toBe('46');
    const footerLogo = root.querySelector('[data-testid="footer-brand-logo"]');
    expect(footerLogo).toBeTruthy();
    expect(footerLogo?.getAttribute('width')).toBe('22');
    const watermarkLogo = root.querySelector(
      '[data-testid="deed-certificate-watermark"]'
    );
    expect(watermarkLogo).toBeTruthy();
    expect(watermarkLogo?.getAttribute('width')).toBe('112');
    expect(watermarkLogo?.getAttribute('height')).toBe('112');

    // Streamlined single-row top header keeps ONLY logo, 3 tabs, and theme icon button
    const topHeader = root.querySelector('[data-testid="top-header-shell"]') as HTMLElement;
    expect(topHeader.querySelector('[data-testid="bhumi-chitra-logo"]')).toBeTruthy();
    expect(topHeader.querySelectorAll('[role="tab"]').length).toBe(3);
    expect(topHeader.querySelector('[data-testid="theme-toggle-btn"]')).toBeTruthy();
    expect(topHeader.querySelector('[data-testid="connection-status-pill"]')).toBeNull();
    expect(topHeader.querySelector('[data-testid="role-session-select"]')).toBeNull();
    expect(topHeader.querySelector('[data-testid="sim-lab-toggle-btn"]')).toBeNull();

    // Redistributed controls: footer DB status, Tab 2 role dropdown, Tab 3 Simulation Lab
    expect(
      root
        .querySelector('[data-testid="app-footer"]')
        ?.querySelector('[data-testid="connection-status-pill"]')
    ).toBeTruthy();
    expect(
      root
        .querySelector('[data-testid="view-transfer"]')
        ?.querySelector('[data-testid="role-session-select"]')
    ).toBeTruthy();
    expect(
      root
        .querySelector('[data-testid="view-security"]')
        ?.querySelector('[data-testid="sim-lab-toggle-btn"]')
    ).toBeTruthy();

    // Simulation Lab drawer MUST be collapsed/hidden by default inside Tab 3
    const simDrawer = root.querySelector(
      '[data-testid="sim-lab-drawer"]'
    ) as HTMLElement;
    const simToggle = root.querySelector(
      '[data-testid="sim-lab-toggle-btn"]'
    ) as HTMLButtonElement;
    expect(simDrawer.hidden).toBe(true);
    expect(simToggle.getAttribute('aria-expanded')).toBe('false');
    expect(workbench.isSimulationLabOpen()).toBe(false);

    simToggle.click();
    expect(simDrawer.hidden).toBe(false);
    expect(simToggle.getAttribute('aria-expanded')).toBe('true');

    // Verify neutral charcoal dark mode tokens exist cleanly (no heavy blue panels)
    const cssSource = readFileSync(
      resolve(__dirname, '../src/styles/workbench.css'),
      'utf8'
    );
    expect(cssSource).toContain('--bg: #111214');
    expect(cssSource).toContain('--surface: #181a1d');
    expect(cssSource).toContain('--surface-alt: #202327');
    expect(cssSource).toContain('--border: #2b2f36');
    expect(cssSource).toContain('prefers-reduced-motion: reduce');
    expect(cssSource).toContain('right: 24px');
    expect(cssSource).toContain('bottom: 20px');
    expect(cssSource).toContain('opacity: 0.065');

    // Visible prototype / non-statutory demonstration banner
    const protoBanner = root.querySelector(
      '[data-testid="prototype-demo-banner"]'
    );
    expect(protoBanner).toBeTruthy();
    expect(protoBanner?.textContent).toContain('PROTOTYPE');
    expect(protoBanner?.textContent).toContain('Non-statutory');

    // Light/Dark theme toggle with zero EventStore state drift & Leaflet tile layer sync
    const headBeforeTheme = workbench.getStore().getHeadHash();
    const mapWrapper = root.querySelector(
      '[data-testid="cadastral-map-wrapper"]'
    ) as HTMLElement;
    expect(mapWrapper).toBeTruthy();
    expect(mapWrapper.getAttribute('data-map-tile-theme')).toBe('light');
    expect(mapWrapper.getAttribute('data-map-tile-url')).toBe(LIGHT_OSM_TILE_URL);

    // Offline / headless coordinate-grid fallback exposes accessible polygons & non-intrusive notice
    const fallbackNotice = root.querySelector(
      '[data-testid="map-tile-fallback-notice"]'
    ) as HTMLElement;
    expect(fallbackNotice).toBeTruthy();
    expect(fallbackNotice.hidden).toBe(false);

    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    const themeBtn = root.querySelector(
      '[data-testid="theme-toggle-btn"]'
    ) as HTMLButtonElement;
    themeBtn.click();
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(mapWrapper.getAttribute('data-map-tile-theme')).toBe('dark');
    expect(mapWrapper.getAttribute('data-map-tile-url')).toBe(DARK_OSM_TILE_URL);
    expect(getTileConfigForTheme('dark').className).toBe('cadastral-dark-tile-layer');
    expect(getTileConfigForTheme('light').className).toBe('cadastral-light-tile-layer');
    expect(themeBtn.getAttribute('aria-pressed')).toBe('true');
    expect(workbench.getStore().getHeadHash()).toBe(headBeforeTheme);
    themeBtn.click();
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(mapWrapper.getAttribute('data-map-tile-theme')).toBe('light');
    expect(mapWrapper.getAttribute('data-map-tile-url')).toBe(LIGHT_OSM_TILE_URL);

    // Verify GeoJSON polygon status styling (#10B981 emerald Verified vs #F59E0B amber Hold/Step-Up)
    expect(getParcelPolygonStyle('UNLOCKED', false).color).toBe('#10B981');
    expect(getParcelPolygonStyle('FROZEN_CONTAINMENT', false).color).toBe('#F59E0B');
    expect(getParcelPolygonStyle('STEP_UP_REQUIRED', true).color).toBe('#F59E0B');
    const sampleGeo = buildParcelGeoJsonCollection([
      {
        parcelId: 'PARCEL-KA-101',
        coords: [
          [77.5946, 12.9716],
          [77.5952, 12.9716],
          [77.5952, 12.9721],
          [77.5946, 12.9721]
        ],
        areaSqm: 1250,
        version: 1,
        lockState: 'UNLOCKED'
      }
    ]);
    expect(sampleGeo.type).toBe('FeatureCollection');
    expect(sampleGeo.features[0]?.geometry.coordinates[0]?.length).toBe(5);

    // Plot search filters Interactive Survey Map & Property Title Card updates + triggers text animation + bidirectional sync
    const searchInput = root.querySelector(
      '[data-testid="global-parcel-search"]'
    ) as HTMLInputElement;
    expect(root.querySelector('[data-testid="cadastral-leaflet-map"]')).toBeTruthy();
    expect(root.querySelectorAll('[data-parcel-poly]').length).toBe(2);
    searchInput.value = '202';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    expect(root.querySelectorAll('[data-parcel-poly]').length).toBe(1);
    searchInput.value = '';
    searchInput.dispatchEvent(new Event('input', { bubbles: true }));
    expect(root.querySelectorAll('[data-parcel-poly]').length).toBe(2);

    // Clicking Fit All Plots resets focus action cleanly
    const fitAllBtn = root.querySelector(
      '[data-testid="fit-all-plots-btn"]'
    ) as HTMLButtonElement;
    expect(fitAllBtn).toBeTruthy();
    fitAllBtn.click();
    expect(mapWrapper.getAttribute('data-map-last-action')).toBe('fit-all');

    const parcel202Btn = root.querySelector(
      '[data-testid="parcel-select-PARCEL-KA-202"]'
    ) as HTMLButtonElement;
    parcel202Btn.click();
    expect(workbench.getSelectedParcelId()).toBe('PARCEL-KA-202');
    expect(mapWrapper.getAttribute('data-map-last-action')).toBe('focus-parcel');
    expect(mapWrapper.getAttribute('data-map-focused-parcel')).toBe('PARCEL-KA-202');

    // Centroid / blank coordinate builders generate valid GeoJSON survey rings
    expect(
      buildPolygonFromCentroidOrInput({ centroidText: '77.598, 12.975' }).length
    ).toBe(4);
    expect(buildPolygonFromCentroidOrInput({ fallbackIndex: 2 }).length).toBe(4);
    const titleCard = root.querySelector(
      '[data-testid="cadastral-parcel-inspector"]'
    );
    expect(titleCard?.textContent).toContain('Property Title Card · PARCEL-KA-202');
    expect(
      titleCard?.querySelector('h2')?.classList.contains('is-text-updated')
    ).toBe(true);
    expect(titleCard?.textContent).toContain('Title Status');
    expect(titleCard?.textContent).toContain('Plot Area');
    expect(titleCard?.textContent).toContain('Ownership Standing');
    const deedCryptoDetails = root.querySelector(
      '[data-testid="deed-crypto-details"]'
    ) as HTMLDetailsElement;
    expect(deedCryptoDetails.open).toBe(false);
    expect(deedCryptoDetails.textContent).toContain('View Cryptographic Proof');

    // Optional persistence adapters remain disabled by default
    expect(workbench.getPersistenceAdapter().enabled).toBe(false);
    const disabledOut = await workbench
      .getPersistenceAdapter()
      .archiveEvents(workbench.getStore().getEvents());
    expect(disabledOut.enabled).toBe(false);
    const supaOut = await new SupabaseEventArchiveAdapter({ enabled: false }).archiveEvents(
      workbench.getStore().getEvents()
    );
    expect(supaOut.enabled).toBe(false);
    expect(new DisabledArchiveAdapter().enabled).toBe(false);

    // 3-page ARIA tablist & keyboard ArrowRight navigation
    const navRecords = root.querySelector(
      '[data-testid="nav-records"]'
    ) as HTMLButtonElement;
    const navTransfer = root.querySelector(
      '[data-testid="nav-transfer"]'
    ) as HTMLButtonElement;
    const navSecurity = root.querySelector(
      '[data-testid="nav-security"]'
    ) as HTMLButtonElement;
    expect(navRecords.getAttribute('aria-selected')).toBe('true');

    const navList = root.querySelector('[role="tablist"]') as HTMLElement;
    navList.dispatchEvent(
      new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true })
    );
    expect(navTransfer.getAttribute('aria-selected')).toBe('true');
    expect(
      root.querySelector('[data-testid="topbar-view-title"]')?.textContent
    ).toBe('Ownership Transfer');

    navList.dispatchEvent(
      new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true })
    );
    expect(navSecurity.getAttribute('aria-selected')).toBe('true');
    expect(
      root.querySelector('[data-testid="topbar-view-title"]')?.textContent
    ).toBe('Security & Audit');

    // Digest chip copy test & copy-pop micro-animation
    const copyBtn = root.querySelector('.copy-digest-btn') as HTMLButtonElement;
    expect(copyBtn).toBeTruthy();
    copyBtn.click();
    await vi.waitFor(() => {
      expect(
        root.querySelector('[data-testid="live-status-region"]')?.textContent
      ).toContain('digest');
    });
    expect(copyBtn.classList.contains('is-copy-pop')).toBe(true);
    expect(
      root
        .querySelector('[data-testid="topbar-view-title"]')
        ?.classList.contains('is-text-updated')
    ).toBe(true);

    // Scenario 1: Happy Path + Post-Compromise Alibi Proof
    await workbench.runScenario('happy-alibi');
    const s1Store = workbench.getStore();
    const s1State = s1Store.getProjection();
    expect(s1State.zkTraces.some((t) => t.verified)).toBe(true);
    expect(s1State.layer5Anchors.length).toBeGreaterThan(0);
    expect(s1State.alibiVerifications.some((a) => a.valid)).toBe(true);
    expect(
      root.querySelector('[data-testid="l5-alibi-table"]')?.textContent
    ).toContain('ALIBI_PROVEN');

    // Scenario 2: Attack -> Quarantine -> Auto-Revoke -> Dual-Custodian Recovery
    await workbench.runScenario('replay-containment');
    const s2Store = workbench.getStore();
    const s2State = s2Store.getProjection();
    expect(
      s2State.outboxRecords['outbox-blocked-by-freeze']?.last_error_code
    ).toBe('ERR_PARCEL_FROZEN_CONTAINMENT');
    expect(s2State.custodyKeys[workbench.getContext().actorKeyId]?.status).toBe(
      'COMPROMISED_REVOKED'
    );
    expect(s2State.parcelLockStates[workbench.getContext().parcelId]).toBe(
      'UNLOCKED'
    );
    expect(
      root.querySelector('[data-testid="audit-log-table"]')?.textContent
    ).toContain('DUAL_CUSTODIAN_RECOVERY_EXECUTED');

    // Scenario 3: Outbox Crash + Concurrent MVCC Race
    await workbench.runScenario('crash-mvcc');
    const s3Store = workbench.getStore();
    const s3State = s3Store.getProjection();
    expect(s3State.outboxRecords['outbox-race-winner']?.status).toBe('COMMITTED');
    expect(s3State.outboxRecords['outbox-race-loser']?.status).toBe('MVCC_CONFLICT');
    expect(s3State.fabricWorldState[workbench.getContext().parcelId]?.version).toBe(2);

    // One-click "Verify Authenticity" in Page 3 + Backpressure & Read-Only Auditor Lens
    workbench.setActiveView('security');
    expect(
      root.querySelector('[data-testid="panel-backpressure-metrics"]')
    ).toBeTruthy();
    expect(
      root.querySelector('[data-testid="panel-auditor-lens"]')
    ).toBeTruthy();
    expect(
      root.querySelector('[data-testid="auditor-claims-table"]')
    ).toBeTruthy();
    const verifyBtn = root.querySelector(
      '[data-testid="audit-verify-replay-btn"]'
    ) as HTMLButtonElement;
    verifyBtn.click();
    await vi.waitFor(() => {
      expect(
        root.querySelector('[data-testid="audit-parity-result"]')?.textContent
      ).toContain('replay parity 100%');
    });

    // Idemix Endorsement Boundary inside Simulation Lab
    (
      root.querySelector('[data-testid="zk-test-idemix-endorse-btn"]') as HTMLButtonElement
    ).click();
    await vi.waitFor(() => {
      expect(
        root.querySelector('[data-testid="panel-zk"]')?.textContent
      ).toContain('REJECTED (IDEMIX_MSP)');
    });

    workbench.destroy();
    root.remove();
  });

  it('auto-hydrates from live Fastify backend, supports Register New Plot modal, Role Cards switcher, 3-step Ownership Transfer, and reduced-motion bypass', async () => {
    // Verify prefers-reduced-motion bypasses intro even when sessionStorage is empty
    globalThis.sessionStorage?.clear();
    const origMatchMedia = globalThis.matchMedia;
    Object.defineProperty(globalThis, 'matchMedia', {
      configurable: true,
      value: () => ({
        matches: true,
        media: '(prefers-reduced-motion: reduce)',
        onchange: null,
        addListener: () => undefined,
        removeListener: () => undefined,
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
        dispatchEvent: () => false
      })
    });

    const { buildServer } = await import('../server/src/app.js');
    const { loadServerConfig } = await import('../server/src/config.js');
    const srv = await buildServer({
      config: loadServerConfig({
        ...process.env,
        PGLITE_DATA_DIR: 'memory://',
        OUTBOX_POLL_INTERVAL_MS: '0'
      })
    });

    const fetchSpy = vi
      .spyOn(globalThis, 'fetch')
      .mockImplementation(async (input, init) => {
        const url =
          typeof input === 'string'
            ? input
            : input instanceof Request
              ? input.url
              : String(input);
        const path = url.replace(/^https?:\/\/[^/]+/, '');
        const method = (init?.method ?? 'GET') as 'GET' | 'POST';
        const res = await srv.app.inject({
          method,
          url: path,
          headers: { 'content-type': 'application/json' },
          payload: typeof init?.body === 'string' ? init.body : undefined
        });
        return new Response(res.payload, {
          status: res.statusCode,
          headers: { 'content-type': 'application/json' }
        });
      });

    const root = document.createElement('div');
    document.body.appendChild(root);

    try {
      const workbench = await mountBhumiChitraWorkbench(root);
      expect(root.querySelector('[data-testid="launch-shield-overlay"]')).toBeNull();
      expect(workbench.isLiveConnected()).toBe(true);
      expect(
        root.querySelector('[data-testid="connection-status-pill"]')?.textContent
      ).toContain('Connected · Persistent DB');

      // Register New Plot modal flow in Page 1 (also works when leaving optional coordinates blank)
      const openRegBtn = root.querySelector(
        '[data-testid="open-register-parcel-btn"]'
      ) as HTMLButtonElement;
      expect(openRegBtn.disabled).toBe(false);
      openRegBtn.click();

      const coordsBox = root.querySelector(
        '[data-testid="reg-coordinates"]'
      ) as HTMLTextAreaElement;
      coordsBox.value = '';

      const regForm = root.querySelector(
        '[data-testid="register-parcel-form"]'
      ) as HTMLFormElement;
      regForm.dispatchEvent(
        new Event('submit', { bubbles: true, cancelable: true })
      );

      await vi.waitFor(() => {
        expect(
          root.querySelector('[data-testid="parcel-select-PARCEL-KA-305"]')
        ).toBeTruthy();
      });
      expect(
        root
          .querySelector('[data-nav-count="records"]')
          ?.classList.contains('is-counter-pop')
      ).toBe(true);
      expect(
        root
          .querySelector('[data-testid="action-banner"]')
          ?.classList.contains('is-banner-enter')
      ).toBe(true);
      expect(
        root.querySelector('[data-testid="cadastral-parcel-inspector"]')?.textContent
      ).toContain('Property Title Card · PARCEL-KA-305');

      // Switch to Security & Audit History page & click BUYER Role Card
      workbench.setActiveView('security');
      (
        root.querySelector('[data-testid="role-card-BUYER"]') as HTMLButtonElement
      ).click();

      await vi.waitFor(() => {
        expect(workbench.getActiveRole()).toBe('BUYER');
        expect(
          (
            root.querySelector(
              '[data-testid="open-register-parcel-btn"]'
            ) as HTMLButtonElement
          ).disabled
        ).toBe(true);
      });
      expect(
        (root.querySelector('#zk-role-select') as HTMLSelectElement).value
      ).toBe('BUYER');

      // 3-step Ownership Transfer & readable Live Progress Tracker
      workbench.setActiveView('transfer');
      (
        root.querySelector('[data-testid="outbox-queue-btn"]') as HTMLButtonElement
      ).click();
      await vi.waitFor(() => {
        expect(
          root.querySelector('[data-testid="transfer-progress-list"]')?.textContent
        ).toContain('1. Submitted');
      });

      (
        root.querySelector('[data-testid="outbox-poll-btn"]') as HTMLButtonElement
      ).click();
      await vi.waitFor(() => {
        expect(
          root.querySelector('[data-testid="transfer-progress-list"]')?.textContent
        ).toContain('3. Recorded');
      });

      workbench.destroy();
    } finally {
      Object.defineProperty(globalThis, 'matchMedia', {
        configurable: true,
        value: origMatchMedia
      });
      fetchSpy.mockRestore();
      root.remove();
      await srv.close();
    }
  });
});
