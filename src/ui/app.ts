import {
  BhumiChitraBackendClient,
  computeClientHashIdNonce,
  type ActiveUiRole,
  type BackendRoleSession,
  type BackendStateSnapshot
} from '../api/backendClient';
import { mapBackendSnapshotToWorkbenchState } from '../api/stateMapper';
import { hashIdNonce, sha256Canonical, sha256Hex } from '../crypto/hash';
import type {
  AlibiVerificationResult,
  ParcelDeedAttributes,
  PdpDecision,
  ThreatType,
  ZkVerificationTrace
} from '../domain/types';
import {
  commitOrderedOutboxTransaction,
  endorseOutboxTransaction,
  orderOutboxTransaction
} from '../fabric/fabricSmr';
import {
  DEFAULT_X509_ENDORSERS,
  OutboxRelayWorker,
  persistDeedMutationWithOutbox
} from '../fabric/outbox';
import {
  revokeCompromisedKey,
  rotateCustodyKey
} from '../layers/layer4KeyCustody';
import { EventStore } from '../store/eventStore';
import {
  DisabledArchiveAdapter,
  type EventArchiveAdapter
} from '../store/persistenceAdapter';
import {
  initializeGenesisWorkbench,
  runScenarioHappyPathAndAlibi,
  runScenarioOutboxCrashAndMvccRace,
  runScenarioReplayQuarantineRevokeRecovery,
  type WorkbenchBootstrapContext
} from '../store/scenarios';
import { evaluateFabricIdemixBoundary } from '../zk/disclosurePolicy';
import {
  evaluateCustodyDesync,
  evaluateReplayBurst,
  evaluateShadowMutation,
  evaluateVelocityAnomaly
} from '../zerotrust/anomalyDetector';
import {
  evaluateZeroTrustInteraction,
  issueSessionChallenge
} from '../zerotrust/pdpPep';
import {
  executeDualCustodianRecovery,
  recordThreatAndEnforceContainment
} from '../zerotrust/trustEngine';
import {
  destroyCadastralMap,
  invalidateCadastralMapSize,
  renderCadastralMapPanel,
  syncCadastralMapTheme,
  type NewParcelRegistrationInput
} from './components/cadastralMapPanel';
import { createInitialForensicFilter } from './components/forensicAuditPanel';
import { renderOwnershipTransferPanel } from './components/ownershipTransferPanel';
import { renderSecurityAuditPanel } from './components/securityAuditPanel';
import { createInitialZkPanelState } from './components/zkSimulatorPanel';
import {
  digestChip,
  escapeHtml,
  renderBhumiChitraLogo,
  renderBhumiChitraSplitShield
} from './html';

export type WorkbenchViewId = 'records' | 'transfer' | 'security';
export type WorkbenchTheme = 'light' | 'dark';

const INTRO_SESSION_KEY = 'bhumi-chitra:intro-played';

const VIEW_ORDER: readonly WorkbenchViewId[] = [
  'records',
  'transfer',
  'security'
];

const VIEW_META: Readonly<
  Record<WorkbenchViewId, { readonly title: string; readonly subtitle: string }>
> = {
  records: {
    title: 'Land Records',
    subtitle:
      'Browse surveyed land plots, register new titles, and inspect plain-English property standing'
  },
  transfer: {
    title: 'Ownership Transfer',
    subtitle:
      'Select a plot, review role-based privacy scope, and submit verified ownership transfers'
  },
  security: {
    title: 'Security & Audit',
    subtitle:
      'Switch authorized workspace roles, inspect title protection, and verify activity authenticity'
  }
};

export interface WorkbenchHandle {
  getStore: () => EventStore;
  getContext: () => WorkbenchBootstrapContext;
  getActiveRole: () => ActiveUiRole;
  isLiveConnected: () => boolean;
  getTheme: () => WorkbenchTheme;
  setTheme: (theme: WorkbenchTheme) => void;
  getSelectedParcelId: () => string;
  setSelectedParcelId: (parcelId: string) => void;
  getSearchQuery: () => string;
  setSearchQuery: (query: string) => void;
  isSimulationLabOpen: () => boolean;
  setSimulationLabOpen: (open: boolean) => void;
  getPersistenceAdapter: () => EventArchiveAdapter;
  setActiveView: (view: WorkbenchViewId) => void;
  runScenario: (
    id: 'happy-alibi' | 'replay-containment' | 'crash-mvcc' | 'reset'
  ) => Promise<void>;
  destroy: () => void;
}

function isReducedMotionPreferred(): boolean {
  try {
    return (
      typeof globalThis.matchMedia === 'function' &&
      globalThis.matchMedia('(prefers-reduced-motion: reduce)').matches
    );
  } catch {
    return false;
  }
}

function shouldPlayLaunchIntro(): boolean {
  try {
    if (isReducedMotionPreferred()) {
      return false;
    }
    const forceIntro =
      new URLSearchParams(globalThis.location?.search ?? '').get('intro') === '1';
    const storage = globalThis.sessionStorage;
    if (forceIntro) {
      storage?.setItem(INTRO_SESSION_KEY, '1');
      return true;
    }
    if (!storage) {
      return false;
    }
    if (storage.getItem(INTRO_SESSION_KEY) === '1') {
      return false;
    }
    storage.setItem(INTRO_SESSION_KEY, '1');
    return true;
  } catch {
    return false;
  }
}

export async function mountBhumiChitraWorkbench(
  root: HTMLElement,
  archiveAdapter: EventArchiveAdapter = new DisabledArchiveAdapter()
): Promise<WorkbenchHandle> {
  let activeStore = new EventStore();
  let ctx = await initializeGenesisWorkbench(activeStore);
  let activeView: WorkbenchViewId = 'records';
  let activeRole: ActiveUiRole = 'REGISTRAR';
  let selectedParcelId = ctx.parcelId;
  let searchQuery = '';
  let simLabOpen = false;
  let theme: WorkbenchTheme = 'light';
  let unsubscribe: (() => void) | null = null;
  let destroyed = false;

  let liveMode = false;
  let lastSnapshot: BackendStateSnapshot | null = null;
  let roleSessions: Readonly<Record<string, BackendRoleSession>> = {};
  let parcelAttributes: Readonly<Record<string, ParcelDeedAttributes>> = {};
  let recentPdpDecisions: PdpDecision[] = [];
  let recentAlibis: AlibiVerificationResult[] = [];
  let settlementPollTimer: ReturnType<typeof setInterval> | null = null;
  let introStage2Timer: ReturnType<typeof setTimeout> | null = null;
  let introStage3Timer: ReturnType<typeof setTimeout> | null = null;
  let introStage4Timer: ReturnType<typeof setTimeout> | null = null;
  let introCleanupTimer: ReturnType<typeof setTimeout> | null = null;
  let introRafId: number | null = null;
  let introRaf2Id: number | null = null;

  const zkLocal = createInitialZkPanelState();
  zkLocal.selectedRole = activeRole;
  const forensicLocal = createInitialForensicFilter();
  const rawApiBase =
    (import.meta as { env?: Record<string, string | undefined> }).env
      ?.VITE_API_BASE_URL ?? '';
  const backendClient = new BhumiChitraBackendClient(rawApiBase.trim());
  let backendStatusMsg = `Offline Fallback Mode · Archive: ${archiveAdapter.mode}`;
  const playIntro = shouldPlayLaunchIntro();

  const applyTheme = (nextTheme: WorkbenchTheme) => {
    theme = nextTheme;
    document.documentElement.setAttribute('data-theme', theme);
    const btn = root.querySelector<HTMLButtonElement>('#theme-toggle-btn');
    if (btn) {
      const isDark = theme === 'dark';
      const label = isDark ? 'Switch to light theme' : 'Switch to dark theme';
      btn.setAttribute('aria-pressed', isDark ? 'true' : 'false');
      btn.setAttribute('aria-label', label);
      btn.setAttribute('title', label);
      btn.innerHTML = isDark
        ? `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2"/><path d="M12 20v2"/><path d="m4.93 4.93 1.41 1.41"/><path d="m17.66 17.66 1.41 1.41"/><path d="M2 12h2"/><path d="M20 12h2"/><path d="m6.34 17.66-1.41 1.41"/><path d="m19.07 4.93-1.41 1.41"/></svg>`
        : `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/></svg>`;
    }
    syncCadastralMapTheme(
      root.querySelector<HTMLElement>('[data-view-panel="records"]'),
      theme
    );
  };

  root.innerHTML = `
    <div class="app-shell ${playIntro ? '' : 'is-revealed'}" data-testid="app-shell">
      <a href="#workbench-main" class="skip-link visually-hidden">Skip to main workspace</a>

      ${
        playIntro
          ? `<div class="launch-shield-overlay" id="launch-shield-overlay" data-testid="launch-shield-overlay" aria-hidden="true">
              <div class="launch-shield-center">
                ${renderBhumiChitraSplitShield(136)}
                <div class="launch-shield-caption">Bhumi Chitra</div>
              </div>
            </div>`
          : ''
      }

      <header class="top-header-shell" data-testid="top-header-shell">
        <div class="brand-lockup">
          <div class="brand-mark">
            <button type="button" class="brand-mark-btn" id="bhumi-chitra-logo-btn" data-testid="bhumi-chitra-logo-btn" aria-label="Bhumi Chitra — Replay shield reveal">
              ${renderBhumiChitraLogo(46, { className: 'brand-logo-svg', ariaLabel: 'Bhumi Chitra', testId: 'bhumi-chitra-logo' })}
            </button>
          </div>
          <div>
            <div class="brand-title">Bhumi Chitra</div>
            <div class="brand-sub">Land Registry &amp; Trust</div>
          </div>
        </div>

        <nav class="top-nav-tabs" role="tablist" aria-label="Registry Pages">
          <button type="button" class="nav-item-btn" role="tab" id="nav-records" data-view="records" data-testid="nav-records" aria-selected="true" tabindex="0">
            <span>Land Records</span>
            <span class="nav-badge" data-nav-count="records">2</span>
          </button>
          <button type="button" class="nav-item-btn" role="tab" id="nav-transfer" data-view="transfer" data-testid="nav-transfer" aria-selected="false" tabindex="-1">
            <span>Ownership Transfer</span>
            <span class="nav-badge" data-nav-count="transfer">0</span>
          </button>
          <button type="button" class="nav-item-btn" role="tab" id="nav-security" data-view="security" data-testid="nav-security" aria-selected="false" tabindex="-1">
            <span>Security &amp; Audit</span>
            <span class="nav-badge" data-nav-count="security">0/100</span>
          </button>
        </nav>

        <div class="topbar-controls">
          <button type="button" class="icon-theme-btn" id="theme-toggle-btn" data-testid="theme-toggle-btn" aria-pressed="false" aria-label="Switch to dark theme" title="Switch to dark theme"></button>
        </div>
      </header>

      <div class="prototype-banner" role="note" data-testid="prototype-demo-banner">
        <span class="prototype-banner-pill">PROTOTYPE</span>
        <span>Non-statutory demonstration registry · Synthetic plots &amp; proofs only — not an official government title deed.</span>
      </div>

      <div id="workbench-action-banner" class="action-banner" data-testid="action-banner" hidden>
        <span data-testid="action-banner-text"></span>
        <button type="button" id="dismiss-action-banner-btn" aria-label="Dismiss notification">Dismiss</button>
      </div>

      <div class="app-workspace">
        <div class="page-subbar">
          <div class="topbar-heading">
            <h1 data-testid="topbar-view-title">${escapeHtml(VIEW_META.records.title)}</h1>
            <p data-testid="topbar-view-subtitle">${escapeHtml(VIEW_META.records.subtitle)}</p>
          </div>
          <label class="visually-hidden" for="global-parcel-search">Filter land plots</label>
          <input
            type="search"
            id="global-parcel-search"
            data-testid="global-parcel-search"
            class="search-input"
            placeholder="Filter plots by ID or standing..."
            value=""
          />
        </div>

        <main id="workbench-main" tabindex="-1" class="main-content">
          <section class="view-section" role="tabpanel" aria-labelledby="nav-records" data-view-panel="records" data-testid="view-records" tabindex="0"></section>
          <section class="view-section" role="tabpanel" aria-labelledby="nav-transfer" data-view-panel="transfer" data-testid="view-transfer" hidden></section>
          <section class="view-section" role="tabpanel" aria-labelledby="nav-security" data-view-panel="security" data-testid="view-security" hidden>
            <div data-slot="security-main"></div>

            <section class="card sim-lab-card" aria-label="Developer Simulation Controls">
              <div class="card-header" style="margin-bottom:0;">
                <div>
                  <h2>Simulation Lab &amp; Fault Testing</h2>
                  <div class="card-subtitle">Guided attack scenarios, MVCC race injectors, Idemix boundary checks, and custody lifecycle tests.</div>
                </div>
                <button type="button" class="lab-toggle-btn" id="sim-lab-toggle-btn" data-testid="sim-lab-toggle-btn" aria-expanded="false">
                  <span>Simulation Lab</span>
                  <span aria-hidden="true">▸</span>
                </button>
              </div>

              <section class="sim-lab-drawer" data-testid="sim-lab-drawer" aria-label="Simulation Lab" hidden>
                <div class="sim-lab-grid">
                  <div class="sim-lab-row">
                    <span class="sim-lab-label">Guided Scenarios:</span>
                    <button type="button" class="primary" id="scen-happy-alibi" data-testid="scen-happy-alibi">1. Happy Path + Alibi Proof</button>
                    <button type="button" class="danger" id="scen-replay-contain" data-testid="scen-replay-contain">2. Attack &rarr; Hold &rarr; Revoke &rarr; Recovery</button>
                    <button type="button" class="warn" id="scen-crash-mvcc" data-testid="scen-crash-mvcc">3. Outbox Crash + MVCC Race</button>
                    <button type="button" id="scen-reset" data-testid="scen-reset">Reset to Genesis</button>
                    <button type="button" id="backend-sync-btn" data-testid="backend-sync-btn">Sync Live Backend API</button>
                  </div>

                  <div class="sim-lab-row">
                    <span class="sim-lab-label">Privacy &amp; Endorsement Faults:</span>
                    <label class="check-label"><input type="checkbox" id="zk-fault-encumbered" /> Encumbered Plot (Lien=1)</label>
                    <label class="check-label"><input type="checkbox" id="zk-fault-replay" /> Replay Spent Nullifier</label>
                    <label class="check-label"><input type="checkbox" id="zk-fault-tamper" /> Tamper Plot Area</label>
                    <label class="check-label"><input type="checkbox" id="zk-fault-stale-nonce" /> Stale Nonce</label>
                    <label class="check-label"><input type="checkbox" id="zk-fault-leak-pii" /> Leak Unauthorized PII</label>
                    <button type="button" class="warn" id="zk-test-idemix-endorse-btn" data-testid="zk-test-idemix-endorse-btn">Attempt Idemix Endorsement</button>
                    <button type="button" id="zk-test-x509-endorse-btn" data-testid="zk-test-x509-endorse-btn">Verify X.509 Endorsement</button>
                  </div>

                  <div class="sim-lab-row">
                    <span class="sim-lab-label">Outbox &amp; SMR Faults:</span>
                    <button type="button" id="outbox-tick-btn" data-testid="outbox-tick-btn">Advance Clock (+5) &amp; Recover</button>
                    <button type="button" class="warn" id="outbox-crash-btn" data-testid="outbox-crash-btn">Inject Mid-Dispatch Crash</button>
                    <button type="button" class="danger" id="outbox-mvcc-btn" data-testid="outbox-mvcc-btn">Inject Concurrent MVCC Race</button>
                    <button type="button" class="danger" id="outbox-endorse-fail-btn" data-testid="outbox-endorse-fail-btn">Inject Idemix Endorsement Fault</button>
                    <button type="button" class="warn" id="outbox-backoff-btn" data-testid="outbox-backoff-btn">Inject Orderer Backoff</button>
                  </div>

                  <div class="sim-lab-row">
                    <span class="sim-lab-label">Adversarial Threats &amp; Key Custody:</span>
                    <button type="button" class="warn" id="zt-attack-replay-btn" data-testid="zt-attack-replay-btn">Inject REPLAY_BURST (+45)</button>
                    <button type="button" class="warn" id="zt-attack-velocity-btn" data-testid="zt-attack-velocity-btn">Inject VELOCITY_ANOMALY (+35)</button>
                    <button type="button" class="danger" id="zt-attack-shadow-btn" data-testid="zt-attack-shadow-btn">Inject SHADOW_MUTATION (+50)</button>
                    <button type="button" class="danger" id="zt-attack-desync-btn" data-testid="zt-attack-desync-btn">Inject CUSTODY_DESYNC (+45)</button>
                    <button type="button" class="warn" id="zt-single-recover-btn" data-testid="zt-single-recover-btn">Attempt Single-Custodian Unfreeze</button>
                    <button type="button" id="zt-verify-pdp-btn" data-testid="zt-verify-pdp-btn">Evaluate PDP Policy</button>
                    <button type="button" class="warn" id="l4-rotate-key-btn" data-testid="l4-rotate-key-btn">Rotate Primary Key</button>
                    <button type="button" class="danger" id="l4-compromise-key-btn" data-testid="l4-compromise-key-btn">Compromise &amp; Revoke Key</button>
                  </div>

                  <div class="telemetry-strip" data-testid="topbar-telemetry"></div>

                  <details class="progressive-drawer" style="margin-top:0;" data-testid="backend-inspector">
                    <summary data-testid="backend-status-summary">${escapeHtml(backendStatusMsg)}</summary>
                    <pre class="json-box" data-testid="backend-snapshot-json">Not synced with /api/state yet.</pre>
                  </details>
                </div>
              </section>
            </section>
          </section>
        </main>

        <footer class="app-footer" data-testid="app-footer">
          <div class="footer-meta">
            <span class="footer-brand-lockup">
              ${renderBhumiChitraLogo(22, { decorative: true, className: 'footer-logo-svg', testId: 'footer-brand-logo' })}
              <span>Bhumi Chitra Registry</span>
            </span>
            <span class="connection-pill" data-testid="connection-status-pill" data-status="offline">● Offline Fallback Mode</span>
          </div>
          <button type="button" class="footer-sync-btn" id="footer-sync-btn" data-testid="footer-sync-btn">Sync DB</button>
        </footer>
      </div>

      <div id="workbench-live-status" class="visually-hidden" aria-live="polite" data-testid="live-status-region"></div>
    </div>
  `;

  applyTheme('light');

  const appShellEl = root.querySelector('[data-testid="app-shell"]') as HTMLElement;
  const telemetryEl = root.querySelector('[data-testid="topbar-telemetry"]') as HTMLElement;
  const liveStatusEl = root.querySelector('[data-testid="live-status-region"]') as HTMLElement;
  const navListEl = root.querySelector('[role="tablist"]') as HTMLElement;
  const simLabDrawerEl = root.querySelector('[data-testid="sim-lab-drawer"]') as HTMLElement;
  const simLabToggleBtn = root.querySelector('#sim-lab-toggle-btn') as HTMLButtonElement;
  const titleEl = root.querySelector('[data-testid="topbar-view-title"]') as HTMLElement;
  const subtitleEl = root.querySelector('[data-testid="topbar-view-subtitle"]') as HTMLElement;
  const searchInputEl = root.querySelector<HTMLInputElement>('#global-parcel-search')!;
  const connPillEl = root.querySelector('[data-testid="connection-status-pill"]') as HTMLElement;
  const bannerEl = root.querySelector<HTMLElement>('#workbench-action-banner')!;
  const bannerTextEl = root.querySelector<HTMLElement>('[data-testid="action-banner-text"]')!;

  const clearIntroTimers = () => {
    if (introStage2Timer !== null) {
      clearTimeout(introStage2Timer);
      introStage2Timer = null;
    }
    if (introStage3Timer !== null) {
      clearTimeout(introStage3Timer);
      introStage3Timer = null;
    }
    if (introStage4Timer !== null) {
      clearTimeout(introStage4Timer);
      introStage4Timer = null;
    }
    if (introCleanupTimer !== null) {
      clearTimeout(introCleanupTimer);
      introCleanupTimer = null;
    }
    if (typeof globalThis.cancelAnimationFrame === 'function') {
      if (introRafId !== null) {
        globalThis.cancelAnimationFrame(introRafId);
        introRafId = null;
      }
      if (introRaf2Id !== null) {
        globalThis.cancelAnimationFrame(introRaf2Id);
        introRaf2Id = null;
      }
    }
  };

  const triggerShieldReveal = (reuseExistingOverlay = false) => {
    if (destroyed || isReducedMotionPreferred()) {
      appShellEl.classList.remove('is-revealing');
      appShellEl.classList.add('is-revealed');
      return;
    }
    clearIntroTimers();
    let overlayEl = reuseExistingOverlay
      ? root.querySelector<HTMLElement>('#launch-shield-overlay')
      : null;

    if (!overlayEl) {
      root.querySelector('#launch-shield-overlay')?.remove();
      const created = document.createElement('div');
      created.className = 'launch-shield-overlay';
      created.id = 'launch-shield-overlay';
      created.setAttribute('data-testid', 'launch-shield-overlay');
      created.setAttribute('aria-hidden', 'true');
      created.innerHTML = `<div class="launch-shield-center">
        ${renderBhumiChitraSplitShield(136)}
        <div class="launch-shield-caption">Bhumi Chitra</div>
      </div>`;
      appShellEl.prepend(created);
      overlayEl = created;
    }

    appShellEl.classList.remove('is-revealed', 'is-revealing');
    overlayEl.classList.remove(
      'is-illuminating',
      'is-detangling',
      'is-opening',
      'is-settling'
    );
    overlayEl.setAttribute('data-intro-stage', 'hold');

    const finishIntro = () => {
      if (destroyed) return;
      clearIntroTimers();
      appShellEl.classList.remove('is-revealing');
      appShellEl.classList.add('is-revealed');
      overlayEl?.setAttribute('data-intro-stage', 'complete');
      overlayEl?.remove();
    };

    const startChoreography = () => {
      if (!overlayEl || destroyed) return;
      // Beat 1 (0ms-550ms): Hold centered shield & illuminate grid + Merkle nodes
      overlayEl.classList.add('is-illuminating');
      overlayEl.setAttribute('data-intro-stage', 'hold');

      // Beat 2 (500ms-1150ms): Inner cadastral grid & Merkle nodes unlatch/retract (scale 0.88, ±5deg)
      introStage2Timer = setTimeout(() => {
        if (!overlayEl || destroyed) return;
        overlayEl.classList.add('is-detangling');
        overlayEl.setAttribute('data-intro-stage', 'detangle');
      }, 500);

      // Beat 3 (900ms-1850ms): Slow smooth left/right plate glide (950ms cubic-bezier, ±14deg 3D)
      introStage3Timer = setTimeout(() => {
        if (!overlayEl || destroyed) return;
        overlayEl.classList.add('is-opening');
        overlayEl.setAttribute('data-intro-stage', 'open');
      }, 900);

      // Beat 4 (1100ms-2000ms): Fade overlay backdrop & ease workspace 0.985 -> 1.0
      introStage4Timer = setTimeout(() => {
        if (!overlayEl || destroyed) return;
        overlayEl.classList.add('is-settling');
        overlayEl.setAttribute('data-intro-stage', 'settle');
        appShellEl.classList.add('is-revealing');
        overlayEl.addEventListener('transitionend', (ev: TransitionEvent) => {
          if (
            ev.target === overlayEl &&
            ev.propertyName === 'opacity' &&
            overlayEl?.classList.contains('is-settling')
          ) {
            finishIntro();
          }
        });
      }, 1100);

      introCleanupTimer = setTimeout(finishIntro, 2020);
    };

    if (typeof globalThis.requestAnimationFrame === 'function') {
      introRafId = globalThis.requestAnimationFrame(() => {
        if (destroyed) return;
        introRaf2Id = globalThis.requestAnimationFrame(() => startChoreography());
      });
    } else {
      introCleanupTimer = setTimeout(startChoreography, 20);
    }
  };

  if (playIntro) {
    triggerShieldReveal(true);
  }

  root
    .querySelector('#bhumi-chitra-logo-btn')
    ?.addEventListener('click', () => triggerShieldReveal(false));

  const viewEls: Record<WorkbenchViewId, HTMLElement> = {
    records: root.querySelector('[data-view-panel="records"]') as HTMLElement,
    transfer: root.querySelector('[data-view-panel="transfer"]') as HTMLElement,
    security: root.querySelector('[data-view-panel="security"]') as HTMLElement
  };
  const securityMainEl = viewEls.security.querySelector('[data-slot="security-main"]') as HTMLElement;

  const announce = (msg: string) => {
    liveStatusEl.textContent = msg;
  };

  const prevTextCache = new Map<string, string>();
  const retriggerClass = (el: Element | null, cls: string) => {
    if (!el) return;
    el.classList.remove(cls);
    if (el instanceof HTMLElement) {
      void el.offsetWidth;
    }
    el.classList.add(cls);
  };

  const animateIfChanged = (key: string, el: Element | null, cls: string) => {
    if (!el) return;
    const text = (el.textContent ?? '').trim();
    const prev = prevTextCache.get(key);
    prevTextCache.set(key, text);
    if (prev !== undefined && prev !== text) {
      retriggerClass(el, cls);
    }
  };

  const setBanner = (
    tone: 'ok' | 'warn' | 'danger' | 'info',
    text: string
  ) => {
    bannerEl.hidden = false;
    bannerEl.setAttribute('data-tone', tone);
    bannerTextEl.textContent = text;
    retriggerClass(bannerEl, 'is-banner-enter');
    retriggerClass(bannerTextEl, 'is-text-updated');
    announce(text);
  };

  const clearSettlementTimer = () => {
    if (settlementPollTimer !== null) {
      clearInterval(settlementPollTimer);
      settlementPollTimer = null;
    }
  };

  const syncConnectionPill = () => {
    if (liveMode) {
      connPillEl.setAttribute('data-status', 'live');
      connPillEl.textContent = '● Connected · Persistent DB';
    } else {
      connPillEl.setAttribute('data-status', 'offline');
      connPillEl.textContent = '● Offline Fallback Mode';
    }
    animateIfChanged('conn-pill', connPillEl, 'is-badge-pulse');
  };

  const syncLabDrawer = () => {
    simLabDrawerEl.hidden = !simLabOpen;
    simLabToggleBtn.setAttribute('aria-expanded', simLabOpen ? 'true' : 'false');
    const arrow = simLabToggleBtn.querySelector('span[aria-hidden="true"]');
    if (arrow) {
      arrow.textContent = simLabOpen ? '▾' : '▸';
    }
    const checkIds: [string, boolean][] = [
      ['#zk-fault-encumbered', zkLocal.useEncumberedParcel],
      ['#zk-fault-replay', zkLocal.replaySpentNullifier],
      ['#zk-fault-tamper', zkLocal.tamperAreaAttribute],
      ['#zk-fault-stale-nonce', zkLocal.useStaleSessionNonce],
      ['#zk-fault-leak-pii', zkLocal.leakUnauthorizedPii]
    ];
    for (const [id, checked] of checkIds) {
      const box = simLabDrawerEl.querySelector<HTMLInputElement>(id);
      if (box) box.checked = checked;
    }
  };

  const syncViews = (focusSelected = false) => {
    const viewChanged = prevTextCache.get('active-view') !== activeView;
    prevTextCache.set('active-view', activeView);

    titleEl.textContent = VIEW_META[activeView].title;
    subtitleEl.textContent = VIEW_META[activeView].subtitle;
    searchInputEl.hidden = activeView !== 'records';

    if (viewChanged) {
      retriggerClass(titleEl, 'is-text-updated');
      retriggerClass(subtitleEl, 'is-text-updated');
    }

    root.querySelectorAll<HTMLButtonElement>('[role="tab"]').forEach((btn) => {
      const view = btn.dataset.view as WorkbenchViewId;
      const selected = view === activeView;
      btn.setAttribute('aria-selected', selected ? 'true' : 'false');
      btn.tabIndex = selected ? 0 : -1;
      if (selected && focusSelected) {
        btn.focus();
      }
    });

    VIEW_ORDER.forEach((view) => {
      const panel = viewEls[view];
      const selected = view === activeView;
      panel.hidden = !selected;
      if (selected) {
        panel.setAttribute('tabindex', '0');
        if (viewChanged) {
          retriggerClass(panel.querySelector('h2'), 'is-text-updated');
        }
        if (view === 'records' && typeof globalThis.requestAnimationFrame === 'function') {
          globalThis.requestAnimationFrame(() => invalidateCadastralMapSize(viewEls.records));
        }
      } else {
        panel.removeAttribute('tabindex');
      }
    });
  };

  const syncNavCounts = () => {
    const state = activeStore.getProjection();
    const actorScore = state.actorRiskProfiles[ctx.actorId]?.score ?? 0;
    const counts: Record<WorkbenchViewId, string> = {
      records: String(Object.keys(state.fabricWorldState).length),
      transfer: String(Object.keys(state.outboxRecords).length),
      security: `${actorScore}/100`
    };
    VIEW_ORDER.forEach((view) => {
      const badge = root.querySelector(`[data-nav-count="${view}"]`);
      if (badge) {
        badge.textContent = counts[view];
        animateIfChanged(`nav-count-${view}`, badge, 'is-counter-pop');
      }
    });
  };

  const getActiveBinding = (): BackendRoleSession => {
    const fromRole = roleSessions[activeRole];
    if (fromRole) return fromRole;
    return {
      role: activeRole,
      actorId: ctx.actorId,
      keyId: ctx.actorKeyId,
      sessionId: ctx.actorSessionId,
      mspIdentityType: activeRole === 'BUYER' ? 'IDEMIX_MSP' : 'X509_MSP'
    };
  };

  const issueBoundChallengeFor = async (sessionId: string, actorId: string) => {
    const { data: chal } = await backendClient.issueChallenge({
      sessionId,
      actorId
    });
    const sessionBindingHash = await computeClientHashIdNonce(actorId, chal.nonce);
    return { ...chal, sessionBindingHash };
  };

  const getCurrentActiveKeyId = (actorId: string, fallbackKeyId: string): string => {
    const keys = Object.values(activeStore.getProjection().custodyKeys);
    const active = keys.find(
      (k) => k.ownerActorId === actorId && k.status === 'ACTIVE'
    );
    return active?.keyId ?? fallbackKeyId;
  };

  const applyBackendSnapshot = (snap: BackendStateSnapshot) => {
    lastSnapshot = snap;
    liveMode = true;
    roleSessions = snap.roleSessions ?? roleSessions;
    const activeBinding = roleSessions[activeRole];
    const mapped = mapBackendSnapshotToWorkbenchState(
      snap,
      activeBinding?.actorId
    );
    ctx = mapped.ctx;
    parcelAttributes = mapped.parcelAttributes;
    if (!mapped.state.fabricWorldState[selectedParcelId]) {
      selectedParcelId = ctx.parcelId;
    }

    backendStatusMsg = `Connected · Fastify + ${snap.dbEngine.toUpperCase()} · Ledger=${snap.ledgerMode} · Plots=${snap.parcels.length} · Transfers=${snap.outbox.length} · Blocks=${snap.blocks.length} · Anchors=${snap.anchors.length}`;
    const summaryEl = root.querySelector('[data-testid="backend-status-summary"]');
    const jsonEl = root.querySelector('[data-testid="backend-snapshot-json"]');
    if (summaryEl) summaryEl.textContent = backendStatusMsg;
    if (jsonEl) {
      jsonEl.textContent = JSON.stringify(
        {
          dbEngine: snap.dbEngine,
          ledgerMode: snap.ledgerMode,
          evidenceMode: snap.evidenceMode,
          parcels: snap.parcels,
          outbox: snap.outbox,
          riskStates: snap.riskStates,
          anchors: snap.anchors,
          auditChain: snap.auditChain
        },
        null,
        2
      );
    }

    activeStore.hydrateFromProjection(mapped.state, mapped.events);
    syncConnectionPill();

    if (mapped.pendingSettlementCount > 0 && !destroyed) {
      if (settlementPollTimer === null) {
        settlementPollTimer = setInterval(() => {
          void syncLiveState();
        }, 1000);
      }
    } else {
      clearSettlementTimer();
    }
  };

  const syncLiveState = async (): Promise<boolean> => {
    try {
      const snap = await backendClient.getState(activeRole);
      if (destroyed) return false;
      applyBackendSnapshot(snap);
      return true;
    } catch (err) {
      liveMode = false;
      clearSettlementTimer();
      syncConnectionPill();
      backendStatusMsg = `Offline Fallback Mode (${err instanceof Error ? err.message : String(err)})`;
      const summaryEl = root.querySelector('[data-testid="backend-status-summary"]');
      if (summaryEl) summaryEl.textContent = backendStatusMsg;
      return false;
    }
  };

  const switchRole = async (nextRole: ActiveUiRole) => {
    activeRole = nextRole;
    zkLocal.selectedRole = nextRole;
    if (liveMode) {
      try {
        const res = await backendClient.switchRoleSession(nextRole);
        if (res.status < 400 && res.data.nonce) {
          const bindingHash = await computeClientHashIdNonce(
            res.data.actorId,
            res.data.nonce
          );
          setBanner(
            res.data.sessionActive ? 'ok' : 'warn',
            `Role switched to ${nextRole} (${res.data.mspIdentityType}) · Session ${res.data.sessionId} · Hash(ID||nonce)=${bindingHash.slice(0, 12)}...`
          );
        }
        await syncLiveState();
      } catch (err) {
        setBanner(
          'warn',
          `Role set to ${nextRole} (offline sync failed: ${err instanceof Error ? err.message : String(err)})`
        );
        renderAllPanels();
      }
    } else {
      setBanner('info', `Switched local workspace role to ${nextRole}.`);
      renderAllPanels();
    }
  };

  const handleRegisterParcelLive = async (
    input: NewParcelRegistrationInput
  ): Promise<{ readonly ok: boolean; readonly message?: string }> => {
    if (!liveMode) {
      return {
        ok: false,
        message: 'Plot registration requires a connected Fastify backend.'
      };
    }
    const evRes = await backendClient.registerEvidence({
      parcelId: input.parcelId,
      surveyBoundaryGeoJson: {
        type: 'Polygon',
        coordinates: input.coordinates
      },
      parcelAreaSqm: input.surveyAreaSqm,
      deedTitleText: input.deedTitleText
    });
    if (evRes.status >= 400 || !evRes.data.evidenceCid) {
      return {
        ok: false,
        message: evRes.data.error ?? 'Failed to encrypt & store off-chain survey evidence.'
      };
    }

    const binding = getActiveBinding();
    const chal = await issueBoundChallengeFor(binding.sessionId, binding.actorId);
    const parcelRes = await backendClient.registerParcel({
      parcelId: input.parcelId,
      actorId: binding.actorId,
      sessionId: binding.sessionId,
      challengeId: chal.challengeId,
      nonce: chal.nonce,
      sessionBindingHash: chal.sessionBindingHash,
      ownerDid: input.ownerDid,
      ownerLegalName: input.ownerLegalName,
      surveyAreaSqm: input.surveyAreaSqm,
      evidenceCid: evRes.data.evidenceCid,
      evidenceSha256: evRes.data.sha256,
      surveyBoundaryHash: evRes.data.surveyBoundaryHash
    });

    if (parcelRes.status >= 400 || !parcelRes.data.accepted) {
      const pdp = parcelRes.data.pdp as { reasons?: string[] } | undefined;
      const msg =
        pdp?.reasons?.join('; ') ??
        String(parcelRes.data.error ?? 'Zero Trust PDP denied plot registration.');
      setBanner('danger', `Plot registration denied (${parcelRes.status}): ${msg}`);
      await syncLiveState();
      return { ok: false, message: msg };
    }

    selectedParcelId = input.parcelId;
    await syncLiveState();
    setBanner(
      'ok',
      `Registered ${input.parcelId} in Block #${String(parcelRes.data.blockNumber)} · Encrypted CID ${evRes.data.evidenceCid.slice(0, 14)}...`
    );
    return { ok: true };
  };

  const renderRecordsView = () => {
    renderCadastralMapPanel(
      viewEls.records,
      activeStore,
      selectedParcelId,
      searchQuery,
      (nextParcelId) => {
        selectedParcelId = nextParcelId;
        zkLocal.useEncumberedParcel = nextParcelId === ctx.secondParcelId;
        renderAllPanels();
        announce(`Selected plot ${nextParcelId}.`);
      },
      {
        activeRole,
        parcelAttributes,
        liveConnected: liveMode,
        theme,
        onRegisterParcel: handleRegisterParcelLive
      }
    );
  };

  const renderTransferView = () => {
    renderOwnershipTransferPanel(
      viewEls.transfer,
      activeStore,
      () => ctx,
      zkLocal,
      {
        activeRole,
        onSwitchRole: switchRole,
        selectedParcelId,
        parcelAttributes,
        onSelectParcel: (nextParcelId) => {
          selectedParcelId = nextParcelId;
          zkLocal.useEncumberedParcel = nextParcelId === ctx.secondParcelId;
          renderAllPanels();
          announce(`Selected plot ${nextParcelId} for transfer.`);
        },
        zkLiveOps: liveMode
          ? {
              selectedParcelId,
              parcelAttributes,
              onSimulateRemote: async (opts) => {
                const { data } = await backendClient.simulateZkPresentation(opts);
                zkLocal.lastRemoteTrace = (data.trace as ZkVerificationTrace) ?? null;
                zkLocal.lastPresentationJson = JSON.stringify(data.presentation ?? {}, null, 2);
                await syncLiveState();
              },
              onCheckIdemixBoundaryRemote: async (opts) => {
                const { data } = await backendClient.checkIdemixBoundary(opts);
                zkLocal.lastRemoteIdemixCheck = {
                  seq: activeStore.getProjection().lastSeq + 1,
                  orgMspId: opts.orgMspId,
                  identityType: opts.identityType,
                  operation: opts.operation,
                  allowed: Boolean(data.allowed),
                  detail: String(data.detail ?? ''),
                  tick: Date.now()
                };
                await syncLiveState();
              }
            }
          : undefined,
        outboxLiveOps: liveMode
          ? {
              selectedParcelId,
              onSubmitTransfer: async (parcelId, newOwnerLegalName) => {
                const binding = getActiveBinding();
                const chal = await issueBoundChallengeFor(binding.sessionId, binding.actorId);
                const ts = Date.now();
                const randBytes = new Uint8Array(4);
                globalThis.crypto.getRandomValues(randBytes);
                const rand = Array.from(randBytes, (b) => b.toString(16).padStart(2, '0')).join('');
                const outboxId = `outbox-live-${ts}-${rand}`;
                const keyId = getCurrentActiveKeyId(binding.actorId, binding.keyId);
                const res = await backendClient.submitTransfer({
                  outboxId,
                  idempotencyKey: `idem-${outboxId}`,
                  parcelId,
                  actorId: binding.actorId,
                  sessionId: binding.sessionId,
                  challengeId: chal.challengeId,
                  nonce: chal.nonce,
                  sessionBindingHash: chal.sessionBindingHash,
                  signingKeyId: keyId,
                  newOwnerSecret: `secret-${outboxId}`,
                  newOwnerLegalName
                });
                if (res.status >= 400 || !res.data.accepted) {
                  const pdp = res.data.pdp as { reasons?: string[] } | undefined;
                  setBanner(
                    'danger',
                    `Transfer blocked (${res.status}): ${pdp?.reasons?.join('; ') ?? String(res.data.error ?? 'Denied')}`
                  );
                } else {
                  setBanner(
                    'info',
                    `Transfer ${outboxId} submitted for ${parcelId}; tracking settlement progress.`
                  );
                }
                await syncLiveState();
              },
              onPollOutbox: async (opts) => {
                await backendClient.pollOutbox(opts);
                await syncLiveState();
              }
            }
          : undefined
      }
    );
  };

  const renderSecurityView = () => {
    renderSecurityAuditPanel(securityMainEl, activeStore, () => ctx, {
      activeRole,
      selectedParcelId,
      onSwitchRole: switchRole,
      filterState: forensicLocal,
      recentPdpDecisions,
      recentAlibis,
      backpressureMetrics: lastSnapshot?.backpressureMetrics,
      liveOps: liveMode
        ? {
            onStepUp: async () => {
              const binding = getActiveBinding();
              const chal = await issueBoundChallengeFor(binding.sessionId, binding.actorId);
              await backendClient.submitStepUp({
                actorId: binding.actorId,
                sessionId: binding.sessionId,
                challengeId: chal.challengeId,
                nonce: chal.nonce,
                sessionBindingHash: chal.sessionBindingHash,
                hardwareTokenAssertion: 'FIDO2-HW-ATTESTATION-OK'
              });
              await syncLiveState();
            },
            onDualRecover: async (parcelId) => {
              const chalA = await issueBoundChallengeFor(ctx.custodianASessionId, ctx.custodianAId);
              const chalB = await issueBoundChallengeFor(ctx.custodianBSessionId, ctx.custodianBId);
              const res = await backendClient.recoverContainment({
                parcelId,
                targetActorId: getActiveBinding().actorId,
                custodians: [
                  {
                    actorId: ctx.custodianAId,
                    sessionId: ctx.custodianASessionId,
                    challengeId: chalA.challengeId,
                    nonce: chalA.nonce,
                    sessionBindingHash: chalA.sessionBindingHash
                  },
                  {
                    actorId: ctx.custodianBId,
                    sessionId: ctx.custodianBSessionId,
                    challengeId: chalB.challengeId,
                    nonce: chalB.nonce,
                    sessionBindingHash: chalB.sessionBindingHash
                  }
                ],
                reason: 'Dual-custodian forensic sign-off from Security & Audit History'
              });
              if (res.data.recovered) {
                setBanner('ok', `Dual-custodian recovery unlocked ${parcelId} and rotated signing key.`);
              }
              await syncLiveState();
            },
            onAnchor: async () => {
              await backendClient.anchorBlocks();
              await syncLiveState();
            },
            onVerifyAlibi: async () => {
              const st = activeStore.getProjection();
              const latestAnchor = st.layer5Anchors[st.layer5Anchors.length - 1];
              if (!latestAnchor) return;
              const block = st.fabricBlocks.find(
                (b) => b.blockNumber === latestAnchor.toBlockNumber
              );
              const tx = block?.transactions[0];
              if (!tx) return;
              const res = await backendClient.verifyAlibi(tx.txId);
              const verification = res.data.verification as AlibiVerificationResult | undefined;
              if (verification) {
                recentAlibis = [...recentAlibis, verification];
              }
              await syncLiveState();
            },
            onVerifyChain: async () => {
              const res = await backendClient.verifyAuditChain();
              const valid = Boolean(res.data.valid);
              const count = Number(res.data.eventCount ?? 0);
              return valid
                ? `VERIFIED (${count} persistent DB events · chain unbroken)`
                : `FAILED at seq=${String(res.data.brokenAtSeq)}`;
            }
          }
        : undefined
    });
  };

  const renderAllPanels = () => {
    const state = activeStore.getProjection();
    const lockState = state.parcelLockStates[selectedParcelId] ?? 'UNLOCKED';
    const actorScore = state.actorRiskProfiles[ctx.actorId]?.score ?? 0;

    telemetryEl.innerHTML = `
      <span class="telemetry-chip">Seq: <strong>${state.lastSeq}</strong></span>
      <span class="telemetry-chip">Tick: <strong>${state.lastLogicalTick}</strong></span>
      <span class="telemetry-chip">${digestChip(state.headEventHash, 'Head')}</span>
      <span class="telemetry-chip">Blocks: <strong>${state.fabricBlocks.length}</strong></span>
      <span class="telemetry-chip">Anchors: <strong>${state.layer5Anchors.length}</strong></span>
      <span class="telemetry-chip">Risk: <strong>${actorScore}/100</strong></span>
      <span class="telemetry-chip">Lock: <strong>${escapeHtml(lockState)}</strong></span>
    `;

    renderRecordsView();
    renderTransferView();
    renderSecurityView();
    syncNavCounts();
    syncViews();
    syncLabDrawer();
    syncConnectionPill();

    root.querySelectorAll('.kpi-card').forEach((card, idx) => {
      const label = card.querySelector('.kpi-label')?.textContent?.trim() ?? String(idx);
      animateIfChanged(`kpi-${label}`, card.querySelector('.kpi-value'), 'is-counter-pop');
      animateIfChanged(`kpi-sub-${label}`, card.querySelector('.kpi-sub'), 'is-text-updated');
    });
    animateIfChanged(
      'title-card-heading',
      root.querySelector('[data-testid="cadastral-parcel-inspector"] h2'),
      'is-text-updated'
    );
    animateIfChanged(
      'title-card-lock',
      root.querySelector('[data-testid="cadastral-parcel-inspector"] .status-pill'),
      'is-badge-pulse'
    );
    animateIfChanged(
      'active-role-badge',
      root.querySelector('[data-testid="active-role-badge"]'),
      'is-badge-pulse'
    );
    animateIfChanged(
      'zt-lock-pill',
      root.querySelector('[data-testid="zt-parcel-lock-status"] .status-pill'),
      'is-badge-pulse'
    );
    animateIfChanged(
      'zt-key-pill',
      root.querySelector('[data-testid="zt-key-status"] .status-pill'),
      'is-badge-pulse'
    );
    animateIfChanged(
      'audit-parity-result',
      root.querySelector('[data-testid="audit-parity-result"]'),
      'is-text-updated'
    );
  };

  const bindStore = (nextStore: EventStore, nextCtx: WorkbenchBootstrapContext) => {
    if (unsubscribe) {
      unsubscribe();
    }
    activeStore = nextStore;
    ctx = nextCtx;
    selectedParcelId = nextCtx.parcelId;
    zkLocal.useEncumberedParcel = false;
    forensicLocal.lastParityCheck = 'Not run yet';
    unsubscribe = activeStore.subscribe(() => {
      renderAllPanels();
    });
    renderAllPanels();
  };

  const runScenario = async (
    id: 'happy-alibi' | 'replay-containment' | 'crash-mvcc' | 'reset'
  ) => {
    liveMode = false;
    clearSettlementTimer();
    zkLocal.lastRemoteTrace = null;
    zkLocal.lastRemoteIdemixCheck = null;
    recentPdpDecisions = [];
    recentAlibis = [];
    const freshStore = new EventStore();
    let freshCtx: WorkbenchBootstrapContext;
    if (id === 'happy-alibi') {
      freshCtx = await runScenarioHappyPathAndAlibi(freshStore);
    } else if (id === 'replay-containment') {
      freshCtx = await runScenarioReplayQuarantineRevokeRecovery(freshStore);
    } else if (id === 'crash-mvcc') {
      freshCtx = await runScenarioOutboxCrashAndMvccRace(freshStore);
    } else {
      freshCtx = await initializeGenesisWorkbench(freshStore);
    }
    bindStore(freshStore, freshCtx);
    announce(
      `Loaded scenario ${id}; event log at seq ${freshStore.getProjection().lastSeq}.`
    );
  };

  const handleRootClick = async (event: Event) => {
    const target = event.target as HTMLElement | null;
    const copyBtn = target?.closest<HTMLButtonElement>('.copy-digest-btn');
    if (copyBtn) {
      const value = copyBtn.dataset.copyValue ?? '';
      if (value) {
        try {
          if (globalThis.navigator?.clipboard?.writeText) {
            await globalThis.navigator.clipboard.writeText(value);
          }
          copyBtn.textContent = 'Copied';
          retriggerClass(copyBtn, 'is-copy-pop');
          announce(`Copied digest ${value.slice(0, 12)}... to clipboard.`);
        } catch {
          copyBtn.textContent = 'Ready';
          retriggerClass(copyBtn, 'is-copy-pop');
          announce('Digest ready in details inspector.');
        }
      }
      return;
    }

    const navBtn = target?.closest<HTMLButtonElement>('[role="tab"]');
    if (navBtn?.dataset.view) {
      activeView = navBtn.dataset.view as WorkbenchViewId;
      syncViews();
    }
  };

  const handleNavKeyDown = (event: KeyboardEvent) => {
    const currentIdx = VIEW_ORDER.indexOf(activeView);
    if (currentIdx === -1) return;

    let nextIdx: number | null = null;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
      nextIdx = (currentIdx + 1) % VIEW_ORDER.length;
    } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
      nextIdx = (currentIdx - 1 + VIEW_ORDER.length) % VIEW_ORDER.length;
    } else if (event.key === 'Home') {
      nextIdx = 0;
    } else if (event.key === 'End') {
      nextIdx = VIEW_ORDER.length - 1;
    }

    if (nextIdx !== null) {
      event.preventDefault();
      activeView = VIEW_ORDER[nextIdx]!;
      syncViews(true);
    }
  };

  root.addEventListener('click', handleRootClick);
  navListEl.addEventListener('keydown', handleNavKeyDown);

  simLabToggleBtn.addEventListener('click', () => {
    simLabOpen = !simLabOpen;
    syncLabDrawer();
  });

  root.querySelector('#dismiss-action-banner-btn')?.addEventListener('click', () => {
    bannerEl.hidden = true;
  });

  const handleBackendSyncClick = async () => {
    const ok = await syncLiveState();
    if (ok) {
      setBanner('ok', 'Synchronized with persistent Fastify + PostgreSQL state.');
    } else {
      setBanner('warn', 'Backend API unreachable; remaining in Offline Fallback Mode.');
    }
  };
  root.querySelector('#footer-sync-btn')?.addEventListener('click', () => void handleBackendSyncClick());
  root.querySelector('#backend-sync-btn')?.addEventListener('click', () => void handleBackendSyncClick());

  searchInputEl.addEventListener('input', (e) => {
    searchQuery = (e.target as HTMLInputElement).value;
    renderRecordsView();
  });

  root.querySelector('#theme-toggle-btn')?.addEventListener('click', () => {
    applyTheme(theme === 'light' ? 'dark' : 'light');
    announce(`Switched theme to ${theme}.`);
  });

  root
    .querySelector('#scen-happy-alibi')
    ?.addEventListener('click', () => void runScenario('happy-alibi'));
  root
    .querySelector('#scen-replay-contain')
    ?.addEventListener('click', () => void runScenario('replay-containment'));
  root
    .querySelector('#scen-crash-mvcc')
    ?.addEventListener('click', () => void runScenario('crash-mvcc'));
  root
    .querySelector('#scen-reset')
    ?.addEventListener('click', () => void runScenario('reset'));

  // Simulation Lab ZK fault toggles & Idemix endorsement boundary checks
  const bindZkLabCheck = (
    id: string,
    key:
      | 'useEncumberedParcel'
      | 'replaySpentNullifier'
      | 'tamperAreaAttribute'
      | 'useStaleSessionNonce'
      | 'leakUnauthorizedPii'
  ) => {
    simLabDrawerEl.querySelector(id)?.addEventListener('change', (e) => {
      zkLocal[key] = (e.target as HTMLInputElement).checked;
      renderTransferView();
    });
  };
  bindZkLabCheck('#zk-fault-encumbered', 'useEncumberedParcel');
  bindZkLabCheck('#zk-fault-replay', 'replaySpentNullifier');
  bindZkLabCheck('#zk-fault-tamper', 'tamperAreaAttribute');
  bindZkLabCheck('#zk-fault-stale-nonce', 'useStaleSessionNonce');
  bindZkLabCheck('#zk-fault-leak-pii', 'leakUnauthorizedPii');

  simLabDrawerEl
    .querySelector('#zk-test-idemix-endorse-btn')
    ?.addEventListener('click', async () => {
      if (liveMode) {
        const { data } = await backendClient.checkIdemixBoundary({
          orgMspId: 'CitizenIdemixMSP',
          identityType: 'IDEMIX_MSP',
          operation: 'ENDORSE_CHAINCODE'
        });
        zkLocal.lastRemoteIdemixCheck = {
          seq: activeStore.getProjection().lastSeq + 1,
          orgMspId: 'CitizenIdemixMSP',
          identityType: 'IDEMIX_MSP',
          operation: 'ENDORSE_CHAINCODE',
          allowed: Boolean(data.allowed),
          detail: String(data.detail ?? ''),
          tick: Date.now()
        };
        await syncLiveState();
        return;
      }
      activeStore.advanceTick(1);
      await evaluateFabricIdemixBoundary(activeStore, {
        orgMspId: 'CitizenIdemixMSP',
        identityType: 'IDEMIX_MSP',
        operation: 'ENDORSE_CHAINCODE',
        actorId: ctx.actorId
      });
    });

  simLabDrawerEl
    .querySelector('#zk-test-x509-endorse-btn')
    ?.addEventListener('click', async () => {
      if (liveMode) {
        const { data } = await backendClient.checkIdemixBoundary({
          orgMspId: 'RegistrarOrgMSP',
          identityType: 'X509_MSP',
          operation: 'ENDORSE_CHAINCODE'
        });
        zkLocal.lastRemoteIdemixCheck = {
          seq: activeStore.getProjection().lastSeq + 1,
          orgMspId: 'RegistrarOrgMSP',
          identityType: 'X509_MSP',
          operation: 'ENDORSE_CHAINCODE',
          allowed: Boolean(data.allowed),
          detail: String(data.detail ?? ''),
          tick: Date.now()
        };
        await syncLiveState();
        return;
      }
      activeStore.advanceTick(1);
      await evaluateFabricIdemixBoundary(activeStore, {
        orgMspId: 'RegistrarOrgMSP',
        identityType: 'X509_MSP',
        operation: 'ENDORSE_CHAINCODE',
        actorId: ctx.actorId
      });
    });

  // Simulation Lab Outbox & SMR fault injectors
  simLabDrawerEl.querySelector('#outbox-tick-btn')?.addEventListener('click', async () => {
    if (liveMode) {
      await backendClient.pollOutbox();
      await syncLiveState();
      return;
    }
    activeStore.advanceTick(5);
    const worker = new OutboxRelayWorker({ workerId: 'relay-ui-recovery' });
    await worker.pollAndProcessReady(activeStore);
  });

  simLabDrawerEl.querySelector('#outbox-crash-btn')?.addEventListener('click', async () => {
    if (liveMode) {
      const binding = getActiveBinding();
      const chal = await issueBoundChallengeFor(binding.sessionId, binding.actorId);
      const outboxId = `outbox-crash-${Date.now()}`;
      await backendClient.submitTransfer({
        outboxId,
        idempotencyKey: `idem-${outboxId}`,
        parcelId: selectedParcelId,
        actorId: binding.actorId,
        sessionId: binding.sessionId,
        challengeId: chal.challengeId,
        nonce: chal.nonce,
        sessionBindingHash: chal.sessionBindingHash,
        signingKeyId: getCurrentActiveKeyId(binding.actorId, binding.keyId),
        newOwnerSecret: `sec-${outboxId}`,
        newOwnerLegalName: 'Crash Recovery Claimant'
      });
      await backendClient.pollOutbox({ outboxId, crashAfterPhase: 'DISPATCHING' });
      await syncLiveState();
      return;
    }
    activeStore.advanceTick(1);
    const seq = activeStore.getProjection().lastSeq + 1;
    const outboxId = `outbox-crash-${seq}`;
    await persistDeedMutationWithOutbox(activeStore, {
      outbox_id: outboxId,
      idempotency_key: `idem-crash-${seq}`,
      parcel_id: selectedParcelId,
      payload_hash: await sha256Canonical({ parcelId: selectedParcelId, crash: seq }),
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
    await crashingWorker.processRecord(activeStore, outboxId, {
      crashAfterPhase: 'DISPATCHING'
    });
  });

  simLabDrawerEl.querySelector('#outbox-mvcc-btn')?.addEventListener('click', async () => {
    if (liveMode) {
      const binding = getActiveBinding();
      const chal1 = await issueBoundChallengeFor(binding.sessionId, binding.actorId);
      const chal2 = await issueBoundChallengeFor(binding.sessionId, binding.actorId);
      const ts = Date.now();
      await backendClient.submitTransfer({
        outboxId: `outbox-race-win-${ts}`,
        idempotencyKey: `idem-race-win-${ts}`,
        parcelId: selectedParcelId,
        actorId: binding.actorId,
        sessionId: binding.sessionId,
        challengeId: chal1.challengeId,
        nonce: chal1.nonce,
        sessionBindingHash: chal1.sessionBindingHash,
        signingKeyId: getCurrentActiveKeyId(binding.actorId, binding.keyId),
        newOwnerSecret: `sec-win-${ts}`,
        newOwnerLegalName: 'Concurrent Tx A'
      });
      await backendClient.submitTransfer({
        outboxId: `outbox-race-lose-${ts}`,
        idempotencyKey: `idem-race-lose-${ts}`,
        parcelId: selectedParcelId,
        actorId: binding.actorId,
        sessionId: binding.sessionId,
        challengeId: chal2.challengeId,
        nonce: chal2.nonce,
        sessionBindingHash: chal2.sessionBindingHash,
        signingKeyId: getCurrentActiveKeyId(binding.actorId, binding.keyId),
        newOwnerSecret: `sec-lose-${ts}`,
        newOwnerLegalName: 'Concurrent Tx B'
      });
      await backendClient.pollOutbox();
      await backendClient.pollOutbox();
      await syncLiveState();
      return;
    }
    activeStore.advanceTick(1);
    const seq = activeStore.getProjection().lastSeq + 1;
    const winId = `outbox-mvcc-win-${seq}`;
    const loseId = `outbox-mvcc-lose-${seq}`;
    await persistDeedMutationWithOutbox(activeStore, {
      outbox_id: winId,
      idempotency_key: `idem-mvcc-win-${seq}`,
      parcel_id: selectedParcelId,
      payload_hash: await sha256Canonical({ seq, branch: 'winner' }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex(`OWNER:win-${seq}`),
      nullifier_hex: await sha256Hex(`NULLIFIER:win-${seq}`)
    });
    await persistDeedMutationWithOutbox(activeStore, {
      outbox_id: loseId,
      idempotency_key: `idem-mvcc-lose-${seq}`,
      parcel_id: selectedParcelId,
      payload_hash: await sha256Canonical({ seq, branch: 'loser' }),
      evidence_cid: ctx.bundle.attributes.deedCid,
      actor_id: ctx.actorId,
      signing_key_id: ctx.actorKeyId,
      new_owner_commitment: await sha256Hex(`OWNER:lose-${seq}`),
      nullifier_hex: await sha256Hex(`NULLIFIER:lose-${seq}`)
    });
    await endorseOutboxTransaction(
      activeStore,
      activeStore.getProjection().outboxRecords[winId]!,
      DEFAULT_X509_ENDORSERS
    );
    await endorseOutboxTransaction(
      activeStore,
      activeStore.getProjection().outboxRecords[loseId]!,
      DEFAULT_X509_ENDORSERS
    );
    await orderOutboxTransaction(activeStore, activeStore.getProjection().outboxRecords[winId]!);
    await orderOutboxTransaction(activeStore, activeStore.getProjection().outboxRecords[loseId]!);
    await commitOrderedOutboxTransaction(activeStore, winId);
    await commitOrderedOutboxTransaction(activeStore, loseId);
  });

  simLabDrawerEl
    .querySelector('#outbox-endorse-fail-btn')
    ?.addEventListener('click', async () => {
      if (liveMode) {
        const binding = getActiveBinding();
        const chal = await issueBoundChallengeFor(binding.sessionId, binding.actorId);
        const outboxId = `outbox-idemix-${Date.now()}`;
        await backendClient.submitTransfer({
          outboxId,
          idempotencyKey: `idem-${outboxId}`,
          parcelId: selectedParcelId,
          actorId: binding.actorId,
          sessionId: binding.sessionId,
          challengeId: chal.challengeId,
          nonce: chal.nonce,
          sessionBindingHash: chal.sessionBindingHash,
          signingKeyId: getCurrentActiveKeyId(binding.actorId, binding.keyId),
          newOwnerSecret: `sec-${outboxId}`
        });
        await backendClient.pollOutbox({ outboxId, useIdemixEndorser: true });
        await syncLiveState();
        return;
      }
      activeStore.advanceTick(1);
      const seq = activeStore.getProjection().lastSeq + 1;
      const outboxId = `outbox-idemix-err-${seq}`;
      await persistDeedMutationWithOutbox(activeStore, {
        outbox_id: outboxId,
        idempotency_key: `idem-idemix-err-${seq}`,
        parcel_id: selectedParcelId,
        payload_hash: await sha256Canonical({ seq, fault: 'idemix' }),
        evidence_cid: ctx.bundle.attributes.deedCid,
        actor_id: ctx.actorId,
        signing_key_id: ctx.actorKeyId,
        new_owner_commitment: await sha256Hex(`OWNER:idemix-${seq}`),
        nullifier_hex: await sha256Hex(`NULLIFIER:idemix-${seq}`)
      });
      const worker = new OutboxRelayWorker({ workerId: 'worker-endorse-fault' });
      await worker.processRecord(activeStore, outboxId, {
        customEndorsers: [
          {
            orgMspId: 'CitizenIdemixMSP',
            keyId: 'key-citizen-idemix-v1',
            mspIdentityType: 'IDEMIX_MSP'
          }
        ]
      });
    });

  simLabDrawerEl.querySelector('#outbox-backoff-btn')?.addEventListener('click', async () => {
    if (liveMode) {
      const binding = getActiveBinding();
      const chal = await issueBoundChallengeFor(binding.sessionId, binding.actorId);
      const outboxId = `outbox-backoff-${Date.now()}`;
      await backendClient.submitTransfer({
        outboxId,
        idempotencyKey: `idem-${outboxId}`,
        parcelId: selectedParcelId,
        actorId: binding.actorId,
        sessionId: binding.sessionId,
        challengeId: chal.challengeId,
        nonce: chal.nonce,
        sessionBindingHash: chal.sessionBindingHash,
        signingKeyId: getCurrentActiveKeyId(binding.actorId, binding.keyId),
        newOwnerSecret: `sec-${outboxId}`
      });
      await backendClient.pollOutbox({ outboxId, transientOrdererFailure: true });
      await syncLiveState();
      return;
    }
    activeStore.advanceTick(1);
    const seq = activeStore.getProjection().lastSeq + 1;
    const outboxId = `outbox-backoff-${seq}`;
    await persistDeedMutationWithOutbox(activeStore, {
      outbox_id: outboxId,
      idempotency_key: `idem-backoff-${seq}`,
      parcel_id: selectedParcelId,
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
    await worker.processRecord(activeStore, outboxId, {
      transientOrdererFailure: true
    });
  });

  // Simulation Lab Threat & Key Custody injectors
  const injectThreatLab = async (threatType: ThreatType) => {
    if (liveMode) {
      const binding = getActiveBinding();
      await backendClient.injectThreat({
        threatType,
        actorId: binding.actorId,
        parcelId: selectedParcelId,
        detail: `Simulation Lab ${threatType} anomaly on ${selectedParcelId}`
      });
      await syncLiveState();
      return;
    }
    activeStore.advanceTick(1);
    if (threatType === 'REPLAY_BURST') {
      await recordThreatAndEnforceContainment(
        activeStore,
        evaluateReplayBurst(activeStore, {
          actorId: ctx.actorId,
          parcelId: selectedParcelId,
          reusedToken: ctx.bundle.record.commitmentHex.slice(0, 14),
          attemptCountInWindow: 2
        })
      );
    } else if (threatType === 'VELOCITY_ANOMALY') {
      await recordThreatAndEnforceContainment(
        activeStore,
        evaluateVelocityAnomaly(activeStore, {
          actorId: ctx.actorId,
          parcelId: selectedParcelId,
          transfersInWindow: 3,
          windowTicks: 2
        })
      );
    } else if (threatType === 'SHADOW_MUTATION') {
      await recordThreatAndEnforceContainment(
        activeStore,
        evaluateShadowMutation(activeStore, {
          actorId: ctx.actorId,
          parcelId: selectedParcelId,
          missingOutbox: true,
          missingEndorsement: true
        })
      );
    } else {
      await recordThreatAndEnforceContainment(
        activeStore,
        evaluateCustodyDesync(activeStore, {
          actorId: ctx.actorId,
          parcelId: selectedParcelId,
          keyId: ctx.actorKeyId,
          reason: 'L3/L4 custody digest mismatch against Layer 5 Merkle anchor'
        })
      );
    }
  };

  simLabDrawerEl
    .querySelector('#zt-attack-replay-btn')
    ?.addEventListener('click', () => void injectThreatLab('REPLAY_BURST'));
  simLabDrawerEl
    .querySelector('#zt-attack-velocity-btn')
    ?.addEventListener('click', () => void injectThreatLab('VELOCITY_ANOMALY'));
  simLabDrawerEl
    .querySelector('#zt-attack-shadow-btn')
    ?.addEventListener('click', () => void injectThreatLab('SHADOW_MUTATION'));
  simLabDrawerEl
    .querySelector('#zt-attack-desync-btn')
    ?.addEventListener('click', () => void injectThreatLab('CUSTODY_DESYNC'));

  simLabDrawerEl
    .querySelector('#zt-single-recover-btn')
    ?.addEventListener('click', async () => {
      if (liveMode) {
        const chalA = await issueBoundChallengeFor(ctx.custodianASessionId, ctx.custodianAId);
        const res = await backendClient.recoverContainment({
          parcelId: selectedParcelId,
          targetActorId: getActiveBinding().actorId,
          custodians: [
            {
              actorId: ctx.custodianAId,
              sessionId: ctx.custodianASessionId,
              challengeId: chalA.challengeId,
              nonce: chalA.nonce,
              sessionBindingHash: chalA.sessionBindingHash
            }
          ],
          reason: 'Single-custodian recovery check'
        });
        setBanner(
          'warn',
          `Single-custodian unfreeze rejected (${res.status}): ${String(res.data.detail ?? '2 custodians required')}`
        );
        await syncLiveState();
        return;
      }
      activeStore.advanceTick(1);
      const chalA = await issueSessionChallenge(activeStore, {
        challengeId: `single-cust-${activeStore.getProjection().lastSeq + 1}`,
        sessionId: ctx.custodianASessionId,
        actorId: ctx.custodianAId,
        deterministicSeed: `single-${activeStore.getLogicalTick()}`
      });
      await executeDualCustodianRecovery(activeStore, {
        parcelId: selectedParcelId,
        targetActorId: ctx.actorId,
        custodians: [
          {
            custodianId: ctx.custodianAId,
            sessionId: ctx.custodianASessionId,
            challengeId: chalA.challengeId,
            nonce: chalA.nonce,
            sessionBindingHash: await hashIdNonce(ctx.custodianAId, chalA.nonce)
          }
        ],
        reason: 'Single-custodian recovery test'
      });
    });

  simLabDrawerEl.querySelector('#zt-verify-pdp-btn')?.addEventListener('click', async () => {
    if (liveMode) {
      const binding = getActiveBinding();
      const chal = await issueBoundChallengeFor(binding.sessionId, binding.actorId);
      const res = await fetch('/api/zerotrust/pdp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          actorId: binding.actorId,
          sessionId: binding.sessionId,
          challengeId: chal.challengeId,
          nonce: chal.nonce,
          sessionBindingHash: chal.sessionBindingHash,
          action: 'SUBMIT_DEED_TRANSFER',
          parcelId: selectedParcelId
        })
      });
      const data = (await res.json()) as Record<string, unknown>;
      recentPdpDecisions = [
        ...recentPdpDecisions.slice(-7),
        {
          decisionId: `pdp-live-${Date.now()}`,
          actorId: binding.actorId,
          parcelId: selectedParcelId,
          action: 'SUBMIT_DEED_TRANSFER',
          allowed: Boolean(data.allowed),
          reasons: (data.reasons as string[]) ?? [],
          sessionBindingVerified: Boolean(data.sessionBindingVerified),
          keyStatusChecked: (data.keyStatusChecked as PdpDecision['keyStatusChecked']) ?? 'ACTIVE',
          containmentLevel: (data.containmentLevel as PdpDecision['containmentLevel']) ?? 'NOMINAL',
          evaluatedAtTick: Date.now()
        }
      ];
      await syncLiveState();
      return;
    }
    activeStore.advanceTick(1);
    const chal = await issueSessionChallenge(activeStore, {
      challengeId: `pdp-ui-chal-${activeStore.getProjection().lastSeq + 1}`,
      sessionId: ctx.actorSessionId,
      actorId: ctx.actorId,
      deterministicSeed: `pdp-${activeStore.getLogicalTick()}`
    });
    await evaluateZeroTrustInteraction(activeStore, {
      actorId: ctx.actorId,
      sessionId: ctx.actorSessionId,
      challengeId: chal.challengeId,
      nonce: chal.nonce,
      sessionBindingHash: await hashIdNonce(ctx.actorId, chal.nonce),
      action: 'SUBMIT_DEED_TRANSFER',
      parcelId: selectedParcelId
    });
  });

  simLabDrawerEl.querySelector('#l4-rotate-key-btn')?.addEventListener('click', async () => {
    if (liveMode) {
      const binding = getActiveBinding();
      const oldKeyId = getCurrentActiveKeyId(binding.actorId, binding.keyId);
      await backendClient.rotateKey({
        oldKeyId,
        newKeyId: `${binding.keyId}-rot-${Date.now()}`
      });
      await syncLiveState();
      return;
    }
    activeStore.advanceTick(1);
    const activeForActor = Object.values(activeStore.getProjection().custodyKeys).find(
      (k) => k.ownerActorId === ctx.actorId && k.status === 'ACTIVE'
    );
    if (activeForActor) {
      await rotateCustodyKey(activeStore, {
        oldKeyId: activeForActor.keyId,
        newKeyId: `${ctx.actorKeyId}-rot-${activeStore.getProjection().lastSeq + 1}`
      });
    }
  });

  simLabDrawerEl
    .querySelector('#l4-compromise-key-btn')
    ?.addEventListener('click', async () => {
      if (liveMode) {
        const binding = getActiveBinding();
        const targetKeyId = getCurrentActiveKeyId(binding.actorId, binding.keyId);
        await backendClient.revokeKey({
          keyId: targetKeyId,
          reason: 'Operator-triggered HSM compromise & revocation'
        });
        await syncLiveState();
        return;
      }
      activeStore.advanceTick(1);
      const targetKey = activeStore.getProjection().custodyKeys[ctx.actorKeyId];
      if (targetKey && targetKey.status === 'ACTIVE') {
        await revokeCompromisedKey(activeStore, {
          keyId: targetKey.keyId,
          compromisedAtTick: activeStore.getLogicalTick(),
          reason: 'Operator-triggered HSM compromise & revocation'
        });
      }
    });

  bindStore(activeStore, ctx);

  // Auto-connect to live Fastify + persistent DB backend on load (graceful fallback if unreachable)
  const initialLive = await syncLiveState();
  if (initialLive && lastSnapshot) {
    try {
      await backendClient.switchRoleSession(activeRole);
      await syncLiveState();
    } catch {
      // Keep snapshot even if session switch fails
    }
  }

  return {
    getStore: () => activeStore,
    getContext: () => ctx,
    getActiveRole: () => activeRole,
    isLiveConnected: () => liveMode,
    getTheme: () => theme,
    setTheme: (nextTheme: WorkbenchTheme) => {
      applyTheme(nextTheme);
    },
    getSelectedParcelId: () => selectedParcelId,
    setSelectedParcelId: (parcelId: string) => {
      selectedParcelId = parcelId;
      zkLocal.useEncumberedParcel = parcelId === ctx.secondParcelId;
      renderAllPanels();
    },
    getSearchQuery: () => searchQuery,
    setSearchQuery: (query: string) => {
      searchQuery = query;
      searchInputEl.value = query;
      renderRecordsView();
    },
    isSimulationLabOpen: () => simLabOpen,
    setSimulationLabOpen: (open: boolean) => {
      simLabOpen = open;
      syncLabDrawer();
    },
    getPersistenceAdapter: () => archiveAdapter,
    setActiveView: (view: WorkbenchViewId) => {
      activeView = view;
      syncViews();
    },
    runScenario,
    destroy: () => {
      destroyed = true;
      clearSettlementTimer();
      clearIntroTimers();
      destroyCadastralMap(viewEls.records);
      root.removeEventListener('click', handleRootClick);
      navListEl.removeEventListener('keydown', handleNavKeyDown);
      if (unsubscribe) {
        unsubscribe();
        unsubscribe = null;
      }
      root.innerHTML = '';
    }
  };
}
