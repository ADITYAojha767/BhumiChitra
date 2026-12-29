import type { ActiveUiRole } from '../../api/backendClient';
import type {
  AlibiVerificationResult,
  ArchitectureLayerId,
  BackpressureMetricsSnapshot,
  PdpDecision
} from '../../domain/types';
import { hashIdNonce } from '../../crypto/hash';
import {
  anchorCommittedBlocks,
  generateAlibiProof,
  verifyAlibiProof
} from '../../layers/layer5Anchoring';
import type { EventStore } from '../../store/eventStore';
import type { WorkbenchBootstrapContext } from '../../store/scenarios';
import {
  issueSessionChallenge,
  submitStepUpAttestation
} from '../../zerotrust/pdpPep';
import { executeDualCustodianRecovery } from '../../zerotrust/trustEngine';
import {
  digestChip,
  escapeHtml,
  formatLockStatusBadge,
  layerBadge,
  statusPill
} from '../html';
import type { ForensicFilterState } from './forensicAuditPanel';

const ROLE_CARDS: readonly {
  readonly role: ActiveUiRole;
  readonly label: string;
  readonly badge: string;
  readonly summary: string;
}[] = [
  {
    role: 'REGISTRAR',
    label: 'Registrar',
    badge: 'X.509 Authority',
    summary: 'Register new plots, submit transfers, and oversee ledger state.'
  },
  {
    role: 'BUYER',
    label: 'Buyer',
    badge: 'Idemix Privacy',
    summary: 'Verify plot boundaries and submit private ownership claims.'
  },
  {
    role: 'LENDER',
    label: 'Lender',
    badge: 'X.509 Verifier',
    summary: 'Inspect lien-free standing, encumbrances, and property valuation.'
  },
  {
    role: 'AUDITOR',
    label: 'Auditor',
    badge: 'X.509 Auditor',
    summary: 'Inspect tamper-evident activity logs and verify checkpoint anchors.'
  }
];

const FRIENDLY_EVENT_NAMES: Readonly<Record<string, string>> = {
  PARCEL_GENESIS_SEEDED: 'Initial Land Plot Recorded',
  PARCEL_REGISTERED: 'New Land Plot Registered',
  OUTBOX_MUTATION_STAGED: 'Transfer Saved Locally (Queued)',
  OUTBOX_DISPATCH_CLAIMED: 'Transfer Picked Up by Relay Worker',
  FABRIC_TX_ENDORSED: 'Transfer Endorsed by X.509 Authorities',
  FABRIC_TX_ORDERED: 'Transfer Ordered for Block Settlement',
  FABRIC_BLOCK_COMMITTED: 'Transfer Recorded on Registry Ledger',
  OUTBOX_MVCC_CONFLICT: 'Concurrent Edit Conflict Detected',
  OUTBOX_ENDORSEMENT_REJECTED: 'Invalid Endorsement Blocked',
  IDEMIX_ENDORSEMENT_CHECKED: 'Idemix Endorsement Boundary Checked',
  ZK_PRESENTATION_VERIFIED: 'Selective-Disclosure Privacy Check',
  SESSION_OPENED: 'Identity Session Opened',
  ROLE_SESSION_SWITCHED: 'Role Session Authenticated',
  CHALLENGE_ISSUED: 'Fresh Session Nonce Issued',
  PDP_INTERACTION_EVALUATED: 'Zero Trust Policy Evaluated',
  THREAT_SIGNAL_RECORDED: 'Anomaly Signal Detected',
  PARCEL_QUARANTINED: 'Plot Locked in Protective Hold',
  AUTO_REVOCATION_EXECUTED: 'Signing Key Automatically Revoked',
  DUAL_CUSTODIAN_RECOVERY_EXECUTED: 'Dual-Custodian Recovery Completed',
  DUAL_CUSTODIAN_RECOVERED: 'Dual-Custodian Recovery Completed',
  CUSTODY_KEY_PROVISIONED: 'Signing Key Provisioned',
  CUSTODY_KEY_ROTATED: 'Signing Key Rotated',
  CUSTODY_KEY_REVOKED: 'Signing Key Revoked',
  MERKLE_ROOT_ANCHORED: 'External Checkpoint Anchored',
  ALIBI_PROOF_VERIFIED: 'Historical Authenticity Proof Verified'
};

export interface SecurityAuditPanelOptions {
  readonly activeRole: ActiveUiRole;
  readonly selectedParcelId: string;
  readonly onSwitchRole: (role: ActiveUiRole) => Promise<void>;
  readonly filterState: ForensicFilterState;
  readonly recentPdpDecisions?: readonly PdpDecision[];
  readonly recentAlibis?: readonly AlibiVerificationResult[];
  readonly backpressureMetrics?: BackpressureMetricsSnapshot;
  readonly liveOps?: {
    readonly onStepUp?: () => Promise<void>;
    readonly onDualRecover?: (parcelId: string) => Promise<void>;
    readonly onAnchor?: () => Promise<void>;
    readonly onVerifyAlibi?: () => Promise<void>;
    readonly onVerifyChain?: () => Promise<string>;
  };
}

export function renderSecurityAuditPanel(
  container: HTMLElement,
  store: EventStore,
  getCtx: () => WorkbenchBootstrapContext,
  options: SecurityAuditPanelOptions
): void {
  const state = store.getProjection();
  const ctx = getCtx();
  const targetParcelId = options.selectedParcelId || ctx.parcelId;

  const actorRisk = state.actorRiskProfiles[ctx.actorId];
  const parcelRisk = state.parcelRiskProfiles[targetParcelId];
  const lockState = state.parcelLockStates[targetParcelId] ?? 'UNLOCKED';
  const maxScore = Math.max(actorRisk?.score ?? 0, parcelRisk?.score ?? 0);
  const actorKey = state.custodyKeys[ctx.actorKeyId];
  const actorSession = state.sessions[ctx.actorSessionId];

  const protectionHeadline =
    maxScore >= 90
      ? 'Revoked — Dual-Custodian Recovery Required'
      : maxScore >= 70 || lockState === 'FROZEN_CONTAINMENT'
        ? 'Protective Hold — Pending Transfers Paused'
        : maxScore >= 40 || lockState === 'STEP_UP_REQUIRED'
          ? 'Attention Needed — Extra Identity Check Requested'
          : 'Protected — All Zero Trust Checks Normal';

  const meterColor =
    maxScore >= 70
      ? 'var(--danger)'
      : maxScore >= 40
        ? 'var(--warn)'
        : 'var(--ok)';

  const roleCardsHtml = ROLE_CARDS.map((rc) => {
    const isActive = rc.role === options.activeRole;
    return `<button
      type="button"
      class="role-switch-card ${isActive ? 'is-active' : ''}"
      data-switch-role="${rc.role}"
      data-testid="role-card-${rc.role}"
      aria-pressed="${isActive ? 'true' : 'false'}"
    >
      <div class="role-card-top">
        <strong>${escapeHtml(rc.label)}</strong>
        <span class="nav-badge">${escapeHtml(rc.badge)}</span>
      </div>
      <div class="card-subtitle" style="text-align:left;">${escapeHtml(rc.summary)}</div>
    </button>`;
  }).join('');

  const signalRows = (actorRisk?.contributions ?? [])
    .slice()
    .reverse()
    .map(
      (c) => `<tr>
        <td class="mono">${c.detectedAtTick}</td>
        <td>${statusPill(c.threatType, c.weight >= 45 ? 'danger' : 'warn')}</td>
        <td class="mono">+${c.weight}</td>
        <td class="mono">${escapeHtml(c.detail)}</td>
      </tr>`
    )
    .join('');

  const pdpList =
    options.recentPdpDecisions && options.recentPdpDecisions.length > 0
      ? options.recentPdpDecisions
      : state.pdpDecisions;
  const pdpRows = pdpList
    .slice(-8)
    .reverse()
    .map(
      (d) => `<tr>
        <td class="mono">${d.evaluatedAtTick}</td>
        <td class="mono">${escapeHtml(d.action)}</td>
        <td>${d.allowed ? statusPill('ALLOW', 'ok') : statusPill('DENY', 'danger')}</td>
        <td class="mono">${d.sessionBindingVerified ? 'Hash(ID||nonce) OK' : 'BINDING_FAIL'}</td>
        <td class="mono">${escapeHtml(d.reasons.join('; '))}</td>
      </tr>`
    )
    .join('');

  const keys = Object.values(state.custodyKeys);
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
        <td class="mono">${a.anchoredAtTick}</td>
      </tr>`
    )
    .join('');

  const alibis =
    options.recentAlibis && options.recentAlibis.length > 0
      ? options.recentAlibis
      : state.alibiVerifications;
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

  const events = store.getEvents();
  const filteredEvents =
    options.filterState.layerFilter === 'ALL'
      ? events
      : events.filter((e) => e.layer === options.filterState.layerFilter);

  const outboxList = Object.values(state.outboxRecords);
  const bp: BackpressureMetricsSnapshot = options.backpressureMetrics ?? {
    outboxDepthTotal: outboxList.filter(
      (o) =>
        o.status === 'PENDING' ||
        o.status === 'DISPATCHING' ||
        o.status === 'RETRY_BACKOFF'
    ).length,
    retryBackoffTotal: outboxList.filter((o) => o.status === 'RETRY_BACKOFF').length,
    mvccConflictsTotal: outboxList.filter((o) => o.status === 'MVCC_CONFLICT').length,
    rateLimitRejectionsTotal: 0,
    pdpThrottledTotal: 0,
    idempotencyReplaysTotal: 0,
    idempotencyConflictsTotal: 0
  };
  const deadLetterCount = outboxList.filter((o) => o.status === 'DEAD_LETTER').length;

  const disputeClaimList = Object.values(state.disputeClaims);
  const claimedParcelIds = new Set(disputeClaimList.map((c) => c.parcelId));
  const monitoredParcels = Object.values(state.fabricWorldState).filter(
    (p) =>
      p.lifecycleState === 'contested_hold' ||
      p.lifecycleState === 'voided_reversal' ||
      Boolean(p.collateralLocked) ||
      Boolean(p.courtOrderRef) ||
      (p.encumbranceCount ?? 0) > 0 ||
      claimedParcelIds.has(p.parcelId)
  );
  const auditorParcelRows = monitoredParcels
    .map((p) => {
      const guardLabels: string[] = [];
      if (p.courtOrderRef) guardLabels.push(`Court Order: ${p.courtOrderRef}`);
      if (p.collateralLocked) guardLabels.push('Collateral Locked');
      if ((p.encumbranceCount ?? 0) > 0) guardLabels.push(`${p.encumbranceCount} Lien(s)`);
      if (p.lienHolderDid) guardLabels.push(p.lienHolderDid);
      return `<tr>
        <td class="mono"><strong>${escapeHtml(p.parcelId)}</strong></td>
        <td>${statusPill(p.lifecycleState ?? 'on_sale', p.lifecycleState === 'voided_reversal' || p.lifecycleState === 'contested_hold' ? 'danger' : 'warn')}</td>
        <td class="mono">${escapeHtml(guardLabels.join(' · ') || 'Claim Recorded')}</td>
        <td>${digestChip(p.evidenceCid)}</td>
      </tr>`;
    })
    .join('');

  const claimStageRows = disputeClaimList
    .slice()
    .reverse()
    .map((c) => {
      const stage = c.claimStage ?? 'PRESENTED';
      const tone =
        stage === 'HANDLED'
          ? 'ok'
          : stage === 'CANCELED'
            ? 'danger'
            : stage === 'PROCESSING'
              ? 'warn'
              : 'info';
      return `<tr>
        <td class="mono">${escapeHtml(c.claimId)}</td>
        <td class="mono">${escapeHtml(c.parcelId)}</td>
        <td class="mono">${escapeHtml(c.claimType)}</td>
        <td>${statusPill(stage, tone)}</td>
        <td>${digestChip(c.evidenceDigest)}</td>
      </tr>`;
    })
    .join('');

  const didDigestRows = keys
    .map(
      (k) => `<tr>
        <td class="mono">did:bhumi:${escapeHtml(k.ownerActorId)}</td>
        <td class="mono">${escapeHtml(k.keyId)}</td>
        <td class="mono">${escapeHtml(k.mspIdentityType)}</td>
        <td>${statusPill(k.status, k.status === 'ACTIVE' ? 'ok' : k.status === 'ROTATED' ? 'warn' : 'danger')}</td>
      </tr>`
    )
    .join('');

  const evidenceDigestRows = Object.values(state.offChainEvidence)
    .slice(0, 10)
    .map(
      (ev) => `<tr>
        <td>${digestChip(ev.evidenceCid)}</td>
        <td>${digestChip(ev.sha256)}</td>
        <td class="mono">${ev.pinned !== false ? 'Pinned' : 'Unpinned'} · ${ev.gcProtected !== false ? 'GC-Guarded' : 'Standard'}</td>
        <td>${ev.tampered ? statusPill('TAMPERED', 'danger') : statusPill('VERIFIED', 'ok')}</td>
      </tr>`
    )
    .join('');

  const eventRows = [...filteredEvents]
    .reverse()
    .slice(0, 60)
    .map((ev) => {
      const { seq, logicalTick, prevEventHash, eventHash, layer, type, ...rest } = ev;
      const friendly = FRIENDLY_EVENT_NAMES[type] ?? type;
      return `<tr>
        <td class="mono">#${seq}</td>
        <td class="mono">${logicalTick}</td>
        <td>${layerBadge(layer)}</td>
        <td>
          <div><strong>${escapeHtml(friendly)}</strong></div>
          <div class="mono" style="color:var(--muted);">${escapeHtml(type)}</div>
        </td>
        <td>
          <details class="digest-details">
            <summary>View Hashes</summary>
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
    <section class="card" data-testid="panel-role-access">
      <div class="card-header">
        <div>
          <h2>Active Role &amp; Workspace Permissions</h2>
          <div class="card-subtitle">Switch roles to verify live Zero Trust permissions and selective-disclosure visibility.</div>
        </div>
        <span class="nav-badge" data-testid="active-role-badge">${escapeHtml(options.activeRole)}</span>
      </div>
      <div class="role-cards-grid" role="group" aria-label="Switch active role">
        ${roleCardsHtml}
      </div>
    </section>

    <div class="kpi-grid" data-testid="panel-zerotrust">
      <div class="kpi-card">
        <div class="kpi-label">Title Protection Standing</div>
        <div class="kpi-value">${maxScore}/100</div>
        <div class="risk-meter-wrap" aria-label="Risk score ${maxScore} out of 100">
          <div class="risk-meter">
            <div class="risk-meter-fill" style="width:${maxScore}%;background:${meterColor};"></div>
          </div>
          <span class="risk-threshold-marker" style="left:40%;" title="Step-Up Check (40)"></span>
          <span class="risk-threshold-marker" style="left:70%;" title="Protective Hold (70)"></span>
          <span class="risk-threshold-marker" style="left:90%;" title="Key Revocation (90)"></span>
        </div>
        <div class="kpi-sub">${escapeHtml(protectionHeadline)}</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">Selected Plot Protection</div>
        <div style="margin-top:4px;" data-testid="zt-parcel-lock-status">${formatLockStatusBadge(lockState)}</div>
        <div class="kpi-sub" style="margin-top:8px;">Plot: ${escapeHtml(targetParcelId)} (<span class="mono">${escapeHtml(lockState)}</span>)</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">Signing Key &amp; Checkpoint Status</div>
        <div style="margin-top:4px;" data-testid="zt-key-status">${
          actorKey?.status === 'ACTIVE'
            ? statusPill('Active Signing Key', 'ok')
            : statusPill(actorKey?.status ?? 'Missing', 'danger')
        }</div>
        <div class="kpi-sub" style="margin-top:8px;">Session: ${actorSession?.active ? 'Verified' : 'Invalidated'} · ${state.layer5Anchors.length} Anchor(s)</div>
      </div>
    </div>

    <section class="card" data-testid="panel-backpressure-metrics">
      <div class="card-header">
        <div>
          <h2>Queue Backpressure &amp; Burst Telemetry</h2>
          <div class="card-subtitle">Observable rate limits, Zero Trust PDP throttles, Idempotency-Key conflicts, and outbox queue saturation.</div>
        </div>
        ${
          bp.outboxDepthTotal > 0 || bp.rateLimitRejectionsTotal > 0 || bp.pdpThrottledTotal > 0
            ? statusPill('Backpressure Active', 'warn')
            : statusPill('Nominal Capacity', 'ok')
        }
      </div>
      <div class="kpi-grid">
        <div class="kpi-card">
          <div class="kpi-label">Outbox Queue Depth</div>
          <div class="kpi-value" data-testid="bp-outbox-depth">${bp.outboxDepthTotal}</div>
          <div class="kpi-sub">Retry Backoff: ${bp.retryBackoffTotal} · MVCC Conflicts: ${bp.mvccConflictsTotal} · Dead Letter: ${deadLetterCount}</div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Rate Limit Rejections (429)</div>
          <div class="kpi-value" data-testid="bp-rate-limits">${bp.rateLimitRejectionsTotal}</div>
          <div class="kpi-sub">Zero Trust PDP Throttles: <span data-testid="bp-pdp-throttles">${bp.pdpThrottledTotal}</span></div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Idempotency Guard</div>
          <div class="kpi-value" data-testid="bp-idempotency-conflicts">${bp.idempotencyConflictsTotal}</div>
          <div class="kpi-sub">Cached Replays: <span data-testid="bp-idempotency-replays">${bp.idempotencyReplaysTotal}</span> · Hash Mismatches: ${bp.idempotencyConflictsTotal}</div>
        </div>
      </div>
    </section>

    <section class="card" data-testid="panel-auditor-lens">
      <div class="card-header">
        <div>
          <h2>Read-Only Auditor Compliance Lens</h2>
          <div class="card-subtitle">Monotonic dispute claims, collateral locks, court reversals, DID verification digests, and pinned off-chain evidence (zero raw PII).</div>
        </div>
        ${
          options.activeRole === 'AUDITOR'
            ? statusPill('Read-Only Isolation · Zero Raw PII', 'ok')
            : statusPill('Audit Inspection Scope', 'info')
        }
      </div>

      <div class="split-2">
        <div>
          <h3 style="margin:0 0 8px;font-size:0.88rem;">Encumbered, Disputed &amp; Court-Reversed Parcels</h3>
          <div class="table-wrapper" role="region" tabindex="0" aria-label="Disputed and encumbered parcels">
            <table class="data-table" data-testid="auditor-disputed-parcels-table">
              <thead><tr><th scope="col">Parcel</th><th scope="col">Lifecycle</th><th scope="col">Guard / Reference</th><th scope="col">Evidence CID</th></tr></thead>
              <tbody>${auditorParcelRows || '<tr><td colspan="4" class="mono">No disputed, encumbered, or court-reversed parcels.</td></tr>'}</tbody>
            </table>
          </div>
        </div>
        <div>
          <h3 style="margin:0 0 8px;font-size:0.88rem;">Monotonic Claim Progression</h3>
          <div class="table-wrapper" role="region" tabindex="0" aria-label="Monotonic dispute claim stages">
            <table class="data-table" data-testid="auditor-claims-table">
              <thead><tr><th scope="col">Claim</th><th scope="col">Parcel</th><th scope="col">Type</th><th scope="col">Stage</th><th scope="col">Digest</th></tr></thead>
              <tbody>${claimStageRows || '<tr><td colspan="5" class="mono">No dispute claims submitted.</td></tr>'}</tbody>
            </table>
          </div>
        </div>
      </div>

      <details class="progressive-drawer" style="margin-top:12px;">
        <summary>DID Verification Digests &amp; Pinned Off-Chain Evidence</summary>
        <div class="split-2" style="margin-top:10px;">
          <div class="table-wrapper" role="region" tabindex="0" aria-label="DID verification digests">
            <table class="data-table" data-testid="auditor-did-table">
              <thead><tr><th scope="col">DID Subject</th><th scope="col">Key ID</th><th scope="col">MSP</th><th scope="col">Status</th></tr></thead>
              <tbody>${didDigestRows}</tbody>
            </table>
          </div>
          <div class="table-wrapper" role="region" tabindex="0" aria-label="Off-chain evidence digests">
            <table class="data-table" data-testid="auditor-evidence-table">
              <thead><tr><th scope="col">CID</th><th scope="col">SHA-256</th><th scope="col">Pinning</th><th scope="col">Integrity</th></tr></thead>
              <tbody>${evidenceDigestRows || '<tr><td colspan="4" class="mono">No off-chain evidence records.</td></tr>'}</tbody>
            </table>
          </div>
        </div>
      </details>
    </section>

    <section class="card" data-testid="panel-custody">
      <div class="card-header">
        <div>
          <h2>Protection Actions &amp; Checkpoint Recovery</h2>
          <div class="card-subtitle">Complete extra identity checks, anchor blocks externally, or restore held titles with dual custody.</div>
        </div>
      </div>

      <div class="controls-row">
        <button type="button" id="zt-stepup-btn" data-testid="zt-stepup-btn">Complete Step-Up Check</button>
        <button type="button" class="primary" id="zt-dual-recover-btn" data-testid="zt-dual-recover-btn">Restore Title (Dual Custody)</button>
        <button type="button" id="l5-anchor-btn" data-testid="l5-anchor-btn">Anchor Checkpoint</button>
        <button type="button" id="l5-verify-alibi-btn" data-testid="l5-verify-alibi-btn">Verify Historical Proof</button>
      </div>

      <details class="progressive-drawer" data-testid="zt-crypto-details">
        <summary>View Cryptographic Proof, Custody Keys &amp; Anchors</summary>
        <div class="split-2" style="margin-top:10px;">
          <div>
            <h3 style="margin:0 0 8px;font-size:0.88rem;">Signing Keys</h3>
            <div class="table-wrapper" role="region" tabindex="0" aria-label="Custody keys">
              <table class="data-table" data-testid="l4-keys-table">
                <thead><tr><th scope="col">Key ID</th><th scope="col">Role</th><th scope="col">MSP</th><th scope="col">Status</th></tr></thead>
                <tbody>${keyRows}</tbody>
              </table>
            </div>
          </div>
          <div>
            <h3 style="margin:0 0 8px;font-size:0.88rem;">External Merkle Checkpoints</h3>
            <div class="table-wrapper" role="region" tabindex="0" aria-label="Merkle anchors">
              <table class="data-table" data-testid="l5-anchors-table">
                <thead><tr><th scope="col">Anchor ID</th><th scope="col">Blocks</th><th scope="col">Merkle Root</th><th scope="col">Tick</th></tr></thead>
                <tbody>${anchorRows || '<tr><td colspan="4" class="mono">No checkpoints anchored yet.</td></tr>'}</tbody>
              </table>
            </div>
          </div>
        </div>

        <h3 style="margin:12px 0 8px;font-size:0.88rem;">Threat Signals &amp; Policy Decisions</h3>
        <div class="table-wrapper" role="region" tabindex="0" aria-label="Threat signals breakdown" style="margin-bottom:10px;">
          <table class="data-table" data-testid="zt-threat-table">
            <thead><tr><th scope="col">Tick</th><th scope="col">Threat</th><th scope="col">Weight</th><th scope="col">Detail</th></tr></thead>
            <tbody>${signalRows || '<tr><td colspan="4" class="mono">No threat signals recorded.</td></tr>'}</tbody>
          </table>
        </div>
        <div class="table-wrapper" role="region" tabindex="0" aria-label="Policy decisions" style="margin-bottom:10px;">
          <table class="data-table" data-testid="zt-pdp-table">
            <thead><tr><th scope="col">Tick</th><th scope="col">Action</th><th scope="col">Decision</th><th scope="col">Session Binding</th><th scope="col">Reasons</th></tr></thead>
            <tbody>${pdpRows || '<tr><td colspan="5" class="mono">No policy evaluations recorded.</td></tr>'}</tbody>
          </table>
        </div>
        <div class="table-wrapper" role="region" tabindex="0" aria-label="Historical alibi verifications">
          <table class="data-table" data-testid="l5-alibi-table">
            <thead><tr><th scope="col">Tx ID</th><th scope="col">Verdict</th><th scope="col">Key Status</th><th scope="col">Checks</th></tr></thead>
            <tbody>${alibiRows || '<tr><td colspan="4" class="mono">No historical proofs checked yet.</td></tr>'}</tbody>
          </table>
        </div>
      </details>
    </section>

    <section class="card" data-testid="panel-audit">
      <div class="card-header">
        <div>
          <h2>Activity &amp; Authenticity History</h2>
          <div class="card-subtitle">Every registry event is cryptographically chained to detect tampering.</div>
        </div>
        <span class="card-subtitle">${filteredEvents.length} Event(s)</span>
      </div>

      <div class="controls-row">
        <button type="button" class="primary" id="audit-verify-replay-btn" data-testid="audit-verify-replay-btn">Verify Authenticity</button>
        <label class="check-label" for="audit-layer-filter">Filter Layer:
          <select id="audit-layer-filter" data-testid="audit-layer-filter">
            <option value="ALL" ${options.filterState.layerFilter === 'ALL' ? 'selected' : ''}>ALL LAYERS</option>
            <option value="L1_CLIENT_EDGE" ${options.filterState.layerFilter === 'L1_CLIENT_EDGE' ? 'selected' : ''}>L1_CLIENT_EDGE</option>
            <option value="L2_ZERO_TRUST_OUTBOX" ${options.filterState.layerFilter === 'L2_ZERO_TRUST_OUTBOX' ? 'selected' : ''}>L2_ZERO_TRUST_OUTBOX</option>
            <option value="L3_FABRIC_SMR" ${options.filterState.layerFilter === 'L3_FABRIC_SMR' ? 'selected' : ''}>L3_FABRIC_SMR</option>
            <option value="L4_KEY_CUSTODY_MSP" ${options.filterState.layerFilter === 'L4_KEY_CUSTODY_MSP' ? 'selected' : ''}>L4_KEY_CUSTODY_MSP</option>
            <option value="L5_MERKLE_ANCHOR" ${options.filterState.layerFilter === 'L5_MERKLE_ANCHOR' ? 'selected' : ''}>L5_MERKLE_ANCHOR</option>
          </select>
        </label>
        <span class="mono ${options.filterState.lastParityCheck !== 'Not run yet' ? 'is-text-updated' : ''}" data-testid="audit-parity-result">${escapeHtml(options.filterState.lastParityCheck)}</span>
      </div>

      <div class="table-wrapper" role="region" tabindex="0" aria-label="Chronological activity history">
        <table class="data-table" data-testid="audit-log-table">
          <thead><tr><th scope="col">Seq</th><th scope="col">Tick</th><th scope="col">Layer</th><th scope="col">Activity</th><th scope="col">Hash Proof</th></tr></thead>
          <tbody>${eventRows || '<tr><td colspan="5" class="mono">No events recorded.</td></tr>'}</tbody>
        </table>
      </div>
    </section>
  `;

  container.querySelectorAll<HTMLButtonElement>('[data-switch-role]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const nextRole = btn.dataset.switchRole as ActiveUiRole | undefined;
      if (nextRole) {
        void options.onSwitchRole(nextRole);
      }
    });
  });

  container.querySelector('#zt-stepup-btn')?.addEventListener('click', async () => {
    if (options.liveOps?.onStepUp) {
      await options.liveOps.onStepUp();
      return;
    }
    store.advanceTick(1);
    const c = getCtx();
    const chal = await issueSessionChallenge(store, {
      challengeId: `stepup-chal-${store.getProjection().lastSeq + 1}`,
      sessionId: c.actorSessionId,
      actorId: c.actorId,
      deterministicSeed: `stepup-${store.getLogicalTick()}`
    });
    await submitStepUpAttestation(store, {
      actorId: c.actorId,
      sessionId: c.actorSessionId,
      challengeId: chal.challengeId,
      nonce: chal.nonce,
      sessionBindingHash: await hashIdNonce(c.actorId, chal.nonce),
      hardwareTokenAssertion: 'FIDO2-HW-ATTESTATION-OK'
    });
  });

  container.querySelector('#zt-dual-recover-btn')?.addEventListener('click', async () => {
    if (options.liveOps?.onDualRecover) {
      await options.liveOps.onDualRecover(targetParcelId);
      return;
    }
    store.advanceTick(1);
    const c = getCtx();
    const seq = store.getProjection().lastSeq + 1;
    const chalA = await issueSessionChallenge(store, {
      challengeId: `dual-cust-a-${seq}`,
      sessionId: c.custodianASessionId,
      actorId: c.custodianAId,
      deterministicSeed: `dual-a-${store.getLogicalTick()}`
    });
    const chalB = await issueSessionChallenge(store, {
      challengeId: `dual-cust-b-${seq}`,
      sessionId: c.custodianBSessionId,
      actorId: c.custodianBId,
      deterministicSeed: `dual-b-${store.getLogicalTick()}`
    });
    await executeDualCustodianRecovery(store, {
      parcelId: targetParcelId,
      targetActorId: c.actorId,
      custodians: [
        {
          custodianId: c.custodianAId,
          sessionId: c.custodianASessionId,
          challengeId: chalA.challengeId,
          nonce: chalA.nonce,
          sessionBindingHash: await hashIdNonce(c.custodianAId, chalA.nonce)
        },
        {
          custodianId: c.custodianBId,
          sessionId: c.custodianBSessionId,
          challengeId: chalB.challengeId,
          nonce: chalB.nonce,
          sessionBindingHash: await hashIdNonce(c.custodianBId, chalB.nonce)
        }
      ],
      reason: 'Dual-custodian recovery from Security & Audit History'
    });
  });

  container.querySelector('#l5-anchor-btn')?.addEventListener('click', async () => {
    if (options.liveOps?.onAnchor) {
      await options.liveOps.onAnchor();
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

  container.querySelector('#l5-verify-alibi-btn')?.addEventListener('click', async () => {
    if (options.liveOps?.onVerifyAlibi) {
      await options.liveOps.onVerifyAlibi();
      return;
    }
    store.advanceTick(1);
    const st = store.getProjection();
    const latestAnchor = st.layer5Anchors[st.layer5Anchors.length - 1];
    if (!latestAnchor) return;
    const anchoredBlock = st.fabricBlocks.find(
      (b) => b.blockNumber === latestAnchor.toBlockNumber
    );
    const tx = anchoredBlock?.transactions[0];
    if (!tx) return;
    const proof = await generateAlibiProof(store, tx.txId);
    await verifyAlibiProof(store, proof);
  });

  container.querySelector('#audit-layer-filter')?.addEventListener('change', (e) => {
    options.filterState.layerFilter = (e.target as HTMLSelectElement).value as
      | ArchitectureLayerId
      | 'ALL';
    renderSecurityAuditPanel(container, store, getCtx, options);
  });

  container
    .querySelector('#audit-verify-replay-btn')
    ?.addEventListener('click', async () => {
      if (options.liveOps?.onVerifyChain) {
        options.filterState.lastParityCheck = await options.liveOps.onVerifyChain();
        renderSecurityAuditPanel(container, store, getCtx, options);
        return;
      }
      const check = await store.verifyHashChainAndReplayParity();
      options.filterState.lastParityCheck =
        check.valid && check.stateMatchesReplay
          ? `VERIFIED (${check.eventCount} events · chain unbroken · replay parity 100%)`
          : `FAILED at seq=${check.brokenAtSeq} (replay=${check.stateMatchesReplay})`;
      renderSecurityAuditPanel(container, store, getCtx, options);
    });
}
