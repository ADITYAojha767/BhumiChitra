import { hashIdNonce, shortDigest } from '../../crypto/hash';
import type { EventStore } from '../../store/eventStore';
import type { WorkbenchBootstrapContext } from '../../store/scenarios';
import {
  evaluateCustodyDesync,
  evaluateReplayBurst,
  evaluateShadowMutation,
  evaluateVelocityAnomaly
} from '../../zerotrust/anomalyDetector';
import {
  evaluateZeroTrustInteraction,
  issueSessionChallenge,
  submitStepUpAttestation
} from '../../zerotrust/pdpPep';
import {
  executeDualCustodianRecovery,
  recordThreatAndEnforceContainment
} from '../../zerotrust/trustEngine';
import {
  escapeHtml,
  formatLockStatusBadge,
  statusPill
} from '../html';

import type { PdpDecision, ThreatType } from '../../domain/types';

export interface ZeroTrustPanelLiveOps {
  readonly selectedParcelId?: string;
  readonly recentPdpDecisions?: readonly PdpDecision[];
  readonly onVerifyPdp?: (parcelId: string) => Promise<void>;
  readonly onInjectThreat?: (threatType: ThreatType, parcelId: string) => Promise<void>;
  readonly onStepUp?: () => Promise<void>;
  readonly onSingleRecover?: (parcelId: string) => Promise<void>;
  readonly onDualRecover?: (parcelId: string) => Promise<void>;
}

export function renderZeroTrustContainmentPanel(
  container: HTMLElement,
  store: EventStore,
  getCtx: () => WorkbenchBootstrapContext,
  liveOps?: ZeroTrustPanelLiveOps
): void {
  const state = store.getProjection();
  const ctx = getCtx();
  const targetParcelId = liveOps?.selectedParcelId ?? ctx.parcelId;

  const actorRisk = state.actorRiskProfiles[ctx.actorId];
  const parcelRisk = state.parcelRiskProfiles[targetParcelId];
  const lockState = state.parcelLockStates[targetParcelId] ?? 'UNLOCKED';
  const actorScore = actorRisk?.score ?? 0;
  const parcelScore = parcelRisk?.score ?? 0;
  const maxScore = Math.max(actorScore, parcelScore);
  const actorKey = state.custodyKeys[ctx.actorKeyId];
  const actorSession = state.sessions[ctx.actorSessionId];

  const meterColor =
    maxScore >= 90
      ? 'var(--danger)'
      : maxScore >= 70
        ? 'var(--danger)'
        : maxScore >= 40
          ? 'var(--warn)'
          : 'var(--ok)';

  const signalRows = (actorRisk?.contributions ?? [])
    .slice()
    .reverse()
    .map(
      (c) => `<tr>
        <td class="mono">tick ${c.detectedAtTick}</td>
        <td>${statusPill(c.threatType, c.weight >= 45 ? 'danger' : 'warn')}</td>
        <td class="mono">+${c.weight}</td>
        <td class="mono">${escapeHtml(c.detail)}</td>
      </tr>`
    )
    .join('');

  const combinedPdp =
    liveOps?.recentPdpDecisions && liveOps.recentPdpDecisions.length > 0
      ? liveOps.recentPdpDecisions
      : state.pdpDecisions;

  const pdpRows = combinedPdp
    .slice(-8)
    .reverse()
    .map(
      (d) => `<tr>
        <td class="mono">tick ${d.evaluatedAtTick}</td>
        <td class="mono">${escapeHtml(d.action)}</td>
        <td>${d.allowed ? statusPill('ALLOW', 'ok') : statusPill('DENY', 'danger')}</td>
        <td class="mono">${d.sessionBindingVerified ? 'Hash(ID||nonce) OK' : 'BINDING_FAIL'}</td>
        <td class="mono">${escapeHtml(d.reasons.join('; '))}</td>
      </tr>`
    )
    .join('');

  container.innerHTML = `
    <div class="kpi-grid" data-testid="panel-zerotrust">
      <div class="kpi-card">
        <div class="kpi-label">Continuous Risk Posture</div>
        <div class="kpi-value">${maxScore}/100</div>
        <div class="risk-meter-wrap" aria-label="Risk score ${maxScore} out of 100">
          <div class="risk-meter">
            <div class="risk-meter-fill" style="width:${maxScore}%;background:${meterColor};"></div>
          </div>
          <span class="risk-threshold-marker" style="left:40%;" title="Step-Up Warning (40)"></span>
          <span class="risk-threshold-marker" style="left:70%;" title="Containment Hold (70)"></span>
          <span class="risk-threshold-marker" style="left:90%;" title="Auto-Revoke (90)"></span>
        </div>
        <div class="kpi-sub">Thresholds: 40 Step-Up · 70 Hold · 90 Revoke</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">Parcel Containment Status</div>
        <div style="margin-top:4px;" data-testid="zt-parcel-lock-status">${formatLockStatusBadge(lockState)}</div>
        <div class="kpi-sub" style="margin-top:8px;">Parcel: ${escapeHtml(targetParcelId)} (<span class="mono">${escapeHtml(lockState)}</span>)</div>
      </div>

      <div class="kpi-card">
        <div class="kpi-label">Registrar Custody Key &amp; Session</div>
        <div style="margin-top:4px;" data-testid="zt-key-status">${
          actorKey?.status === 'ACTIVE'
            ? statusPill('Active Signing Key', 'ok')
            : statusPill(actorKey?.status ?? 'Missing', 'danger')
        }</div>
        <div class="kpi-sub" style="margin-top:8px;">Session: ${actorSession?.active ? 'Active' : 'Invalidated'} · Audit Entries: ${state.immutableAuditLog.length}</div>
      </div>
    </div>

    <section class="card">
      <div class="card-header">
        <div>
          <h2>Zero Trust Authorization &amp; Custody Recovery</h2>
          <div class="card-subtitle">Every registry action verifies active credentials, session binding, and dual-custodian recovery approval.</div>
        </div>
      </div>

      <div class="controls-row">
        <button type="button" class="primary" id="zt-verify-pdp-btn" data-testid="zt-verify-pdp-btn">Verify Session Action</button>
        <button type="button" id="zt-stepup-btn" data-testid="zt-stepup-btn">Submit Step-Up Attestation</button>
        <button type="button" class="primary" id="zt-dual-recover-btn" data-testid="zt-dual-recover-btn">Execute Dual-Custodian Recovery</button>
      </div>

      <details class="progressive-drawer" data-testid="zt-crypto-details">
        <summary>Cryptographic Proof &amp; Ledger Details (Threat Signals &amp; PDP Decision Trace)</summary>
        <div class="table-wrapper" role="region" tabindex="0" aria-label="Threat signals breakdown" style="margin-top:8px;margin-bottom:12px;">
          <table class="data-table" data-testid="zt-threat-table">
            <thead><tr><th scope="col">Tick</th><th scope="col">Threat</th><th scope="col">Weight</th><th scope="col">Detail</th></tr></thead>
            <tbody>${signalRows || '<tr><td colspan="4" class="mono">No threat signals recorded.</td></tr>'}</tbody>
          </table>
        </div>

        <div class="table-wrapper" role="region" tabindex="0" aria-label="Continuous PEP/PDP decision trace">
          <table class="data-table" data-testid="zt-pdp-table">
            <thead><tr><th scope="col">Tick</th><th scope="col">Action</th><th scope="col">Decision</th><th scope="col">Session Binding</th><th scope="col">Reasons</th></tr></thead>
            <tbody>${pdpRows || '<tr><td colspan="5" class="mono">No PDP evaluations yet.</td></tr>'}</tbody>
          </table>
        </div>
      </details>

      <details class="progressive-drawer" data-testid="zt-attack-drawer">
        <summary>Threat &amp; Containment Injectors (REPLAY_BURST, VELOCITY_ANOMALY, SHADOW_MUTATION, CUSTODY_DESYNC)</summary>
        <div class="controls-row" style="margin-top:8px;margin-bottom:0;">
          <button type="button" class="warn" id="zt-attack-replay-btn" data-testid="zt-attack-replay-btn">Inject REPLAY_BURST (+45)</button>
          <button type="button" class="warn" id="zt-attack-velocity-btn" data-testid="zt-attack-velocity-btn">Inject VELOCITY_ANOMALY (+35)</button>
          <button type="button" class="danger" id="zt-attack-shadow-btn" data-testid="zt-attack-shadow-btn">Inject SHADOW_MUTATION (+50)</button>
          <button type="button" class="danger" id="zt-attack-desync-btn" data-testid="zt-attack-desync-btn">Inject CUSTODY_DESYNC (+45)</button>
          <button type="button" class="warn" id="zt-single-recover-btn" data-testid="zt-single-recover-btn">Attempt Single-Custodian Unfreeze (Must Reject)</button>
        </div>
      </details>
    </section>
  `;

  container.querySelector('#zt-verify-pdp-btn')?.addEventListener('click', async () => {
    if (liveOps?.onVerifyPdp) {
      await liveOps.onVerifyPdp(targetParcelId);
      return;
    }
    store.advanceTick(1);
    const c = getCtx();
    const chal = await issueSessionChallenge(store, {
      challengeId: `pdp-ui-chal-${store.getProjection().lastSeq + 1}`,
      sessionId: c.actorSessionId,
      actorId: c.actorId,
      deterministicSeed: `pdp-${store.getLogicalTick()}`
    });
    await evaluateZeroTrustInteraction(store, {
      actorId: c.actorId,
      sessionId: c.actorSessionId,
      challengeId: chal.challengeId,
      nonce: chal.nonce,
      sessionBindingHash: await hashIdNonce(c.actorId, chal.nonce),
      action: 'SUBMIT_DEED_TRANSFER',
      parcelId: c.parcelId
    });
  });

  container.querySelector('#zt-attack-replay-btn')?.addEventListener('click', async () => {
    if (liveOps?.onInjectThreat) {
      await liveOps.onInjectThreat('REPLAY_BURST', targetParcelId);
      return;
    }
    store.advanceTick(1);
    const c = getCtx();
    await recordThreatAndEnforceContainment(
      store,
      evaluateReplayBurst(store, {
        actorId: c.actorId,
        parcelId: c.parcelId,
        reusedToken: shortDigest(c.bundle.record.commitmentHex, 12, 4),
        attemptCountInWindow: 2
      })
    );
  });

  container
    .querySelector('#zt-attack-velocity-btn')
    ?.addEventListener('click', async () => {
      if (liveOps?.onInjectThreat) {
        await liveOps.onInjectThreat('VELOCITY_ANOMALY', targetParcelId);
        return;
      }
      store.advanceTick(1);
      const c = getCtx();
      await recordThreatAndEnforceContainment(
        store,
        evaluateVelocityAnomaly(store, {
          actorId: c.actorId,
          parcelId: c.parcelId,
          transfersInWindow: 3,
          windowTicks: 2
        })
      );
    });

  container.querySelector('#zt-attack-shadow-btn')?.addEventListener('click', async () => {
    if (liveOps?.onInjectThreat) {
      await liveOps.onInjectThreat('SHADOW_MUTATION', targetParcelId);
      return;
    }
    store.advanceTick(1);
    const c = getCtx();
    await recordThreatAndEnforceContainment(
      store,
      evaluateShadowMutation(store, {
        actorId: c.actorId,
        parcelId: c.parcelId,
        missingOutbox: true,
        missingEndorsement: true
      })
    );
  });

  container.querySelector('#zt-attack-desync-btn')?.addEventListener('click', async () => {
    if (liveOps?.onInjectThreat) {
      await liveOps.onInjectThreat('CUSTODY_DESYNC', targetParcelId);
      return;
    }
    store.advanceTick(1);
    const c = getCtx();
    await recordThreatAndEnforceContainment(
      store,
      evaluateCustodyDesync(store, {
        actorId: c.actorId,
        parcelId: c.parcelId,
        keyId: c.actorKeyId,
        reason: 'L3/L4 custody digest mismatch against Layer 5 Merkle anchor'
      })
    );
  });

  container.querySelector('#zt-stepup-btn')?.addEventListener('click', async () => {
    if (liveOps?.onStepUp) {
      await liveOps.onStepUp();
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

  container
    .querySelector('#zt-single-recover-btn')
    ?.addEventListener('click', async () => {
      if (liveOps?.onSingleRecover) {
        await liveOps.onSingleRecover(targetParcelId);
        return;
      }
      store.advanceTick(1);
      const c = getCtx();
      const chalA = await issueSessionChallenge(store, {
        challengeId: `single-cust-${store.getProjection().lastSeq + 1}`,
        sessionId: c.custodianASessionId,
        actorId: c.custodianAId,
        deterministicSeed: `single-${store.getLogicalTick()}`
      });
      await executeDualCustodianRecovery(store, {
        parcelId: c.parcelId,
        targetActorId: c.actorId,
        custodians: [
          {
            custodianId: c.custodianAId,
            sessionId: c.custodianASessionId,
            challengeId: chalA.challengeId,
            nonce: chalA.nonce,
            sessionBindingHash: await hashIdNonce(c.custodianAId, chalA.nonce)
          }
        ],
        reason: 'Single-custodian recovery test'
      });
    });

  container.querySelector('#zt-dual-recover-btn')?.addEventListener('click', async () => {
    if (liveOps?.onDualRecover) {
      await liveOps.onDualRecover(targetParcelId);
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
      parcelId: c.parcelId,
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
      reason: 'Dual-custodian forensic sign-off from UI console'
    });
  });
}
