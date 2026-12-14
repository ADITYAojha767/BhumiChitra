import type {
  DisclosureRole,
  ParcelDeedAttributes,
  ZkVerificationTrace
} from '../../domain/types';
import type { EventStore } from '../../store/eventStore';
import type { IdemixBoundaryCheckRecord } from '../../store/projections';
import type { WorkbenchBootstrapContext } from '../../store/scenarios';
import {
  evaluateFabricIdemixBoundary,
  ROLE_DISCLOSURE_POLICIES
} from '../../zk/disclosurePolicy';
import {
  createSelectiveDisclosurePresentation,
  verifySelectiveDisclosurePresentation
} from '../../zk/idemixSelectiveDisclosure';
import { issueSessionChallenge } from '../../zerotrust/pdpPep';
import { digestChip, escapeHtml, layerBadge, statusPill } from '../html';

export interface ZkPanelLocalInput {
  selectedRole: DisclosureRole;
  useEncumberedParcel: boolean;
  replaySpentNullifier: boolean;
  tamperAreaAttribute: boolean;
  useStaleSessionNonce: boolean;
  leakUnauthorizedPii: boolean;
  lastPresentationJson: string;
  lastRemoteTrace: ZkVerificationTrace | null;
  lastRemoteIdemixCheck: IdemixBoundaryCheckRecord | null;
}

export interface ZkPanelLiveOps {
  readonly selectedParcelId?: string;
  readonly parcelAttributes?: Readonly<Record<string, ParcelDeedAttributes>>;
  readonly onSimulateRemote?: (input: {
    readonly audienceRole: DisclosureRole;
    readonly parcelId: string;
    readonly tamperAttribute: boolean;
    readonly leakUnauthorizedKey: boolean;
    readonly replayNullifier: boolean;
  }) => Promise<void>;
  readonly onCheckIdemixBoundaryRemote?: (input: {
    readonly orgMspId: string;
    readonly identityType: 'X509_MSP' | 'IDEMIX_MSP';
    readonly operation: 'ENDORSE_CHAINCODE' | 'CLIENT_PRESENTATION';
  }) => Promise<void>;
}

export function createInitialZkPanelState(): ZkPanelLocalInput {
  return {
    selectedRole: 'BUYER',
    useEncumberedParcel: false,
    replaySpentNullifier: false,
    tamperAreaAttribute: false,
    useStaleSessionNonce: false,
    leakUnauthorizedPii: false,
    lastPresentationJson: '',
    lastRemoteTrace: null,
    lastRemoteIdemixCheck: null
  };
}

export function renderZkSimulatorPanel(
  container: HTMLElement,
  store: EventStore,
  getCtx: () => WorkbenchBootstrapContext,
  local: ZkPanelLocalInput,
  liveOps?: ZkPanelLiveOps
): void {
  const state = store.getProjection();
  const ctx = getCtx();
  const activeBundle = local.useEncumberedParcel ? ctx.encumberedBundle : ctx.bundle;
  const targetParcelId =
    liveOps?.selectedParcelId ??
    (local.useEncumberedParcel ? ctx.secondParcelId : ctx.parcelId);
  const displayAttrs =
    (liveOps?.selectedParcelId && liveOps?.parcelAttributes?.[liveOps.selectedParcelId]) ||
    activeBundle.attributes;
  const policy = ROLE_DISCLOSURE_POLICIES[local.selectedRole];
  const latestTrace =
    local.lastRemoteTrace ?? state.zkTraces[state.zkTraces.length - 1];
  const latestIdemixCheck =
    local.lastRemoteIdemixCheck ??
    state.idemixBoundaryChecks[state.idemixBoundaryChecks.length - 1];

  const witnessRows = Object.entries(displayAttrs)
    .map(([key, val]) => {
      const allowed = policy.allowedAttributes.includes(
        key as keyof typeof displayAttrs
      );
      return `<tr>
        <td>${escapeHtml(key)}</td>
        <td class="mono">${allowed ? escapeHtml(val) : 'Protected (Withheld)'}</td>
        <td>${allowed ? statusPill('Shared', 'ok') : statusPill('Protected', 'warn')}</td>
      </tr>`;
    })
    .join('');

  const assertionRows = latestTrace
    ? latestTrace.assertions
        .map(
          (a) => `<tr>
            <td class="mono">${escapeHtml(a.id)}</td>
            <td>${layerBadge(a.layer)}</td>
            <td>${escapeHtml(a.checkName)}</td>
            <td>${a.passed ? statusPill('PASS', 'ok') : statusPill(a.failureCode ?? 'FAIL', 'danger')}</td>
            <td class="mono">${escapeHtml(a.detail)}</td>
          </tr>`
        )
        .join('')
    : `<tr><td colspan="5" class="card-subtitle">No disclosure proof evaluated yet.</td></tr>`;

  container.innerHTML = `
    <section class="card" data-testid="panel-zk">
      <div class="card-header">
        <div>
          <h2>Selective-Disclosure Title Verification</h2>
          <div class="card-subtitle">Share only role-authorized parcel attributes while keeping private owner identifiers sealed.</div>
        </div>
        <div>
          ${
            latestTrace
              ? latestTrace.verified
                ? statusPill('Verified Disclosure', 'ok')
                : statusPill(`Blocked · ${latestTrace.failureCodes[0] ?? 'Failed'}`, 'danger')
              : statusPill('Ready to Verify', 'info')
          }
        </div>
      </div>

      <div class="controls-row">
        <label class="check-label" for="zk-role-select">Recipient Role:
          <select id="zk-role-select" data-testid="zk-role-select">
            ${(['BUYER', 'REGISTRAR', 'LENDER', 'TAX_AUTHORITY', 'AUDITOR'] as const)
              .map(
                (r) =>
                  `<option value="${r}" ${r === local.selectedRole ? 'selected' : ''}>${r}</option>`
              )
              .join('')}
          </select>
        </label>
        <button type="button" class="primary" id="zk-run-verify-btn" data-testid="zk-run-verify-btn">Generate &amp; Verify Disclosure Proof</button>
      </div>

      <p class="card-subtitle" style="margin:0 0 14px;">${escapeHtml(policy.description)}</p>

      <div class="table-wrapper" role="region" tabindex="0" aria-label="Role-scoped title disclosure summary">
        <table class="data-table">
          <thead><tr><th scope="col">Title Field</th><th scope="col">Disclosed Value (${escapeHtml(local.selectedRole)})</th><th scope="col">Visibility</th></tr></thead>
          <tbody>${witnessRows}</tbody>
        </table>
      </div>

      <details class="progressive-drawer" data-testid="zk-crypto-details">
        <summary>Cryptographic Proof &amp; Ledger Details (Commitments, Idemix Boundary &amp; Assertion Trace)</summary>
        <div class="controls-row" style="margin-top:8px;">
          <button type="button" class="warn" id="zk-test-idemix-endorse-btn" data-testid="zk-test-idemix-endorse-btn">Attempt Idemix Chaincode Endorsement</button>
          <button type="button" id="zk-test-x509-endorse-btn" data-testid="zk-test-x509-endorse-btn">Verify X.509/MSP Endorsement</button>
          ${
            latestIdemixCheck
              ? latestIdemixCheck.allowed
                ? statusPill(`${latestIdemixCheck.identityType} ALLOWED (${latestIdemixCheck.operation})`, 'ok')
                : statusPill(`REJECTED (${latestIdemixCheck.identityType})`, 'danger')
              : ''
          }
        </div>
        ${
          latestIdemixCheck
            ? `<div class="mono" style="margin-bottom:8px;color:var(--muted);">${escapeHtml(latestIdemixCheck.detail)}</div>`
            : ''
        }
        <div class="controls-row">
          ${digestChip(activeBundle.record.commitmentHex, 'Commitment')}
          ${latestTrace ? digestChip(latestTrace.nullifierHex, 'Nullifier') : ''}
          <span class="mono">Spent Nullifiers: <strong>${Object.keys(state.spentNullifiers).length}</strong></span>
        </div>

        <div class="table-wrapper" role="region" tabindex="0" aria-label="Glass-box verification assertion trace" style="margin-bottom:10px;">
          <table class="data-table" data-testid="zk-assertion-table">
            <thead><tr><th scope="col">Check ID</th><th scope="col">Layer</th><th scope="col">Assertion</th><th scope="col">Result / Code</th><th scope="col">Diagnostic</th></tr></thead>
            <tbody>${assertionRows}</tbody>
          </table>
        </div>

        <pre class="json-box" data-testid="zk-public-proof-json">${escapeHtml(
          local.lastPresentationJson ||
            JSON.stringify(
              {
                idemixNativeDisclosure: {
                  ou: 'citizen-buyer',
                  role: local.selectedRole,
                  enrollmentId: '[HIDDEN_BY_IDEMIX_CL]',
                  revocationHandle: '[HIDDEN_BY_IDEMIX_CL]'
                },
                allowedAttributes: policy.allowedAttributes,
                withheldAttributes: policy.withheldAttributes
              },
              null,
              2
            )
        )}</pre>
      </details>

      <details class="progressive-drawer" data-testid="zk-fault-drawer">
        <summary>Simulation Fault Toggles (Encumbrance, Replay, Tamper, Stale Nonce, PII Leak)</summary>
        <div class="controls-row" style="margin-top:8px;margin-bottom:0;">
          <label class="check-label"><input type="checkbox" id="zk-fault-encumbered" ${local.useEncumberedParcel ? 'checked' : ''} /> Use Encumbered Parcel (Lien=1)</label>
          <label class="check-label"><input type="checkbox" id="zk-fault-replay" ${local.replaySpentNullifier ? 'checked' : ''} /> Replay Spent Nullifier</label>
          <label class="check-label"><input type="checkbox" id="zk-fault-tamper" ${local.tamperAreaAttribute ? 'checked' : ''} /> Tamper Attribute</label>
          <label class="check-label"><input type="checkbox" id="zk-fault-stale-nonce" ${local.useStaleSessionNonce ? 'checked' : ''} /> Stale Session Nonce</label>
          <label class="check-label"><input type="checkbox" id="zk-fault-leak-pii" ${local.leakUnauthorizedPii ? 'checked' : ''} /> Leak Unauthorized PII</label>
        </div>
      </details>
    </section>
  `;

  container.querySelector('#zk-role-select')?.addEventListener('change', (e) => {
    local.selectedRole = (e.target as HTMLSelectElement).value as DisclosureRole;
    renderZkSimulatorPanel(container, store, getCtx, local, liveOps);
  });

  const bindToggle = (id: string, key: keyof ZkPanelLocalInput) => {
    container.querySelector(id)?.addEventListener('change', (e) => {
      (local[key] as boolean) = (e.target as HTMLInputElement).checked;
      renderZkSimulatorPanel(container, store, getCtx, local, liveOps);
    });
  };
  bindToggle('#zk-fault-encumbered', 'useEncumberedParcel');
  bindToggle('#zk-fault-replay', 'replaySpentNullifier');
  bindToggle('#zk-fault-tamper', 'tamperAreaAttribute');
  bindToggle('#zk-fault-stale-nonce', 'useStaleSessionNonce');
  bindToggle('#zk-fault-leak-pii', 'leakUnauthorizedPii');

  container.querySelector('#zk-run-verify-btn')?.addEventListener('click', async () => {
    if (liveOps?.onSimulateRemote) {
      await liveOps.onSimulateRemote({
        audienceRole: local.selectedRole,
        parcelId: targetParcelId,
        tamperAttribute: local.tamperAreaAttribute,
        leakUnauthorizedKey: local.leakUnauthorizedPii,
        replayNullifier: local.replaySpentNullifier
      });
      return;
    }

    store.advanceTick(1);
    const currentCtx = getCtx();
    const bundle = local.useEncumberedParcel ? currentCtx.encumberedBundle : currentCtx.bundle;
    const secret = local.useEncumberedParcel ? 'owner-secret-ka-202' : currentCtx.ownerSecret;
    const pol = ROLE_DISCLOSURE_POLICIES[local.selectedRole];

    const challenge = await issueSessionChallenge(store, {
      challengeId: `zk-ui-chal-${store.getProjection().lastSeq + 1}`,
      sessionId: currentCtx.actorSessionId,
      actorId: currentCtx.actorId,
      deterministicSeed: `ui-${store.getLogicalTick()}`
    });

    const consumed = store.getProjection().consumedNonces[0];
    const nonceToUse =
      local.useStaleSessionNonce && consumed ? consumed : challenge.nonce;

    const includeKeys = local.leakUnauthorizedPii
      ? [...pol.allowedAttributes, 'ownerGovId' as const]
      : pol.allowedAttributes;

    const pres = await createSelectiveDisclosurePresentation(
      {
        presentationId: `pres-ui-${store.getProjection().lastSeq + 1}`,
        bundle,
        ownerSecret: secret,
        audienceRole: local.selectedRole,
        proverActorId: currentCtx.actorId,
        proverMspId: 'CitizenIdemixMSP',
        proverMspType: 'IDEMIX_MSP',
        proverOu: 'citizen-edge',
        action: 'TRANSFER',
        sessionNonce: nonceToUse,
        clRandomizerSeed: `ui-rand-${store.getLogicalTick()}`,
        includeAttributeKeys: includeKeys
      },
      store.getLogicalTick()
    );

    let finalPres = pres;
    if (local.tamperAreaAttribute) {
      finalPres = {
        ...finalPres,
        disclosedAttributes: finalPres.disclosedAttributes.map((attr) =>
          attr.key === 'parcelAreaSqm' ? { ...attr, value: 999999 } : attr
        )
      };
    }

    if (local.replaySpentNullifier) {
      const existingSpent = Object.keys(store.getProjection().spentNullifiers)[0];
      if (existingSpent) {
        finalPres = { ...finalPres, nullifierHex: existingSpent };
      }
    }

    local.lastPresentationJson = JSON.stringify(
      {
        presentationId: finalPres.presentationId,
        proverMspType: finalPres.proverMspType,
        idemixAttributes: finalPres.idemixAttributes,
        commitmentHex: finalPres.commitmentHex,
        nullifierHex: finalPres.nullifierHex,
        disclosedKeys: finalPres.disclosedAttributes.map((d) => d.key),
        withheldAttributeKeys: finalPres.withheldAttributeKeys
      },
      null,
      2
    );

    await verifySelectiveDisclosurePresentation(store, {
      presentation: finalPres,
      expectedChallengeId: local.useStaleSessionNonce ? undefined : challenge.challengeId,
      expectedSessionNonce: challenge.nonce,
      consumeNullifierOnSuccess: true
    });
  });

  container.querySelector('#zk-test-idemix-endorse-btn')?.addEventListener('click', async () => {
    if (liveOps?.onCheckIdemixBoundaryRemote) {
      await liveOps.onCheckIdemixBoundaryRemote({
        orgMspId: 'CitizenIdemixMSP',
        identityType: 'IDEMIX_MSP',
        operation: 'ENDORSE_CHAINCODE'
      });
      return;
    }
    store.advanceTick(1);
    await evaluateFabricIdemixBoundary(store, {
      orgMspId: 'CitizenIdemixMSP',
      identityType: 'IDEMIX_MSP',
      operation: 'ENDORSE_CHAINCODE',
      actorId: getCtx().actorId
    });
  });

  container.querySelector('#zk-test-x509-endorse-btn')?.addEventListener('click', async () => {
    if (liveOps?.onCheckIdemixBoundaryRemote) {
      await liveOps.onCheckIdemixBoundaryRemote({
        orgMspId: 'RegistrarOrgMSP',
        identityType: 'X509_MSP',
        operation: 'ENDORSE_CHAINCODE'
      });
      return;
    }
    store.advanceTick(1);
    await evaluateFabricIdemixBoundary(store, {
      orgMspId: 'RegistrarOrgMSP',
      identityType: 'X509_MSP',
      operation: 'ENDORSE_CHAINCODE',
      actorId: getCtx().actorId
    });
  });
}
