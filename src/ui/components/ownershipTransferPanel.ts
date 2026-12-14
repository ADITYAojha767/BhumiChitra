import type { ActiveUiRole } from '../../api/backendClient';
import { sha256Canonical, sha256Hex } from '../../crypto/hash';
import type {
  DisclosureRole,
  OutboxRecord,
  ParcelDeedAttributes
} from '../../domain/types';
import {
  OutboxRelayWorker,
  persistDeedMutationWithOutbox
} from '../../fabric/outbox';
import type { EventStore } from '../../store/eventStore';
import type { WorkbenchBootstrapContext } from '../../store/scenarios';
import { ROLE_DISCLOSURE_POLICIES } from '../../zk/disclosurePolicy';
import {
  createSelectiveDisclosurePresentation,
  verifySelectiveDisclosurePresentation
} from '../../zk/idemixSelectiveDisclosure';
import { issueSessionChallenge } from '../../zerotrust/pdpPep';
import {
  digestChip,
  escapeHtml,
  formatLockStatusBadge,
  formatOutboxStatusBadge,
  layerBadge,
  statusPill
} from '../html';
import type { ZkPanelLiveOps, ZkPanelLocalInput } from './zkSimulatorPanel';
import type { OutboxPanelLiveOps } from './outboxFabricPanel';

const ROLE_PRIVACY_EXPLANATION: Readonly<Record<DisclosureRole, string>> = {
  BUYER:
    'Buyers verify plot boundaries, area size, and clear ownership standing while personal government IDs, taxpayer TINs, and tax valuations stay hidden.',
  REGISTRAR:
    'Registrars verify official deed identity, boundary measurements, tax clearance, and encumbrance status to approve record changes.',
  LENDER:
    'Lenders verify lien-free eligibility, encumbrance counts, and assessed property valuation without exposing unrelated personal IDs.',
  TAX_AUTHORITY:
    'Tax authorities confirm taxpayer TIN, assessed valuation, and tax clearance without reading confidential buyer identity credentials.',
  AUDITOR:
    'Auditors verify ledger compliance, tax standing, and custody records while keeping private owner government identifiers protected.'
};

const FRIENDLY_ATTR_LABELS: Readonly<Record<string, string>> = {
  parcelId: 'Plot Identifier',
  surveyBoundaryHash: 'Survey Boundary Signature',
  parcelAreaSqm: 'Measured Plot Area (sq.m)',
  zoningClass: 'Zoning Classification',
  ownershipClaim: 'Ownership Standing',
  ownerLegalName: 'Title Holder Name',
  ownerGovId: 'Government Identity ID',
  lienFreeStatus: 'Lien-Free Eligibility',
  encumbranceCount: 'Active Lien Count',
  taxClearanceValid: 'Tax Clearance Status',
  taxPayerTin: 'Taxpayer Identification (TIN)',
  assessedValuationInr: 'Assessed Valuation (INR)',
  deedCid: 'Encrypted Deed Document ID'
};

function renderTransferProgressStages(record: OutboxRecord): string {
  const s = record.status;
  const failed =
    s === 'MVCC_CONFLICT' ||
    s === 'ENDORSEMENT_REJECTED' ||
    s === 'DEAD_LETTER';

  const step1Done = true;
  const step2Done =
    s === 'ENDORSED' || s === 'ORDERED' || s === 'COMMITTED';
  const step2Active =
    s === 'PENDING' || s === 'DISPATCHING' || s === 'RETRY_BACKOFF';
  const step3Done = s === 'COMMITTED';
  const step3Active = s === 'ENDORSED' || s === 'ORDERED';

  const cls = (done: boolean, active: boolean, isFail = false) =>
    isFail ? 'step-pill is-fail' : done ? 'step-pill is-done' : active ? 'step-pill is-active' : 'step-pill';

  return `<div class="progress-steps" aria-label="Transfer progress stages">
    <span class="${cls(step1Done, false)}">1. Submitted</span>
    <span class="step-arrow" aria-hidden="true">&rarr;</span>
    <span class="${cls(step2Done, step2Active, failed && !step2Done)}">2. Verified</span>
    <span class="step-arrow" aria-hidden="true">&rarr;</span>
    <span class="${cls(step3Done, step3Active, failed && step2Done)}">${
      step3Done && record.committed_block_number
        ? `3. Recorded (Block #${record.committed_block_number})`
        : '3. Recorded'
    }</span>
  </div>`;
}

export interface OwnershipTransferPanelOptions {
  readonly activeRole: ActiveUiRole;
  readonly onSwitchRole: (role: ActiveUiRole) => Promise<void>;
  readonly selectedParcelId: string;
  readonly onSelectParcel: (parcelId: string) => void;
  readonly parcelAttributes?: Readonly<Record<string, ParcelDeedAttributes>>;
  readonly zkLiveOps?: ZkPanelLiveOps;
  readonly outboxLiveOps?: OutboxPanelLiveOps;
}

export function renderOwnershipTransferPanel(
  container: HTMLElement,
  store: EventStore,
  getCtx: () => WorkbenchBootstrapContext,
  zkLocal: ZkPanelLocalInput,
  options: OwnershipTransferPanelOptions
): void {
  const state = store.getProjection();
  const ctx = getCtx();
  const allParcels = Object.values(state.fabricWorldState).sort((a, b) =>
    a.parcelId.localeCompare(b.parcelId)
  );
  const selectedParcel =
    state.fabricWorldState[options.selectedParcelId] ?? allParcels[0];
  const selectedParcelId = selectedParcel?.parcelId ?? ctx.parcelId;
  const selectedLock = state.parcelLockStates[selectedParcelId] ?? 'UNLOCKED';
  const selectedEvidence = selectedParcel
    ? state.offChainEvidence[selectedParcel.evidenceCid]
    : undefined;

  const activeBundle =
    selectedParcelId === ctx.secondParcelId ? ctx.encumberedBundle : ctx.bundle;
  const displayAttrs =
    options.parcelAttributes?.[selectedParcelId] ?? activeBundle.attributes;
  const policy = ROLE_DISCLOSURE_POLICIES[zkLocal.selectedRole];

  const latestTrace =
    zkLocal.lastRemoteTrace ?? state.zkTraces[state.zkTraces.length - 1];
  const latestIdemixCheck =
    zkLocal.lastRemoteIdemixCheck ??
    state.idemixBoundaryChecks[state.idemixBoundaryChecks.length - 1];

  const privacyRows = Object.entries(displayAttrs)
    .map(([key, val]) => {
      const allowed = policy.allowedAttributes.includes(
        key as keyof typeof displayAttrs
      );
      const label = FRIENDLY_ATTR_LABELS[key] ?? key;
      return `<tr>
        <td>${escapeHtml(label)}</td>
        <td class="mono">${allowed ? escapeHtml(val) : 'Private (Kept Hidden)'}</td>
        <td>${allowed ? statusPill('Shared', 'ok') : statusPill('Private', 'warn')}</td>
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
    : `<tr><td colspan="5" class="card-subtitle">No privacy verification run yet.</td></tr>`;

  const outboxList = Object.values(state.outboxRecords).sort(
    (a, b) => b.created_at_tick - a.created_at_tick
  );

  const transferCards = outboxList
    .map(
      (r) => `<div class="transfer-status-item" data-testid="transfer-item-${escapeHtml(r.outbox_id)}">
        <div class="transfer-status-top">
          <div>
            <strong>${escapeHtml(r.parcel_id)}</strong>
            <span class="mono" style="margin-left:8px;color:var(--muted);">${escapeHtml(r.outbox_id)}</span>
          </div>
          ${formatOutboxStatusBadge(r.status)}
        </div>
        ${renderTransferProgressStages(r)}
        ${
          r.last_error_detail
            ? `<div class="card-subtitle" style="margin-top:6px;color:var(--danger);">${escapeHtml(r.last_error_detail)}</div>`
            : ''
        }
      </div>`
    )
    .join('');

  const technicalOutboxRows = outboxList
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

  const worldRows = allParcels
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
        <td class="mono">${b.committedAtTick}</td>
      </tr>`
    )
    .join('');

  container.innerHTML = `
    <div class="transfer-stepper-grid">
      <section class="card" data-testid="transfer-step-1">
        <div class="card-header">
          <div>
            <span class="step-kicker">Step 1 of 3</span>
            <h2>Select Plot</h2>
          </div>
          ${formatLockStatusBadge(selectedLock)}
        </div>
        <label class="modal-field" for="transfer-plot-select">Choose Land Plot to Transfer
          <select id="transfer-plot-select" data-testid="transfer-plot-select">
            ${allParcels
              .map(
                (p) =>
                  `<option value="${escapeHtml(p.parcelId)}" ${p.parcelId === selectedParcelId ? 'selected' : ''}>${escapeHtml(p.parcelId)} (Title v${p.version})</option>`
              )
              .join('')}
          </select>
        </label>
        <dl class="kv-list" style="margin-top:12px;">
          <div class="kv-row"><dt>Current Standing</dt><dd>${selectedLock === 'UNLOCKED' ? 'Clear to Transfer' : 'Transfer Held for Review'}</dd></div>
          <div class="kv-row"><dt>Plot Area</dt><dd>${selectedEvidence ? `${selectedEvidence.parcelAreaSqm.toLocaleString()} sq.m` : `${displayAttrs.parcelAreaSqm.toLocaleString()} sq.m`}</dd></div>
          <div class="kv-row"><dt>Current Title Holder</dt><dd>${escapeHtml(displayAttrs.ownerLegalName)}</dd></div>
        </dl>
      </section>

      <section class="card" data-testid="transfer-step-3">
        <div class="card-header">
          <div>
            <span class="step-kicker">Step 3 of 3</span>
            <h2>Submit Transfer</h2>
          </div>
          <span class="card-subtitle">${outboxList.length} Transfer(s)</span>
        </div>
        <div class="modal-form">
          <label class="modal-field" for="transfer-new-owner-input">Recipient Legal Name
            <input type="text" id="transfer-new-owner-input" data-testid="transfer-new-owner-input" value="Meera Krishnan" placeholder="Enter new owner name" />
          </label>
          <div class="controls-row" style="margin-bottom:0;">
            <button type="button" class="primary" id="outbox-queue-btn" data-testid="outbox-queue-btn">Submit Transfer</button>
            <button type="button" id="outbox-poll-btn" data-testid="outbox-poll-btn">Process Queue Now</button>
          </div>
        </div>
        <p class="card-subtitle" style="margin:12px 0 0;">
          Transfers save safely first and progress automatically from <strong>Submitted</strong> &rarr; <strong>Verified</strong> &rarr; <strong>Recorded</strong>.
        </p>
      </section>
    </div>

    <section class="card" data-testid="panel-zk">
      <div class="card-header">
        <div>
          <span class="step-kicker">Step 2 of 3</span>
          <h2>Choose Viewer Role &amp; Privacy Scope</h2>
          <div class="card-subtitle">${escapeHtml(ROLE_PRIVACY_EXPLANATION[zkLocal.selectedRole])}</div>
        </div>
        <div>
          ${
            latestTrace
              ? latestTrace.verified
                ? statusPill('Privacy Check Passed', 'ok')
                : statusPill(`Blocked · ${latestTrace.failureCodes[0] ?? 'Failed'}`, 'danger')
              : statusPill('Selective Disclosure Ready', 'info')
          }
        </div>
      </div>

      <div class="controls-row">
        <label class="check-label" for="role-session-select">Active Party Role:
          <select id="role-session-select" data-testid="role-session-select" class="role-select" aria-label="Active Party Role">
            <option value="REGISTRAR" ${options.activeRole === 'REGISTRAR' ? 'selected' : ''}>Registrar (X.509)</option>
            <option value="BUYER" ${options.activeRole === 'BUYER' ? 'selected' : ''}>Buyer (Idemix)</option>
            <option value="LENDER" ${options.activeRole === 'LENDER' ? 'selected' : ''}>Lender (X.509)</option>
            <option value="AUDITOR" ${options.activeRole === 'AUDITOR' ? 'selected' : ''}>Auditor (X.509)</option>
          </select>
        </label>
        <label class="check-label" for="zk-role-select">Counterparty Disclosure Scope:
          <select id="zk-role-select" data-testid="zk-role-select">
            ${(['BUYER', 'REGISTRAR', 'LENDER', 'TAX_AUTHORITY', 'AUDITOR'] as const)
              .map(
                (r) =>
                  `<option value="${r}" ${r === zkLocal.selectedRole ? 'selected' : ''}>${r}</option>`
              )
              .join('')}
          </select>
        </label>
        <button type="button" class="primary" id="zk-run-verify-btn" data-testid="zk-run-verify-btn">Verify Privacy Proof</button>
      </div>

      <div class="table-wrapper" role="region" tabindex="0" aria-label="Role-scoped title disclosure summary">
        <table class="data-table">
          <thead><tr><th scope="col">Property Detail</th><th scope="col">Value Visible to ${escapeHtml(zkLocal.selectedRole)}</th><th scope="col">Privacy Scope</th></tr></thead>
          <tbody>${privacyRows}</tbody>
        </table>
      </div>

      <details class="progressive-drawer" data-testid="zk-crypto-details">
        <summary>View Cryptographic Proof &amp; Idemix Boundary</summary>
        <div class="controls-row" style="margin-top:10px;">
          ${digestChip(activeBundle.record.commitmentHex, 'Commitment')}
          ${latestTrace ? digestChip(latestTrace.nullifierHex, 'Nullifier') : ''}
          <span class="mono">Spent Nullifiers: <strong>${Object.keys(state.spentNullifiers).length}</strong></span>
        </div>
        ${
          latestIdemixCheck
            ? `<div class="mono" style="margin-bottom:8px;color:var(--muted);">${latestIdemixCheck.allowed ? statusPill(`${latestIdemixCheck.identityType} ALLOWED`, 'ok') : statusPill(`REJECTED (${latestIdemixCheck.identityType})`, 'danger')} ${escapeHtml(latestIdemixCheck.detail)}</div>`
            : `<div class="card-subtitle" style="margin-bottom:8px;">Fabric Idemix hides Enrollment ID and Revocation Handle for client presentations while permitting only X.509 MSP authorities to endorse transactions.</div>`
        }
        <div class="table-wrapper" role="region" tabindex="0" aria-label="Verification assertion trace" style="margin-bottom:10px;">
          <table class="data-table" data-testid="zk-assertion-table">
            <thead><tr><th scope="col">Check</th><th scope="col">Layer</th><th scope="col">Assertion</th><th scope="col">Outcome</th><th scope="col">Detail</th></tr></thead>
            <tbody>${assertionRows}</tbody>
          </table>
        </div>
        <pre class="json-box" data-testid="zk-public-proof-json">${escapeHtml(
          zkLocal.lastPresentationJson ||
            JSON.stringify(
              {
                audienceRole: zkLocal.selectedRole,
                allowedAttributes: policy.allowedAttributes,
                withheldAttributes: policy.withheldAttributes
              },
              null,
              2
            )
        )}</pre>
      </details>
    </section>

    <section class="card" data-testid="panel-outbox">
      <div class="card-header">
        <div>
          <h2>Live Transfer Progress Tracker</h2>
          <div class="card-subtitle">Real-time transfer settlement stages (Submitted &rarr; Verified &rarr; Recorded).</div>
        </div>
      </div>

      <div class="transfer-tracker-list" data-testid="transfer-progress-list">
        ${transferCards || '<div class="card-subtitle">No transfers submitted yet. Complete Steps 1–3 above to initiate an ownership transfer.</div>'}
      </div>

      <details class="progressive-drawer" data-testid="outbox-crypto-details">
        <summary>View Cryptographic Proof &amp; Outbox State Machine</summary>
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
            <h3 style="margin:0 0 8px;font-size:0.88rem;">Registry World State (Versions)</h3>
            <div class="table-wrapper" role="region" tabindex="0" aria-label="Fabric world state">
              <table class="data-table" data-testid="fabric-world-table">
                <thead><tr><th scope="col">Plot</th><th scope="col">Version</th><th scope="col">Owner Commitment</th><th scope="col">Block</th><th scope="col">Evidence CID</th></tr></thead>
                <tbody>${worldRows}</tbody>
              </table>
            </div>
          </div>
          <div>
            <h3 style="margin:0 0 8px;font-size:0.88rem;">Recorded Ledger Blocks</h3>
            <div class="table-wrapper" role="region" tabindex="0" aria-label="Committed Fabric blocks">
              <table class="data-table" data-testid="fabric-blocks-table">
                <thead><tr><th scope="col">Block</th><th scope="col">Block Hash</th><th scope="col">Transactions</th><th scope="col">Timestamp / Tick</th></tr></thead>
                <tbody>${blockRows}</tbody>
              </table>
            </div>
          </div>
        </div>
      </details>
    </section>
  `;

  container.querySelector('#transfer-plot-select')?.addEventListener('change', (e) => {
    const nextPlot = (e.target as HTMLSelectElement).value;
    options.onSelectParcel(nextPlot);
  });

  container.querySelector('#role-session-select')?.addEventListener('change', (e) => {
    const nextRole = (e.target as HTMLSelectElement).value as ActiveUiRole;
    void options.onSwitchRole(nextRole);
  });

  container.querySelector('#zk-role-select')?.addEventListener('change', (e) => {
    zkLocal.selectedRole = (e.target as HTMLSelectElement).value as DisclosureRole;
    renderOwnershipTransferPanel(container, store, getCtx, zkLocal, options);
  });

  container.querySelector('#zk-run-verify-btn')?.addEventListener('click', async () => {
    if (options.zkLiveOps?.onSimulateRemote) {
      await options.zkLiveOps.onSimulateRemote({
        audienceRole: zkLocal.selectedRole,
        parcelId: selectedParcelId,
        tamperAttribute: zkLocal.tamperAreaAttribute,
        leakUnauthorizedKey: zkLocal.leakUnauthorizedPii,
        replayNullifier: zkLocal.replaySpentNullifier
      });
      return;
    }

    store.advanceTick(1);
    const currentCtx = getCtx();
    const useEnc = selectedParcelId === currentCtx.secondParcelId || zkLocal.useEncumberedParcel;
    const bundle = useEnc ? currentCtx.encumberedBundle : currentCtx.bundle;
    const secret = useEnc ? 'owner-secret-ka-202' : currentCtx.ownerSecret;
    const pol = ROLE_DISCLOSURE_POLICIES[zkLocal.selectedRole];

    const challenge = await issueSessionChallenge(store, {
      challengeId: `zk-ui-chal-${store.getProjection().lastSeq + 1}`,
      sessionId: currentCtx.actorSessionId,
      actorId: currentCtx.actorId,
      deterministicSeed: `ui-${store.getLogicalTick()}`
    });

    const consumed = store.getProjection().consumedNonces[0];
    const nonceToUse =
      zkLocal.useStaleSessionNonce && consumed ? consumed : challenge.nonce;
    const includeKeys = zkLocal.leakUnauthorizedPii
      ? [...pol.allowedAttributes, 'ownerGovId' as const]
      : pol.allowedAttributes;

    let finalPres = await createSelectiveDisclosurePresentation(
      {
        presentationId: `pres-ui-${store.getProjection().lastSeq + 1}`,
        bundle,
        ownerSecret: secret,
        audienceRole: zkLocal.selectedRole,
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

    if (zkLocal.tamperAreaAttribute) {
      finalPres = {
        ...finalPres,
        disclosedAttributes: finalPres.disclosedAttributes.map((attr) =>
          attr.key === 'parcelAreaSqm' ? { ...attr, value: 999999 } : attr
        )
      };
    }

    if (zkLocal.replaySpentNullifier) {
      const existingSpent = Object.keys(store.getProjection().spentNullifiers)[0];
      if (existingSpent) {
        finalPres = { ...finalPres, nullifierHex: existingSpent };
      }
    }

    zkLocal.lastPresentationJson = JSON.stringify(
      {
        presentationId: finalPres.presentationId,
        proverMspType: finalPres.proverMspType,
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
      expectedChallengeId: zkLocal.useStaleSessionNonce ? undefined : challenge.challengeId,
      expectedSessionNonce: challenge.nonce,
      consumeNullifierOnSuccess: true
    });
  });

  container.querySelector('#outbox-queue-btn')?.addEventListener('click', async () => {
    const newOwnerName =
      container.querySelector<HTMLInputElement>('#transfer-new-owner-input')?.value.trim() ||
      'Meera Krishnan';
    if (options.outboxLiveOps?.onSubmitTransfer) {
      await options.outboxLiveOps.onSubmitTransfer(selectedParcelId, newOwnerName);
      return;
    }
    store.advanceTick(1);
    const currentCtx = getCtx();
    const seq = store.getProjection().lastSeq + 1;
    await persistDeedMutationWithOutbox(store, {
      outbox_id: `outbox-ui-${seq}`,
      idempotency_key: `idem-ui-${seq}`,
      parcel_id: selectedParcelId,
      payload_hash: await sha256Canonical({ parcelId: selectedParcelId, seq, newOwnerName }),
      evidence_cid: currentCtx.bundle.attributes.deedCid,
      actor_id: currentCtx.actorId,
      signing_key_id: currentCtx.actorKeyId,
      new_owner_commitment: await sha256Hex(`OWNER:ui-${seq}`),
      nullifier_hex: await sha256Hex(`NULLIFIER:ui-${seq}`)
    });
  });

  container.querySelector('#outbox-poll-btn')?.addEventListener('click', async () => {
    if (options.outboxLiveOps?.onPollOutbox) {
      await options.outboxLiveOps.onPollOutbox();
      return;
    }
    const worker = new OutboxRelayWorker({ workerId: 'relay-ui-worker' });
    await worker.pollAndProcessReady(store);
  });
}
