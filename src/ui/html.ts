import { shortDigest } from '../crypto/hash';
import type {
  ArchitectureLayerId,
  OutboxStatus,
  ParcelLockState
} from '../domain/types';

export function escapeHtml(value: unknown): string {
  const str = String(value);
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const TONE_GLYPH: Readonly<Record<'ok' | 'warn' | 'danger' | 'info', string>> = {
  ok: '✓',
  warn: '▲',
  danger: '✕',
  info: '●'
};

export function statusPill(
  label: string,
  tone: 'ok' | 'warn' | 'danger' | 'info'
): string {
  return `<span class="status-pill status-${tone}"><span aria-hidden="true">${TONE_GLYPH[tone]}</span><span>${escapeHtml(label)}</span></span>`;
}

export function formatLockStatusBadge(lockState: ParcelLockState): string {
  switch (lockState) {
    case 'UNLOCKED':
      return statusPill('Verified Title', 'ok');
    case 'STEP_UP_REQUIRED':
      return statusPill('Step-Up Verification', 'warn');
    case 'FROZEN_CONTAINMENT':
      return statusPill('Containment Hold', 'danger');
  }
}

export function formatOutboxStatusBadge(status: OutboxStatus): string {
  switch (status) {
    case 'COMMITTED':
      return statusPill('Verified Settlement', 'ok');
    case 'PENDING':
    case 'DISPATCHING':
    case 'ENDORSED':
    case 'ORDERED':
      return statusPill('Pending Settlement', 'info');
    case 'RETRY_BACKOFF':
      return statusPill('Retry Scheduled', 'warn');
    case 'MVCC_CONFLICT':
      return statusPill('Version Conflict', 'danger');
    case 'ENDORSEMENT_REJECTED':
    case 'DEAD_LETTER':
      return statusPill('Revoked / Rejected', 'danger');
  }
}

const LAYER_META: Readonly<
  Record<ArchitectureLayerId, { readonly className: string; readonly label: string }>
> = {
  L1_CLIENT_EDGE: { className: 'layer-l1', label: 'L1 · Client Edge' },
  L2_ZERO_TRUST_OUTBOX: { className: 'layer-l2', label: 'L2 · ZT / ZK / Outbox' },
  L3_FABRIC_SMR: { className: 'layer-l3', label: 'L3 · Fabric SMR' },
  L4_KEY_CUSTODY_MSP: { className: 'layer-l4', label: 'L4 · Custody / MSP' },
  L5_MERKLE_ANCHOR: { className: 'layer-l5', label: 'L5 · Merkle Anchor' }
};

export function layerClass(layerId: ArchitectureLayerId): string {
  return LAYER_META[layerId].className;
}

export function layerBadge(layerId: ArchitectureLayerId): string {
  const meta = LAYER_META[layerId];
  return `<span class="layer-badge ${meta.className}">${escapeHtml(meta.label)}</span>`;
}

export function digestChip(fullDigest: string, label?: string): string {
  const escaped = escapeHtml(fullDigest);
  const preview = escapeHtml(shortDigest(fullDigest, 10, 6));
  const labelHtml = label ? `<span class="digest-label">${escapeHtml(label)}:</span>` : '';
  return `<span class="digest-chip">
    ${labelHtml}
    <code class="digest-preview">${preview}</code>
    <button type="button" class="copy-digest-btn" data-copy-value="${escaped}" aria-label="Copy ${escapeHtml(label ?? 'digest')}">Copy</button>
    <details class="digest-details">
      <summary>Full</summary>
      <code class="digest-full">${escaped}</code>
    </details>
  </span>`;
}

export function renderBhumiChitraLogo(
  size = 36,
  options: {
    readonly className?: string;
    readonly ariaLabel?: string;
    readonly decorative?: boolean;
    readonly testId?: string;
  } = {}
): string {
  const px = Math.max(12, Math.round(size));
  const cls = options.className ? ` class="${escapeHtml(options.className)}"` : '';
  const testId = options.testId ? ` data-testid="${escapeHtml(options.testId)}"` : '';
  const ariaAttrs = options.decorative
    ? ' aria-hidden="true"'
    : ` role="img" aria-label="${escapeHtml(options.ariaLabel ?? 'Bhumi Chitra')}"`;

  return `<svg${cls}${testId} width="${px}" height="${px}" viewBox="0 0 64 64" fill="none"${ariaAttrs}>
    <g class="shield-plate-outer">
      <path d="M32 4 L56 12 V30 C56 45 45.5 55.2 32 60 C18.5 55.2 8 45 8 30 V12 Z" fill="#FAF8F4" stroke="#1B2A4A" stroke-width="2.6" stroke-linejoin="round" />
      <path d="M32 6.8 L11 13.8 V29.6 C11 42.5 19.6 51.8 32 56.4 V52.8 C21.8 48.6 14 40.3 14 29.6 V16 L32 10 Z" fill="#0F766E" />
      <path d="M44.5 11.2 L53 14 L51.4 17.4 L43 14.5 Z" fill="#B45309" />
      <path d="M52.8 36.2 C50.8 43.8 45.8 49.8 38.6 53.6 L36.8 50.8 C43.2 47.4 47.6 42.2 49.6 35.6 Z" fill="#B45309" />
      <path d="M32 11.5 L50 17.2 V29.8 C50 41.6 41.8 49.8 32 53.5 C22.2 49.8 14 41.6 14 29.8 V17.2 Z" fill="#FFFFFF" stroke="#1B2A4A" stroke-width="2" stroke-linejoin="round" />
      <polygon points="32,12 50,17.8 50,30.5 32,26.5" fill="#0F766E" opacity="0.92" />
      <polygon points="32,39 48.5,33.5 44,44.5 32,53" fill="#0F766E" opacity="0.92" />
      <polygon points="15.5,31.5 26,33.5 22,42.5 16.5,38" fill="#0F766E" opacity="0.88" />
    </g>
    <g class="shield-cadastral-lines">
      <polygon points="32,21 43,27 43,39 32,45 21,39 21,27" fill="#FAF8F4" stroke="#1B2A4A" stroke-width="2" stroke-linejoin="round" />
      <g stroke="#1B2A4A" stroke-width="1.9" stroke-linecap="round">
        <line x1="32" y1="11.5" x2="32" y2="53.5" />
        <line x1="14" y1="33" x2="50" y2="33" />
        <line x1="14" y1="22.5" x2="50" y2="43.5" />
        <line x1="50" y1="22.5" x2="14" y2="43.5" />
        <line x1="21" y1="27" x2="43" y2="39" />
        <line x1="43" y1="27" x2="21" y2="39" />
      </g>
    </g>
    <g class="shield-merkle-nodes">
      <circle cx="32" cy="21" r="2.7" fill="#B45309" stroke="#1B2A4A" stroke-width="1.5" />
      <circle cx="41.5" cy="26.5" r="2.6" fill="#0F766E" stroke="#1B2A4A" stroke-width="1.5" />
      <circle cx="45.5" cy="33" r="2.4" fill="#0F766E" stroke="#1B2A4A" stroke-width="1.5" />
      <circle cx="41.5" cy="39.5" r="2.6" fill="#B45309" stroke="#1B2A4A" stroke-width="1.5" />
      <circle cx="32" cy="45" r="2.6" fill="#0F766E" stroke="#1B2A4A" stroke-width="1.5" />
      <circle cx="22.5" cy="39.5" r="2.6" fill="#B45309" stroke="#1B2A4A" stroke-width="1.5" />
      <circle cx="18.5" cy="33" r="2.4" fill="#0F766E" stroke="#1B2A4A" stroke-width="1.5" />
      <circle cx="22.5" cy="26.5" r="2.6" fill="#0F766E" stroke="#1B2A4A" stroke-width="1.5" />
    </g>
    <g class="shield-center-core">
      <polygon points="32,28.2 36.8,33 32,37.8 27.2,33" fill="#B45309" stroke="#1B2A4A" stroke-width="1.8" stroke-linejoin="round" />
    </g>
  </svg>`;
}

export function renderBhumiChitraSplitShield(size = 136): string {
  const px = Math.max(80, Math.round(size));
  return `<div class="shield-split-stage" style="width:${px}px;height:${px}px;" aria-hidden="true">
    <div class="shield-half shield-half-left" data-testid="shield-half-left">
      ${renderBhumiChitraLogo(px, { decorative: true, className: 'shield-half-svg' })}
    </div>
    <div class="shield-half shield-half-right" data-testid="shield-half-right">
      ${renderBhumiChitraLogo(px, { decorative: true, className: 'shield-half-svg' })}
    </div>
    <svg class="shield-seam-aura" data-testid="shield-lock-seam" width="${px}" height="${px}" viewBox="0 0 64 64" fill="none" aria-hidden="true">
      <line class="shield-seam-line" x1="32" y1="5" x2="32" y2="59" stroke="#10B981" stroke-width="1.6" stroke-linecap="round" />
      <circle class="shield-seam-ring" cx="32" cy="33" r="15.5" stroke="#F59E0B" stroke-width="1.15" stroke-dasharray="3.2 2.8" />
      <polygon class="shield-seam-diamond" points="32,26.5 38.5,33 32,39.5 25.5,33" stroke="#F59E0B" stroke-width="1.5" fill="rgba(245, 158, 11, 0.24)" />
    </svg>
  </div>`;
}
