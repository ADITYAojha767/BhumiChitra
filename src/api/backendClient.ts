import { hashIdNonce } from '../crypto/hash.js';
import type { BackpressureMetricsSnapshot } from '../domain/types.js';

export type ActiveUiRole = 'REGISTRAR' | 'BUYER' | 'LENDER' | 'AUDITOR';

export interface BackendRoleSession {
  readonly role: ActiveUiRole;
  readonly actorId: string;
  readonly keyId: string;
  readonly sessionId: string;
  readonly mspIdentityType: 'X509_MSP' | 'IDEMIX_MSP';
}

export interface BackendStateSnapshot {
  readonly dbEngine: 'postgres' | 'pglite';
  readonly ledgerMode: 'local_postgres' | 'fabric_gateway';
  readonly evidenceMode: 'local_cas' | 'ipfs_http';
  readonly seedActorId: string;
  readonly seedParcelId: string;
  readonly roleSessions?: Readonly<Record<string, BackendRoleSession>>;
  readonly sessions?: readonly Record<string, unknown>[];
  readonly parcels: readonly Record<string, unknown>[];
  readonly deeds: readonly Record<string, unknown>[];
  readonly disputeClaims?: readonly Record<string, unknown>[];
  readonly offChainEvidence?: readonly Record<string, unknown>[];
  readonly outbox: readonly Record<string, unknown>[];
  readonly blocks: readonly Record<string, unknown>[];
  readonly riskStates: readonly Record<string, unknown>[];
  readonly custodyKeys: readonly Record<string, unknown>[];
  readonly revocations: readonly Record<string, unknown>[];
  readonly anchors: readonly Record<string, unknown>[];
  readonly spentNullifiers: readonly Record<string, unknown>[];
  readonly auditEvents: readonly Record<string, unknown>[];
  readonly backpressureMetrics?: BackpressureMetricsSnapshot;
  readonly auditChain: {
    readonly valid: boolean;
    readonly eventCount: number;
    readonly brokenAtSeq: number | null;
    readonly headEventHash: string;
  };
}

export async function computeClientHashIdNonce(
  actorId: string,
  nonce: string
): Promise<string> {
  return hashIdNonce(actorId, nonce);
}

export function normalizeApiBaseUrl(raw?: string): string {
  const trimmed = (raw ?? '').trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  if (/^https?:\/\//i.test(trimmed) || trimmed.startsWith('/')) {
    return trimmed;
  }
  if (/^(localhost|127\.0\.0\.1)(:\d+)?(\/|$)/i.test(trimmed)) {
    return `http://${trimmed}`;
  }
  return `https://${trimmed}`;
}

export class BhumiChitraBackendClient {
  private readonly baseUrl: string;

  constructor(baseUrl = '') {
    this.baseUrl = normalizeApiBaseUrl(baseUrl);
  }

  getBaseUrl(): string {
    return this.baseUrl;
  }

  private async requestJson<T>(
    path: string,
    init?: RequestInit
  ): Promise<{ readonly ok: boolean; readonly status: number; readonly data: T }> {
    const mergedHeaders: Record<string, string> = {
      'Content-Type': 'application/json',
      ...(init?.headers instanceof Headers
        ? Object.fromEntries(init.headers.entries())
        : Array.isArray(init?.headers)
          ? Object.fromEntries(init.headers)
          : (init?.headers as Record<string, string> | undefined))
    };

    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      cache: 'no-store',
      headers: mergedHeaders
    });

    const text = await res.text();
    let data: unknown = {};
    if (text) {
      try {
        data = JSON.parse(text);
      } catch {
        throw new Error(
          `Invalid JSON response from backend (${res.status}) on ${path}`
        );
      }
    }
    return { ok: res.ok, status: res.status, data: data as T };
  }

  async getHealth(): Promise<{
    readonly ok: boolean;
    readonly dbEngine: string;
    readonly auditChainValid: boolean;
  }> {
    const { ok, status, data } = await this.requestJson<{
      ok: boolean;
      dbEngine: string;
      auditChainValid: boolean;
    }>('/api/health');
    if (!ok || status >= 400 || !data || data.ok !== true) {
      throw new Error(`Backend health check failed (${status})`);
    }
    return data;
  }

  async getState(role?: ActiveUiRole): Promise<BackendStateSnapshot> {
    const query = role ? `?role=${encodeURIComponent(role)}` : '';
    const { ok, status, data } = await this.requestJson<BackendStateSnapshot>(
      `/api/state${query}`
    );
    if (
      !ok ||
      status >= 400 ||
      !data ||
      typeof data !== 'object' ||
      !Array.isArray(data.parcels) ||
      !data.auditChain ||
      typeof data.auditChain !== 'object'
    ) {
      throw new Error(`Failed to fetch valid backend state (${status})`);
    }
    return data;
  }

  async switchRoleSession(role: ActiveUiRole) {
    return this.requestJson<{
      readonly role: ActiveUiRole;
      readonly actorId: string;
      readonly keyId: string;
      readonly sessionId: string;
      readonly mspIdentityType: 'X509_MSP' | 'IDEMIX_MSP';
      readonly keyStatus: string;
      readonly sessionActive: boolean;
      readonly challengeId: string;
      readonly nonce: string;
      readonly issuedAtMs: number;
      readonly expiresAtMs: number;
      readonly error?: string;
    }>('/api/sessions/switch', {
      method: 'POST',
      body: JSON.stringify({ role })
    });
  }

  async issueChallenge(body: {
    readonly sessionId: string;
    readonly actorId: string;
    readonly ttlMs?: number;
  }) {
    return this.requestJson<{
      readonly challengeId: string;
      readonly nonce: string;
      readonly issuedAtMs: number;
      readonly expiresAtMs: number;
    }>('/api/challenges', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async registerEvidence(body: {
    readonly parcelId: string;
    readonly surveyBoundaryGeoJson: unknown;
    readonly parcelAreaSqm: number;
    readonly deedTitleText: string;
  }) {
    return this.requestJson<{
      readonly evidenceCid: string;
      readonly sha256: string;
      readonly surveyBoundaryHash: string;
      readonly parcelAreaSqm: number;
      readonly deedTitleDigest: string;
      readonly encrypted: boolean;
      readonly storedAtMs: number;
      readonly error?: string;
    }>('/api/evidence', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async registerParcel(body: {
    readonly parcelId: string;
    readonly actorId: string;
    readonly sessionId: string;
    readonly challengeId: string;
    readonly nonce: string;
    readonly sessionBindingHash: string;
    readonly ownerDid: string;
    readonly ownerLegalName?: string;
    readonly surveyAreaSqm: number;
    readonly zoningClass?: string;
    readonly ownershipClaim?: string;
    readonly assessedValuationInr?: number;
    readonly evidenceCid: string;
    readonly evidenceSha256: string;
    readonly surveyBoundaryHash: string;
  }) {
    return this.requestJson<Record<string, unknown>>('/api/parcels', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async submitTransfer(body: {
    readonly outboxId: string;
    readonly idempotencyKey: string;
    readonly parcelId: string;
    readonly actorId: string;
    readonly sessionId: string;
    readonly challengeId: string;
    readonly nonce: string;
    readonly sessionBindingHash: string;
    readonly signingKeyId: string;
    readonly newOwnerSecret: string;
    readonly newOwnerLegalName?: string;
  }) {
    return this.requestJson<Record<string, unknown>>('/api/transfers', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async pollOutbox(body: {
    readonly outboxId?: string;
    readonly crashAfterPhase?: 'DISPATCHING' | 'ENDORSED' | 'ORDERED';
    readonly transientOrdererFailure?: boolean;
    readonly useIdemixEndorser?: boolean;
  } = {}) {
    return this.requestJson<Record<string, unknown>>('/api/outbox/poll', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async simulateZkPresentation(body: {
    readonly audienceRole: string;
    readonly parcelId?: string;
    readonly tamperAttribute?: boolean;
    readonly leakUnauthorizedKey?: boolean;
    readonly replayNullifier?: boolean;
  }) {
    return this.requestJson<Record<string, unknown>>(
      '/api/zk/simulate-presentation',
      {
        method: 'POST',
        body: JSON.stringify(body)
      }
    );
  }

  async checkIdemixBoundary(body: {
    readonly orgMspId: string;
    readonly identityType: 'X509_MSP' | 'IDEMIX_MSP';
    readonly operation:
      | 'ENDORSE_CHAINCODE'
      | 'APPROVE_CHAINCODE_DEFINITION'
      | 'CLIENT_PRESENTATION';
  }) {
    return this.requestJson<Record<string, unknown>>('/api/zk/idemix-boundary', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async injectThreat(body: {
    readonly threatType:
      | 'REPLAY_BURST'
      | 'SHADOW_MUTATION'
      | 'CUSTODY_DESYNC'
      | 'VELOCITY_ANOMALY';
    readonly actorId: string;
    readonly parcelId?: string;
    readonly weightOverride?: number;
    readonly detail: string;
  }) {
    return this.requestJson<Record<string, unknown>>('/api/zerotrust/threats', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async submitStepUp(body: {
    readonly actorId: string;
    readonly sessionId: string;
    readonly challengeId: string;
    readonly nonce: string;
    readonly sessionBindingHash: string;
    readonly hardwareTokenAssertion: string;
  }) {
    return this.requestJson<Record<string, unknown>>('/api/zerotrust/step-up', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async recoverContainment(body: {
    readonly parcelId: string;
    readonly targetActorId: string;
    readonly custodians: readonly {
      readonly actorId: string;
      readonly sessionId: string;
      readonly challengeId: string;
      readonly nonce: string;
      readonly sessionBindingHash: string;
    }[];
    readonly reason: string;
  }) {
    return this.requestJson<Record<string, unknown>>('/api/zerotrust/recover', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async rotateKey(body: { readonly oldKeyId: string; readonly newKeyId: string }) {
    return this.requestJson<Record<string, unknown>>('/api/custody/keys/rotate', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async revokeKey(body: { readonly keyId: string; readonly reason: string }) {
    return this.requestJson<Record<string, unknown>>('/api/custody/keys/revoke', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async verifyEvidence(cid: string) {
    return this.requestJson<Record<string, unknown>>(
      `/api/evidence/${encodeURIComponent(cid)}/verify`
    );
  }

  async tamperEvidence(body: { readonly evidenceCid: string; readonly forgedContent: string }) {
    return this.requestJson<Record<string, unknown>>('/api/evidence/tamper', {
      method: 'POST',
      body: JSON.stringify(body)
    });
  }

  async anchorBlocks() {
    return this.requestJson<Record<string, unknown>>('/api/anchoring/anchor', {
      method: 'POST',
      body: JSON.stringify({})
    });
  }

  async verifyAlibi(txId: string) {
    return this.requestJson<Record<string, unknown>>('/api/anchoring/alibi', {
      method: 'POST',
      body: JSON.stringify({ txId })
    });
  }

  async verifyAuditChain() {
    return this.requestJson<Record<string, unknown>>('/api/audit/verify-chain');
  }

  async lookupDidAndVc(params: { readonly actorId?: string; readonly parcelId?: string }) {
    const qs = new URLSearchParams();
    if (params.actorId) qs.set('actorId', params.actorId);
    if (params.parcelId) qs.set('parcelId', params.parcelId);
    const query = qs.toString();
    return this.requestJson<Record<string, unknown>>(
      `/api/audit/did-vc-lookup${query ? `?${query}` : ''}`
    );
  }
}
