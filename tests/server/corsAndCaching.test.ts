import { afterEach, describe, expect, it, vi } from 'vitest';
import { buildServer, isAllowedCorsOrigin, type BuiltServer } from '../../server/src/app.js';
import { loadServerConfig } from '../../server/src/config.js';
import {
  BhumiChitraBackendClient,
  normalizeApiBaseUrl
} from '../../src/api/backendClient.js';

describe('CORS Origin Allowlist, No-Store API Caching & Frontend Client Normalization', () => {
  const servers: BuiltServer[] = [];

  afterEach(async () => {
    vi.unstubAllGlobals();
    while (servers.length > 0) {
      const s = servers.pop();
      if (s) await s.close();
    }
  });

  it('allows Vercel production, preview regex, localhost:5173, and CORS_ORIGIN / ALLOWED_ORIGINS while setting no-store and CORP cross-origin headers', async () => {
    const cfg = loadServerConfig({
      ...process.env,
      PGLITE_DATA_DIR: 'memory://',
      OUTBOX_POLL_INTERVAL_MS: '0',
      CORS_ORIGIN: 'https://portal.bhumi.example',
      ALLOWED_ORIGINS: 'https://staging.bhumi.example/'
    });

    expect(isAllowedCorsOrigin('https://bhumi-chitra.vercel.app', cfg)).toBe(true);
    expect(
      isAllowedCorsOrigin('https://bhumi-chitra-git-main-team.vercel.app', cfg)
    ).toBe(true);
    expect(isAllowedCorsOrigin('http://localhost:5173', cfg)).toBe(true);
    expect(isAllowedCorsOrigin('https://portal.bhumi.example', cfg)).toBe(true);
    expect(isAllowedCorsOrigin('https://staging.bhumi.example', cfg)).toBe(true);
    expect(isAllowedCorsOrigin('https://untrusted.example.com', cfg)).toBe(false);

    const srv = await buildServer({ config: cfg });
    servers.push(srv);

    const previewOrigin = 'https://bhumi-chitra-9f4a21c.vercel.app';
    const preflight = await srv.app.inject({
      method: 'OPTIONS',
      url: '/api/state?role=REGISTRAR',
      headers: {
        origin: previewOrigin,
        'access-control-request-method': 'GET',
        'access-control-request-headers': 'content-type,idempotency-key'
      }
    });
    expect(preflight.statusCode).toBe(204);
    expect(preflight.headers['access-control-allow-origin']).toBe(previewOrigin);
    expect(preflight.headers['access-control-allow-credentials']).toBe('true');

    const stateRes = await srv.app.inject({
      method: 'GET',
      url: '/api/state?role=REGISTRAR',
      headers: { origin: 'https://bhumi-chitra.vercel.app' }
    });
    expect(stateRes.statusCode).toBe(200);
    expect(stateRes.headers['access-control-allow-origin']).toBe(
      'https://bhumi-chitra.vercel.app'
    );
    expect(stateRes.headers['cache-control']).toBe(
      'no-store, no-cache, must-revalidate, max-age=0'
    );
    expect(stateRes.headers['pragma']).toBe('no-cache');
    expect(stateRes.headers['cross-origin-resource-policy']).toBe('cross-origin');

    const blockedRes = await srv.app.inject({
      method: 'GET',
      url: '/api/health',
      headers: { origin: 'https://evil-attacker.example' }
    });
    expect(blockedRes.statusCode).toBe(200);
    expect(blockedRes.headers['access-control-allow-origin']).toBeUndefined();
    expect(blockedRes.headers['cache-control']).toContain('no-store');
  });

  it('normalizes VITE_API_BASE_URL safely and sends cache: no-store while validating res.ok and JSON payloads in BhumiChitraBackendClient', async () => {
    expect(normalizeApiBaseUrl('')).toBe('');
    expect(normalizeApiBaseUrl('  bhumichitra-production.up.railway.app/  ')).toBe(
      'https://bhumichitra-production.up.railway.app'
    );
    expect(normalizeApiBaseUrl('https://bhumichitra-production.up.railway.app///')).toBe(
      'https://bhumichitra-production.up.railway.app'
    );
    expect(normalizeApiBaseUrl('localhost:3001/')).toBe('http://localhost:3001');

    const client = new BhumiChitraBackendClient(
      'bhumichitra-production.up.railway.app/'
    );
    expect(client.getBaseUrl()).toBe(
      'https://bhumichitra-production.up.railway.app'
    );

    const fetchMock = vi.fn().mockResolvedValueOnce({
      ok: false,
      status: 304,
      text: async () => ''
    });
    vi.stubGlobal('fetch', fetchMock);

    await expect(client.getState('REGISTRAR')).rejects.toThrow(/304/);
    expect(fetchMock).toHaveBeenCalledWith(
      'https://bhumichitra-production.up.railway.app/api/state?role=REGISTRAR',
      expect.objectContaining({ cache: 'no-store' })
    );

    fetchMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ missingParcels: true })
    });
    await expect(client.getState('REGISTRAR')).rejects.toThrow(
      /Failed to fetch valid backend state/
    );
  });
});
