import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { buildServer } from '../../server/src/app.js';
import { loadServerConfig } from '../../server/src/config.js';

describe('Production Server Static SPA Serving, Cache Headers & Clean Shutdown', () => {
  it('serves index.html, SPA routes, immutable hashed /assets/*, 404 on missing assets/API, probes, and closes cleanly', async () => {
    const tempStatic = mkdtempSync(join(tmpdir(), 'bhumi-chitra-dist-'));
    try {
      mkdirSync(join(tempStatic, 'assets'), { recursive: true });
      writeFileSync(
        join(tempStatic, 'index.html'),
        '<!doctype html><html><head><title>Bhumi Chitra</title></head><body><div id="app"></div></body></html>',
        'utf8'
      );
      writeFileSync(
        join(tempStatic, 'bhumi-chitra-logo.svg'),
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"></svg>',
        'utf8'
      );
      writeFileSync(
        join(tempStatic, 'assets', 'app-123abc.js'),
        'console.log("bhumi-chitra");',
        'utf8'
      );

      const srv = await buildServer({
        config: loadServerConfig({
          ...process.env,
          NODE_ENV: 'production',
          SERVE_STATIC_DIR: tempStatic,
          PGLITE_DATA_DIR: 'memory://',
          OUTBOX_POLL_INTERVAL_MS: '0'
        })
      });

      try {
        // 1. Root document + no-cache headers
        const rootRes = await srv.app.inject({ method: 'GET', url: '/' });
        expect(rootRes.statusCode).toBe(200);
        expect(rootRes.headers['content-type']).toContain('text/html');
        expect(rootRes.headers['cache-control']).toContain('no-cache');
        expect(rootRes.payload).toContain('Bhumi Chitra');

        // Verify locked-down CSP allows OSM/CARTO Leaflet tile hosts without broad wildcards or unsafe scripts
        const csp = String(rootRes.headers['content-security-policy'] ?? '');
        expect(csp).toContain("script-src 'self'");
        expect(csp).toContain("object-src 'none'");
        expect(csp).toContain("frame-ancestors 'none'");
        expect(csp).toContain(
          "img-src 'self' data: blob: https://*.tile.openstreetmap.org https://*.basemaps.cartocdn.com"
        );
        expect(csp).toContain(
          "connect-src 'self' https://*.tile.openstreetmap.org https://*.basemaps.cartocdn.com"
        );
        expect(csp).not.toContain("'unsafe-eval'");

        // Reject wildcard '*' or directive injection in CSP_TILE_ORIGINS
        expect(() =>
          loadServerConfig({
            ...process.env,
            PGLITE_DATA_DIR: 'memory://',
            CSP_TILE_ORIGINS: 'https://*'
          })
        ).toThrow(/Invalid CSP_TILE_ORIGINS/);

        // 2. SPA client-route fallback returns index.html
        const spaRes = await srv.app.inject({
          method: 'GET',
          url: '/records/PARCEL-KA-101'
        });
        expect(spaRes.statusCode).toBe(200);
        expect(spaRes.headers['content-type']).toContain('text/html');
        expect(spaRes.payload).toContain('Bhumi Chitra');

        // 3. Static logo crest & immutable hashed /assets/*
        const logoRes = await srv.app.inject({
          method: 'GET',
          url: '/bhumi-chitra-logo.svg'
        });
        expect(logoRes.statusCode).toBe(200);
        expect(logoRes.headers['content-type']).toContain('image/svg+xml');

        const assetRes = await srv.app.inject({
          method: 'GET',
          url: '/assets/app-123abc.js'
        });
        expect(assetRes.statusCode).toBe(200);
        expect(assetRes.headers['content-type']).toContain('application/javascript');
        expect(assetRes.headers['cache-control']).toContain('immutable');

        // 4. Missing asset & missing /api route return clean 404 JSON (not HTML fallback)
        const missingAsset = await srv.app.inject({
          method: 'GET',
          url: '/assets/missing-chunk.js'
        });
        expect(missingAsset.statusCode).toBe(404);
        expect(missingAsset.json().error).toBe('Asset not found');

        const missingApi = await srv.app.inject({
          method: 'GET',
          url: '/api/nonexistent'
        });
        expect(missingApi.statusCode).toBe(404);
        expect(missingApi.json().error).toBe('Not found');

        // 5. Health, readiness, metrics & state alongside static serving
        const health = await srv.app.inject({ method: 'GET', url: '/healthz' });
        expect(health.statusCode).toBe(200);
        expect(health.json().ok).toBe(true);
        expect(health.json().service).toBe('bhumi-chitra');

        const ready = await srv.app.inject({ method: 'GET', url: '/readyz' });
        expect(ready.statusCode).toBe(200);
        expect(ready.json().ready).toBe(true);

        const apiState = await srv.app.inject({ method: 'GET', url: '/api/state' });
        expect(apiState.statusCode).toBe(200);
        expect(apiState.json().parcels.length).toBeGreaterThanOrEqual(2);
      } finally {
        await srv.close();
      }
    } finally {
      rmSync(tempStatic, { recursive: true, force: true });
    }
  });
});
