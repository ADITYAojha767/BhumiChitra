import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile, stat } from 'node:fs/promises';
import { extname, resolve, sep } from 'node:path';
import cors from '@fastify/cors';
import Fastify, { type FastifyInstance } from 'fastify';
import {
  IpfsHttpEvidenceAdapter,
  LocalContentAddressedStore,
  type EvidenceStorageAdapter
} from './adapters/evidenceStorageAdapter.js';
import {
  FabricGatewayLedgerAdapter,
  LocalPostgresLedgerAdapter,
  type LedgerClientAdapter
} from './adapters/ledgerAdapter.js';
import { loadServerConfig, type ServerConfig } from './config.js';
import { createDatabasePool, type DatabasePool } from './db/dbPool.js';
import { runMigrations } from './db/migrator.js';
import { seedDemoData } from './db/seedDemoData.js';
import { PgOutboxRelayWorker } from './fabric/outboxWorker.js';
import { registerApiRoutes } from './routes/apiRoutes.js';
import { seedBackendGenesis, type SeededBackendContext } from './seed/bootstrap.js';
import { createRuntimeCounters } from './telemetry/runtimeCounters.js';

export interface BuiltServer {
  readonly app: FastifyInstance;
  readonly pool: DatabasePool;
  readonly ledger: LedgerClientAdapter;
  readonly evidence: EvidenceStorageAdapter;
  readonly seed: SeededBackendContext;
  readonly config: ServerConfig;
  close(): Promise<void>;
}

const MIME_TYPES: Readonly<Record<string, string>> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.webp': 'image/webp',
  '.woff2': 'font/woff2',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.ico': 'image/x-icon'
};

export function buildContentSecurityPolicy(config: ServerConfig): string {
  const imgSources = Array.from(
    new Set(["'self'", 'data:', 'blob:', ...config.cspTileOrigins])
  ).join(' ');
  const connectSources = Array.from(
    new Set(["'self'", ...config.cspTileOrigins, ...config.cspConnectSrcExtra])
  ).join(' ');
  return [
    "default-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    `img-src ${imgSources}`,
    `connect-src ${connectSources}`
  ].join('; ');
}

export async function buildServer(opts?: {
  readonly config?: ServerConfig;
  readonly pool?: DatabasePool;
  readonly nowMs?: number;
}): Promise<BuiltServer> {
  const startedAtMs = Date.now();
  const config = opts?.config ?? loadServerConfig();
  const pool =
    opts?.pool ??
    createDatabasePool({
      databaseUrl: config.databaseUrl,
      pgliteDataDir: config.pgliteDataDir
    });

  await runMigrations(pool);

  const evidence: EvidenceStorageAdapter = config.ipfsApiUrl
    ? new IpfsHttpEvidenceAdapter(config.ipfsApiUrl, pool, {
        encryptionKeyHex: config.evidenceEncryptionKeyHex,
        timeoutMs: config.adapterTimeoutMs
      })
    : new LocalContentAddressedStore(pool, {
        encryptionKeyHex: config.evidenceEncryptionKeyHex
      });

  const ledger: LedgerClientAdapter = config.fabricGateway.enabled
    ? new FabricGatewayLedgerAdapter(
        {
          ...config.fabricGateway,
          timeoutMs: config.adapterTimeoutMs
        },
        pool
      )
    : new LocalPostgresLedgerAdapter(pool);

  const seed = await seedBackendGenesis(
    pool,
    evidence,
    opts?.nowMs,
    config.pgliteDataDir
  );

  if (config.seedDemoData) {
    await seedDemoData(pool, evidence, seed, { nowMs: opts?.nowMs });
  }

  const app = Fastify({
    logger: config.logRequests,
    genReqId: (req) => {
      const incoming = req.headers['x-request-id'];
      if (typeof incoming === 'string' && incoming.trim().length > 0) {
        return incoming.trim().slice(0, 64);
      }
      return randomUUID();
    }
  });
  await app.register(cors, { origin: true });

  // Security headers, locked-down CSP (Leaflet OSM/CARTO tile allowlist), and X-Request-Id
  const cspHeader = buildContentSecurityPolicy(config);
  app.addHook('onSend', async (req, reply) => {
    reply.header('X-Request-Id', req.id);
    reply.header('Content-Security-Policy', cspHeader);
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'strict-origin-when-cross-origin');
    reply.header('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
    reply.header('Cross-Origin-Resource-Policy', 'same-origin');
  });

  // Per-IP / route sliding-window rate limiter (bypasses health/ready/metrics probes)
  const counters = createRuntimeCounters();
  const rateWindows = new Map<string, { count: number; resetAtMs: number }>();
  app.addHook('onRequest', async (req, reply) => {
    const urlPath = (req.url || '/').split('?')[0] || '/';
    if (urlPath === '/healthz' || urlPath === '/readyz' || urlPath === '/metrics') {
      return;
    }
    const now = Date.now();
    if (rateWindows.size > 4096) {
      for (const [k, v] of rateWindows.entries()) {
        if (v.resetAtMs <= now) rateWindows.delete(k);
      }
    }
    const bucketKey = `${req.ip || 'local'}:${req.method}:${urlPath}`;
    let entry = rateWindows.get(bucketKey);
    if (!entry || entry.resetAtMs <= now) {
      entry = { count: 0, resetAtMs: now + config.rateLimitWindowMs };
      rateWindows.set(bucketKey, entry);
    }
    entry.count += 1;
    const remaining = Math.max(0, config.rateLimitMaxRequests - entry.count);
    reply.header('X-RateLimit-Limit', String(config.rateLimitMaxRequests));
    reply.header('X-RateLimit-Remaining', String(remaining));

    if (entry.count > config.rateLimitMaxRequests) {
      counters.rateLimitRejectionsTotal += 1;
      const retrySec = Math.max(1, Math.ceil((entry.resetAtMs - now) / 1000));
      reply.header('Retry-After', String(retrySec));
      reply.code(429).send({
        error: 'ERR_RATE_LIMIT_EXCEEDED',
        retryAfterSeconds: retrySec,
        requestId: req.id
      });
      return reply;
    }
  });

  if (config.logRequests) {
    app.addHook('onResponse', async (req, reply) => {
      req.log.info(
        {
          requestId: req.id,
          method: req.method,
          url: req.url,
          statusCode: reply.statusCode
        },
        'http_request_completed'
      );
    });
  }

  registerApiRoutes(app, { pool, ledger, evidence, seed, counters, startedAtMs });

  // Serve built frontend static assets in single-container production deployments
  if (config.serveStaticDir && existsSync(config.serveStaticDir)) {
    const staticRoot = resolve(config.serveStaticDir);
    const tryServeFile = async (relPath: string): Promise<{ buf: Buffer; mime: string } | null> => {
      const cleanRel = relPath.replace(/^\/+/, '');
      const fullPath = resolve(staticRoot, cleanRel);
      if (!fullPath.startsWith(staticRoot + sep) && fullPath !== staticRoot) {
        return null;
      }
      if (!existsSync(fullPath)) return null;
      const st = await stat(fullPath);
      if (!st.isFile()) return null;
      const mime = MIME_TYPES[extname(fullPath)] ?? 'application/octet-stream';
      return { buf: await readFile(fullPath), mime };
    };

    app.get('/*', async (req, reply) => {
      const urlPath = (req.url || '/').split('?')[0] || '/';
      if (urlPath.startsWith('/api/') || urlPath === '/api') {
        reply.code(404);
        return { error: 'Not found', requestId: req.id };
      }
      const direct =
        urlPath === '/' ? await tryServeFile('index.html') : await tryServeFile(urlPath);
      if (direct) {
        if (urlPath.startsWith('/assets/')) {
          reply.header('Cache-Control', 'public, max-age=31536000, immutable');
        } else if (urlPath === '/' || urlPath === '/index.html') {
          reply.header('Cache-Control', 'no-cache, no-store, must-revalidate');
        } else {
          reply.header('Cache-Control', 'public, max-age=3600');
        }
        reply.type(direct.mime);
        return direct.buf;
      }
      if (urlPath.startsWith('/assets/') || extname(urlPath) !== '') {
        reply.code(404);
        return { error: 'Asset not found', requestId: req.id };
      }
      const fallback = await tryServeFile('index.html');
      if (fallback) {
        reply.header('Cache-Control', 'no-cache, no-store, must-revalidate');
        reply.type(fallback.mime);
        return fallback.buf;
      }
      reply.code(404);
      return { error: 'Not found' };
    });
  }

  // Lifecycle-managed bounded batch background PgOutboxRelayWorker with clean drain
  let relayTimer: ReturnType<typeof setInterval> | null = null;
  let activeRelayPromise: Promise<unknown> | null = null;
  let stopped = false;

  if (config.outboxPollIntervalMs > 0) {
    const bgWorker = new PgOutboxRelayWorker({
      workerId: 'bg-outbox-relay',
      jitterMs: config.outboxJitterMs
    });
    relayTimer = setInterval(() => {
      if (stopped || activeRelayPromise !== null) return;
      activeRelayPromise = bgWorker
        .pollBatch(pool, ledger, {
          batchSize: config.outboxBatchSize,
          concurrency: config.outboxWorkerConcurrency,
          faults: { endorsers: seed.endorsers }
        })
        .catch(() => {
          // Errors are recorded directly to outbox_events / audit_events
        })
        .finally(() => {
          activeRelayPromise = null;
        });
    }, config.outboxPollIntervalMs);
    relayTimer.unref();
  }

  return {
    app,
    pool,
    ledger,
    evidence,
    seed,
    config,
    async close() {
      stopped = true;
      if (relayTimer) {
        clearInterval(relayTimer);
        relayTimer = null;
      }
      if (activeRelayPromise) {
        await activeRelayPromise.catch(() => undefined);
      }
      await app.close();
      await pool.close();
    }
  };
}
