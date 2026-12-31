import { existsSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { parseAes256KeyHex } from './crypto/realCrypto.js';

/**
 * NON-PRODUCTION / LOCAL-DEV FALLBACK KEY ONLY.
 * Override with EVIDENCE_ENCRYPTION_KEY_HEX (64 hex chars) in staging/production.
 */
export const NON_PROD_LOCAL_DEV_EVIDENCE_KEY_HEX =
  '4b68756d694368697472614e6f6e50726f644465764b65793230323641455321';

export const DEFAULT_CSP_TILE_ORIGINS: readonly string[] = [
  'https://*.tile.openstreetmap.org',
  'https://*.basemaps.cartocdn.com'
];

export interface ServerConfig {
  readonly port: number;
  readonly host: string;
  readonly databaseUrl: string | null;
  readonly pgliteDataDir: string;
  readonly outboxPollIntervalMs: number;
  readonly outboxBatchSize: number;
  readonly outboxWorkerConcurrency: number;
  readonly outboxJitterMs: number;
  readonly rateLimitMaxRequests: number;
  readonly rateLimitTimeWindow: string | number;
  readonly rateLimitWindowMs: number;
  readonly probeRateLimitMax: number;
  readonly probeRateLimitTimeWindow: string | number;
  readonly serveStaticDir: string | null;
  readonly seedDemoData: boolean;
  readonly logRequests: boolean;
  readonly cspTileOrigins: readonly string[];
  readonly cspConnectSrcExtra: readonly string[];
  readonly corsAllowedOrigins: readonly string[];
  readonly allowAllVercelPreviews: boolean;
  readonly evidenceEncryptionKeyHex: string;
  readonly evidenceEncryptionKeySource: 'env' | 'non_prod_local_dev_fallback';
  readonly adapterTimeoutMs: number;
  readonly ledgerMode: 'local_postgres' | 'fabric_gateway';
  readonly fabricGateway: {
    readonly enabled: boolean;
    readonly peerEndpoint: string;
    readonly channelName: string;
    readonly chaincodeName: string;
    readonly mspId: string;
    readonly tlsCertPath: string | null;
  };
  readonly evidenceMode: 'local_cas' | 'ipfs_http';
  readonly ipfsApiUrl: string | null;
  readonly ipfsStrict: boolean;
}

function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
  name: string,
  allowZero = false
): number {
  const trimmed = raw?.trim();
  if (trimmed === undefined || trimmed === '') {
    return fallback;
  }
  const val = Number(trimmed);
  if (!Number.isInteger(val) || (allowZero ? val < 0 : val <= 0)) {
    throw new Error(`Invalid ${name}: ${raw}`);
  }
  return val;
}

const VALID_CSP_ORIGIN_RE =
  /^https:\/\/(?:\*\.)?[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?::\d{1,5})?$|^http:\/\/(?:127\.0\.0\.1|localhost)(?::\d{1,5})?$/;

function parseCspOrigins(
  raw: string | undefined,
  fallback: readonly string[],
  name: string
): readonly string[] {
  const trimmed = raw?.trim();
  if (trimmed === undefined || trimmed === '') {
    return fallback;
  }
  const tokens = trimmed.split(/[\s,]+/).filter(Boolean);
  for (const token of tokens) {
    if (!VALID_CSP_ORIGIN_RE.test(token)) {
      throw new Error(
        `Invalid ${name} entry '${token}': wildcards (*), quotes, and unsafe schemes are forbidden.`
      );
    }
  }
  return tokens;
}

function parseCsvOrigins(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim().replace(/\/+$/, ''))
    .filter(Boolean);
}

export function loadServerConfig(
  env: NodeJS.ProcessEnv = process.env
): ServerConfig {
  const isVitest = Boolean(env.VITEST || env.NODE_ENV === 'test');
  const fabricEnabled = env.FABRIC_GATEWAY_ENABLED === 'true';
  const ipfsApiUrl = env.IPFS_API_URL?.trim() || null;
  const envKeyHex = env.EVIDENCE_ENCRYPTION_KEY_HEX?.trim() || null;

  const evidenceEncryptionKeyHex =
    envKeyHex ?? NON_PROD_LOCAL_DEV_EVIDENCE_KEY_HEX;
  parseAes256KeyHex(evidenceEncryptionKeyHex);

  const adapterTimeoutMs = parsePositiveInt(
    env.ADAPTER_TIMEOUT_MS,
    5_000,
    'ADAPTER_TIMEOUT_MS'
  );

  const pgliteDataDir =
    env.PGLITE_DATA_DIR?.trim() ||
    (isVitest ? 'memory://' : '.data/bhumi-chitra-pg');

  if (!env.DATABASE_URL?.trim() && pgliteDataDir !== 'memory://') {
    mkdirSync(dirname(resolve(pgliteDataDir)), { recursive: true });
  }

  const outboxPollIntervalMs = parsePositiveInt(
    env.OUTBOX_POLL_INTERVAL_MS,
    isVitest ? 0 : 1_500,
    'OUTBOX_POLL_INTERVAL_MS',
    true
  );

  const outboxBatchSize = parsePositiveInt(
    env.OUTBOX_BATCH_SIZE,
    10,
    'OUTBOX_BATCH_SIZE'
  );

  const outboxWorkerConcurrency = parsePositiveInt(
    env.OUTBOX_WORKER_CONCURRENCY,
    4,
    'OUTBOX_WORKER_CONCURRENCY'
  );

  const outboxJitterMs = parsePositiveInt(
    env.OUTBOX_JITTER_MS,
    isVitest ? 0 : 250,
    'OUTBOX_JITTER_MS',
    true
  );

  const rateLimitMaxRequests = parsePositiveInt(
    env.RATE_LIMIT_MAX_REQUESTS,
    120,
    'RATE_LIMIT_MAX_REQUESTS'
  );

  const rateLimitWindowMs = parsePositiveInt(
    env.RATE_LIMIT_WINDOW_MS,
    60_000,
    'RATE_LIMIT_WINDOW_MS'
  );

  const rawRateLimitTimeWindow = env.RATE_LIMIT_TIME_WINDOW?.trim();
  const rateLimitTimeWindow: string | number = rawRateLimitTimeWindow
    ? rawRateLimitTimeWindow
    : env.RATE_LIMIT_WINDOW_MS?.trim()
      ? rateLimitWindowMs
      : '1 minute';

  const probeRateLimitMax = parsePositiveInt(
    env.PROBE_RATE_LIMIT_MAX,
    600,
    'PROBE_RATE_LIMIT_MAX',
    true
  );

  const probeRateLimitTimeWindow: string | number =
    env.PROBE_RATE_LIMIT_TIME_WINDOW?.trim() || '1 minute';

  const cspTileOrigins = parseCspOrigins(
    env.CSP_TILE_ORIGINS,
    DEFAULT_CSP_TILE_ORIGINS,
    'CSP_TILE_ORIGINS'
  );

  const cspConnectSrcExtra = parseCspOrigins(
    env.CSP_CONNECT_SRC_EXTRA,
    [],
    'CSP_CONNECT_SRC_EXTRA'
  );

  const corsAllowedOrigins = Array.from(
    new Set([
      ...parseCsvOrigins(env.CORS_ORIGIN),
      ...parseCsvOrigins(env.ALLOWED_ORIGINS)
    ])
  );
  const allowAllVercelPreviews = env.ALLOW_ALL_VERCEL_PREVIEWS === 'true';

  const rawStaticDir = env.SERVE_STATIC_DIR?.trim();
  let serveStaticDir: string | null = null;
  if (rawStaticDir === 'none' || rawStaticDir === 'false') {
    serveStaticDir = null;
  } else if (rawStaticDir) {
    serveStaticDir = resolve(rawStaticDir);
  } else if (!isVitest && existsSync(resolve(process.cwd(), 'dist/index.html'))) {
    serveStaticDir = resolve(process.cwd(), 'dist');
  }

  return {
    port: Number(env.PORT || 3001),
    host: env.HOST || '127.0.0.1',
    databaseUrl: env.DATABASE_URL?.trim() || null,
    pgliteDataDir,
    outboxPollIntervalMs,
    outboxBatchSize,
    outboxWorkerConcurrency,
    outboxJitterMs,
    rateLimitMaxRequests,
    rateLimitTimeWindow,
    rateLimitWindowMs,
    probeRateLimitMax,
    probeRateLimitTimeWindow,
    serveStaticDir,
    seedDemoData: env.SEED_DEMO_DATA === 'true',
    logRequests: env.LOG_REQUESTS === 'true',
    cspTileOrigins,
    cspConnectSrcExtra,
    corsAllowedOrigins,
    allowAllVercelPreviews,
    evidenceEncryptionKeyHex,
    evidenceEncryptionKeySource: envKeyHex
      ? 'env'
      : 'non_prod_local_dev_fallback',
    adapterTimeoutMs,
    ledgerMode: fabricEnabled ? 'fabric_gateway' : 'local_postgres',
    fabricGateway: {
      enabled: fabricEnabled,
      peerEndpoint: env.FABRIC_PEER_ENDPOINT?.trim() || 'localhost:7051',
      channelName: env.FABRIC_CHANNEL_NAME?.trim() || 'bhumichannel',
      chaincodeName: env.FABRIC_CHAINCODE_NAME?.trim() || 'landregistrycc',
      mspId: env.FABRIC_MSP_ID?.trim() || 'RegistrarOrgMSP',
      tlsCertPath: env.FABRIC_TLS_CERT_PATH?.trim() || null
    },
    evidenceMode: ipfsApiUrl ? 'ipfs_http' : 'local_cas',
    ipfsApiUrl,
    ipfsStrict: env.IPFS_STRICT === 'true'
  };
}
