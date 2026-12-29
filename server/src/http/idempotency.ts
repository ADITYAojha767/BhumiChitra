import type { FastifyReply, FastifyRequest } from 'fastify';
import { sha256Canonical } from '../crypto/realCrypto.js';
import type { DatabasePool } from '../db/dbPool.js';
import type { RuntimeTelemetryCounters } from '../telemetry/runtimeCounters.js';

export function extractIdempotencyKey(
  req: FastifyRequest,
  fallbackBodyKey?: string
): string | null {
  const headerVal = req.headers['idempotency-key'];
  const headerKey =
    typeof headerVal === 'string'
      ? headerVal.trim()
      : Array.isArray(headerVal)
        ? headerVal[0]?.trim()
        : undefined;
  const candidate = headerKey || fallbackBodyKey?.trim();
  return candidate && candidate.length > 0 ? candidate : null;
}

export async function withRouteIdempotency<T extends Record<string, unknown>>(
  pool: DatabasePool,
  req: FastifyRequest,
  reply: FastifyReply,
  route: string,
  idemKey: string | null,
  exec: () => Promise<{ readonly statusCode: number; readonly body: T }>,
  counters?: RuntimeTelemetryCounters
): Promise<T | { readonly error: string }> {
  if (!idemKey) {
    const out = await exec();
    if (out.statusCode !== 200) {
      reply.code(out.statusCode);
    }
    return out.body;
  }

  const scopeKey = `${req.method}:${route}:${idemKey}`;
  const requestHash = sha256Canonical({
    method: req.method,
    route,
    body: req.body ?? null
  });

  const existingRes = await pool.query<{
    request_hash: string;
    status_code: number;
    response_json: T;
  }>(
    'SELECT request_hash, status_code, response_json FROM idempotency_keys WHERE scope_key = $1',
    [scopeKey]
  );

  const existing = existingRes.rows[0];
  if (existing) {
    if (existing.request_hash !== requestHash) {
      if (counters) counters.idempotencyConflictsTotal += 1;
      reply.header('X-Idempotency-Key', idemKey);
      reply.code(409);
      return {
        error: `ERR_IDEMPOTENCY_KEY_REUSED_WITH_DIFFERENT_PAYLOAD: ${idemKey}`
      };
    }
    if (counters) counters.idempotencyReplaysTotal += 1;
    reply.header('X-Idempotency-Key', idemKey);
    reply.header('X-Idempotent-Replay', 'true');
    reply.code(Number(existing.status_code));
    return existing.response_json;
  }

  const out = await exec();
  await pool.query(
    `INSERT INTO idempotency_keys
      (scope_key, method, route, request_hash, status_code, response_json, created_at_ms)
     VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7)
     ON CONFLICT (scope_key) DO NOTHING`,
    [
      scopeKey,
      req.method,
      route,
      requestHash,
      out.statusCode,
      JSON.stringify(out.body),
      Date.now()
    ]
  );

  if (out.statusCode !== 200) {
    reply.code(out.statusCode);
  }
  return out.body;
}
