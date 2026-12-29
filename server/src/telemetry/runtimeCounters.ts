export interface RuntimeTelemetryCounters {
  rateLimitRejectionsTotal: number;
  pdpThrottledTotal: number;
  idempotencyReplaysTotal: number;
  idempotencyConflictsTotal: number;
}

export function createRuntimeCounters(): RuntimeTelemetryCounters {
  return {
    rateLimitRejectionsTotal: 0,
    pdpThrottledTotal: 0,
    idempotencyReplaysTotal: 0,
    idempotencyConflictsTotal: 0
  };
}
