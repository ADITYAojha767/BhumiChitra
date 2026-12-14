CREATE TABLE IF NOT EXISTS idempotency_keys (
  scope_key TEXT PRIMARY KEY,
  method TEXT NOT NULL,
  route TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  status_code INTEGER NOT NULL,
  response_json JSONB NOT NULL,
  created_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_idempotency_created_at
  ON idempotency_keys (created_at_ms);
