CREATE TABLE IF NOT EXISTS schema_migrations (
  id TEXT PRIMARY KEY,
  applied_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS custody_keys (
  key_id TEXT PRIMARY KEY,
  owner_actor_id TEXT NOT NULL,
  org_msp_id TEXT NOT NULL,
  msp_identity_type TEXT NOT NULL CHECK (msp_identity_type IN ('X509_MSP', 'IDEMIX_MSP')),
  custody_role TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  public_key_pem TEXT NOT NULL,
  public_key_digest TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'ROTATED', 'EXPIRED', 'COMPROMISED_REVOKED')),
  valid_from_ms BIGINT NOT NULL,
  expires_at_ms BIGINT,
  rotated_at_ms BIGINT,
  revoked_at_ms BIGINT,
  compromised_at_ms BIGINT,
  successor_key_id TEXT,
  revocation_reason TEXT
);

CREATE TABLE IF NOT EXISTS offchain_evidence (
  evidence_cid TEXT PRIMARY KEY,
  sha256 TEXT NOT NULL,
  parcel_id TEXT NOT NULL,
  survey_boundary_hash TEXT NOT NULL,
  parcel_area_sqm DOUBLE PRECISION NOT NULL,
  deed_title_digest TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  tampered BOOLEAN NOT NULL DEFAULT FALSE,
  stored_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS parcels (
  parcel_id TEXT PRIMARY KEY,
  version INTEGER NOT NULL,
  owner_commitment TEXT NOT NULL,
  current_deed_id TEXT,
  survey_cid TEXT NOT NULL,
  payload_sha256 TEXT NOT NULL,
  lock_state TEXT NOT NULL CHECK (lock_state IN ('UNLOCKED', 'STEP_UP_REQUIRED', 'FROZEN_CONTAINMENT')) DEFAULT 'UNLOCKED',
  updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS deeds (
  deed_id TEXT PRIMARY KEY,
  parcel_id TEXT NOT NULL REFERENCES parcels(parcel_id),
  commitment_hex TEXT NOT NULL UNIQUE,
  owner_secret_hash TEXT NOT NULL,
  attribute_root TEXT NOT NULL,
  blinding_salt TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  attribute_commitments JSONB NOT NULL,
  attributes JSONB NOT NULL,
  evidence_cid TEXT NOT NULL,
  evidence_sha256 TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ACTIVE', 'TRANSFERRED', 'QUARANTINED')) DEFAULT 'ACTIVE',
  created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS spent_nullifiers (
  nullifier_hex TEXT PRIMARY KEY,
  parcel_id TEXT NOT NULL REFERENCES parcels(parcel_id),
  deed_id TEXT REFERENCES deeds(deed_id),
  commitment_hex TEXT NOT NULL,
  presentation_id TEXT NOT NULL,
  spent_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS outbox_events (
  outbox_id TEXT PRIMARY KEY,
  idempotency_key TEXT NOT NULL UNIQUE,
  parcel_id TEXT NOT NULL REFERENCES parcels(parcel_id),
  deed_id TEXT,
  payload_hash TEXT NOT NULL,
  evidence_cid TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  signing_key_id TEXT NOT NULL,
  new_owner_commitment TEXT NOT NULL,
  nullifier_hex TEXT NOT NULL,
  attempt_count INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  lease_expires_at BIGINT,
  next_retry_at BIGINT,
  worker_id TEXT,
  status TEXT NOT NULL CHECK (
    status IN (
      'PENDING',
      'DISPATCHING',
      'ENDORSED',
      'ORDERED',
      'COMMITTED',
      'RETRY_BACKOFF',
      'MVCC_CONFLICT',
      'ENDORSEMENT_REJECTED',
      'DEAD_LETTER'
    )
  ),
  read_set JSONB NOT NULL DEFAULT '[]'::jsonb,
  write_set JSONB,
  endorsements JSONB NOT NULL DEFAULT '[]'::jsonb,
  ordered_tx_id TEXT,
  committed_block_number INTEGER,
  committed_tx_id TEXT,
  last_error_code TEXT,
  last_error_detail TEXT,
  created_at_ms BIGINT NOT NULL,
  updated_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbox_poll
  ON outbox_events (status, lease_expires_at, next_retry_at, created_at_ms);

CREATE TABLE IF NOT EXISTS fabric_blocks (
  block_number INTEGER PRIMARY KEY,
  previous_block_hash TEXT NOT NULL,
  block_hash TEXT NOT NULL UNIQUE,
  data_hash TEXT NOT NULL,
  transactions JSONB NOT NULL,
  committed_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS zero_trust_sessions (
  session_id TEXT PRIMARY KEY,
  actor_id TEXT NOT NULL,
  key_id TEXT NOT NULL REFERENCES custody_keys(key_id),
  actor_role TEXT NOT NULL,
  msp_identity_type TEXT NOT NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  step_up_verified_at_ms BIGINT,
  invalidated_reason TEXT,
  created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS session_challenges (
  challenge_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL REFERENCES zero_trust_sessions(session_id),
  actor_id TEXT NOT NULL,
  nonce TEXT NOT NULL UNIQUE,
  issued_at_ms BIGINT NOT NULL,
  expires_at_ms BIGINT NOT NULL,
  consumed BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS zero_trust_risk_states (
  entity_key TEXT PRIMARY KEY,
  entity_type TEXT NOT NULL CHECK (entity_type IN ('ACTOR', 'PARCEL')),
  actor_id TEXT,
  parcel_id TEXT,
  risk_score INTEGER NOT NULL DEFAULT 0,
  containment_level TEXT NOT NULL CHECK (containment_level IN ('NOMINAL', 'WARN', 'QUARANTINE', 'AUTO_REVOKE')),
  lock_state TEXT NOT NULL DEFAULT 'UNLOCKED',
  step_up_required BOOLEAN NOT NULL DEFAULT FALSE,
  auto_revoked BOOLEAN NOT NULL DEFAULT FALSE,
  signals JSONB NOT NULL DEFAULT '[]'::jsonb,
  updated_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS revocations (
  revocation_id TEXT PRIMARY KEY,
  key_id TEXT NOT NULL REFERENCES custody_keys(key_id),
  actor_id TEXT NOT NULL,
  parcel_id TEXT,
  reason TEXT NOT NULL,
  compromised_at_ms BIGINT NOT NULL,
  revoked_at_ms BIGINT NOT NULL,
  triggered_by TEXT NOT NULL,
  dual_custodian_recovered BOOLEAN NOT NULL DEFAULT FALSE,
  recovered_by_custodians JSONB NOT NULL DEFAULT '[]'::jsonb,
  recovered_at_ms BIGINT
);

CREATE TABLE IF NOT EXISTS merkle_anchors (
  anchor_id TEXT PRIMARY KEY,
  from_block_number INTEGER NOT NULL,
  to_block_number INTEGER NOT NULL,
  block_hashes JSONB NOT NULL,
  merkle_root TEXT NOT NULL,
  prev_anchor_hash TEXT NOT NULL,
  anchor_hash TEXT NOT NULL UNIQUE,
  anchored_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  seq BIGSERIAL PRIMARY KEY,
  logical_tick BIGINT NOT NULL,
  layer TEXT NOT NULL,
  event_type TEXT NOT NULL,
  actor_id TEXT,
  parcel_id TEXT,
  prev_event_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL UNIQUE,
  payload JSONB NOT NULL,
  created_at_ms BIGINT NOT NULL
);
