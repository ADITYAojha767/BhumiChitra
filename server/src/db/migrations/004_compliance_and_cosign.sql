ALTER TABLE parcels
  ADD COLUMN IF NOT EXISTS encumbrance_count INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS collateral_locked BOOLEAN NOT NULL DEFAULT FALSE,
  ADD COLUMN IF NOT EXISTS lien_holder_did TEXT,
  ADD COLUMN IF NOT EXISTS court_order_ref TEXT;

ALTER TABLE dispute_claims
  ADD COLUMN IF NOT EXISTS claim_stage TEXT NOT NULL DEFAULT 'PRESENTED'
    CHECK (claim_stage IN ('PRESENTED', 'PROCESSING', 'HANDLED', 'CANCELED'));

CREATE TABLE IF NOT EXISTS parcel_agreements (
  agreement_id TEXT PRIMARY KEY,
  parcel_id TEXT NOT NULL REFERENCES parcels(parcel_id),
  terms_json JSONB NOT NULL,
  terms_digest TEXT NOT NULL,
  party_a_id TEXT NOT NULL,
  party_a_key_id TEXT NOT NULL,
  party_a_signature TEXT,
  party_b_id TEXT NOT NULL,
  party_b_key_id TEXT NOT NULL,
  party_b_signature TEXT,
  revision INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL CHECK (
    status IN ('AWAITING_SIGNATURES', 'RATIFIED', 'INVALIDATED_ON_EDIT', 'VOIDED')
  ) DEFAULT 'AWAITING_SIGNATURES',
  updated_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_parcel_agreements_parcel
  ON parcel_agreements (parcel_id, updated_at_ms DESC);
