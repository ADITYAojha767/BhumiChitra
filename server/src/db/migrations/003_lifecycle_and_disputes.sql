ALTER TABLE parcels
  ADD COLUMN IF NOT EXISTS lifecycle_state TEXT NOT NULL DEFAULT 'on_sale'
    CHECK (
      lifecycle_state IN (
        'draft',
        'pending_approval',
        'on_sale',
        'contested_hold',
        'transferred',
        'voided_reversal'
      )
    ),
  ADD COLUMN IF NOT EXISTS contract_id TEXT;

ALTER TABLE offchain_evidence
  ADD COLUMN IF NOT EXISTS attachment_kind TEXT NOT NULL DEFAULT 'SURVEY_PLOT'
    CHECK (
      attachment_kind IN (
        'SURVEY_PLOT',
        'DEED_ATTACHMENT',
        'DISASTER_INSPECTION'
      )
    ),
  ADD COLUMN IF NOT EXISTS pinned BOOLEAN NOT NULL DEFAULT TRUE,
  ADD COLUMN IF NOT EXISTS pin_service TEXT NOT NULL DEFAULT 'local_pin_guard',
  ADD COLUMN IF NOT EXISTS pin_expires_at_ms BIGINT,
  ADD COLUMN IF NOT EXISTS gc_protected BOOLEAN NOT NULL DEFAULT TRUE;

CREATE TABLE IF NOT EXISTS dispute_claims (
  claim_id TEXT PRIMARY KEY,
  parcel_id TEXT NOT NULL REFERENCES parcels(parcel_id),
  contract_id TEXT NOT NULL,
  claim_type TEXT NOT NULL CHECK (
    claim_type IN (
      'BOUNDARY_DISPUTE',
      'LIEN_CLAIM',
      'TITLE_CONTEST',
      'INSPECTION_DAMAGE_CLAIM'
    )
  ),
  evidence_cid TEXT NOT NULL,
  evidence_digest TEXT NOT NULL,
  signed_timestamp_ms BIGINT NOT NULL,
  actor_id TEXT NOT NULL,
  actor_signature TEXT NOT NULL,
  status TEXT NOT NULL CHECK (
    status IN ('OPEN', 'UNDER_REVIEW', 'RESOLVED', 'VOIDED')
  ) DEFAULT 'OPEN',
  created_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dispute_claims_parcel
  ON dispute_claims (parcel_id, created_at_ms DESC);
