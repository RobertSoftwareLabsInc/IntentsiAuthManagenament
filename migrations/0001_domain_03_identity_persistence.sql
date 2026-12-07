-- Domain 03 identity persistence.
-- Apply with a migration runner while connected as the schema owner.

BEGIN;

CREATE TABLE IF NOT EXISTS identity_challenges (
  ceremony_id TEXT PRIMARY KEY,
  challenge TEXT NOT NULL CHECK (length(challenge) BETWEEN 1 AND 512),
  purpose TEXT NOT NULL CHECK (purpose IN ('registration', 'authentication')),
  subject_id VARCHAR(64) NOT NULL
    CHECK (length(subject_id) > 0 AND octet_length(subject_id) <= 64),
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS identity_challenges_expires_at_idx
  ON identity_challenges (expires_at);

CREATE TABLE IF NOT EXISTS identity_credentials (
  credential_id TEXT PRIMARY KEY
    CHECK (length(credential_id) BETWEEN 1 AND 2048),
  subject_id VARCHAR(64) NOT NULL
    CHECK (length(subject_id) > 0 AND octet_length(subject_id) <= 64),
  public_key BYTEA NOT NULL CHECK (octet_length(public_key) > 0),
  counter BIGINT NOT NULL DEFAULT 0
    CHECK (counter >= 0 AND counter <= 9007199254740991),
  transports TEXT[] NOT NULL DEFAULT '{}'
    CHECK (transports <@ ARRAY['ble', 'cable', 'hybrid', 'internal', 'nfc', 'smart-card', 'usb']::TEXT[]),
  device_type TEXT NOT NULL
    CHECK (device_type IN ('singleDevice', 'multiDevice')),
  backed_up BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'revoked')),
  created_at TIMESTAMPTZ NOT NULL,
  last_used_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS identity_credentials_subject_status_idx
  ON identity_credentials (subject_id, status);

CREATE TABLE IF NOT EXISTS identity_audit_events (
  event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  event_type TEXT NOT NULL CHECK (
    event_type IN (
      'passkey.registration.completed',
      'passkey.authentication.completed',
      'passkey.revoked'
    )
  ),
  subject_id VARCHAR(64) NOT NULL
    CHECK (length(subject_id) > 0 AND octet_length(subject_id) <= 64),
  credential_id TEXT NOT NULL
    REFERENCES identity_credentials (credential_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  occurred_at TIMESTAMPTZ NOT NULL,
  metadata JSONB NOT NULL DEFAULT '{}'::JSONB
    CHECK (jsonb_typeof(metadata) = 'object'),
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS identity_audit_events_subject_time_idx
  ON identity_audit_events (subject_id, occurred_at DESC);

CREATE INDEX IF NOT EXISTS identity_audit_events_credential_time_idx
  ON identity_audit_events (credential_id, occurred_at DESC);

-- Audit is append-only. Credential changes and their audit insert share one DB transaction.
CREATE OR REPLACE FUNCTION reject_identity_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'identity_audit_events is append-only';
END;
$$;

DROP TRIGGER IF EXISTS identity_audit_events_immutable ON identity_audit_events;
CREATE TRIGGER identity_audit_events_immutable
  BEFORE UPDATE OR DELETE ON identity_audit_events
  FOR EACH ROW EXECUTE FUNCTION reject_identity_audit_mutation();

COMMIT;
