-- Migration 029: keys for programs (S41, docs/ARCHITECTURE.md §8.20 and §12.2).
--
-- A key asks the API in the name of an account. Like a session, it is only good with the password
-- that the account had when it was made.

-- Up Migration

CREATE TABLE api_keys (
  tenant_id        uuid NOT NULL,
  id               uuid NOT NULL,
  account_id       uuid NOT NULL,
  name             text NOT NULL,
  -- SHA-256 of 256 random bits: there is nothing to guess, so a slow hash adds nothing.
  key_hash         bytea NOT NULL UNIQUE CHECK (octet_length(key_hash) = 32),
  prefix           text NOT NULL,
  role             text NOT NULL CHECK (role IN ('viewer', 'analyst')),
  password_version integer NOT NULL,
  created_at       timestamptz NOT NULL,
  expires_at       timestamptz NOT NULL CHECK (expires_at > created_at),
  last_used_at     timestamptz,
  revoked_at       timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, account_id) REFERENCES accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX api_keys_account_idx ON api_keys (tenant_id, account_id);

-- Down Migration

-- The rows of audit_log that name them stay.
DROP TABLE api_keys;
