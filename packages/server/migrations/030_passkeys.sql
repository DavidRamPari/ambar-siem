-- Migration 030: passkeys, and where an account is signed in (S40, docs/ARCHITECTURE.md §8.21
-- and §12.3).

-- Up Migration

-- The public half of each one. With all of this table nobody can sign in.
CREATE TABLE passkeys (
  tenant_id        uuid NOT NULL,
  id               uuid NOT NULL,
  account_id       uuid NOT NULL,
  name             text NOT NULL,
  -- How the browser calls it. The device chose it at random.
  credential_id    bytea NOT NULL UNIQUE CHECK (octet_length(credential_id) BETWEEN 1 AND 1023),
  public_key       bytea NOT NULL,
  algorithm        integer NOT NULL CHECK (algorithm IN (-7, -8, -257)),
  -- The address of the dashboard where it was made, which is the only one where it works.
  origin           text NOT NULL,
  sign_count       bigint NOT NULL CHECK (sign_count >= 0),
  synced           boolean NOT NULL,
  -- Like a session and a key, it is only good with the password of then.
  password_version integer NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  last_used_at     timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, account_id) REFERENCES accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX passkeys_account_idx ON passkeys (tenant_id, account_id);

-- What a passkey signed already, until it is too old to be sent again.
CREATE TABLE spent_challenges (
  hash       bytea PRIMARY KEY CHECK (octet_length(hash) = 32),
  expires_at timestamptz NOT NULL
);
CREATE INDEX spent_challenges_expiry_idx ON spent_challenges (expires_at);

-- To end one of them without saying the hash of its cookie, and to know how it began.
ALTER TABLE sessions
  ADD COLUMN id uuid NOT NULL DEFAULT gen_random_uuid(),
  ADD COLUMN signed_in_with text NOT NULL DEFAULT 'password'
    CHECK (signed_in_with IN ('password', 'passkey'));
CREATE UNIQUE INDEX sessions_id_idx ON sessions (id);

-- Down Migration

-- Whoever signed in with a passkey stays signed in until their session ends.
DROP INDEX sessions_id_idx;
ALTER TABLE sessions DROP COLUMN signed_in_with, DROP COLUMN id;
DROP TABLE spent_challenges;
DROP TABLE passkeys;
