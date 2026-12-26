-- Migration 022: an account for each person who uses the dashboard (S32, docs/ARCHITECTURE.md
-- §8.13 and §12.1).
--
-- The account of ADMIN_USERNAME has a row too, so that its second factor and its sessions are
-- like those of the others. Its password stays in the configuration: password_hash is null, and
-- configuration_mark says whether it is still the one of the last time. An account is disabled
-- and never deleted, because the audit log names it.

-- Up Migration

CREATE TABLE accounts (
  tenant_id          uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  id                 uuid NOT NULL,
  username           text NOT NULL,
  name               text NOT NULL DEFAULT '',
  role               text NOT NULL CHECK (role IN ('viewer', 'analyst', 'admin')),
  origin             text NOT NULL CHECK (origin IN ('configuration', 'dashboard')),
  password_hash      text,
  configuration_mark bytea,
  -- Goes up with each new password: the sessions of before are no longer good.
  password_version   integer NOT NULL DEFAULT 1,
  temporary_until    timestamptz,
  -- The secret of the codes, sealed under a key from SESSION_SECRET, and the last one used.
  second_factor      bytea,
  second_factor_step bigint,
  code_failures      integer NOT NULL DEFAULT 0,
  code_locked_until  timestamptz,
  created_at         timestamptz NOT NULL DEFAULT now(),
  created_by         text,
  last_sign_in_at    timestamptz,
  disabled_at        timestamptz,
  disabled_by        text,
  PRIMARY KEY (tenant_id, id),
  CHECK ((origin = 'configuration') = (password_hash IS NULL)),
  CHECK ((origin = 'configuration') = (configuration_mark IS NOT NULL)),
  CHECK (origin = 'dashboard' OR (role = 'admin' AND disabled_at IS NULL))
);
-- Two names that differ only in capitals are the same.
CREATE UNIQUE INDEX accounts_username_idx ON accounts (tenant_id, lower(username));
CREATE UNIQUE INDEX accounts_configuration_idx ON accounts (tenant_id) WHERE origin = 'configuration';

-- Each code signs in once and then its row is gone. They have 80 random bits: a fast hash is enough.
CREATE TABLE account_recovery_codes (
  tenant_id  uuid NOT NULL,
  account_id uuid NOT NULL,
  code_hash  bytea NOT NULL,
  PRIMARY KEY (tenant_id, account_id, code_hash),
  FOREIGN KEY (tenant_id, account_id) REFERENCES accounts (tenant_id, id) ON DELETE CASCADE
);

-- Sessions belong to an account. Everyone signs in again once.
DROP TABLE admin_sessions;
CREATE TABLE sessions (
  id_hash          bytea PRIMARY KEY,
  tenant_id        uuid NOT NULL,
  account_id       uuid NOT NULL,
  password_version integer NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  last_seen_at     timestamptz NOT NULL DEFAULT now(),
  expires_at       timestamptz NOT NULL,
  ip               inet,
  user_agent       text,
  FOREIGN KEY (tenant_id, account_id) REFERENCES accounts (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);
CREATE INDEX sessions_account_idx ON sessions (tenant_id, account_id);

-- Down Migration

-- An older version knows only the account of the configuration: the others cannot sign in and
-- their accounts are gone. The rows of audit_log that name them stay (S14-R10).
DROP TABLE sessions;
CREATE TABLE admin_sessions (
  id_hash       bytea PRIMARY KEY,
  username      text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  expires_at    timestamptz NOT NULL,
  ip            inet,
  user_agent    text,
  tenant_id     uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id)
);
CREATE INDEX admin_sessions_expires_idx ON admin_sessions (expires_at);
DROP TABLE account_recovery_codes;
DROP TABLE accounts;
