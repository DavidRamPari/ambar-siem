-- Migration 031: signing in with the provider of the organization (S40, docs/ARCHITECTURE.md
-- §8.22 and §12.4).

-- Up Migration

-- With whom of the provider each account opens: one each, and nobody opens two.
CREATE TABLE account_identities (
  tenant_id        uuid NOT NULL,
  account_id       uuid NOT NULL,
  issuer           text NOT NULL,
  -- How the provider calls that person. An address can change, and be of somebody else later.
  subject          text NOT NULL,
  shown_as         text NOT NULL,
  -- Like a passkey and a key, it is only good with the password of then.
  password_version integer NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  last_used_at     timestamptz,
  PRIMARY KEY (tenant_id, account_id),
  UNIQUE (tenant_id, issuer, subject),
  FOREIGN KEY (tenant_id, account_id) REFERENCES accounts (tenant_id, id) ON DELETE CASCADE
);

ALTER TABLE sessions
  DROP CONSTRAINT sessions_signed_in_with_check,
  ADD CONSTRAINT sessions_signed_in_with_check
    CHECK (signed_in_with IN ('password', 'passkey', 'provider'));

-- Down Migration

-- An older version does not know how these began.
DELETE FROM sessions WHERE signed_in_with = 'provider';
ALTER TABLE sessions
  DROP CONSTRAINT sessions_signed_in_with_check,
  ADD CONSTRAINT sessions_signed_in_with_check CHECK (signed_in_with IN ('password', 'passkey'));
DROP TABLE account_identities;
