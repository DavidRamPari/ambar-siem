-- Migration 028: the chain of what was done (S41, docs/ARCHITECTURE.md §8.19).
--
-- One link for each row of audit_log and of case_entries, in the order in which they were
-- written. A link has a seal of what its row says and of the link before it, made with a key that
-- is not in the database, so a row that somebody changed, took away or put in by hand shows.

-- Up Migration

CREATE TABLE record_links (
  tenant_id uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  link      bigint NOT NULL CHECK (link > 0),
  kind      text NOT NULL CHECK (kind IN ('audit', 'case')),
  -- Without a foreign key: a link whose row is gone is what has to be seen.
  row_id    uuid NOT NULL,
  -- The rows that were there before the first link are older than their links.
  linked_at timestamptz(3) NOT NULL,
  seal      bytea NOT NULL CHECK (octet_length(seal) = 32),
  PRIMARY KEY (tenant_id, link),
  UNIQUE (tenant_id, kind, row_id)
);

-- Down Migration

-- The rows of audit_log and of case_entries stay as they are.
DROP TABLE record_links;
