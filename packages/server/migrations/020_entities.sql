-- Migration 020: hosts, users and addresses (S28, docs/ARCHITECTURE.md §7.2 and §8.11).
--
-- A host or a user has a row since Centinela first had something of it, or since somebody said
-- something of it; an address only then. known_since and last_seen are of the clock of the
-- server, and seen_by is the host that brought the name first. key is the name in lower case.
-- How much risk each one has is not kept: it is worked out from its open alerts.

-- Up Migration

CREATE TABLE entities (
  tenant_id   uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  kind        text NOT NULL CHECK (kind IN ('host', 'user', 'address')),
  key         text NOT NULL CHECK (key = lower(key)),
  name        text NOT NULL,
  importance  text NOT NULL DEFAULT 'normal'
              CHECK (importance IN ('low', 'normal', 'high', 'critical')),
  owner       text CHECK (length(owner) <= 200),
  note        text CHECK (length(note) <= 1000),
  known_since timestamptz,
  last_seen   timestamptz,
  seen_by     text,
  stated_by   text,
  stated_at   timestamptz,
  PRIMARY KEY (tenant_id, kind, key),
  CHECK ((known_since IS NULL) = (last_seen IS NULL)),
  CHECK ((stated_by IS NULL) = (stated_at IS NULL)),
  CHECK (known_since IS NOT NULL OR stated_at IS NOT NULL)
);

-- Down Migration

-- An older version has no inventory: what was said of each one goes with it. The entity.update
-- and entity.import rows of audit_log stay: it is never rewritten (S14-R10).
DROP TABLE entities;
