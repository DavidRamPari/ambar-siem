-- Migration 021: threat indicators (S27, docs/ARCHITECTURE.md §5.13 and §8.12).
--
-- A list of addresses, networks, domains and hashes of files that somebody calls dangerous.
-- value is written in one way, the same as what an event says is, so looking for it is comparing
-- texts byte by byte. version goes up each time that what the list has changes, and added_in is
-- the one that brought an indicator. What came after looked_version has not been looked for yet
-- among the events that were stored before it; the look_ columns say how that search goes.

-- Up Migration

CREATE TABLE indicator_lists (
  tenant_id      uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  id             uuid PRIMARY KEY,
  name           text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
  origin         text CHECK (length(origin) <= 500),
  terms          text CHECK (length(terms) <= 500),
  enabled        boolean NOT NULL DEFAULT true,
  days           integer CHECK (days > 0),
  created_by     text NOT NULL,
  created_at     timestamptz NOT NULL,
  brought_by     text NOT NULL,
  brought_at     timestamptz NOT NULL,
  addresses      integer NOT NULL DEFAULT 0,
  domains        integer NOT NULL DEFAULT 0,
  files          integer NOT NULL DEFAULT 0,
  version        integer NOT NULL DEFAULT 0,
  matches        bigint NOT NULL DEFAULT 0,
  last_match     timestamptz,
  looked_version integer NOT NULL DEFAULT 0,
  look_state     text CHECK (look_state IN ('running', 'done', 'too-many', 'failed')),
  look_from      timestamptz,
  look_to        timestamptz,
  look_done      timestamptz,
  look_events    bigint NOT NULL DEFAULT 0,
  look_found     bigint NOT NULL DEFAULT 0
);
-- Two lists with the same name could not be told apart in an alert.
CREATE UNIQUE INDEX indicator_lists_name ON indicator_lists (tenant_id, lower(name));

CREATE TABLE indicators (
  list_id    uuid NOT NULL REFERENCES indicator_lists (id) ON DELETE CASCADE,
  kind       text COLLATE "C" NOT NULL CHECK (kind IN ('address', 'domain', 'file')),
  value      text COLLATE "C" NOT NULL,
  note       text,
  link       text,
  added_in   integer NOT NULL,
  added_at   timestamptz NOT NULL,
  expires_at timestamptz,
  PRIMARY KEY (list_id, kind, value)
);
CREATE INDEX indicators_value ON indicators (value);
CREATE INDEX indicators_expires ON indicators (list_id, expires_at) WHERE expires_at IS NOT NULL;

-- Down Migration

-- An older version knows no lists. The events that had something of one still say it, and their
-- alerts stay, with the indicators.* rows of audit_log: it is never rewritten (S14-R10).
DROP TABLE indicators;
DROP TABLE indicator_lists;
