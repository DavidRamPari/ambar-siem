-- Migration 041: what left the server stuck (S74, ARCHITECTURE §7.9).
--
-- A line that is never read to its end, or an event that the rules never finish with, stopped the
-- server until somebody started it again, and whoever sends tries again with the same. Now another
-- thread writes down here which one it was, and the server that starts does not touch it.

-- Up Migration

CREATE TABLE set_aside (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  tenant_id uuid NOT NULL,
  -- Another version may read it well, so it is only known to the one that did not.
  version text NOT NULL,
  -- Empty when it was neither a line nor an event.
  source text NOT NULL,
  host text NOT NULL,
  -- A line: how long it is, the SHA-256 of its first 64 KB and how it begins.
  length integer,
  digest text,
  sample text,
  -- An event, which is stored and which the rules did not finish looking at.
  event_id uuid,
  at timestamptz NOT NULL,
  CHECK ((digest IS NULL) = (length IS NULL) AND (digest IS NULL) = (sample IS NULL)),
  CHECK (digest IS NULL OR event_id IS NULL)
);

CREATE INDEX set_aside_at_idx ON set_aside (tenant_id, at DESC);

-- Down Migration

DROP TABLE set_aside;
