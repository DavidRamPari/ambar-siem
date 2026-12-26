-- Migration 027: the copies of the database (S45, docs/ARCHITECTURE.md §8.18).
--
-- One row for each copy that deploy/backup.sh took, or tried to. It writes them itself, and the
-- page of Health reads them.

-- Up Migration

CREATE TABLE backups (
  -- Of its folder, by when it began: 20261225T080000Z.
  name        text PRIMARY KEY CHECK (name ~ '^\d{8}T\d{6}Z$'),
  -- Where the copies are, as the configuration says it.
  folder      text NOT NULL,
  started_at  timestamptz NOT NULL,
  finished_at timestamptz NOT NULL,
  -- What went wrong; null for one that was taken and could be brought back.
  problem     text CHECK (problem IN ('folder', 'moved', 'dump', 'damaged', 'trial')),
  -- What all the copies take together.
  bytes       bigint NOT NULL CHECK (bytes >= 0),
  events      bigint NOT NULL CHECK (events >= 0),
  -- Days of events that it has, and how many of them were brought back to try it.
  days        integer NOT NULL CHECK (days >= 0),
  tried_days  integer NOT NULL CHECK (tried_days >= 0)
);
CREATE INDEX backups_started_idx ON backups (started_at DESC);

-- Down Migration

DROP TABLE backups;
