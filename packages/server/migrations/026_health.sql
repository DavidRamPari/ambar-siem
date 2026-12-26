-- Migration 026: how Ámbar was each minute (S46, docs/ARCHITECTURE.md §7.7 and §8.17).
--
-- It is of the installation and not of an organization, so it has no tenant. Rows leave after
-- 35 days.

-- Up Migration

CREATE TABLE health_samples (
  at              timestamptz PRIMARY KEY,
  -- Since the row before: events stored, lines that nobody could read, and requests of those
  -- who send that were told to wait.
  events          integer NOT NULL CHECK (events >= 0),
  rejected        integer NOT NULL CHECK (rejected >= 0),
  refused         integer NOT NULL CHECK (refused >= 0),
  -- How long a call was going on, what the rules looked at in them, how long they took and the
  -- longest that an event waited for them.
  busy_ms         integer NOT NULL CHECK (busy_ms >= 0),
  evaluated       integer NOT NULL CHECK (evaluated >= 0),
  rules_ms        integer NOT NULL CHECK (rules_ms >= 0),
  longest_wait_ms integer CHECK (longest_wait_ms >= 0),
  -- At that moment.
  waiting         integer NOT NULL,
  held_alerts     integer NOT NULL,
  database_bytes  bigint NOT NULL,
  disk_free       bigint,
  disk_total      bigint,
  memory_bytes    bigint NOT NULL,
  -- What was wrong, by its name (packages/server/src/health/signs.ts).
  signs           text[] NOT NULL DEFAULT '{}',
  CHECK (num_nonnulls(disk_free, disk_total) IN (0, 2))
);
-- Since when something is wrong, without reading the minutes in which nothing was.
CREATE INDEX health_samples_signs_idx ON health_samples (at) WHERE signs <> '{}';

-- Down Migration

DROP TABLE health_samples;
