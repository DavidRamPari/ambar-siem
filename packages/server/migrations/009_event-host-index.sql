-- Migration 009: searching events by host uses an index (S18-04).
--
-- The search compares hosts without regard to case, lower(host) = lower($1), and an index
-- on host cannot answer that: the search read the events by time, newest first, until it
-- had a page of them, and all of them when the host had none.

-- Up Migration

CREATE INDEX events_host_lower_ts_idx ON events (lower(host), ts DESC);
DROP INDEX events_host_ts_idx;

-- Down Migration

CREATE INDEX events_host_ts_idx ON events (host, ts DESC);
DROP INDEX events_host_lower_ts_idx;
