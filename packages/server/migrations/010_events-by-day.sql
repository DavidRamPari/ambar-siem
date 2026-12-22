-- Migration 010: events by day (S19, docs/ARCHITECTURE.md §8.5).
--
-- `events` is divided by the UTC day of `ts`, the time of the event: `events_20261222` holds
-- the events of December 22. Removing what is old drops a table instead of deleting rows one
-- by one, and a search reads only the days of its range, newest first.
--
-- Every stored event is copied. The migration fails, and leaves everything as it was, if the
-- copy does not hold as many events as the original. While it runs it needs free disk for a
-- second copy of `events`, and it takes about a minute per million of them.

-- Up Migration

-- The organization on the tables older than migration 004 (§8.1). A constant default does
-- not rewrite the rows, so the audit log stays as it was written.
ALTER TABLE alerts ADD COLUMN tenant_id uuid NOT NULL
  DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id);
ALTER TABLE alert_events ADD COLUMN tenant_id uuid NOT NULL
  DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id);
ALTER TABLE rule_state ADD COLUMN tenant_id uuid NOT NULL
  DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id);
ALTER TABLE ingest_tokens ADD COLUMN tenant_id uuid NOT NULL
  DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id);
ALTER TABLE audit_log ADD COLUMN tenant_id uuid NOT NULL
  DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id);
ALTER TABLE admin_sessions ADD COLUMN tenant_id uuid NOT NULL
  DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id);
ALTER TABLE rule_state DROP CONSTRAINT rule_state_pkey;
ALTER TABLE rule_state ADD PRIMARY KEY (tenant_id, rule_id);

ALTER TABLE events RENAME TO events_undivided;
ALTER TABLE events_undivided RENAME CONSTRAINT events_pkey TO events_undivided_pkey;
ALTER INDEX events_ts_idx RENAME TO events_undivided_ts_idx;
DROP INDEX events_source_ts_idx, events_host_lower_ts_idx, events_src_ip_ts_idx,
  events_user_ts_idx, events_action_ts_idx, events_message_fts;

-- The primary key has to hold the column the table is divided by. It is also the index by
-- time, newest first, that `events_ts_idx` was.
CREATE TABLE events (
  id           uuid NOT NULL,
  ts           timestamptz NOT NULL,
  ingested_at  timestamptz NOT NULL DEFAULT now(),
  source       text NOT NULL,
  host         text NOT NULL,
  category     text NOT NULL,
  action       text NOT NULL,
  outcome      text NOT NULL,
  user_name    text,
  src_ip       inet,
  src_port     integer,
  message      text NOT NULL,
  fields       jsonb NOT NULL DEFAULT '{}'::jsonb,
  stream_id    uuid,
  tenant_id    uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001',
  PRIMARY KEY (ts, id)
) PARTITION BY RANGE (ts);
CREATE INDEX events_id_idx            ON events (id);
CREATE INDEX events_source_ts_idx     ON events (source, ts DESC);
CREATE INDEX events_host_lower_ts_idx ON events (lower(host), ts DESC);
CREATE INDEX events_src_ip_ts_idx     ON events (src_ip, ts DESC);
CREATE INDEX events_user_ts_idx       ON events (user_name, ts DESC);
CREATE INDEX events_action_ts_idx     ON events (action, ts DESC);
CREATE INDEX events_message_fts       ON events USING gin (to_tsvector('simple', message));

-- Events whose day has no table: older than any day kept, or held by an alert after their
-- day was removed.
CREATE TABLE events_other PARTITION OF events DEFAULT;

DO $$
DECLARE
  the_columns CONSTANT text := 'id, ts, ingested_at, source, host, category, action, outcome, '
    'user_name, src_ip, src_port, message, fields, stream_id';
  -- The days that get a table: the last year and, for clocks that run ahead, the next days.
  first_day CONSTANT date := (now() AT TIME ZONE 'UTC')::date - 366;
  last_day  CONSTANT date := (now() AT TIME ZONE 'UTC')::date + 3;
  the_day   date;
  day_start timestamptz;
  day_end   timestamptz;
  the_name  text;
BEGIN
  SELECT (min(ts) AT TIME ZONE 'UTC')::date INTO the_day FROM events_undivided
    WHERE ts >= first_day::timestamp AT TIME ZONE 'UTC';
  WHILE the_day <= last_day LOOP
    day_start := the_day::timestamp AT TIME ZONE 'UTC';
    day_end := (the_day + 1)::timestamp AT TIME ZONE 'UTC';
    the_name := 'events_' || to_char(the_day, 'YYYYMMDD');
    EXECUTE format('CREATE TABLE %I (LIKE events INCLUDING DEFAULTS)', the_name);
    EXECUTE format(
      'INSERT INTO %I (%s) SELECT %s FROM events_undivided WHERE ts >= %L AND ts < %L ORDER BY ts, id',
      the_name, the_columns, the_columns, day_start, day_end);
    -- Attaching builds the day's indexes, faster than row by row.
    EXECUTE format('ALTER TABLE events ATTACH PARTITION %I FOR VALUES FROM (%L) TO (%L)',
      the_name, day_start, day_end);
    SELECT (min(ts) AT TIME ZONE 'UTC')::date INTO the_day FROM events_undivided
      WHERE ts >= day_end;
  END LOOP;
  -- The rest have no day of their own.
  EXECUTE format(
    'INSERT INTO events (%s) SELECT %s FROM events_undivided WHERE ts < %L OR ts >= %L',
    the_columns, the_columns, first_day::timestamp AT TIME ZONE 'UTC',
    (last_day + 1)::timestamp AT TIME ZONE 'UTC');

  IF (SELECT count(*) FROM events) <> (SELECT count(*) FROM events_undivided) THEN
    RAISE EXCEPTION 'dividing the events by day did not copy all of them';
  END IF;
END
$$;

DROP TABLE events_undivided;
ANALYZE events;

-- Down Migration

ALTER TABLE events RENAME TO events_by_day;
CREATE TABLE events (
  id           uuid NOT NULL,
  ts           timestamptz NOT NULL,
  ingested_at  timestamptz NOT NULL DEFAULT now(),
  source       text NOT NULL,
  host         text NOT NULL,
  category     text NOT NULL,
  action       text NOT NULL,
  outcome      text NOT NULL,
  user_name    text,
  src_ip       inet,
  src_port     integer,
  message      text NOT NULL,
  fields       jsonb NOT NULL DEFAULT '{}'::jsonb,
  stream_id    uuid
);
INSERT INTO events (id, ts, ingested_at, source, host, category, action, outcome, user_name,
  src_ip, src_port, message, fields, stream_id)
SELECT id, ts, ingested_at, source, host, category, action, outcome, user_name,
  src_ip, src_port, message, fields, stream_id
  FROM events_by_day ORDER BY id;
-- The days go with their table.
DROP TABLE events_by_day;
ALTER TABLE events ADD PRIMARY KEY (id);
CREATE INDEX events_ts_idx            ON events (ts DESC, id DESC);
CREATE INDEX events_source_ts_idx     ON events (source, ts DESC);
CREATE INDEX events_host_lower_ts_idx ON events (lower(host), ts DESC);
CREATE INDEX events_src_ip_ts_idx     ON events (src_ip, ts DESC);
CREATE INDEX events_user_ts_idx       ON events (user_name, ts DESC);
CREATE INDEX events_action_ts_idx     ON events (action, ts DESC);
CREATE INDEX events_message_fts       ON events USING gin (to_tsvector('simple', message));

ALTER TABLE rule_state DROP CONSTRAINT rule_state_pkey;
ALTER TABLE rule_state ADD PRIMARY KEY (rule_id);
ALTER TABLE admin_sessions DROP COLUMN tenant_id;
ALTER TABLE audit_log DROP COLUMN tenant_id;
ALTER TABLE ingest_tokens DROP COLUMN tenant_id;
ALTER TABLE rule_state DROP COLUMN tenant_id;
ALTER TABLE alert_events DROP COLUMN tenant_id;
ALTER TABLE alerts DROP COLUMN tenant_id;
