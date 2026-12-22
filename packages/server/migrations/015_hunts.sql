-- Migration 015: hunts, a rule over the stored events (S21, docs/ARCHITECTURE.md §5.7). Each
-- rule keeps its last one.
--
-- Everything before done_to is looked at. counted holds the matches by hours or by days, those
-- of a clock utc_offset minutes ahead of UTC, as { "<epoch of the step, in seconds>": matches },
-- and found the newest ones.

-- Up Migration

CREATE TABLE hunts (
  tenant_id   uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  rule_id     text NOT NULL,
  from_ts     timestamptz NOT NULL,
  to_ts       timestamptz NOT NULL,
  state       text NOT NULL CHECK (state IN ('running', 'done', 'stopped', 'failed')),
  done_to     timestamptz NOT NULL,
  events      bigint NOT NULL DEFAULT 0,
  matches     bigint NOT NULL DEFAULT 0,
  alerts      bigint NOT NULL DEFAULT 0,
  first_match timestamptz,
  last_match  timestamptz,
  bucket      text NOT NULL,
  utc_offset  smallint NOT NULL,
  counted     jsonb NOT NULL DEFAULT '{}',
  found       jsonb NOT NULL DEFAULT '[]',
  started_by  text NOT NULL,
  started_at  timestamptz NOT NULL,
  ended_at    timestamptz,
  PRIMARY KEY (tenant_id, rule_id)
);

-- Down Migration

-- The hunt.start and hunt.stop rows of audit_log stay: it is never rewritten (S14-R10).
DROP TABLE hunts;
