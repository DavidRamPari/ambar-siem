-- Migration 017: exceptions and the level of a rule (S26, docs/ARCHITECTURE.md §5.9 and §8.9).
--
-- An exception is never deleted nor changed but for its reason and its end, so what a rule did
-- not say in the past, and who decided it, can always be known. rule_id is null when it is for
-- every rule. conditions is [{ "field", "kind", "values" }], all of which an event has to
-- fulfil. It leaves out what happened before until, by the time of the events, and nothing from
-- the moment somebody ends it.

-- Up Migration

CREATE TABLE rule_exceptions (
  tenant_id     uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  id            uuid NOT NULL,
  rule_id       text,
  conditions    jsonb NOT NULL,
  reason        text NOT NULL,
  created_by    text NOT NULL,
  created_at    timestamptz NOT NULL,
  until         timestamptz NOT NULL,
  ended_by      text,
  ended_at      timestamptz,
  left_out      bigint NOT NULL DEFAULT 0,
  last_left_out timestamptz,
  PRIMARY KEY (tenant_id, id),
  CHECK ((ended_by IS NULL) = (ended_at IS NULL))
);

-- The level that the alerts of a rule take; null is the one its author gave it.
ALTER TABLE rule_state ADD COLUMN level text
  CHECK (level IN ('informational', 'low', 'medium', 'high', 'critical'));

-- Matches of a hunt that an exception leaves out.
ALTER TABLE hunts ADD COLUMN left_out bigint NOT NULL DEFAULT 0;

-- Down Migration

-- An older version raises again what was left out. The exception.create, exception.update and
-- exception.end rows of audit_log stay: it is never rewritten (S14-R10).
ALTER TABLE hunts DROP COLUMN left_out;
ALTER TABLE rule_state DROP COLUMN level;
DROP TABLE rule_exceptions;
