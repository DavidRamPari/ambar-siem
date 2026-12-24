-- Migration 019: rules written in the dashboard (S30, docs/ARCHITECTURE.md §5.12 and §8.10).
--
-- source is the text of a Sigma rule as somebody wrote it. A rule has a row for each time that
-- its text changed and the last one is the rule; it is null once the rule was deleted. Rows are
-- never changed, so what a rule looked for when it raised an alert, and who decided it, can
-- always be known. Two changes made at once ask for the same version, and one is refused.

-- Up Migration

CREATE TABLE own_rules (
  tenant_id  uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  rule_id    text NOT NULL CHECK (rule_id = lower(rule_id)),
  version    integer NOT NULL CHECK (version > 0),
  source     text,
  written_by text NOT NULL,
  written_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, rule_id, version)
);

-- Down Migration

-- An older version does not run these rules. Their alerts stay, and so do the rule.create,
-- rule.edit and rule.delete rows of audit_log: it is never rewritten (S14-R10).
DROP TABLE own_rules;
