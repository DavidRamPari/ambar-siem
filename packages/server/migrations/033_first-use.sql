-- Migration 033: what the first use of the dashboard asked for (S54, docs/decisions/S54.md).

-- Up Migration

-- When a destination of notifications took something, a message or a test, with the settings that
-- it has. Until then nobody knows whether it works.
ALTER TABLE destinations ADD COLUMN worked_at timestamptz;
UPDATE destinations SET worked_at = last_sent_at WHERE failing_since IS NULL;

-- A case that was opened twice or by mistake can end as that, when it has no alerts.
ALTER TABLE cases DROP CONSTRAINT cases_resolution_check;
ALTER TABLE cases ADD CONSTRAINT cases_resolution_check
  CHECK (resolution IN ('true_positive', 'false_positive', 'benign', 'mistake'));

-- Down Migration

UPDATE cases SET resolution = 'benign' WHERE resolution = 'mistake';
ALTER TABLE cases DROP CONSTRAINT cases_resolution_check;
ALTER TABLE cases ADD CONSTRAINT cases_resolution_check
  CHECK (resolution IN ('true_positive', 'false_positive', 'benign'));
ALTER TABLE destinations DROP COLUMN worked_at;
