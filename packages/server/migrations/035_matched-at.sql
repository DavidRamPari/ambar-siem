-- Migration 035: when an alert was matched for the last time, by the clock of the server (S55,
-- ARCHITECTURE §7).
--
-- For the alerts that there are it is the time of their last event, which is what the lists and
-- the risk went by until now: an upgrade moves none of them.

-- Up Migration

ALTER TABLE alerts ADD COLUMN matched_at timestamptz;
UPDATE alerts SET matched_at = last_seen;
ALTER TABLE alerts ALTER COLUMN matched_at SET NOT NULL;
ALTER TABLE alerts ALTER COLUMN matched_at SET DEFAULT now();
CREATE INDEX alerts_matched_at_idx ON alerts (matched_at DESC, id DESC);

-- Down Migration

DROP INDEX alerts_matched_at_idx;
ALTER TABLE alerts DROP COLUMN matched_at;
