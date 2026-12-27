-- Up Migration

-- A machine that is not going to send any more (S67, ARCHITECTURE §8.3): when somebody said so,
-- and who. Added again afterwards, it is expected since then, whatever it had sent before.
ALTER TABLE hosts ADD COLUMN retired_at timestamptz;
ALTER TABLE hosts ADD COLUMN retired_by text;
ALTER TABLE hosts ADD COLUMN expected_since timestamptz;
ALTER TABLE hosts ADD CONSTRAINT hosts_retired_check
  CHECK ((retired_at IS NULL) = (retired_by IS NULL));

-- Down Migration

-- The version before does not know them, and would say that each one went silent.
UPDATE hosts SET silent_after_seconds = NULL WHERE retired_at IS NOT NULL;
ALTER TABLE hosts DROP CONSTRAINT hosts_retired_check;
ALTER TABLE hosts DROP COLUMN expected_since;
ALTER TABLE hosts DROP COLUMN retired_by;
ALTER TABLE hosts DROP COLUMN retired_at;
