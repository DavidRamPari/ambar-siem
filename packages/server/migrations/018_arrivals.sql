-- Up Migration

-- What arrives by each delivery path, as the rules ask for it, with the last day that it did
-- (S29, ARCHITECTURE §5.11): {"windows_sysmon windows||dns_query": "2026-12-23"}. The rules in
-- the repository bound how many there are. Null: it has sent nothing since this migration.
ALTER TABLE ingest_streams ADD COLUMN arrivals jsonb;

-- Down Migration

ALTER TABLE ingest_streams DROP COLUMN arrivals;
