-- Migration 034: the streams of the demo (docs/decisions/R04.md).

-- Up Migration

-- The demo evaluates what it stores, as the command line does, and its hosts are shown as if they
-- sent. With the kind of a machine that sends, the server evaluated all of it again when it started,
-- and every alert of the demo said that it had happened twice.
ALTER TABLE ingest_streams DROP CONSTRAINT ingest_streams_kind_check;
ALTER TABLE ingest_streams ADD CONSTRAINT ingest_streams_kind_check
  CHECK (kind IN ('token', 'upload', 'cli', 'collector', 'connector', 'demo'));

-- Down Migration

-- Its events go to the stream of the command line, from which each one was made.
UPDATE events e SET stream_id = c.id
  FROM ingest_streams d
  JOIN ingest_streams c ON c.tenant_id = d.tenant_id AND c.kind = 'cli' AND c.source = d.source
                       AND c.host = d.host
 WHERE d.kind = 'demo' AND e.stream_id = d.id;
DELETE FROM ingest_streams WHERE kind = 'demo';
ALTER TABLE ingest_streams DROP CONSTRAINT ingest_streams_kind_check;
ALTER TABLE ingest_streams ADD CONSTRAINT ingest_streams_kind_check
  CHECK (kind IN ('token', 'upload', 'cli', 'collector', 'connector'));
