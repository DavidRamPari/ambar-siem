-- Migration 016: the archive of events (S22, docs/ARCHITECTURE.md §8.8).
--
-- event_archives has a row for each file of the archive: the events of a day, or those of it
-- that arrived once it had left. event_restores has one for each day somebody asked back.
-- Once it is back, keep_until is when it leaves the database again, and events how many of
-- its events the files had: a day that has as many when it leaves is not written again.

-- Up Migration

CREATE TABLE event_archives (
  tenant_id    uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  day          date NOT NULL,
  part         integer NOT NULL CHECK (part > 0),
  events       bigint NOT NULL,
  bytes        bigint NOT NULL,
  sha256       text NOT NULL,
  stored_bytes bigint NOT NULL,
  archived_at  timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, day, part)
);

CREATE TABLE event_restores (
  tenant_id  uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  day        date NOT NULL,
  state      text NOT NULL CHECK (state IN ('waiting', 'restoring', 'restored', 'failed')),
  problem    text,
  keep_days  smallint NOT NULL,
  keep_until timestamptz,
  events     bigint,
  PRIMARY KEY (tenant_id, day)
);

-- Down Migration

-- The files stay where they are, and this version going up again reads from the folder what
-- they are. The days that were brought back stay too, and leave with the retention. The
-- events.restore and events.release rows of audit_log stay: it is never rewritten (S14-R10).
DROP TABLE event_restores;
DROP TABLE event_archives;
