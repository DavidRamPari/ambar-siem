-- Migration 036: the lines that came and are no event (S59, docs/ARCHITECTURE.md §8.24).
--
-- One row for each reason that the lines of a stream were refused for, with how many there were and
-- some of them as they came. Nothing else has them: no rule saw them and no search finds them.

-- Up Migration

CREATE TABLE unread_lines (
  tenant_id uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  stream_id uuid NOT NULL REFERENCES ingest_streams (id) ON DELETE CASCADE,
  -- As whoever sent them was told.
  reason    text NOT NULL,
  lines     bigint NOT NULL CHECK (lines > 0),
  first_at  timestamptz NOT NULL,
  last_at   timestamptz NOT NULL,
  -- The first ones and the last ones, the oldest first: [{ "at", "text", "cut" }].
  samples   jsonb NOT NULL,
  PRIMARY KEY (tenant_id, stream_id, reason)
);

-- Down Migration

DROP TABLE unread_lines;
