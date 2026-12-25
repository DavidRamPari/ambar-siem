-- Migration 024: notifications (S34, docs/ARCHITECTURE.md §7.4 and §8.15).
--
-- A notice is something that a destination has to be told. A message is what goes out: it is
-- made of all the notices that waited, and it does not change however many times it is tried.

-- Up Migration

CREATE TABLE destinations (
  tenant_id     uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  id            uuid NOT NULL,
  kind          text NOT NULL CHECK (kind IN ('email', 'slack', 'teams', 'telegram', 'webhook')),
  name          text NOT NULL,
  settings      jsonb NOT NULL,
  -- Sealed with a key that comes from SESSION_SECRET, and bound to this row.
  credentials   bytea NOT NULL CHECK (octet_length(credentials) BETWEEN 30 AND 8192),
  -- The host of the address, which is a secret in some kinds, for whoever looks at the list.
  host          text NOT NULL,
  language      text NOT NULL CHECK (language IN ('en', 'es')),
  rules         jsonb NOT NULL,
  dashboard_url text,
  enabled       boolean NOT NULL DEFAULT true,
  -- The last day, in the time zone of its rules, whose summary was made.
  summary_day   date,
  last_sent_at  timestamptz,
  -- Since when nothing goes out, and why it did not the last time.
  failing_since timestamptz,
  failures      integer NOT NULL DEFAULT 0,
  error_code    text,
  error_status  integer,
  error_at      timestamptz,
  -- Nobody tries before it: it is also what keeps two processes from sending the same.
  next_attempt_at timestamptz,
  created_at    timestamptz NOT NULL,
  updated_at    timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  CHECK (num_nonnulls(failing_since, error_code, error_at) IN (0, 3))
);
CREATE UNIQUE INDEX destinations_name_idx ON destinations (tenant_id, lower(name));

CREATE TABLE notices (
  tenant_id      uuid NOT NULL,
  destination_id uuid NOT NULL,
  -- An alert or an entry of a case, whose id is unique: nothing is told twice.
  subject_id     uuid NOT NULL,
  subject        text NOT NULL CHECK (subject IN ('alert', 'case')),
  -- It waits for the working hours to begin.
  held           boolean NOT NULL DEFAULT false,
  created_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, destination_id, subject_id),
  FOREIGN KEY (tenant_id, destination_id) REFERENCES destinations (tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE messages (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL,
  destination_id uuid NOT NULL,
  -- The order in which they were made, and go out.
  seq            bigint GENERATED ALWAYS AS IDENTITY,
  content        jsonb NOT NULL,
  -- How many times the destination did not take it as it is.
  refusals       integer NOT NULL DEFAULT 0,
  created_at     timestamptz NOT NULL,
  sent_at        timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, destination_id) REFERENCES destinations (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX messages_waiting_idx ON messages (tenant_id, destination_id, seq) WHERE sent_at IS NULL;

-- Down Migration

-- The rows of audit_log stay.
DROP TABLE messages;
DROP TABLE notices;
DROP TABLE destinations;
