-- Migration 023: cases (S33, docs/ARCHITECTURE.md §7.3 and §8.14).
--
-- Alerts that belong together, with somebody who has them. What was done in a case is one row
-- after another in case_entries, which nothing changes or deletes.

-- Up Migration

CREATE TABLE cases (
  tenant_id  uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  id         uuid NOT NULL,
  number     integer NOT NULL,
  title      text NOT NULL,
  owner_id   uuid,
  opened_at  timestamptz NOT NULL,
  opened_by  text NOT NULL,
  closed_at  timestamptz,
  closed_by  text,
  resolution text CHECK (resolution IN ('true_positive', 'false_positive', 'benign')),
  summary    text,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, number),
  FOREIGN KEY (tenant_id, owner_id) REFERENCES accounts (tenant_id, id),
  -- Open, or closed with who, how and why.
  CHECK (num_nonnulls(closed_at, closed_by, resolution, summary) IN (0, 4))
);

-- An alert is in one case at most: that is its key.
CREATE TABLE case_alerts (
  tenant_id uuid NOT NULL,
  alert_id  uuid NOT NULL REFERENCES alerts (id),
  case_id   uuid NOT NULL,
  added_at  timestamptz NOT NULL,
  added_by  text NOT NULL,
  PRIMARY KEY (tenant_id, alert_id),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases (tenant_id, id)
);
CREATE INDEX case_alerts_case_idx ON case_alerts (tenant_id, case_id);

CREATE TABLE case_entries (
  tenant_id uuid NOT NULL,
  id        uuid NOT NULL,
  case_id   uuid NOT NULL,
  -- Several can share a millisecond: this is the order in which they were written.
  seq       bigint GENERATED ALWAYS AS IDENTITY,
  at        timestamptz NOT NULL,
  made_by   text NOT NULL,
  action    jsonb NOT NULL,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases (tenant_id, id)
);
CREATE INDEX case_entries_case_idx ON case_entries (tenant_id, case_id, seq);

-- Down Migration

-- The alerts of the cases stay as they are, and so do the rows of audit_log.
DROP TABLE case_entries;
DROP TABLE case_alerts;
DROP TABLE cases;
