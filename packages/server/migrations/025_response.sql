-- Migration 025: tasks and actions (S36, docs/ARCHITECTURE.md §7.6 and §8.16).
--
-- A task is something to do in a case. An action is what a program of the organization can do
-- when a signed webhook tells it to, and a run is each time that somebody asked for one.

-- Up Migration

CREATE TABLE case_tasks (
  tenant_id   uuid NOT NULL,
  id          uuid NOT NULL,
  case_id     uuid NOT NULL,
  -- The order in which they were added.
  seq         bigint GENERATED ALWAYS AS IDENTITY,
  text        text NOT NULL,
  -- Of which step of which guide it is, for one that somebody did not write.
  guide_rule  text,
  guide_title text,
  guide_part  text CHECK (guide_part IN ('triage', 'response')),
  guide_index integer,
  state       text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'done', 'skipped')),
  added_at    timestamptz NOT NULL,
  added_by    text NOT NULL,
  ended_at    timestamptz,
  ended_by    text,
  note        text,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases (tenant_id, id),
  CHECK (num_nonnulls(guide_rule, guide_title, guide_part, guide_index) IN (0, 4)),
  CHECK (num_nonnulls(ended_at, ended_by) = CASE state WHEN 'open' THEN 0 ELSE 2 END)
);
CREATE INDEX case_tasks_case_idx ON case_tasks (tenant_id, case_id, seq);
-- A step of a guide is a task of a case once, whoever adds it.
CREATE UNIQUE INDEX case_tasks_guide_idx
  ON case_tasks (tenant_id, case_id, guide_rule, guide_part, guide_index);

CREATE TABLE actions (
  tenant_id   uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  id          uuid NOT NULL,
  name        text NOT NULL,
  description text NOT NULL,
  target      text NOT NULL CHECK (target IN ('host', 'user', 'address')),
  approvers   text NOT NULL CHECK (approvers IN ('other', 'anyone')),
  -- The address and the key, sealed with a key that comes from SESSION_SECRET.
  credentials bytea NOT NULL CHECK (octet_length(credentials) BETWEEN 30 AND 8192),
  host        text NOT NULL,
  enabled     boolean NOT NULL DEFAULT true,
  -- Goes up with each change: what is approved is the action that somebody asked for.
  version     integer NOT NULL DEFAULT 1,
  created_at  timestamptz NOT NULL,
  updated_at  timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, id)
);
CREATE UNIQUE INDEX actions_name_idx ON actions (tenant_id, lower(name));

CREATE TABLE action_runs (
  tenant_id       uuid NOT NULL,
  id              uuid NOT NULL,
  case_id         uuid NOT NULL,
  seq             bigint GENERATED ALWAYS AS IDENTITY,
  action_id       uuid,
  action_version  integer NOT NULL,
  -- Its name, what it does, its host and who approves, as they were when it was asked for.
  action          jsonb NOT NULL,
  target_kind     text NOT NULL CHECK (target_kind IN ('host', 'user', 'address')),
  target          text NOT NULL,
  reason          text NOT NULL,
  state           text NOT NULL DEFAULT 'waiting'
                    CHECK (state IN ('waiting', 'sending', 'done', 'failed', 'rejected', 'expired')),
  asked_at        timestamptz NOT NULL,
  asked_by        text NOT NULL,
  -- The account, for whoever cannot approve what they ask for. Names can be given again.
  asked_by_id     uuid NOT NULL,
  expires_at      timestamptz NOT NULL,
  decided_at      timestamptz,
  decided_by      text,
  note            text,
  -- What is sent, written when it is approved: the same however many times it is tried.
  body            text,
  attempts        integer NOT NULL DEFAULT 0,
  next_attempt_at timestamptz,
  error_code      text,
  error_status    integer,
  error_at        timestamptz,
  ended_at        timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, case_id) REFERENCES cases (tenant_id, id),
  FOREIGN KEY (tenant_id, action_id) REFERENCES actions (tenant_id, id)
    ON DELETE SET NULL (action_id),
  -- Nothing is sent, and nothing was, that somebody has not approved.
  CHECK (state NOT IN ('sending', 'done', 'failed')
         OR (decided_at IS NOT NULL AND decided_by IS NOT NULL AND body IS NOT NULL))
);
CREATE INDEX action_runs_case_idx ON action_runs (tenant_id, case_id, seq);
-- What waits: for a person, or to be sent.
CREATE INDEX action_runs_open_idx ON action_runs (tenant_id, state, case_id)
  WHERE state IN ('waiting', 'sending');

-- Down Migration

-- The entries of the cases and the rows of audit_log stay.
DROP TABLE action_runs;
DROP TABLE actions;
DROP TABLE case_tasks;
