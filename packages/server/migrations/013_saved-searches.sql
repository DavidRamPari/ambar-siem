-- Migration 013: searches kept by name (S20, docs/ARCHITECTURE.md §8.7).
--
-- What is kept is what to look for, in the search language, and not when: a search opens
-- over the period that is chosen at the time. Everyone who uses the dashboard sees them.

-- Up Migration

CREATE TABLE saved_searches (
  tenant_id  uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  id         uuid NOT NULL,
  name       text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 80),
  q          text NOT NULL CHECK (char_length(q) BETWEEN 1 AND 1000),
  created_by text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id)
);
-- Two names that differ only in case would be read as one.
CREATE UNIQUE INDEX saved_searches_name_idx ON saved_searches (tenant_id, lower(name));

-- Down Migration

-- The search.save and search.delete rows of audit_log stay: it is never rewritten, and an
-- older version lists them as stored (S14-R10).
DROP TABLE saved_searches;
