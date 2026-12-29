-- Migration 043: an alert that nobody was told of (S90, ARCHITECTURE §7.4).
--
-- What an upload finds of long ago is told to nobody (S80). When the same attack goes on now, its
-- matches go to that alert, which is there already, and nobody was ever told of it.

-- Up Migration

-- Whoever had to be told of the ones that there are was told, and no row is written again.
ALTER TABLE alerts ADD COLUMN untold boolean NOT NULL DEFAULT false;

-- Down Migration

ALTER TABLE alerts DROP COLUMN untold;
