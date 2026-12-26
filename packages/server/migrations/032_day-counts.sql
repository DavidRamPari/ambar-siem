-- Migration 032: what the events of a day that ended add up to (S53, docs/ARCHITECTURE.md §8.23),
-- so that the numbers of a month do not read each one of its events.
--
-- They are worked out from `events` and can be lost: what is not here is counted when somebody
-- asks for it.

-- Up Migration

CREATE TABLE event_day_counts (
  -- In UTC, as the tables of the days.
  day         date PRIMARY KEY,
  -- Which count it is. Whoever changes the events of the day takes the row away, and a count that
  -- was going on finds that its own is not there.
  id          uuid NOT NULL UNIQUE,
  counted_at  timestamptz NOT NULL,
  -- How many events each five minutes of the day have; null while they are being counted.
  slots       integer[] CHECK (cardinality(slots) = 288),
  -- Whether the tables below have the day. One with too many different values is not there.
  addresses   boolean NOT NULL DEFAULT false,
  users       boolean NOT NULL DEFAULT false
);

CREATE TABLE event_day_addresses (
  day         date NOT NULL,
  src_ip      inet NOT NULL,
  events      integer NOT NULL,
  PRIMARY KEY (day, src_ip)
);

CREATE TABLE event_day_users (
  day         date NOT NULL,
  user_name   text NOT NULL,
  events      integer NOT NULL,
  PRIMARY KEY (day, user_name)
);

-- Down Migration

DROP TABLE event_day_users;
DROP TABLE event_day_addresses;
DROP TABLE event_day_counts;
