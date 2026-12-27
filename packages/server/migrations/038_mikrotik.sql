-- Migration 038: a device can be a MikroTik (S66, docs/ARCHITECTURE.md §8.25).

-- Up Migration

ALTER TABLE devices DROP CONSTRAINT devices_kind_check;
ALTER TABLE devices ADD CONSTRAINT devices_kind_check
  CHECK (kind IN ('fortigate', 'mikrotik', 'linux', 'other'));

-- Down Migration

-- For the version before, one is a device like any other.
UPDATE devices SET kind = 'other' WHERE kind = 'mikrotik';
ALTER TABLE devices DROP CONSTRAINT devices_kind_check;
ALTER TABLE devices ADD CONSTRAINT devices_kind_check
  CHECK (kind IN ('fortigate', 'linux', 'other'));
