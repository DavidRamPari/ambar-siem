-- Migration 037: the devices that send syslog (S65, docs/ARCHITECTURE.md §8.25).
--
-- One row for each firewall, switch or machine from which the collector of the installation takes
-- messages: from that address and from no other, and only as that host.

-- Up Migration

CREATE TABLE devices (
  tenant_id  uuid NOT NULL DEFAULT '00000000-0000-7000-8000-000000000001' REFERENCES tenants (id),
  name       text NOT NULL,
  address    inet NOT NULL,
  kind       text NOT NULL CHECK (kind IN ('fortigate', 'linux', 'other')),
  timezone   text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  created_by text NOT NULL,
  PRIMARY KEY (tenant_id, name),
  -- Two devices behind one address could not be told apart.
  UNIQUE (tenant_id, address)
);
-- A firewall is the same one however its name is written.
CREATE UNIQUE INDEX devices_name_key ON devices (tenant_id, lower(name));

-- Down Migration

DROP TABLE devices;
