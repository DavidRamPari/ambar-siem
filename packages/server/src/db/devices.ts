/** The devices that send syslog (S65, ARCHITECTURE §8.25). */
import {
  DEFAULT_TENANT_ID,
  MAX_DEVICES,
  deviceSchema,
  type Device,
  type DeviceCreateBody,
  type DevicePatchBody,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';

type Queryable = Pool | PoolClient;

interface DeviceRow {
  name: string;
  address: string;
  kind: string;
  timezone: string;
  created_at: Date;
  created_by: string;
}

const COLUMNS = 'name, host(address) AS address, kind, timezone, created_at, created_by';

const fromRow = (row: DeviceRow): Device =>
  deviceSchema.parse({
    name: row.name,
    address: row.address,
    kind: row.kind,
    timezone: row.timezone,
    createdAt: row.created_at.toISOString(),
    createdBy: row.created_by,
  });

/** Every one, by name. */
export async function listDevices(db: Queryable): Promise<Device[]> {
  const { rows } = await db.query<DeviceRow>(
    `SELECT ${COLUMNS} FROM devices WHERE tenant_id = $1 ORDER BY lower(name)`,
    [DEFAULT_TENANT_ID],
  );
  return rows.map(fromRow);
}

/** The hosts that the collector can write events for, as the scope of a token has them. */
export async function deviceHosts(db: Queryable): Promise<string[]> {
  const { rows } = await db.query<{ name: string }>(
    'SELECT name FROM devices WHERE tenant_id = $1',
    [DEFAULT_TENANT_ID],
  );
  return rows.map(({ name }) => name.replace(/[A-Z]+/g, (run) => run.toLowerCase()));
}

export type AddDeviceResult =
  | { ok: true; device: Device }
  | { ok: false; reason: 'too-many' | 'name-taken' }
  | { ok: false; reason: 'address-taken'; by: string };

/** Two at once would both see a name or an address free. */
async function oneAtATime(client: PoolClient): Promise<void> {
  await client.query(`SELECT pg_advisory_xact_lock(hashtext('centinela.devices'))`);
}

/** The device that has an address, other than the one that is called `except`. */
async function deviceOf(
  client: PoolClient,
  address: string,
  except?: string,
): Promise<string | undefined> {
  const { rows } = await client.query<{ name: string }>(
    `SELECT name FROM devices
     WHERE tenant_id = $1 AND address = $2::inet AND name IS DISTINCT FROM $3`,
    [DEFAULT_TENANT_ID, address, except ?? null],
  );
  return rows[0]?.name;
}

/** Adds a device inside of the transaction of whoever calls. */
export async function addDevice(
  client: PoolClient,
  input: DeviceCreateBody & { createdBy: string },
): Promise<AddDeviceResult> {
  await oneAtATime(client);
  const there = await listDevices(client);
  if (there.length >= MAX_DEVICES) return { ok: false, reason: 'too-many' };
  const name = input.name.toLowerCase();
  if (there.some((one) => one.name.toLowerCase() === name)) {
    return { ok: false, reason: 'name-taken' };
  }
  const by = await deviceOf(client, input.address);
  if (by !== undefined) return { ok: false, reason: 'address-taken', by };
  const { rows } = await client.query<DeviceRow>(
    `INSERT INTO devices (tenant_id, name, address, kind, timezone, created_by)
     VALUES ($1, $2, $3::inet, $4, $5, $6) RETURNING ${COLUMNS}`,
    [DEFAULT_TENANT_ID, input.name, input.address, input.kind, input.timezone, input.createdBy],
  );
  const [row] = rows;
  if (!row) throw new Error('device insert returned no row');
  return { ok: true, device: fromRow(row) };
}

export type ChangeDeviceResult =
  | { ok: true; device: Device }
  | { ok: false; reason: 'unknown' }
  | { ok: false; reason: 'address-taken'; by: string };

/** Changes what a device is or where it sends from, in the transaction of whoever calls. */
export async function changeDevice(
  client: PoolClient,
  name: string,
  patch: DevicePatchBody,
): Promise<ChangeDeviceResult> {
  await oneAtATime(client);
  const by = patch.address === undefined ? undefined : await deviceOf(client, patch.address, name);
  if (by !== undefined) return { ok: false, reason: 'address-taken', by };
  const { rows } = await client.query<DeviceRow>(
    `UPDATE devices SET address = coalesce($3::inet, address), kind = coalesce($4, kind),
       timezone = coalesce($5, timezone)
     WHERE tenant_id = $1 AND name = $2 RETURNING ${COLUMNS}`,
    [DEFAULT_TENANT_ID, name, patch.address ?? null, patch.kind ?? null, patch.timezone ?? null],
  );
  return rows[0] ? { ok: true, device: fromRow(rows[0]) } : { ok: false, reason: 'unknown' };
}

/** Takes one out, and answers which it was. */
export async function removeDevice(client: Queryable, name: string): Promise<Device | undefined> {
  const { rows } = await client.query<DeviceRow>(
    `DELETE FROM devices WHERE tenant_id = $1 AND name = $2 RETURNING ${COLUMNS}`,
    [DEFAULT_TENANT_ID, name],
  );
  return rows[0] && fromRow(rows[0]);
}
