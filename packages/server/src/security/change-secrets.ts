/**
 * Another SESSION_SECRET or CONNECTOR_SECRET_KEY without losing what the one before it sealed
 * (S41, docs/SECURITY.md "Changing a secret"). With the one before in `…_PREVIOUS`, the server
 * opens what it finds and seals it again when it starts, all in one transaction, and says so in the
 * audit log. Then nobody needs the old one any more.
 */
import { setTimeout } from 'node:timers/promises';
import type { Pool, PoolClient } from 'pg';
import { recordAudit } from '../auth/audit.js';
import { SECOND_FACTORS } from '../auth/second-factor.js';
import type { Config } from '../config.js';
import { CONNECTOR_CREDENTIALS } from '../connectors/secrets.js';
import { isDatabaseAway } from '../db/away.js';
import { withTransaction } from '../db/sql.js';
import type { Logger } from '../logger.js';
import { DESTINATION_CREDENTIALS } from '../notify/index.js';
import { recordKey, resealLinks } from '../records/links.js';
import { ACTION_CREDENTIALS } from '../response/index.js';
import { deriveKey, seal, unseal, type SealedColumn } from './seal.js';

type Secret = Buffer | string;

/** What was sealed again, and what neither of the two could open, which is left as it is. */
interface Resealed {
  sealed: number;
  unreadable: number;
}

async function resealColumn(
  client: PoolClient,
  { purpose, table, column, row, belongsTo }: SealedColumn,
  from: Secret,
  to: Secret,
): Promise<Resealed> {
  const [old, current] = [deriveKey(from, purpose), deriveKey(to, purpose)];
  // Names of tables and columns are those of the code; what is in them goes in parameters.
  const { rows } = await client.query<{ sealed: Buffer; owner: Record<string, string> }>(
    `SELECT ${column} AS sealed, jsonb_build_object(${row.map((name) => `'${name}', ${name}`).join(', ')}) AS owner
       FROM ${table} WHERE ${column} IS NOT NULL FOR UPDATE`,
  );
  const result: Resealed = { sealed: 0, unreadable: 0 };
  for (const { sealed, owner } of rows) {
    const owned = belongsTo(owner);
    if (unseal(current, sealed, owned) !== undefined) continue;
    const text = unseal(old, sealed, owned);
    if (text === undefined) {
      result.unreadable += 1;
      continue;
    }
    const again = seal(current, text, owned);
    await client.query(`UPDATE ${table} SET ${column} = $2 WHERE id = $1`, [owner.id, again]);
    result.sealed += 1;
  }
  return result;
}

async function change(
  pool: Pool,
  name: 'SESSION_SECRET' | 'CONNECTOR_SECRET_KEY',
  columns: readonly SealedColumn[],
  from: Secret,
  to: Secret,
  log: Pick<Logger, 'info' | 'warn'>,
): Promise<void> {
  const done = await withTransaction(pool, async (client) => {
    const all: Resealed = { sealed: 0, unreadable: 0 };
    for (const column of columns) {
      const { sealed, unreadable } = await resealColumn(client, column, from, to);
      all.sealed += sealed;
      all.unreadable += unreadable;
    }
    // The chain of what was done is sealed too, and its last link is the one of this.
    const links =
      name === 'SESSION_SECRET'
        ? await resealLinks(client, recordKey(String(from)), recordKey(String(to)))
        : 0;
    if (all.sealed + links > 0) {
      const details = { name, secrets: all.sealed, unreadable: all.unreadable };
      await recordAudit(client, { actor: null, origin: null, action: 'secret.change', details });
    }
    return { ...all, links };
  });
  const said = { ...done, remove: `${name}_PREVIOUS` };
  if (done.unreadable > 0) log.warn(said, 'some secrets cannot be opened with the one before');
  else if (done.sealed + done.links > 0) {
    log.info(said, 'everything is sealed with the new secret; the one before is not needed');
  } else {
    // What anybody seals with it is taken for good at each start (S56-03).
    log.warn(said, 'the secret of before is still in the configuration, and nothing needs it');
  }
}

/** The settings that have a secret of before. */
export function secretsBeforeOf({ previous }: Pick<Config, 'previous'>): string[] {
  return [
    ...(previous.sessionSecret === null ? [] : ['SESSION_SECRET_PREVIOUS']),
    ...(previous.connectorKey === null ? [] : ['CONNECTOR_SECRET_KEY_PREVIOUS']),
  ];
}

/**
 * Does nothing when no secret is being changed. When one is, nothing else can begin before, so it
 * waits for the database for as long as it takes.
 */
export async function changeSecrets(
  pool: Pool,
  { sessionSecret, connectors, previous }: Config,
  log: Pick<Logger, 'info' | 'warn'>,
  retryMs = 2_000,
): Promise<void> {
  const changeBoth = async () => {
    if (previous.sessionSecret !== null) {
      const columns = [SECOND_FACTORS, DESTINATION_CREDENTIALS, ACTION_CREDENTIALS];
      await change(pool, 'SESSION_SECRET', columns, previous.sessionSecret, sessionSecret, log);
    }
    if (previous.connectorKey !== null && connectors.secretKey !== null) {
      const { connectorKey } = previous;
      const columns = [CONNECTOR_CREDENTIALS];
      await change(pool, 'CONNECTOR_SECRET_KEY', columns, connectorKey, connectors.secretKey, log);
    }
  };
  for (let waiting = false; ; waiting = true) {
    try {
      await changeBoth();
      return;
    } catch (err) {
      if (!isDatabaseAway(err)) throw err;
      if (!waiting) log.warn({ err }, 'the secrets change once there is a database; waiting');
      await setTimeout(retryMs);
    }
  }
}
