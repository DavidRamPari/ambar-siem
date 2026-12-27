import { readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { runner } from 'node-pg-migrate';
import pg from 'pg';

/** `packages/server/migrations/`, the same relative location from `src/db` and `dist/db`. */
export const migrationsDir = fileURLToPath(new URL('../../migrations', import.meta.url));

export const MIGRATIONS_TABLE = 'pgmigrations';

export interface MigrateOptions {
  databaseUrl: string;
  /** Target schema (created if missing). Defaults to `public`. Tests use a throwaway schema. */
  schema?: string;
  log?: (message: string) => void;
}

/** Apply pending migrations; returns the names of the migrations that ran (empty when up to date). */
export async function runMigrations(options: MigrateOptions): Promise<string[]> {
  const log = options.log ?? (() => undefined);
  const applied = await runner({
    databaseUrl: options.databaseUrl,
    dir: migrationsDir,
    direction: 'up',
    migrationsTable: MIGRATIONS_TABLE,
    ...(options.schema === undefined ? {} : { schema: options.schema, createSchema: true }),
    checkOrder: true,
    singleTransaction: true,
    advisoryLockMode: 'wait',
    log,
    logger: { debug: () => undefined, info: log, warn: log, error: log },
  });
  return applied.map((migration) => migration.name);
}

/** A database is of a newer version than this one. */
export class NewerDatabaseError extends Error {
  constructor(migrations: readonly string[]) {
    super(
      'This database is of a newer version of Ámbar, with changes that this one does not know: ' +
        `${migrations.join(', ')}. Start that version again, or bring back a copy that this one ` +
        'can read (docs/INSTALL.md, "Bring one back").',
    );
    this.name = 'NewerDatabaseError';
  }
}

/**
 * The migrations that a database has and this version does not: a newer one made them (S58).
 * Nothing is known of what they changed, so what this version writes there can be wrong.
 */
export async function newerMigrations({
  databaseUrl,
  schema = 'public',
}: Pick<MigrateOptions, 'databaseUrl' | 'schema'>): Promise<string[]> {
  const known = new Set(readdirSync(migrationsDir).map((file) => file.replace(/\.[^.]+$/, '')));
  const client = new pg.Client({ connectionString: databaseUrl });
  await client.connect();
  try {
    const table = `${pg.escapeIdentifier(schema)}.${pg.escapeIdentifier(MIGRATIONS_TABLE)}`;
    const { rows: there } = await client.query<{ is: boolean }>(
      'SELECT to_regclass($1) IS NOT NULL AS is',
      [table],
    );
    if (there[0]?.is !== true) return [];
    const { rows } = await client.query<{ name: string }>(`SELECT name FROM ${table} ORDER BY id`);
    return rows.map(({ name }) => name).filter((name) => !known.has(name));
  } finally {
    await client.end();
  }
}
