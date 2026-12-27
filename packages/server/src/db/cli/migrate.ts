/** `npm run db:migrate`: apply pending migrations to DATABASE_URL. */
import { ConfigError, loadConfig } from '../../config.js';
import { loadDotEnv } from '../../env.js';
import { NewerDatabaseError, newerMigrations, runMigrations } from '../migrate.js';
import { redactUrl } from '../url.js';

try {
  loadDotEnv();
  const config = loadConfig();
  const newer = await newerMigrations({ databaseUrl: config.databaseUrl });
  if (newer.length > 0) {
    const newerDatabase = new NewerDatabaseError(newer);
    // Whoever goes from one branch to another with one database has this every day.
    if (config.isProduction) throw newerDatabase;
    console.warn(newerDatabase.message);
  }
  const applied = await runMigrations({ databaseUrl: config.databaseUrl });
  if (applied.length === 0) {
    console.log(`Database is up to date (${redactUrl(config.databaseUrl)}).`);
  } else {
    console.log(`Applied ${applied.length} migration(s) to ${redactUrl(config.databaseUrl)}:`);
    for (const name of applied) console.log(`  - ${name}`);
  }
} catch (err) {
  const isSaid = err instanceof ConfigError || err instanceof NewerDatabaseError;
  console.error(isSaid ? err.message : `Migration failed: ${String(err)}`);
  process.exitCode = 1;
}
