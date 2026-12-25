/** `npm run accounts`: `accountsCommand` over the database of DATABASE_URL. */
import { ConfigError, loadConfig } from '../../config.js';
import { createPool } from '../../db/pool.js';
import { loadDotEnv } from '../../env.js';
import { createLogger } from '../../logger.js';
import { sealRecordsOf } from '../../records/links.js';
import { accountsCommand } from '../accounts-command.js';

try {
  loadDotEnv();
  const config = loadConfig();
  const pool = createPool(config.databaseUrl, createLogger(config), { max: 1 });
  sealRecordsOf(pool, config.sessionSecret);
  try {
    process.exitCode = await accountsCommand(process.argv.slice(2), {
      pool,
      out: (text) => process.stdout.write(text),
      err: (text) => process.stderr.write(text),
    });
  } finally {
    await pool.end();
  }
} catch (err) {
  console.error(err instanceof ConfigError ? err.message : `It could not be done: ${String(err)}`);
  process.exitCode = 1;
}
