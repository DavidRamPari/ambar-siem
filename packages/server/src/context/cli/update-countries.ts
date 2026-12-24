/**
 * `npm run countries:update`: bring the database that says in which country an address is, or a
 * newer one (S28). The server takes it within a minute, without starting again.
 */
import { ConfigError, countryDatabasePath } from '../../config.js';
import { loadDotEnv } from '../../env.js';
import { downloadCountries } from '../download-countries.js';

const USAGE = `Usage: npm run countries:update

Downloads IP to Country Lite, the free database of DB-IP (https://db-ip.com), which comes out
each month under the license CC BY 4.0, and puts it where COUNTRY_DATABASE says. The dashboard
links to DB-IP wherever it shows a country, which is what the license asks for.
`;

async function main(argv: readonly string[]): Promise<number> {
  if (argv.length > 0) {
    const help = argv.every((arg) => arg === '--help' || arg === '-h');
    (help ? process.stdout : process.stderr).write(USAGE);
    return help ? 0 : 2;
  }
  try {
    loadDotEnv();
    const path = countryDatabasePath();
    const { month, bytes } = await downloadCountries({ path });
    const size = (bytes / 1024 / 1024).toFixed(1);
    process.stdout.write(`IP to Country Lite of ${month}, by DB-IP: ${size} MB in ${path}\n`);
    return 0;
  } catch (err) {
    const why = err instanceof ConfigError || err instanceof Error ? err.message : String(err);
    process.stderr.write(`countries:update failed: ${why}\n`);
    return 1;
  }
}

process.exitCode = await main(process.argv.slice(2));
