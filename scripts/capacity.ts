/**
 * `npm run capacity -- --database-url <url> [options]`
 *
 * Loads days of demo traffic into a database of its own, through the real pipeline (parse,
 * store, detect, write alerts), and measures what they cost: events per second as the table
 * grows, bytes per million events, and the time of what the dashboard asks for. It prints
 * the Markdown tables of docs/CAPACITY.md.
 *
 * It only ever adds: it creates the tables in an empty database and refuses one that
 * already holds events, unless `--reuse` asks to measure those without loading more.
 */
import { writeFileSync } from 'node:fs';
import { cpus, totalmem } from 'node:os';
import { join, resolve } from 'node:path';
import { deliveries } from '@centinela/loggen';
import {
  CAPACITY_USAGE,
  capacityMarkdown,
  formatBytes,
  formatCount,
  formatMs,
  loadDeliveries,
  measureStorage,
  parseCapacityArgs,
  pickValues,
  SEARCHES,
  timeSearch,
  type CapacityOptions,
  type CapacityReport,
  type SearchResult,
} from '../packages/server/src/capacity/index.js';
import { countDay, daysToCount } from '../packages/server/src/db/day-counts.js';
import { runMigrations } from '../packages/server/src/db/migrate.js';
import { createPool, type Pool } from '../packages/server/src/db/pool.js';
import { redactUrl } from '../packages/server/src/db/url.js';
import { loadRuleSet } from '../packages/server/src/detection/index.js';
import { loadDotEnv } from '../packages/server/src/env.js';
import { createLogger } from '../packages/server/src/logger.js';
import { repoRoot } from '../packages/server/src/paths.js';

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
/** A line of progress every so many events. */
const PROGRESS_EVENTS = 250_000;

const print = (line = '') => process.stdout.write(`${line}\n`);

async function load(pool: Pool, options: CapacityOptions, endMs: number) {
  const { days, sites, seed } = options;
  const startMs = endMs - days * DAY_MS;
  print(`Loading ${days} days of ${sites} site(s) up to ${new Date(endMs).toISOString()}`);
  const started = Date.now();
  let shown = 0;
  const steps = await loadDeliveries(pool, deliveries({ seed, days, sites, startMs }), {
    startMs,
    onProgress(stored) {
      if (stored - shown < PROGRESS_EVENTS) return;
      shown = stored;
      print(`  ${formatCount(stored)} events, ${Math.round((Date.now() - started) / 1000)} s`);
    },
  });
  return { days, sites, seed, steps };
}

async function search(pool: Pool, runs: number, now: Date): Promise<SearchResult[]> {
  const { rows } = await pool.query<{ start: Date | null }>('SELECT min(ts) AS start FROM events');
  const start = rows[0]?.start;
  if (!start) throw new Error('the database holds no events to search');
  const rules = loadRuleSet(join(repoRoot, 'rules'));
  const context = { now, start, picks: await pickValues(pool, now), rules };
  const results: SearchResult[] = [];
  for (const item of SEARCHES) {
    const result = await timeSearch(pool, item, context, runs);
    print(`  ${result.label.padEnd(58)} ${formatMs(result.medianMs)}`);
    results.push(result);
  }
  return results;
}

async function describeServer(pool: Pool): Promise<Pick<CapacityReport, 'versions' | 'settings'>> {
  const { rows } = await pool.query<{ name: string; value: string }>(
    `SELECT name, current_setting(name) AS value FROM unnest($1::text[]) AS name`,
    [['server_version', 'shared_buffers', 'work_mem', 'effective_cache_size', 'random_page_cost']],
  );
  const { server_version: version = '?', ...settings } = Object.fromEntries(
    rows.map((row) => [row.name, row.value]),
  );
  return {
    versions: `PostgreSQL ${version.split(' ')[0] ?? '?'}, Node ${process.version}`,
    settings,
  };
}

async function main(argv: string[]): Promise<number> {
  let options: CapacityOptions | 'help';
  try {
    loadDotEnv();
    options = parseCapacityArgs(argv, process.env);
  } catch (err) {
    process.stderr.write(
      `${err instanceof Error ? err.message : String(err)}\n\n${CAPACITY_USAGE}`,
    );
    return 2;
  }
  if (options === 'help') {
    print(CAPACITY_USAGE);
    return 0;
  }

  print(`Database: ${redactUrl(options.databaseUrl)}`);
  await runMigrations({ databaseUrl: options.databaseUrl });
  const pool = createPool(options.databaseUrl, createLogger({ logLevel: 'warn' }));
  try {
    const newest = await pool.query<{ ts: Date | null }>('SELECT max(ts) AS ts FROM events');
    const newestEvent = newest.rows[0]?.ts ?? null;
    if (newestEvent !== null && !options.reuse) {
      process.stderr.write(
        'The database already holds events. Use an empty one, or --reuse to measure those.\n',
      );
      return 1;
    }
    const endMs = Math.floor(Date.now() / HOUR_MS) * HOUR_MS;
    const loaded = options.reuse ? null : await load(pool, options, endMs);
    const now = loaded === null && newestEvent !== null ? newestEvent : new Date(endMs);

    // What a running installation does by itself: the counts of the days that ended (S53), and
    // with autovacuum statistics for the planner and the pending entries of the search index.
    for (const startMs of await daysToCount(pool, now)) await countDay(pool, startMs, now);
    await pool.query('VACUUM (ANALYZE) events, alerts, alert_events');
    const storage = await measureStorage(pool);
    print(`Stored: ${formatCount(storage.events)} events in ${formatBytes(storage.totalBytes)}`);
    const searches = await search(pool, options.runs, now);

    const report: CapacityReport = {
      machine: `${cpus().length} CPU (${cpus()[0]?.model.trim() ?? 'unknown'}), ${Math.round(totalmem() / 2 ** 30)} GiB of memory`,
      ...(await describeServer(pool)),
      load: loaded,
      storage,
      searches,
    };
    print();
    print(capacityMarkdown(report));
    if (options.json !== undefined) {
      const path = resolve(process.env['INIT_CWD'] ?? process.cwd(), options.json);
      writeFileSync(path, `${JSON.stringify(report, null, 2)}\n`);
      print(`Every number: ${path}`);
    }
    return 0;
  } finally {
    await pool.end();
  }
}

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (err: unknown) => {
    process.stderr.write(`capacity failed: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 1;
  },
);
