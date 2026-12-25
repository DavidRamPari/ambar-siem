/**
 * What a loaded database costs and how fast it answers (S18): the bytes of the events and
 * of each index over them, and the time of what the dashboard asks for, through the same
 * functions its API uses. `scripts/capacity.ts` loads a database, calls this and prints
 * the result.
 */
import { performance } from 'node:perf_hooks';
import { DEFAULT_PAGE_LIMIT, parseSearch, type NormalizedEvent } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { z } from 'zod';
import { alertCountsByTechnique, listAlerts } from '../db/alerts.js';
import {
  eventHistogram,
  eventsForAlert,
  frequentValues,
  listEvents,
  type EventFilter,
} from '../db/events-read.js';
import { listHosts } from '../db/hosts.js';
import { readWanted } from '../db/hunt-events.js';
import { toCount } from '../db/sql.js';
import { overviewStats } from '../db/stats.js';
import { planHunt } from '../detection/hunt.js';
import type { RuleSet } from '../detection/index.js';

const DAY_MS = 24 * 60 * 60 * 1000;

// ---- storage -------------------------------------------------------------------------

export interface IndexSize {
  name: string;
  bytes: number;
}

export interface SourceSize {
  source: string;
  events: number;
  /** Average bytes on disk of a whole row, of `message` and of `fields`. */
  rowBytes: number;
  messageBytes: number;
  fieldsBytes: number;
}

export interface Storage {
  events: number;
  alerts: number;
  /** The rows of every day. */
  tableBytes: number;
  /** Values PostgreSQL keeps outside the rows because they are long, compressed. */
  toastBytes: number;
  indexes: IndexSize[];
  /** `events` with everything that belongs to it. */
  totalBytes: number;
  sources: SourceSize[];
}

/** Rows read to average the size of a source's events. */
const SAMPLED_EVENTS = 100_000;

export async function measureStorage(pool: Pool): Promise<Storage> {
  const { rows: sizes } = await pool.query<{
    table_bytes: string;
    toast_bytes: string;
    total_bytes: string;
  }>(
    `SELECT sum(pg_relation_size(c.oid)) AS table_bytes,
            sum(coalesce(pg_total_relation_size(nullif(c.reltoastrelid, 0)), 0)) AS toast_bytes,
            sum(pg_total_relation_size(c.oid)) AS total_bytes
       FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
      WHERE i.inhparent = 'events'::regclass`,
  );
  const { rows: indexes } = await pool.query<{ name: string; bytes: string }>(
    `SELECT c.relname AS name, sum(pg_relation_size(h.inhrelid)) AS bytes
       FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
            JOIN pg_inherits h ON h.inhparent = c.oid
      WHERE i.indrelid = 'events'::regclass
      GROUP BY 1 ORDER BY 2 DESC, 1`,
  );
  const { rows: counts } = await pool.query<{ source: string; events: string }>(
    'SELECT source, count(*) AS events FROM events GROUP BY source ORDER BY 2 DESC, 1',
  );
  const events = counts.reduce((sum, row) => sum + toCount(row.events), 0);
  const percent = events === 0 ? 100 : Math.min(100, (100 * SAMPLED_EVENTS) / events);
  const { rows: averages } = await pool.query<{
    source: string;
    row_bytes: number;
    message_bytes: number;
    fields_bytes: number;
  }>(
    `SELECT source,
            avg(pg_column_size(e.*))::float8 AS row_bytes,
            avg(pg_column_size(message))::float8 AS message_bytes,
            avg(pg_column_size(fields))::float8 AS fields_bytes
       FROM events e TABLESAMPLE SYSTEM ($1) GROUP BY source`,
    [percent],
  );
  const bySource = new Map(averages.map((row) => [row.source, row]));
  const { rows: alerts } = await pool.query<{ count: string }>(
    'SELECT count(*) AS count FROM alerts',
  );
  return {
    events,
    alerts: toCount(alerts[0]?.count),
    tableBytes: toCount(sizes[0]?.table_bytes),
    toastBytes: toCount(sizes[0]?.toast_bytes),
    totalBytes: toCount(sizes[0]?.total_bytes),
    indexes: indexes.map((row) => ({ name: row.name, bytes: toCount(row.bytes) })),
    sources: counts.map((row) => {
      const average = bySource.get(row.source);
      return {
        source: row.source,
        events: toCount(row.events),
        rowBytes: Math.round(average?.row_bytes ?? 0),
        messageBytes: Math.round(average?.message_bytes ?? 0),
        fieldsBytes: Math.round(average?.fields_bytes ?? 0),
      };
    }),
  };
}

// ---- searches ------------------------------------------------------------------------

/** Values to search for, taken from the data so that a search is neither empty nor chosen. */
export interface Picks {
  /** The host that wrote the fewest events of the last day. */
  quietHost: string;
  /** The user and the address with the fewest events of the last week, of those with ten or more. */
  rareUser: string;
  rareIp: string;
  /** The alert with the most linked events. */
  alertId: string | null;
}

export interface SearchContext {
  /** The end of the data: every range ends here. */
  now: Date;
  /** The start of the data. */
  start: Date;
  picks: Picks;
  rules: RuleSet;
}

export interface Search {
  id: string;
  label: string;
  run(pool: Pool, context: SearchContext): Promise<unknown>;
}

const RARE = 10;

export async function pickValues(pool: Pool, now: Date): Promise<Picks> {
  const since = (days: number) => new Date(now.getTime() - days * DAY_MS);
  const first = async (sql: string, values: unknown[]): Promise<string | null> => {
    const { rows } = await pool.query<{ value: string | null }>(sql, values);
    return rows[0]?.value ?? null;
  };
  const quietHost = await first(
    `SELECT host AS value FROM events WHERE ts >= $1 AND ts <= $2
      GROUP BY host ORDER BY count(*), host LIMIT 1`,
    [since(1), now],
  );
  const rareUser = await first(
    `SELECT user_name AS value FROM events WHERE ts >= $1 AND ts <= $2 AND user_name IS NOT NULL
      GROUP BY user_name HAVING count(*) >= $3 ORDER BY count(*), user_name LIMIT 1`,
    [since(7), now, RARE],
  );
  const rareIp = await first(
    `SELECT host(src_ip) AS value FROM events WHERE ts >= $1 AND ts <= $2 AND src_ip IS NOT NULL
      GROUP BY src_ip HAVING count(*) >= $3 ORDER BY count(*), src_ip LIMIT 1`,
    [since(7), now, RARE],
  );
  if (quietHost === null || rareUser === null || rareIp === null) {
    throw new Error('the last week of the data has no host, user or address to search for');
  }
  const alertId = await first(
    `SELECT alert_id AS value FROM alert_events GROUP BY alert_id ORDER BY count(*) DESC, alert_id LIMIT 1`,
    [],
  );
  return { quietHost, rareUser, rareIp, alertId };
}

type Range = 1 | 7 | 30 | 'all';

const RANGE_LABELS: Readonly<Record<Range, string>> = {
  1: 'last 24 hours',
  7: 'last 7 days',
  30: 'last 30 days',
  all: 'whole period',
};

const from = ({ now, start }: SearchContext, range: Range): Date =>
  range === 'all' ? start : new Date(now.getTime() - range * DAY_MS);

function eventSearch(
  id: string,
  label: string,
  range: Range,
  filter: (picks: Picks) => Partial<EventFilter> = () => ({}),
): Search {
  return {
    id,
    label: `Events, ${label ? `${label}, ` : ''}${RANGE_LABELS[range]}`,
    run: (pool, context) =>
      listEvents(pool, {
        from: from(context, range),
        to: context.now,
        limit: DEFAULT_PAGE_LIMIT,
        ...filter(context.picks),
      }),
  };
}

/** A search in the language people type it in. */
function search(text: string): Partial<EventFilter> {
  const parsed = parseSearch(text);
  if (!parsed.ok) throw new Error(`${text}: ${parsed.error.code}`);
  return { search: parsed.search };
}

/** The fields that the panel beside the events shows before anyone adds one. */
const PANEL_FIELDS = ['host', 'user', 'ip', 'action', 'outcome', 'source'];

/** A rule over thirty days of what is stored (S21), by the file it is in. */
function hunt(id: string, label: string, path: string): Search {
  return {
    id,
    label: `A rule over what is stored, ${label}, ${RANGE_LABELS[30]}`,
    async run(pool, context) {
      const rule = context.rules.rules.find(({ meta }) => meta.path === path);
      const plan = rule && planHunt(context.rules, rule.meta.id);
      if (plan === undefined) throw new Error(`${path}: the engine cannot run it`);
      const period = {
        fromMs: from(context, 30).getTime() - plan.warmUpMs,
        toMs: context.now.getTime(),
      };
      const evaluate = (events: readonly NormalizedEvent[]) => {
        for (const event of events) plan.engine.process(event);
      };
      const { signal } = new AbortController();
      await readWanted(pool, plan.wanted, period, signal, evaluate, () => undefined);
    },
  };
}

/** What people ask of the dashboard, page by page. */
export const SEARCHES: readonly Search[] = [
  eventSearch('events-24h', '', 1),
  eventSearch('failed-7d', 'failed', 7, () => ({ outcome: 'failure' })),
  eventSearch('host-24h', 'a quiet host', 1, ({ quietHost }) => ({ host: quietHost })),
  // A machine that was retired, or a name typed wrong.
  eventSearch('host-none-all', 'a host with no events', 'all', () => ({ host: 'retired-07' })),
  eventSearch('user-all', 'a rare user', 'all', ({ rareUser }) => ({ user: rareUser })),
  eventSearch('ip-all', 'a rare address', 'all', ({ rareIp }) => ({ ip: rareIp })),
  eventSearch('text-common-all', 'a common word (session)', 'all', () => search('session')),
  eventSearch('text-uncommon-all', 'an uncommon word (deploy)', 'all', () => search('deploy')),
  eventSearch('text-rare-all', 'a rare word (sekurlsa)', 'all', () => search('sekurlsa')),
  eventSearch('text-none-all', 'a word that is nowhere', 'all', () => search('xqzwv')),
  eventSearch('field-all', 'a field (LogonType:7)', 'all', () => search('LogonType:7')),
  eventSearch('program-all', 'a program (process.name:certutil.exe)', 'all', () =>
    search('process.name:certutil.exe'),
  ),
  // The first is mostly what to leave out, and no index helps with the second.
  eventSearch('several-7d', 'three conditions', 7, () =>
    search('failure not ip:10.0.0.0/8 not user:(root or admin)'),
  ),
  eventSearch('part-24h', 'part of a word (*katz*)', 1, () => search('*katz*')),
  ...([1, 30] as const).flatMap((days): Search[] => [
    {
      id: `values-${days}d`,
      label: `Fields panel, ${RANGE_LABELS[days]}`,
      run: (pool, context) =>
        frequentValues(pool, PANEL_FIELDS, { from: from(context, days), to: context.now }, 5),
    },
    {
      id: `over-time-${days}d`,
      label: `Events over time, ${RANGE_LABELS[days]}`,
      run: (pool, context) =>
        eventHistogram(
          pool,
          { from: from(context, days), to: context.now },
          { bucket: days === 30 ? '1d' : '1h', utcOffset: 0 },
        ),
    },
  ]),
  {
    id: 'over-time-most-30d',
    label: 'Events over time (outcome:success), last 30 days',
    run: (pool, context) =>
      eventHistogram(
        pool,
        { from: from(context, 30), to: context.now, ...search('outcome:success') },
        { bucket: '1d', utcOffset: 0 },
      ),
  },
  ...([1, 7, 30] as const).map((days): Search => ({
    id: `overview-${days}d`,
    label: `Overview, ${RANGE_LABELS[days]}`,
    run: (pool, context) =>
      overviewStats(
        pool,
        { from: from(context, days), to: context.now },
        { bucket: days === 30 ? '1d' : '1h', utcOffset: 0 },
      ),
  })),
  {
    id: 'attack-30d',
    label: 'ATT&CK matrix, last 30 days',
    run: (pool, context) =>
      alertCountsByTechnique(pool, { from: from(context, 30), to: context.now }),
  },
  {
    id: 'alerts-30d',
    label: 'Alerts, last 30 days',
    run: (pool, context) =>
      listAlerts(pool, { from: from(context, 30), to: context.now, limit: DEFAULT_PAGE_LIMIT }),
  },
  {
    id: 'alert-events',
    label: 'Events of one alert',
    run: async (pool, { picks }) =>
      picks.alertId === null ? [] : eventsForAlert(pool, picks.alertId, 100),
  },
  { id: 'hosts', label: 'Hosts', run: (pool, { now }) => listHosts(pool, now) },
  hunt(
    'hunt-program-30d',
    'one program',
    'rules/sigma/windows/process_creation/proc_creation_win_certutil_download.yml',
  ),
  hunt(
    'hunt-web-30d',
    'web requests',
    'rules/sigma/web/webserver_generic/web_sql_injection_in_access_logs.yml',
  ),
  hunt('hunt-correlation-30d', 'a correlation', 'rules/correlation/ssh_bruteforce.yml'),
];

// ---- timing --------------------------------------------------------------------------

/** One statement of a search and how PostgreSQL found its rows. */
export interface StatementPlan {
  /** The scans, innermost first: `Index Scan events_pkey`, `Seq Scan events`. */
  scans: string[];
  /** How many of the tables `events` is divided into were read. */
  days: number;
  /** Rows read and thrown away because a condition no index covers did not hold. */
  discarded: number;
  /** 8 kB pages read, from PostgreSQL's memory or from outside it. */
  pages: number;
  ms: number;
}

export interface SearchResult {
  id: string;
  label: string;
  /** The first run, which may find nothing in memory yet. */
  firstMs: number;
  medianMs: number;
  slowestMs: number;
  statements: StatementPlan[];
}

interface Statement {
  text: string;
  values: unknown[];
}

/**
 * The same pool, noting every statement a search sends. Of those that it sends on a connection of
 * its own only what reads a table is noted, and not how its transaction begins and ends.
 */
export function recordStatements(pool: Pool): { pool: Pool; statements: Statement[] } {
  const statements: Statement[] = [];
  const noting = <T extends Pool | PoolClient>(db: T, wanted: (text: string) => boolean): T =>
    new Proxy(db, {
      get(target, property, receiver) {
        if (property === 'query') {
          return (text: string, values: unknown[] = []) => {
            if (wanted(text)) statements.push({ text, values });
            return target.query(text, values);
          };
        }
        if (property === 'connect' && target === pool) {
          return async () =>
            noting(await pool.connect(), (text) => /^SELECT\b[^]*\bFROM\b/.test(text));
        }
        return Reflect.get(target, property, receiver) as unknown;
      },
    });
  return { pool: noting(pool, () => true), statements };
}

interface PlanNode {
  'Node Type': string;
  'Index Name'?: string | undefined;
  'Relation Name'?: string | undefined;
  'Rows Removed by Filter'?: number | undefined;
  'Rows Removed by Index Recheck'?: number | undefined;
  'Actual Loops'?: number | undefined;
  'Shared Hit Blocks'?: number | undefined;
  'Shared Read Blocks'?: number | undefined;
  Plans?: PlanNode[] | undefined;
}

const planNodeSchema: z.ZodType<PlanNode> = z.lazy(() =>
  z.object({
    'Node Type': z.string(),
    'Index Name': z.string().optional(),
    'Relation Name': z.string().optional(),
    'Rows Removed by Filter': z.number().optional(),
    'Rows Removed by Index Recheck': z.number().optional(),
    'Actual Loops': z.number().optional(),
    'Shared Hit Blocks': z.number().optional(),
    'Shared Read Blocks': z.number().optional(),
    Plans: z.array(planNodeSchema).optional(),
  }),
);
const explainSchema = z
  .array(z.object({ Plan: planNodeSchema, 'Execution Time': z.number() }))
  .min(1);

/** The table or index each table of a day, and each index of one, is a part of. */
export type DayParts = ReadonlyMap<string, string>;

/** `events_20261222` and `events_20261222_pkey` to `events` and `events_pkey`. */
export async function readDayParts(pool: Pool): Promise<DayParts> {
  const { rows } = await pool.query<{ part: string; whole: string }>(
    `SELECT c.relname AS part, p.relname AS whole
       FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
            JOIN pg_class p ON p.oid = i.inhparent
      WHERE i.inhparent = 'events'::regclass
         OR i.inhparent IN (SELECT indexrelid FROM pg_index WHERE indrelid = 'events'::regclass)`,
  );
  return new Map(rows.map((row) => [row.part, row.whole]));
}

/**
 * The scans of a plan and the rows they threw away, from the inside out. The same scan of
 * several days counts once, and a day the plan holds but never had to read, not at all.
 */
export function readPlan(json: unknown, parts: DayParts = new Map()): StatementPlan {
  const [root] = explainSchema.parse(json);
  if (!root) throw new Error('EXPLAIN returned no plan');
  const scans: string[] = [];
  const days = new Set<string>();
  let discarded = 0;
  const visit = (node: PlanNode) => {
    if (node['Actual Loops'] === 0) return;
    for (const child of node.Plans ?? []) visit(child);
    const relation = node['Relation Name'];
    if (relation !== undefined && parts.has(relation)) days.add(relation);
    const target = node['Index Name'] ?? relation;
    if (target === undefined) return;
    const scan = `${node['Node Type']} ${parts.get(target) ?? target}`;
    if (!scans.includes(scan)) scans.push(scan);
    const perLoop =
      (node['Rows Removed by Filter'] ?? 0) + (node['Rows Removed by Index Recheck'] ?? 0);
    discarded += perLoop * (node['Actual Loops'] ?? 1);
  };
  visit(root.Plan);
  return {
    scans,
    days: days.size,
    discarded,
    pages: (root.Plan['Shared Hit Blocks'] ?? 0) + (root.Plan['Shared Read Blocks'] ?? 0),
    ms: root['Execution Time'],
  };
}

export function median(values: readonly number[]): number {
  if (values.length === 0) throw new RangeError('median of no values');
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  const upper = sorted[middle] ?? 0;
  return sorted.length % 2 === 1 ? upper : ((sorted[middle - 1] ?? 0) + upper) / 2;
}

/** Run a search `runs` times and then ask PostgreSQL how it finds the rows. */
export async function timeSearch(
  pool: Pool,
  search: Search,
  context: SearchContext,
  runs: number,
): Promise<SearchResult> {
  const times: number[] = [];
  for (let run = 0; run < runs; run += 1) {
    const started = performance.now();
    await search.run(pool, context);
    times.push(performance.now() - started);
  }
  const recorded = recordStatements(pool);
  await search.run(recorded.pool, context);
  const parts = await readDayParts(pool);
  const statements: StatementPlan[] = [];
  for (const { text, values } of recorded.statements) {
    const { rows } = await pool.query<{ 'QUERY PLAN': unknown }>(
      `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) ${text}`,
      values,
    );
    statements.push(readPlan(rows[0]?.['QUERY PLAN'], parts));
  }
  return {
    id: search.id,
    label: search.label,
    firstMs: times[0] ?? 0,
    medianMs: median(times),
    slowestMs: Math.max(...times),
    statements,
  };
}
