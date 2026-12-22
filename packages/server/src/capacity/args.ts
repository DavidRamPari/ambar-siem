/** Command-line options of `npm run capacity`. */
import { parseArgs } from 'node:util';
import { z } from 'zod';

export const MAX_CAPACITY_DAYS = 1000;
export const MAX_CAPACITY_SITES = 10;

export const CAPACITY_USAGE = `Usage: npm run capacity -- --database-url <url> [options]

Loads demo traffic into an empty database of its own and measures ingest, disk and searches.
One site is seven hosts, and about 68,000 events and 150 MB a day.

Options:
  --database-url <url>  an empty database, not the one in DATABASE_URL (or set
                        CAPACITY_DATABASE_URL)
  --days <n>            days of traffic, ending at the current hour (default: 30)
  --sites <n>           copies of the demo company, 1 to ${MAX_CAPACITY_SITES} (default: 1)
  --seed <n>            seed of the first day (default: 42)
  --runs <n>            times each search runs (default: 5)
  --reuse               measure the events the database already holds; load nothing
  --json <path>         also write every number as JSON
  -h, --help            show this help
`;

const integer = (min: number, max: number) => z.coerce.number().int().min(min).max(max);

const optionsSchema = z.object({
  'database-url': z.url({
    protocol: /^postgres(ql)?$/,
    error: 'give the URL of a PostgreSQL database',
  }),
  days: integer(1, MAX_CAPACITY_DAYS).default(30),
  sites: integer(1, MAX_CAPACITY_SITES).default(1),
  seed: integer(0, 1_000_000_000).default(42),
  runs: integer(1, 100).default(5),
  reuse: z.boolean().default(false),
  json: z.string().min(1).optional(),
});

export interface CapacityOptions {
  databaseUrl: string;
  days: number;
  sites: number;
  seed: number;
  runs: number;
  reuse: boolean;
  json: string | undefined;
}

/** Parse argv; 'help' for -h, and an Error with one line per wrong option. */
export function parseCapacityArgs(
  argv: string[],
  env: Readonly<Record<string, string | undefined>>,
): CapacityOptions | 'help' {
  const { values } = parseArgs({
    args: argv,
    options: {
      'database-url': { type: 'string' },
      days: { type: 'string' },
      sites: { type: 'string' },
      seed: { type: 'string' },
      runs: { type: 'string' },
      reuse: { type: 'boolean' },
      json: { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  });
  if (values.help) return 'help';
  const parsed = optionsSchema.safeParse({
    ...values,
    'database-url': values['database-url'] ?? env['CAPACITY_DATABASE_URL'],
  });
  if (!parsed.success) {
    throw new Error(
      parsed.error.issues.map((i) => `--${i.path.map(String).join('.')}: ${i.message}`).join('\n'),
    );
  }
  const { 'database-url': databaseUrl, json, ...rest } = parsed.data;
  if (databaseUrl === env['DATABASE_URL']) {
    throw new Error('--database-url: use a database of its own, not the one in DATABASE_URL');
  }
  return { ...rest, databaseUrl, json };
}
