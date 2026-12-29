/**
 * What the server does with what it is sent, with a parser that never ends with some lines and
 * rules that never end with some events, and with others that only take a while. `watch.test.ts`
 * starts it as a process of its own, because whoever is stuck cannot be looked at from inside.
 *
 * It takes the version and the deliveries from its arguments, each with its lines, and writes what
 * the pipeline answers to the last one. It saves its state after each, as the server does.
 * `LATER_MS` is how much later its clock is.
 */
import pg from 'pg';
import type { NormalizedEvent } from '@centinela/shared';
import { createPipeline, type Detector, type Parser } from '../../src/pipeline/index.js';
import { LogClosedError } from '../../src/pipeline/types.js';
import { createWatch } from '../../src/watch/index.js';

const { DATABASE_URL = '', TEST_SCHEMA = '', STUCK_AFTER = '3', SLOW_MS = '500' } = process.env;
const later = Number(process.env.LATER_MS ?? 0);
const [version = '', ...deliveries] = process.argv.slice(2);
const options = `-c search_path=${TEST_SCHEMA}`;
const pool = new pg.Pool({ connectionString: DATABASE_URL, options });

const forever = (): never => {
  for (;;);
};
/** Busy for as long as the clock says, on any machine. It ends, and nothing else is done meanwhile. */
const slowly = (): void => {
  const until = performance.now() + Number(SLOW_MS);
  while (performance.now() < until);
};
const parser: Parser = {
  source: 'syslog',
  input: 'line',
  parse(line, ctx) {
    if (line.includes('NEVER READ')) forever();
    if (line.includes('READ SLOWLY')) slowly();
    const event: Omit<NormalizedEvent, 'id' | 'ingestedAt'> = {
      ts: '2026-12-27T10:00:00.000Z',
      source: 'syslog',
      // A line of syslog names its machine, which is not always the one that delivers it.
      host: line.includes('OF ANOTHER') ? 'inner-01' : ctx.host,
      category: 'other',
      action: 'other',
      outcome: 'unknown',
      logsources: [],
      message: line,
      fields: {},
    };
    return { ok: true, event };
  },
};
const detector: Detector = {
  process(event) {
    if (event.message.includes('NEVER LOOKED AT')) forever();
    if (event.message.includes('LOOKED AT SLOWLY')) slowly();
    return [];
  },
  flush: () => [],
};

const watch = createWatch({
  pool,
  // The thread that watches has a connection of its own.
  databaseUrl: `${DATABASE_URL}?options=${encodeURIComponent(options)}`,
  version,
  stuckAfterSeconds: Number(STUCK_AFTER),
  log: { error: console.error, warn: () => undefined },
  now: () => Date.now() + later,
});
const pipeline = createPipeline({
  pool,
  detector,
  guard: watch,
  parsers: new Map([['syslog', parser]]),
  reorder: { windowMs: 0 },
  checkpoint: true,
  prepare: () => watch.ready(),
});
watch.start();
let answer = {};
for (const delivery of deliveries) {
  try {
    const { accepted, rejections } = await pipeline.ingest(delivery.split('\n'), {
      source: 'syslog',
      host: 'fw-01',
      timezone: 'UTC',
      receivedAt: new Date(),
      // Only what a machine sends is looked at again by the server that starts.
      stream: { kind: 'token', tokenId: null },
    });
    answer = { accepted, rejections };
  } catch (err) {
    if (!(err instanceof LogClosedError)) throw err;
    answer = { closedUntil: err.until.toISOString() };
  }
  await pipeline.checkpoint();
}
console.log(JSON.stringify(answer));
await watch.stop();
await pool.end();
