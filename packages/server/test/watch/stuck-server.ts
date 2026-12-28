/**
 * What the server does with what it is sent, with a parser that never ends with some lines and
 * rules that never end with some events. `watch.test.ts` starts it as a process of its own,
 * because whoever is stuck cannot be looked at from inside.
 *
 * It takes the version and the deliveries from its arguments, each with its lines, and writes what
 * the pipeline answers to the last one. It saves its state after each, as the server does.
 */
import pg from 'pg';
import type { NormalizedEvent } from '@centinela/shared';
import { createPipeline, type Detector, type Parser } from '../../src/pipeline/index.js';
import { createWatch } from '../../src/watch/index.js';

const { DATABASE_URL = '', TEST_SCHEMA = '', STUCK_AFTER = '3' } = process.env;
const [version = '', ...deliveries] = process.argv.slice(2);
const options = `-c search_path=${TEST_SCHEMA}`;
const pool = new pg.Pool({ connectionString: DATABASE_URL, options });

const forever = (): never => {
  for (;;);
};
const parser: Parser = {
  source: 'syslog',
  input: 'line',
  parse(line, ctx) {
    if (line.includes('NEVER READ')) forever();
    const event: Omit<NormalizedEvent, 'id' | 'ingestedAt'> = {
      ts: '2026-12-27T10:00:00.000Z',
      source: 'syslog',
      host: ctx.host,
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
  const { accepted, rejections } = await pipeline.ingest(delivery.split('\n'), {
    source: 'syslog',
    host: 'fw-01',
    timezone: 'UTC',
    receivedAt: new Date(),
    // Only what a machine sends is looked at again by the server that starts.
    stream: { kind: 'token', tokenId: null },
  });
  answer = { accepted, rejections };
  await pipeline.checkpoint();
}
console.log(JSON.stringify(answer));
await watch.stop();
await pool.end();
