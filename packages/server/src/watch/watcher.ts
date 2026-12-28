/**
 * Looks at the server from another thread (S74, ARCHITECTURE §7.9). Each second the server says
 * that it goes on. When it has not said it for long enough, this writes down what it had in its
 * hands and ends the process, so that whoever starts it again has one that works.
 *
 * It counts its own seconds and not the time: a machine that slept wakes both threads at once.
 */
import { writeSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';
import { parentPort, workerData } from 'node:worker_threads';
import pg from 'pg';
import { putAside } from '../db/set-aside.js';
import { Hands, type Held } from './hands.js';

export interface WatcherData {
  memory: SharedArrayBuffer;
  databaseUrl: string;
  version: string;
  stuckAfterSeconds: number;
}

const { memory, databaseUrl, version, stuckAfterSeconds } = workerData as WatcherData;
const hands = new Hands(memory);
const SECOND_MS = 1_000;
/** For the database. The server that is stuck does not wait longer for it. */
const WRITE_MS = 10_000;
const ERROR = 50;
const FATAL = 60;

/** The logger writes from the thread of the server, which is stuck. What a line says stays out. */
function say(level: number, msg: string, more: Record<string, unknown> = {}): void {
  const entry = { level, time: Date.now(), service: 'centinela-server', ...more, msg };
  writeSync(1, `${JSON.stringify(entry)}\n`);
}

async function write(held: Held): Promise<void> {
  const client = new pg.Client({
    connectionString: databaseUrl,
    connectionTimeoutMillis: WRITE_MS / 2,
    query_timeout: WRITE_MS / 2,
  });
  client.on('error', () => undefined);
  try {
    await client.connect();
    await putAside(client, held, version, new Date());
  } finally {
    client.end().catch(() => undefined);
  }
}

async function onStuck(beats: number): Promise<void> {
  const { held } = hands;
  const inHands =
    held.what === 'line'
      ? { what: held.what, source: held.source, host: held.host, length: held.length }
      : held;
  say(FATAL, `the server has done nothing else for ${stuckAfterSeconds} seconds`, { inHands });
  await Promise.race([
    write(held).catch((err: unknown) => {
      say(ERROR, 'could not write down what left the server stuck', { err: String(err) });
    }),
    sleep(WRITE_MS),
  ]);
  if (hands.beats !== beats) {
    // It went on by itself. It is told, so that it does not take the same again.
    parentPort?.postMessage('set aside');
    return;
  }
  say(FATAL, 'ending the server, so that it is started again');
  process.kill(process.pid, 'SIGKILL');
  await sleep(SECOND_MS);
  say(FATAL, 'the first process of a container cannot end itself: start it with init (Docker)');
}

let last = hands.beats;
let still = 0;
setInterval(() => {
  const { beats } = hands;
  still = beats === last ? still + 1 : 0;
  last = beats;
  if (still === stuckAfterSeconds) void onStuck(beats);
}, SECOND_MS);
