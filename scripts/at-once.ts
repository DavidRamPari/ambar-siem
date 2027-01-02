/**
 * `npm run at-once -- --env <file> [options]`
 *
 * Plays runs in which everything happens at once (packages/server/test/at-once) against a server
 * of production that it starts itself, and cuts it in the worst moments: it ends the server with
 * SIGKILL, restarts the database or ends it too. After each run it holds the server against what
 * it was asked and answered, and writes what is not as it should be. The tests play one short run
 * each time; this is for hours, each run with another seed.
 *
 * The file of `--env` is the environment of the server, one NAME=value in each line: it needs a
 * database of its own, which stays with all that the runs leave in it. `--database-restart` and
 * `--database-kill` are commands of the shell that restart its PostgreSQL, and that end it as a
 * power cut does and start it again.
 */
import { spawn, execFile, type ChildProcess } from 'node:child_process';
import { appendFileSync, createWriteStream, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseArgs, promisify } from 'node:util';
import pg from 'pg';
import { compare } from '../packages/server/test/at-once/compare.js';
import { play, type Cut, type Stage } from '../packages/server/test/at-once/play.js';
import { randomFrom } from '../packages/server/test/parsers/deformed.js';

const run = promisify(execFile);

const USAGE = `Usage: npm run at-once -- --env <file> [options]

  --env <file>               The environment of the server: NAME=value lines
  --tree <folder>            The repository whose built server is started (default: this one)
  --seed <n>                 The first seed (default: the clock); each run takes the next one
  --runs <n>                 How many runs (default 1)
  --minutes <n>              Or for how long: runs begin until the time is over
  --workers <n>              How many do things at once (default 6)
  --rounds <n>               How many things each does in a run (default 150)
  --cuts <n>                 How many cuts in a run (default 3)
  --only <names>             The cuts to choose from: kill, stop, database, database-kill, both
  --database-restart <cmd>   Restarts PostgreSQL
  --database-kill <cmd>      Ends PostgreSQL at once and starts it again
  --out <file>               Where a line goes for each run (default at-once.ndjson)
  --password <text>          The password of ADMIN_USERNAME (or AMBAR_PASSWORD)
`;

const { values } = parseArgs({
  options: {
    env: { type: 'string' },
    tree: { type: 'string', default: '.' },
    seed: { type: 'string', default: String(Date.now() % 1_000_000) },
    runs: { type: 'string', default: '1' },
    minutes: { type: 'string' },
    workers: { type: 'string', default: '6' },
    rounds: { type: 'string', default: '150' },
    cuts: { type: 'string', default: '3' },
    only: { type: 'string' },
    'database-restart': { type: 'string' },
    'database-kill': { type: 'string' },
    out: { type: 'string', default: 'at-once.ndjson' },
    password: { type: 'string', default: process.env.AMBAR_PASSWORD ?? '' },
  },
});
if (values.env === undefined || values.password === '') {
  console.error(USAGE);
  process.exit(2);
}

const environment = Object.fromEntries(
  readFileSync(values.env, 'utf8')
    .split('\n')
    .filter((line) => /^[A-Z_]+=/.test(line))
    .map((line) => [line.slice(0, line.indexOf('=')), line.slice(line.indexOf('=') + 1)]),
);
const tree = resolve(values.tree);
const port = Number(environment.PORT ?? 3000);
const base = `http://127.0.0.1:${port}/api`;
const logFile = `${values.out}.server.log`;
const pool = new pg.Pool({ connectionString: environment.DATABASE_URL, max: 3 });
// The database is ended on purpose: a connection that is lost is no reason to end this program.
pool.on('error', () => undefined);

const log = (text: string) => console.log(`${new Date().toISOString().slice(11, 19)} ${text}`);

// ---- the server --------------------------------------------------------------------------------

let server: ChildProcess | undefined;

function start(): void {
  const child = spawn(process.execPath, [join(tree, 'packages/server/dist/index.js')], {
    cwd: tree,
    env: { ...process.env, ...environment },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const out = createWriteStream(logFile, { flags: 'a' });
  child.stdout.pipe(out);
  child.stderr.pipe(out);
  server = child;
}

function end(signal: NodeJS.Signals): Promise<void> {
  const child = server;
  server = undefined;
  if (child === undefined || child.exitCode !== null) return Promise.resolve();
  return new Promise((ended) => {
    child.once('exit', () => ended());
    child.kill(signal);
  });
}

async function answers(): Promise<boolean> {
  try {
    const answer = await fetch(`${base}/health`, { signal: AbortSignal.timeout(5_000) });
    return answer.ok;
  } catch {
    return false;
  }
}

async function untilItAnswers(): Promise<void> {
  const until = Date.now() + 180_000;
  while (!(await answers())) {
    if (Date.now() > until) throw new Error('the server does not answer after three minutes');
    // One that ended by itself, because it found no database, is started again as Docker does.
    if (server === undefined || server.exitCode !== null) start();
    await sleep(250);
  }
}

const shell = (command: string) => run('/bin/sh', ['-c', command]);

// ---- the cuts ----------------------------------------------------------------------------------

const random = randomFrom(Number(values.seed) + 17);
/** Some moments, so that the cut falls in another place each time. */
const aWhile = () => sleep(Math.floor(random() * 1_500));

const cuts: Cut[] = [
  {
    name: 'kill',
    async make() {
      await end('SIGKILL');
      await aWhile();
      start();
      await untilItAnswers();
    },
  },
  {
    name: 'stop',
    async make() {
      await end('SIGTERM');
      start();
      await untilItAnswers();
    },
  },
];
const restart = values['database-restart'];
const kill = values['database-kill'];
if (restart !== undefined) {
  cuts.push({
    name: 'database',
    async make() {
      await shell(restart);
      await untilItAnswers();
    },
  });
}
if (kill !== undefined) {
  cuts.push({
    name: 'database-kill',
    async make() {
      await shell(kill);
      await untilItAnswers();
    },
  });
  cuts.push({
    name: 'both',
    async make() {
      await Promise.all([end('SIGKILL'), shell(kill)]);
      start();
      await untilItAnswers();
    },
  });
}
const only = values.only?.split(',');
const stage: Stage = {
  base,
  pool,
  admin: { username: environment.ADMIN_USERNAME ?? 'admin', password: values.password },
  cuts: only === undefined ? cuts : cuts.filter(({ name }) => only.includes(name)),
  log,
};

// ---- the runs ----------------------------------------------------------------------------------

/** What the server wrote in its log as an error since `from`, by what it says. */
function errorsSince(from: number): Record<string, number> {
  const said: Record<string, number> = {};
  for (const line of readFileSync(logFile, 'utf8').slice(from).split('\n')) {
    if (!line.startsWith('{')) {
      if (line.trim() !== '') said[line.slice(0, 160)] = (said[line.slice(0, 160)] ?? 0) + 1;
      continue;
    }
    try {
      const entry = JSON.parse(line) as {
        level?: number;
        msg?: string;
        err?: { message?: string };
      };
      if ((entry.level ?? 0) < 50) continue;
      const what = `${entry.msg ?? ''}: ${entry.err?.message ?? ''}`.slice(0, 200);
      said[what] = (said[what] ?? 0) + 1;
    } catch {
      said[line.slice(0, 160)] = (said[line.slice(0, 160)] ?? 0) + 1;
    }
  }
  return said;
}

const firstSeed = Number(values.seed);
const until =
  values.minutes === undefined ? undefined : Date.now() + Number(values.minutes) * 60_000;
let failed = 0;
start();
await untilItAnswers();
for (let n = 0; until === undefined ? n < Number(values.runs) : Date.now() < until; n += 1) {
  const seed = firstSeed + n;
  const began = Date.now();
  const logged = statSync(logFile).size;
  const plan = {
    seed,
    // No other run of this database has it: the moment at which it began, in seconds.
    run: Math.floor(began / 1000) % 2 ** 24,
    workers: Number(values.workers),
    rounds: Number(values.rounds),
    cuts: Number(values.cuts),
  };
  let summary: Record<string, unknown>;
  try {
    const played = await play(stage, plan);
    const compared = await compare(stage, played);
    const { requests, unanswered } = played.ledger;
    summary = { ...plan, cutsMade: played.cuts, requests, unanswered, ...compared };
    if (compared.findings.length > 0) failed += 1;
  } catch (err) {
    summary = { ...plan, failed: String(err instanceof Error ? (err.stack ?? err.message) : err) };
    failed += 1;
    await untilItAnswers().catch(() => undefined);
  }
  summary.seconds = Math.round((Date.now() - began) / 1000);
  summary.log = errorsSince(logged);
  appendFileSync(values.out, `${JSON.stringify(summary)}\n`);
  const findings = (summary.findings as unknown[] | undefined)?.length ?? 'failed';
  log(
    `seed ${seed}: ${String(summary.requests)} requests, ${String(findings)} findings, ${String(summary.seconds)} s`,
  );
}
await end('SIGTERM');
await pool.end();
process.exit(failed > 0 ? 1 : 0);
