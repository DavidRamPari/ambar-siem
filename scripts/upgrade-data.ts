/**
 * `npm run upgrade:data -- --tree <folder>`
 *
 * Writes what the upgrade test compares a new version with (docs/RELEASING.md): the database
 * of a version that is published, filled by its own server through its own API, and what that
 * API said of it. Each version has it made once, from its tag:
 *
 *   git worktree add /tmp/v0.3.0 v0.3.0 && (cd /tmp/v0.3.0 && npm ci)
 *   npm run upgrade:data -- --tree /tmp/v0.3.0
 *
 * It needs the PostgreSQL of DATABASE_URL, where it makes a database that it removes at the
 * end, and pg_dump. It takes some seconds, and eleven minutes from 0.3 on, because the server
 * takes no day out of the database before.
 */
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer, type AddressInfo } from 'node:net';
import { join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import pg from 'pg';
import { DEV_ADMIN_PASSWORD, DEV_DATABASE_URL } from '../packages/server/src/config.js';
import { repoRoot } from '../packages/server/src/paths.js';
import {
  ANSWERS_FILE,
  ARCHIVE_FOLDER,
  DATABASE_FILE,
  RETENTION,
  UPGRADE_ENV,
  UPGRADE_FOLDER,
  isAtLeast,
  newDatabase,
} from '../packages/server/test/upgrade/data.js';
import { Api, fill, oldestDayLeaves } from './upgrade-steps.js';

/** Runs a program to its end and returns what it wrote. */
async function run(command: string, args: string[], env: NodeJS.ProcessEnv, cwd = repoRoot) {
  const child = spawn(command, args, { cwd, env, stdio: ['ignore', 'pipe', 'inherit'] });
  const out: Buffer[] = [];
  child.stdout.on('data', (chunk: Buffer) => out.push(chunk));
  const [code] = (await once(child, 'close')) as [number | null];
  if (code !== 0) throw new Error(`${command} ${args[0] ?? ''} ended with ${code}`);
  return Buffer.concat(out).toString('utf8');
}

async function freePort(): Promise<number> {
  const server = createServer().listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address() as AddressInfo;
  server.close();
  await once(server, 'close');
  return port;
}

/** Starts the server of the version, does something in it as its administrator and stops it. */
async function inServer<T>(
  tree: string,
  env: NodeJS.ProcessEnv,
  work: (api: Api) => Promise<T>,
): Promise<T> {
  const port = await freePort();
  const server = spawn(
    process.execPath,
    ['--import', 'tsx', '--conditions=@centinela/source', 'src/index.ts'],
    {
      cwd: join(tree, 'packages/server'),
      env: { ...env, PORT: String(port) },
      stdio: ['ignore', 'inherit', 'inherit'],
    },
  );
  try {
    const url = `http://127.0.0.1:${port}/api`;
    while ((await fetch(`${url}/health`).catch(() => undefined))?.ok !== true) {
      if (server.exitCode !== null) throw new Error('the server of the version did not start');
      await sleep(250);
    }
    const api = new Api(url);
    await api.signIn('admin', DEV_ADMIN_PASSWORD);
    return await work(api);
  } finally {
    // As when somebody stops it to put another: it saves what it is in the middle of.
    if (server.exitCode === null) {
      server.kill('SIGTERM');
      await once(server, 'exit');
    }
  }
}

const { values: options } = parseArgs({
  options: {
    tree: { type: 'string' },
    out: { type: 'string', default: join(repoRoot, UPGRADE_FOLDER) },
  },
});
if (options.tree === undefined) {
  console.error('Say where the version is: npm run upgrade:data -- --tree <folder>');
  process.exit(2);
}
const tree = resolve(options.tree);
const { version } = JSON.parse(await readFile(join(tree, 'package.json'), 'utf8')) as {
  version: string;
};
const out = join(resolve(options.out), version);

const admin = new URL(process.env.DATABASE_URL ?? DEV_DATABASE_URL);
const name = `upgrade_data_${randomBytes(4).toString('hex')}`;
const databaseUrl = Object.assign(new URL(admin), { pathname: `/${name}` }).href;
const asAdministrator = async (sql: string) => {
  const client = new pg.Client({ connectionString: admin.href });
  await client.connect();
  await client.query(sql).finally(() => client.end());
};

await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });
const env: NodeJS.ProcessEnv = {
  ...process.env,
  ...UPGRADE_ENV,
  DATABASE_URL: databaseUrl,
  LOG_LEVEL: 'error',
  NODE_ENV: 'development',
};
if (isAtLeast(version, '0.3.0')) {
  env.EVENT_ARCHIVE_DIR = join(out, ARCHIVE_FOLDER);
  await mkdir(env.EVENT_ARCHIVE_DIR);
}
await asAdministrator(newDatabase(name));
try {
  await run('npm', ['run', '--silent', 'db:migrate'], env, tree);
  const { questions, ...installation } = await inServer(tree, env, (api) => fill(api, version));
  await inServer(tree, { ...env, ...RETENTION }, async (api) => {
    if (isAtLeast(version, '0.3.0')) {
      console.log(`${version}: its oldest day leaves the database ten minutes after the start`);
      await oldestDayLeaves(api);
      questions.push({ get: '/archive', said: await api.get('/archive') });
    }
    for (const get of ['/audit?limit=200', '/tokens']) {
      questions.push({ get, said: await api.get(get) });
    }
  });
  const example = await readFile(join(tree, '.env.example'), 'utf8');
  const settings = [...example.matchAll(/^#? ?([A-Z][A-Z0-9_]+)=/gm)].map((one) => one[1] ?? '');
  const lines = [{ settings, ...installation }, ...questions];
  await writeFile(
    join(out, ANSWERS_FILE),
    lines.map((line) => `${JSON.stringify(line)}\n`).join(''),
  );
  // Statements that need no psql, without comments and without what psql alone understands.
  const dump = ['--inserts', '--rows-per-insert=50', '--no-owner', '--no-privileges', databaseUrl];
  const database = (await run('pg_dump', dump, env)).replace(/^(?:--.*|\\.*|)\n/gm, '');
  await writeFile(join(out, DATABASE_FILE), database);
  console.log(`${version}: ${questions.length} questions, in ${out}`);
} finally {
  await asAdministrator(`DROP DATABASE IF EXISTS ${name} WITH (FORCE)`);
}
