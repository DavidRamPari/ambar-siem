/**
 * docs/INSTALL.md has a table, "Where it goes", with everything that Ámbar asks for outside of
 * the network of whoever installs it, and says that this is all. docs/PILOT.md says the same in
 * other words: it calls nobody by itself (promises review). Nothing held that: a file that begins
 * to ask another site for something makes the table false without a test that fails.
 *
 * Here is every file of the server and of the collector that could open a connection by itself,
 * with the row of the table that it is for. One that is not here fails, until somebody writes down
 * where it goes and why. The libraries of the server are not looked at: none of them is one that
 * asks other sites for something, and `pg` goes where `DATABASE_URL` says.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { expect, it } from 'vitest';
import { repoRoot } from '../src/paths.js';

/** The row of "Where it goes" that says when, by words that are only in that row. */
const ROWS = {
  provider: 'only when people sign in with it',
  connector: 'only with a connector of Microsoft 365',
  notifications: 'only with that kind of destination in **Notifications**',
  action: 'only when a person approves an action',
  summary: 'only if you set it, and only when somebody asks for the',
  countries: 'only when you run `countries:update`',
  code: 'you bring the code, the first time and with each new version',
} as const;

/** Who goes out, and for what. `inside` is what stays in the network of the installation. */
const GOES_OUT: Readonly<Record<string, keyof typeof ROWS | { inside: string }>> = {
  'packages/server/src/auth/provider.ts': 'provider',
  'packages/server/src/connectors/http.ts': 'connector',
  'packages/server/src/connectors/index.ts': 'connector',
  'packages/server/src/connectors/m365/client.ts': 'connector',
  'packages/server/src/notify/deliver.ts': 'notifications',
  'packages/server/src/notify/http.ts': 'notifications',
  'packages/server/src/notify/index.ts': 'notifications',
  'packages/server/src/notify/smtp.ts': 'notifications',
  'packages/server/src/notify/webhook.ts': 'notifications',
  'packages/server/src/response/index.ts': 'action',
  'packages/server/src/summary/index.ts': 'summary',
  'packages/server/src/context/download-countries.ts': 'countries',
  // `npm run rules:update`, which whoever keeps the repository runs: git, to bring SigmaHQ's rules.
  'packages/server/src/detection/cli/update.ts': 'code',
  'packages/server/src/detection/vendor/update.ts': 'code',
  'packages/server/src/health/certificate.ts': {
    inside: 'the proxy of the installation, to read the certificate that it shows',
  },
  'packages/collector/src/forwarder.ts': { inside: 'the server of Ámbar, with what arrived' },
  'packages/collector/src/managed.ts': { inside: 'the server of Ámbar, for the list of devices' },
  'packages/collector/src/listeners.ts': { inside: 'nowhere: it listens, also over UDP' },
};

const FOLDERS = ['packages/server/src', 'packages/collector/src', 'packages/shared/src'];

const sourcesIn = (folder: string): string[] =>
  readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const path = join(folder, entry.name);
    if (entry.isDirectory()) return sourcesIn(path);
    return /\.tsx?$/.test(entry.name) && !entry.name.endsWith('.d.ts') ? [path] : [];
  });

/** Without the comments that begin a line, where `fetch` is only a word. */
const codeOf = (text: string) =>
  text.replace(/^[ \t]*\/\*.*?\*\//gms, '').replace(/^[ \t]*\/\/.*$/gm, '');

const MODULES = 'net|tls|http|https|http2|dgram|dns|dns/promises|child_process';
const IMPORT = new RegExp(
  String.raw`import\s+(type\s+)?([^;]*?)\s+from\s+'(?:node:)?(${MODULES})'`,
  'gs',
);
const ASKED_FOR_LATER = new RegExp(String.raw`(?:import|require)\(\s*'(?:node:)?(?:${MODULES})'`);
/** What opens a connection. `isIP`, `createServer` and the types do not. */
const OPENS = /\b(?:connect|createConnection|Socket|TLSSocket|request|get|Agent|createSocket)\b/;

/** How a file could reach another machine by itself, or nothing when it cannot. */
export function waysOut(text: string): string[] {
  const code = codeOf(text);
  const ways: string[] = [];
  if (/\bfetch\b/.test(code)) ways.push('fetch');
  for (const [, onlyTypes, names = '', module = ''] of code.matchAll(IMPORT)) {
    if (onlyTypes !== undefined) continue;
    const always = module === 'child_process' || module.startsWith('dns');
    const whole = !names.trim().startsWith('{');
    const values = names.replace(/\btype\s+\w+(?:\s+as\s+\w+)?/g, '');
    if (always || whole || OPENS.test(values)) ways.push(module);
  }
  if (ASKED_FOR_LATER.test(code)) ways.push('a module that is asked for later');
  if (/\b(?:WebSocket|EventSource|XMLHttpRequest|sendBeacon)\b/.test(code)) ways.push('a socket');
  return ways;
}

it('knows a file that could go out from one that could not', () => {
  expect(waysOut("const answer = await fetch('https://example.org');")).toEqual(['fetch']);
  expect(waysOut("import { connect, type Socket } from 'node:net';")).toEqual(['net']);
  expect(waysOut("import { request as ask } from 'node:https';")).toEqual(['https']);
  expect(waysOut("import net from 'node:net';")).toEqual(['net']);
  expect(waysOut("import { execFile } from 'node:child_process';")).toEqual(['child_process']);
  expect(waysOut("import { lookup } from 'node:dns/promises';")).toEqual(['dns/promises']);
  expect(waysOut("const { connect } = await import('node:tls');")).toHaveLength(1);
  expect(waysOut('const socket = new WebSocket(address);')).toEqual(['a socket']);

  expect(waysOut("import { isIP } from 'node:net';")).toEqual([]);
  expect(waysOut("import type { Server, IncomingMessage } from 'node:http';")).toEqual([]);
  expect(waysOut("import { createServer, type Socket } from 'node:net';")).toEqual([]);
  expect(waysOut('  // The dashboard has to fetch it again.\nconst a = 1;')).toEqual([]);
  expect(waysOut('/**\n * We fetch nothing here.\n */\nconst a = 1;')).toEqual([]);
});

it('goes out only from the files that are written down, each with its row of "Where it goes"', () => {
  const found = FOLDERS.flatMap((folder) => sourcesIn(join(repoRoot, folder)))
    .filter((path) => waysOut(readFileSync(path, 'utf8')).length > 0)
    .map((path) => relative(repoRoot, path).replaceAll('\\', '/'))
    .sort();
  // A new one: say in docs/INSTALL.md (and INSTALL.es.md) where it goes and when, and then here.
  expect(found).toEqual(Object.keys(GOES_OUT).sort());
});

it('has in docs/INSTALL.md every row that a file is here for, and says that this is all', () => {
  const install = readFileSync(join(repoRoot, 'docs/INSTALL.md'), 'utf8');
  const from = install.indexOf('\n## Where it goes');
  const table = install.slice(from, install.indexOf('\n## ', from + 1));
  expect(table).toContain(
    'Ámbar asks nobody whether there is a new version, tells nobody how it is used, and the dashboard asks only its own server.',
  );
  const used = new Set(Object.values(GOES_OUT).filter((why) => typeof why === 'string'));
  const rows = table.split('\n').filter((line) => line.startsWith('|'));
  for (const row of used) {
    expect(
      rows.filter((line) => line.includes(ROWS[row])),
      row,
    ).toHaveLength(1);
  }
});
