/**
 * An account for each connection (S82). OpenSSH for Windows serves whoever connects as an account
 * that Windows makes for that connection, `sshd_3404` for one and `sshd_4264` for the next, and
 * the alerts of a rule are gathered by the account. The events here are the ones that a Windows
 * Server 2025 wrote while an administrator came in twice (`scripts/captures/README.md`).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { NormalizedEvent } from '@centinela/shared';
import { beforeAll, describe, expect, it } from 'vitest';
import { SeenNames } from '../../src/context/seen.js';
import { createDetector } from '../../src/detection/index.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import { createMemoryAlertSink } from '../../src/pipeline/memory-sink.js';

const RECEIVED_AT = new Date('2026-12-29T06:15:00Z');
const FIRST = 'sshd_3404';
const SECOND = 'sshd_4264';

const lines = readFileSync(
  join(repoRoot, 'scripts/captures/fluent-bit/windows-openssh.ndjson'),
  'utf8',
)
  .trimEnd()
  .split('\n');

function read(line: string, i: number): NormalizedEvent {
  const parsed = createParserRegistry().get('windows_event')?.parse(line, {
    source: 'windows_event',
    host: 'host01',
    receivedAt: RECEIVED_AT,
    timezone: 'UTC',
  });
  if (!parsed?.ok) throw new Error(`not read: ${line.slice(0, 160)}`);
  const id = `01930f6e-8a4b-7c2d-9e1f-${i.toString(16).padStart(12, '0')}`;
  return { ...parsed.event, id, ingestedAt: RECEIVED_AT.toISOString() };
}

/** Each alert as `title: account, ... (count)`, by title. */
async function raisedBy(events: readonly NormalizedEvent[]): Promise<string[]> {
  const detector = createDetector({ rulesDir: join(repoRoot, 'rules') });
  const sink = createMemoryAlertSink({ now: () => RECEIVED_AT });
  await sink.upsert(events.flatMap((event) => detector.process(event)));
  return sink
    .list()
    .map((alert) => `${alert.ruleTitle}: ${alert.entities.users.join(', ')} (${alert.count})`)
    .sort();
}

describe('two connections to the OpenSSH of a Windows', () => {
  let events: NormalizedEvent[];

  beforeAll(() => {
    events = lines
      .map(read)
      .sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts) || (a.id < b.id ? -1 : 1));
  });

  it('are served as two accounts', () => {
    const accounts = new Set(events.map(({ user }) => user));
    expect([...accounts].sort()).toEqual(['Administrator', 'SYSTEM', 'host01$', FIRST, SECOND]);
  });

  it('raise the alerts of one account, which name both', async () => {
    // The rule is one of SigmaHQ, about ssh.exe, that takes everything that sshd.exe starts.
    const rule = 'Program Executed Using Proxy/Local Command Via SSH.EXE';
    expect(await raisedBy(events)).toEqual([
      `${rule}: Administrator (6)`,
      `${rule}: host01$ (2)`,
      `${rule}: ${FIRST}, ${SECOND} (2)`,
      `User Logoff Event: ${FIRST}, ${SECOND} (2)`,
    ]);
  });

  it('bring to the inventory whoever came in, and nobody else', () => {
    const names = new SeenNames('host01');
    for (const event of events) names.add(event);
    expect([...names].map(({ kind, name }) => `${kind} ${name}`)).toEqual([
      'host host01',
      'user Administrator',
    ]);
  });
});
