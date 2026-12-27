/**
 * The program of the example that blocks an address (S36): what the server sends is what it
 * takes, and nothing else is. It only says what it would do, so no firewall is needed.
 */
import { spawn, spawnSync, type ChildProcessWithoutNullStreams } from 'node:child_process';
import { join } from 'node:path';
import type { ActionBody } from '@centinela/shared';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import type { Fetch } from '../../src/connectors/http.js';
import { newSigningSecret, postSigned } from '../../src/notify/webhook.js';
import { repoRoot } from '../../src/paths.js';

const PROGRAM = join(repoRoot, 'examples/actions/block_address.py');
const fetch: Fetch = (url, init) => globalThis.fetch(url, init);
const hasPython = spawnSync('python3', ['--version']).status === 0;

describe.skipIf(!hasPython)('the example that blocks an address', () => {
  const secret = newSigningSecret();
  let program: ChildProcessWithoutNullStreams;
  let said = '';
  let url = '';
  let sent = 0;

  beforeAll(async () => {
    const args = ['--listen', '127.0.0.1:0', '--dry-run', '--private-too'];
    program = spawn('python3', ['-u', PROGRAM, ...args, '--never', '10.0.0.0/8'], {
      env: { ...process.env, AMBAR_KEY: secret, PYTHONIOENCODING: 'utf-8' },
    });
    program.stdout.on('data', (data: Buffer) => (said += data.toString()));
    program.stderr.on('data', (data: Buffer) => (said += data.toString()));
    await vi.waitFor(() => expect(said).toMatch(/listening on/), { timeout: 20_000 });
    url = `http://${/listening on (\S+)/.exec(said)?.[1]}/`;
  });
  afterAll(() => {
    program.kill();
  });

  const bodyFor = (name: string, kind: 'address' | 'user' = 'address'): string => {
    const body: ActionBody = {
      type: 'action.run',
      timestamp: new Date().toISOString(),
      data: {
        action: 'Block an address',
        target: { kind, name },
        reason: 'It guessed a password.',
        case: { number: 1, title: 'A case' },
        askedBy: 'ana',
        approvedBy: 'luis',
      },
    };
    return JSON.stringify(body);
  };
  const send = (body: string, { id = `msg_${(sent += 1)}`, now = new Date(), key = secret } = {}) =>
    postSigned({ url, secret: key }, id, { body, now, fetch });
  const ran = () => [...said.matchAll(/would run: (.*)/g)].map((match) => match[1]);

  it('does each approval once', async () => {
    await send(bodyFor('203.0.113.77'), { id: 'msg_first' });
    await send(bodyFor('203.0.113.77'), { id: 'msg_first' });
    await send(bodyFor('2001:db8::7'));
    // One that is written as if it were of the other kind is the same address.
    await send(bodyFor('::ffff:203.0.113.78'));
    await vi.waitFor(() => expect(ran()).toHaveLength(3), 20_000);
    expect(ran()).toEqual([
      'nft add element inet ambar blocked4 { 203.0.113.77 timeout 24h }',
      'nft add element inet ambar blocked6 { 2001:db8::7 timeout 24h }',
      'nft add element inet ambar blocked4 { 203.0.113.78 timeout 24h }',
    ]);
  });

  it('takes a test, and does nothing', async () => {
    const before = ran().length;
    const data = { action: 'x', target: null, reason: null, case: null, askedBy: null };
    const timestamp = new Date().toISOString();
    await send(JSON.stringify({ type: 'test', timestamp, data: { ...data, approvedBy: null } }));
    expect(ran()).toHaveLength(before);
  });

  it('takes nothing that Ámbar has not signed now', async () => {
    const before = ran().length;
    const notAllowed = { code: 'not_allowed', status: 401 };
    const body = bodyFor('203.0.113.79');
    await expect(send(body, { key: newSigningSecret() })).rejects.toMatchObject(notAllowed);
    for (const minutes of [-6, 6]) {
      const now = new Date(Date.now() + minutes * 60_000);
      await expect(send(body, { now })).rejects.toMatchObject(notAllowed);
    }
    const bare = await globalThis.fetch(url, { method: 'POST', body });
    expect(bare.status).toBe(401);
    expect(ran()).toHaveLength(before);
  });

  it('takes one address as a value, and never the ones that it must not block', async () => {
    const before = ran().length;
    for (const name of [
      '203.0.113.0/24',
      '203.0.113.80; reboot',
      '$(reboot)',
      '203.0.113.80 timeout 1h }; flush ruleset',
      'fe80::1%eth0',
      '127.0.0.1',
      '0.0.0.0',
      '10.1.2.3',
    ]) {
      await expect(send(bodyFor(name)), name).rejects.toMatchObject({ status: 422 });
    }
    await expect(send(bodyFor('deploy', 'user'))).rejects.toMatchObject({ status: 422 });
    await expect(send('not JSON')).rejects.toMatchObject({ status: 400 });
    await expect(send('[]')).rejects.toMatchObject({ status: 400 });
    expect(ran()).toHaveLength(before);
  });
});
