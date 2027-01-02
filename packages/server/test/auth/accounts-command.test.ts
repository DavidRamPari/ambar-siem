import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { USAGE, accountsCommand } from '../../src/auth/accounts-command.js';
import { configurationAccountWriter } from '../../src/auth/index.js';
import { verifyPassword } from '../../src/auth/password.js';
import { loadConfig } from '../../src/config.js';
import { repoRoot } from '../../src/paths.js';
import { TEST_USERNAME, createTestAccount } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

describe('npm run accounts', () => {
  let db: TestDatabase;

  beforeAll(async () => {
    db = await createTestDatabase();
    const config = loadConfig({ NODE_ENV: 'test', ADMIN_USERNAME: TEST_USERNAME });
    await configurationAccountWriter(config, db.pool)();
    const id = await createTestAccount(db.pool, { username: 'ana', role: 'viewer' });
    await db.pool.query(`UPDATE accounts SET second_factor = '\\x01' WHERE id = $1`, [id]);
  });
  afterAll(() => db.cleanup());

  async function run(...argv: string[]) {
    let out = '';
    let err = '';
    const code = await accountsCommand(argv, {
      pool: db.pool,
      out: (text) => (out += text),
      err: (text) => (err += text),
    });
    return { code, out, err };
  }

  async function audit() {
    const { rows } = await db.pool.query(
      'SELECT actor, action, details FROM audit_log ORDER BY seq DESC LIMIT 1',
    );
    return rows[0] as unknown;
  }

  it('says who has an account', async () => {
    expect(await run('list')).toEqual({
      code: 0,
      out: `ana: viewer, second factor on\n${TEST_USERNAME}: admin, no second factor\n`,
      err: '',
    });
  });

  it('names the file that there is in the image, where one is in the root of the repository', () => {
    const [, file = ''] = /node (\S+\.js) <command>/.exec(USAGE) ?? [];
    const source = file.replace('/dist/', '/src/').replace(/\.js$/, '.ts');
    expect(existsSync(join(repoRoot, source)), file).toBe(true);
  });

  it('turns off a second factor that was lost, and writes it down', async () => {
    expect(await run('second-factor-off', 'ANA')).toMatchObject({ code: 0 });
    expect((await run('list')).out).toContain('ana: viewer, no second factor\n');
    expect(await audit()).toEqual({
      actor: null,
      action: 'account.second_factor_off',
      details: { username: 'ana' },
    });
    // With nothing to turn off there is nothing to write down.
    expect(await run('second-factor-off', TEST_USERNAME)).toMatchObject({ code: 0 });
    expect(await audit()).toMatchObject({ details: { username: 'ana' } });
  });

  it('gives a temporary password, but not to the account of the configuration', async () => {
    const { code, out } = await run('temporary-password', 'ana');
    expect(code).toBe(0);
    const password = out.trim().split('\n').at(-1) ?? '';
    const { rows } = await db.pool.query<{ password_hash: string; soon: boolean }>(
      `SELECT password_hash, temporary_until > now() + interval '6 days' AS soon
         FROM accounts WHERE username = 'ana'`,
    );
    expect(await verifyPassword(rows[0]?.password_hash ?? '', password)).toBe(true);
    expect(rows[0]?.soon).toBe(true);
    expect(await audit()).toMatchObject({ actor: null, action: 'account.password' });

    const refused = await run('temporary-password', TEST_USERNAME);
    expect(refused).toMatchObject({ code: 1, out: '' });
    expect(refused.err).toContain('ADMIN_PASSWORD_HASH');
  });

  it('explains itself', async () => {
    expect((await run()).out).toContain('Usage: ./deploy/ambar accounts');
    expect(await run('list', 'ana')).toMatchObject({ code: 2 });
    expect(await run('delete', 'ana')).toMatchObject({ code: 2, out: '' });
    expect(await run('second-factor-off')).toMatchObject({ code: 2 });
    expect(await run('second-factor-off', 'ana', 'rosa')).toMatchObject({ code: 2 });
    expect(await run('second-factor-off', 'nobody')).toMatchObject({ code: 1 });
    expect(await run('constructor', 'ana')).toMatchObject({ code: 2 });
  });
});
