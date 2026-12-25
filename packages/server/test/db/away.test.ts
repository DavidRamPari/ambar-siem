/** When the database cannot be used, and when it only refuses something (S46). */
import pg from 'pg';
import { describe, expect, it } from 'vitest';
import { isDatabaseAway } from '../../src/db/away.js';
import { testDatabaseUrl } from '../helpers/db.js';

const said = (code: string, severity = 'ERROR') =>
  Object.assign(new Error('what PostgreSQL says'), { code, severity });

describe('isDatabaseAway', () => {
  it.each([
    ['a full disk', said('53100')],
    ['too many connections', said('53300', 'FATAL')],
    ['being stopped', said('57P01', 'FATAL')],
    ['starting', said('57P03', 'FATAL')],
    ['a disk that fails', said('58030')],
    ['a connection that it ended, whatever the reason', said('XX000', 'FATAL')],
    ['a machine that is not there', Object.assign(new Error('x'), { code: 'ECONNREFUSED' })],
    ['a connection that was cut', new Error('Connection terminated unexpectedly')],
    ['no connection in time', new Error('timeout exceeded when trying to connect')],
  ])('is true for %s', (_what, err) => {
    expect(isDatabaseAway(err)).toBe(true);
  });

  it.each([
    ['a statement that took too long', said('57014')],
    ['data that it refuses', said('22021')],
    ['a row that is there already', said('23505')],
    ['a deadlock', said('40P01')],
    ['a mistake in the code', new TypeError('x is not a function')],
    ['a file of this machine', Object.assign(new Error('x'), { code: 'ENOENT' })],
    ['what is not an error', { code: '53100', severity: 'ERROR' }],
  ])('is false for %s', (_what, err) => {
    expect(isDatabaseAway(err)).toBe(false);
  });

  it('knows what pg really says of a port where nobody listens, and of a password', async () => {
    const url = new URL(testDatabaseUrl());
    const connect = async (change: (to: URL) => void) => {
      const to = new URL(url);
      change(to);
      const client = new pg.Client({ connectionString: to.href });
      return client.connect().then(
        () => client.end().then(() => undefined),
        (err: unknown) => err,
      );
    };
    expect(isDatabaseAway(await connect((to) => (to.port = '1')))).toBe(true);
    expect(isDatabaseAway(await connect((to) => (to.password = 'not this one')))).toBe(true);
  });
});
