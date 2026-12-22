import { describe, expect, it } from 'vitest';
import { parseCapacityArgs } from '../../src/capacity/args.js';

const URL_ARG = ['--database-url', 'postgres://u:p@localhost:5432/capacity'];

describe('parseCapacityArgs', () => {
  it('has defaults for everything but the database', () => {
    expect(parseCapacityArgs(URL_ARG, {})).toEqual({
      databaseUrl: 'postgres://u:p@localhost:5432/capacity',
      days: 30,
      sites: 1,
      seed: 42,
      runs: 5,
      reuse: false,
      json: undefined,
    });
  });

  it('reads the database from the environment and the numbers from the options', () => {
    const env = { CAPACITY_DATABASE_URL: 'postgresql://localhost/capacity' };
    const options = parseCapacityArgs(
      ['--days', '7', '--sites', '3', '--runs', '2', '--reuse', '--json', 'out.json'],
      env,
    );
    expect(options).toMatchObject({
      databaseUrl: 'postgresql://localhost/capacity',
      days: 7,
      sites: 3,
      runs: 2,
      reuse: true,
      json: 'out.json',
    });
  });

  it('refuses the database the application uses', () => {
    expect(() => parseCapacityArgs(URL_ARG, { DATABASE_URL: URL_ARG[1] })).toThrow(
      'use a database of its own',
    );
  });

  it.each([
    [[], '--database-url: give the URL of a PostgreSQL database'],
    [['--database-url', 'http://localhost/x'], '--database-url'],
    [[...URL_ARG, '--days', '0'], '--days'],
    [[...URL_ARG, '--sites', '11'], '--sites'],
    [[...URL_ARG, '--runs', 'many'], '--runs'],
    [[...URL_ARG, '--unknown'], '--unknown'],
  ])('refuses %j', (argv, message) => {
    expect(() => parseCapacityArgs(argv, {})).toThrow(message);
  });

  it('shows the help', () => {
    expect(parseCapacityArgs(['-h'], {})).toBe('help');
  });
});
