/**
 * How an address is read (S75, and the before-next review, R04).
 *
 * `test/detection/web-rules.test.ts` asks the rules. Here it is the readings themselves: what each
 * way of writing a space, a comment or a folder says, and what must stay as it came.
 */
import { describe, expect, it } from 'vitest';
import { addressOf, addressRead } from '../../../src/parsers/web/address.js';

/** The readings of a query that are not what was written, each one once. */
const queriesOf = (query: string): string[] => addressOf('/p', query).queries.slice(1);
const pathsOf = (path: string): string[] => addressOf(path, undefined).paths.slice(1);
const WANTED = 'id=1 UNION SELECT 1';

describe('a query', () => {
  it('is read as it came when it has nothing to read', () => {
    expect(addressOf('/p', 'id=7&orden=asc')).toEqual({
      paths: ['/p'],
      queries: ['id=7&orden=asc'],
      wholes: ['/p?id=7&orden=asc'],
    });
    expect(addressOf('/p', undefined)).toEqual({ paths: ['/p'], queries: [], wholes: ['/p'] });
  });

  it.each([
    'id=1+UNION+SELECT+1',
    'id=1%09UNION%0aSELECT%0d1',
    'id=1%0bUNION%0cSELECT%a01',
    'id=1%01UNION%1fSELECT%7f1',
    'id=1/**/UNION/*x*/SELECT/**/1',
    'id=1/*!UNION*//*!50000SELECT*/1',
    'id=1/*M!100000UNION*/+SELECT+1',
    'id=1%23x%0aUNION%23%0aSELECT%23x9%0d%0a1',
    'id=1--%0aUNION--x%0aSELECT--%09x%0a1',
    'id=1+UNION--+x%0aSELECT+1',
    'id=1+UNION--%20any+words,+and+signs%0aSELECT+1',
    'id=1+UNION/*a/*b*/c*/SELECT+1',
  ])('has one space for what a database takes for one: %s', (query) => {
    expect(queriesOf(query)).toContain(WANTED);
    expect(queriesOf(query)).toContain(WANTED.replaceAll(' ', '%20'));
  });

  it('reads each parameter by itself, and the whole too', () => {
    // A comment that opens in one does not take the next one with it.
    expect(queriesOf('x=/*&id=1%09UNION%09SELECT%091')).toContain(`x=/*&${WANTED}`);
    expect(queriesOf('x=/*&id=1%09UNION%09SELECT%091&y=*/')).toContain(`x=/*&${WANTED}&y= `);
    // An application can put two of them in one query.
    expect(queriesOf('id=1%09UNION/*&cat=*/SELECT%091')).toContain(WANTED);
    // An `&` that is escaped is in a value, and a comment goes over it.
    expect(queriesOf('id=1%09UNION/*%26*/SELECT%091')).toContain(WANTED);
  });

  it('takes for a comment what opens first, as a database does', () => {
    // A comment of a line that has the opening of another one, and the other way round.
    expect(queriesOf('id=1--%20/*%0aUNION%09SELECT%091--%20*/%0a')).toContain(`${WANTED} `);
    expect(queriesOf('id=1/*--%20*/UNION%09SELECT%091%0a')).toContain(`${WANTED} `);
    // A text of SQL that opens one, before a comment that is one.
    expect(queriesOf("id='/*'%09UNION/*x*/SELECT%091")).toContain("id='/*' UNION SELECT 1");
  });

  it('does not take for a comment what only one database reads as one', () => {
    for (const query of [
      // Arithmetic for MySQL, a sign for PostgreSQL, a text of SQL for all of them.
      'id=1--(0)UNION%09SELECT%091%0a',
      'id=1%20%230%20UNION%09SELECT%091%0a',
      "id=1%09AND%09'--%20'='--%20'%09UNION%09SELECT%091%0a",
      'id=1%09AND%09[--%20]%09UNION%09SELECT%091%0a',
      'id=1%09AND%09$$--%20$$%09UNION%09SELECT%091%0a',
      // One that does not end: a comment of a line with no new line, and one that never closes.
      'id=--%20&q=1%09UNION%09SELECT%091',
      'id=/*%09UNION%09SELECT%091',
    ]) {
      expect(queriesOf(query).join('\n'), query).toContain('UNION SELECT 1');
    }
  });

  it('has one bar for two, and no folder that is gone into and left', () => {
    expect(queriesOf('file=..//..//..//etc//passwd')).toContain('file=../../../etc/passwd');
    expect(queriesOf('file=.././.././../etc/passwd')).toContain('file=../../../etc/passwd');
    expect(queriesOf('file=../a/../../b/../../etc/passwd')).toContain('file=../../../etc/passwd');
    expect(queriesOf('file=img/../../../etc/passwd')).toContain('file=../../etc/passwd');
    expect(queriesOf('f=a/b/../../c&g=x/../y')).toContain('f=c&g=y');
    expect(queriesOf('f=a/../..&g=1')).toContain('f=..&g=1');
    // Nothing is above the value of a parameter, and a rule can look for a path with `x/../`.
    expect(queriesOf('f=/../etc')).toEqual([]);
    expect(queriesOf('path=etc/lists/..//..//tmp')).toEqual([
      'path=etc/lists/../../tmp',
      'path=tmp',
    ]);
  });

  it('keeps what was written first, and what `%00` is', () => {
    const { queries, wholes } = addressOf('/p', 'a=%2e%2e%2f&b=x%00y');
    expect(queries).toEqual(['a=%2e%2e%2f&b=x%00y', 'a=../&b=x%00y']);
    expect(wholes).toEqual(['/p?a=%2e%2e%2f&b=x%00y', '/p?a=../&b=x%00y']);
  });
});

describe('a path', () => {
  it('has one space for what a database takes for one', () => {
    expect(pathsOf('/p/1%09UNION%09SELECT%091')).toContain('/p/1 UNION SELECT 1');
    expect(pathsOf('/p/1/**/UNION/**/SELECT/**/1')).toContain('/p/1 UNION SELECT 1');
    expect(pathsOf('/p/1%23x%0aUNION%23x%0aSELECT%23x%0a1')).toContain('/p/1 UNION SELECT 1');
  });

  it('is read with its query step by step', () => {
    const { wholes } = addressOf('/a/./b//c%2e', 'q=1%09UNION/*a/*b*/c*/SELECT');
    expect(wholes).toContain('/a/b/c.?q=1 UNION c SELECT');
    expect(wholes).toContain('/a/b/c.?q=1 UNION SELECT');
    expect(wholes).toContain('/a/b/c.?q=1%20UNION%20SELECT');
  });
});

describe('what an address says, for whoever searches', () => {
  it('is what it was before', () => {
    expect(addressRead('/p', 'id=1+UNION/**/SELECT%091')).toBe('/p?id=1 UNION/**/SELECT\t1');
    expect(addressRead('/p', 'id=7')).toBeUndefined();
  });
});

describe('an address made to take long', () => {
  // The time is measured in the review and not here: a test must not go by how fast a machine
  // is. These are the shapes that would take the square of their length with one careless loop,
  // at the 32,767 characters that a field has at most; the whole file takes a moment.
  const fill = (piece: string): string => piece.repeat(Math.floor(32_000 / piece.length));
  it.each([
    ['openings that never close', fill('/*')],
    ['openings and then closings', `${fill('/*').slice(0, 16_000)}${fill('*/').slice(0, 16_000)}`],
    ['comments of a line and a quote at the end', `${fill('--%20a%20')}'`],
    ['comments of a line with no new line', fill('--%20a')],
    ['words after a #', fill('%23a')],
    ['folders gone into and left', `f=${fill('a/../')}`],
    [
      'a long name and folders gone into and left',
      `${'a'.repeat(16_000)}=${fill('x/../').slice(0, 16_000)}`,
    ],
    ['parameters with a comment each', fill('a=/*x*/&')],
    ['escapes of an escape', fill('%2525')],
  ])('is read all the same: %s', (_name, query) => {
    const { queries } = addressOf('/p', query);
    expect(queries.length).toBeLessThanOrEqual(14);
    expect(queries[0]).toBe(query);
  });
});
