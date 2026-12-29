/**
 * How an address is read (S75, and the before-next review, R04).
 *
 * `test/detection/web-rules.test.ts` asks the rules. Here it is the readings themselves: what each
 * way of writing a space, a comment or a folder says, and what must stay as it came.
 */
import { describe, expect, it, vi } from 'vitest';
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

  // Review of version 0.4.4, R10. MariaDB takes `--` for a comment before any blank, and not only
  // before a space or a tab. PostgreSQL takes it before anything, and ends it at a `\r` too. Each
  // of these got its row from one of them behind nginx 1.24, and had no reading with the words
  // together.
  it.each([
    'id=1+UNION--%0bx%0aSELECT+1',
    'id=1+UNION--%0c%0aSELECT+1',
    'id=1+UNION--%01two+words%0aSELECT+1',
    'id=1+UNION--%7f%0aSELECT+1',
    'id=1+UNION--+x%0dSELECT+1',
    'id=1+UNION--(0)%0aSELECT+1',
    'id=1+UNION--two+words%0aSELECT+1',
    'id=1+UNION--/*%0dSELECT+1',
  ])('has one space for a comment of a line as each database ends it: %s', (query) => {
    expect(queriesOf(query)).toContain(WANTED);
  });

  // Each of these got its row from MariaDB 10.11 or from PostgreSQL 16, and had no reading with the
  // words together: a quote, or words after a `#`, can be of a text of SQL too (S90).
  it.each([
    'id=1+UNION%23two+words%0aSELECT+1',
    'id=1+UNION%23%22%0aSELECT+1',
    "id=1+UNION--+'%0aSELECT+1",
    "id=1+UNION--'%0aSELECT+1",
    // PostgreSQL ends the line at the `\r`, and MariaDB goes on to the `\n`.
    "id=1+UNION--'%0dSELECT+1",
    "id=1+UNION--+'%0dand+more%0aSELECT+1",
    "id=1+UNION%23'%0dand+more%0aSELECT+1",
  ])('has one more reading, where each comment of a line is one: %s', (query) => {
    expect(queriesOf(query)).toContain(WANTED);
  });

  it('has that reading in the path, and in each parameter', () => {
    expect(pathsOf('/p/1%09UNION%23two%20words%0aSELECT%091')).toContain('/p/1 UNION SELECT 1');
    expect(queriesOf("x='&id=1%09UNION--%20'%0aSELECT%091&y='%0a")).toContain(
      "x='&id=1 UNION SELECT 1&y=' ",
    );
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
      // What MySQL goes on reading after a `\r`, and what only PostgreSQL takes for a comment.
      'id=1+UNION--+x%0djunk%0aSELECT+1',
      'id=1--x+y%09UNION%09SELECT%091%0a',
      "id=1%09AND%09'--'='--'%09UNION%09SELECT%091%0a",
      "id=1%09AND%09'%23'='%23'%09UNION%09SELECT%091%0a",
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

  it('is read without what the log itself writes for a quote or a bar (S79)', () => {
    expect(queriesOf('id=\\x22a\\x22=\\x22b')).toContain('id="a"="b');
    expect(queriesOf('id=\\"a\\"=\\"b')).toContain('id="a"="b');
    expect(queriesOf('n=\\xC3\\xB1')).toContain('n=ñ');
    // What a client wrote as `\x22`: nginx writes its bar as `\x5C`, and Apache as two.
    expect(queriesOf('id=\\x5Cx22')).toContain('id=\\x22');
    expect(queriesOf('id=\\\\x22')).toContain('id=\\x22');
    // The way out of a folder, for a Windows.
    expect(queriesOf('f=..\\x5C..\\x5Cwin.ini')).toEqual(
      expect.arrayContaining(['f=..\\..\\win.ini', 'f=../../win.ini']),
    );
    expect(queriesOf('f=C:\\\\a\\\\b')).toEqual(['f=C:\\a\\b']);
    expect(pathsOf('/a\\x22b')).toContain('/a"b');
  });

  // Review of version 0.4.4, R07. Caddy and Traefik write a bar as it came, so there `\x2F\x2A` is
  // those eight letters, in a text of SQL, and no comment that goes on to the `*/` at the end.
  it('is read as it is written too, where it looks like what a log writes', () => {
    const readings = queriesOf("id=1 AND '\\x2F\\x2A' UNION%0bSELECT 1-- */");
    expect(readings).toContain("id=1 AND '\\x2F\\x2A' UNION SELECT 1-- ");
    // And as nginx or Apache would have written what was sent, where it is a comment.
    expect(readings).toContain("id=1 AND ' ");
    // What was written goes first, in each part.
    const { paths, queries, wholes } = addressOf('/a\\x22b', 'q=\\x22');
    expect([paths[0], queries[0], wholes[0]]).toEqual(['/a\\x22b', 'q=\\x22', '/a\\x22b?q=\\x22']);
    expect(wholes).toContain('/a"b?q="');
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

/** How many characters are looked at one by one to read an address. */
function looks(query: string): number {
  const looked = vi.spyOn(String.prototype, 'charCodeAt');
  try {
    addressOf('/p', query);
    return looked.mock.calls.length;
  } finally {
    looked.mockRestore();
  }
}

describe('an address made to take long', () => {
  // The time is measured in the review and not here: a test must not go by how fast a machine
  // is. These are the shapes that would take the square of their length with one careless loop,
  // at the 32,767 characters that a field has at most; the whole file takes a moment.
  const fill = (piece: string, size: number): string =>
    piece.repeat(Math.floor(size / piece.length));
  const shapes: ReadonlyArray<readonly [name: string, shape: (size: number) => string]> = [
    ['openings that never close', (size) => fill('/*', size)],
    ['openings and then closings', (size) => fill('/*', size / 2) + fill('*/', size / 2)],
    ['comments of a line and a quote at the end', (size) => `${fill('--%20a%20', size)}'`],
    ['comments of a line with no new line', (size) => fill('--%20a', size)],
    ['words after a #', (size) => fill('%23a', size)],
    // As each comment of a line is one, whatever it has in it (S90).
    ['a sign after each #, and one line that ends', (size) => `${fill('%23(', size)}%0a`],
    ['a quote in each comment of a line', (size) => fill("--%20'%0a", size)],
    ['a quote after each two dashes, and a return at the end', (size) => `${fill("--'", size)}%0d`],
    ['one long word after each of many #', (size) => fill('%23', size / 2) + fill('a', size / 2)],
    // As PostgreSQL reads a comment of a line (version 0.4.4 review, R10).
    ['dashes and a blank, and a return at the end', (size) => `${fill('--%0ba', size)}%0d`],
    ['dashes, a sign and a return each', (size) => fill('--a(%0d', size)],
    [
      'one long word after each of many dashes',
      (size) => fill('--', size / 2) + fill('a', size / 2),
    ],
    ['folders gone into and left', (size) => `f=${fill('a/../', size)}`],
    [
      'a long name and folders gone into and left',
      (size) => `${fill('a', size / 2)}=${fill('x/../', size / 2)}`,
    ],
    [
      'a long value and folders gone into and left',
      (size) => `f=${fill('a', size / 2)}${fill('/x/..', size / 2)}`,
    ],
    ['parameters with a comment each', (size) => fill('a=/*x*/&', size)],
    ['escapes of an escape', (size) => fill('%2525', size)],
    ['quotes as the log writes them', (size) => fill('\\x22', size)],
    ['ways out of a folder of Windows', (size) => `f=${fill('a\\x5C..\\x5C', size)}`],
  ];
  it.each(shapes)('is read all the same: %s', (_name, shape) => {
    const query = shape(32_000);
    const { queries } = addressOf('/p', query);
    expect(queries.length).toBeLessThanOrEqual(14);
    expect(queries[0]).toBe(query);
  });

  it.each(shapes)('is looked at twice as much when it is twice as long: %s', (_name, shape) => {
    expect(looks(shape(4_000))).toBeLessThan(2.5 * looks(shape(2_000)) + 100);
  });
});
