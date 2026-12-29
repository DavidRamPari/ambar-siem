/** Lists of indicators as people publish them (S27, ARCHITECTURE §5.13). */
import { describe, expect, it } from 'vitest';
import {
  LINES_AT_ONCE,
  ListReader,
  MAX_INDICATOR_NOTE,
  MAX_LIST_LINE,
  cellsOf,
  readList,
} from '../../src/indicators/read-list.js';

const NOW = new Date('2026-12-24T12:00:00Z');

function read(text: string) {
  const reader = new ListReader(NOW);
  const entries = text.split('\n').flatMap((line) => reader.read(line.replace(/\r$/, '')));
  return { entries, problems: reader.problems() };
}

const values = (text: string) => read(text).entries.map(({ kind, value }) => `${kind} ${value}`);
const notes = (text: string) => read(text).entries.map(({ note }) => note);

describe('one for each line', () => {
  it('alone, or with a comment after it', () => {
    const text = [
      '# A list of things',
      '; Expires: never',
      '// and another',
      '',
      '81.2.69.0/24 ; SBL1234',
      '81.2.70.1 # brute force,  seen twice',
      'evil.example\tC2 of a family',
      '"quoted.example"',
      '44d88612fea8a8f36de82e1278abb02f  sample.exe',
    ].join('\r\n');
    expect(values(text)).toEqual([
      'address 81.2.69.0/24',
      'address 81.2.70.1',
      'domain evil.example',
      'domain quoted.example',
      'file 44d88612fea8a8f36de82e1278abb02f',
    ]);
    expect(notes(text)).toEqual([
      'SBL1234',
      'brute force, seen twice',
      'C2 of a family',
      null,
      'sample.exe',
    ]);
  });

  it('with a comment that has other ways of ending a line in it (S81)', () => {
    const text = 'evil.example ; first\u2028second\u0085third\u2029';
    expect(read(text).problems).toEqual([]);
    expect(values(text)).toEqual(['domain evil.example']);
    expect(notes(text)).toEqual(['first second\u0085third']);
  });

  it('as a file of hosts, which sends each name nowhere', () => {
    expect(values('127.0.0.1 localhost\n0.0.0.0 evil.example\n::1 other.example # why')).toEqual([
      'domain evil.example',
      'domain other.example',
    ]);
  });

  it('with the mark that Windows puts at the start', () => {
    expect(values('\ufeff81.2.69.142')).toEqual(['address 81.2.69.142']);
  });

  it('with a title on top', () => {
    expect(values('ip\n81.2.69.142')).toEqual(['address 81.2.69.142']);
  });
});

describe('CSV', () => {
  it('with its columns in any order, in English or in Spanish', () => {
    const text = 'nota;indicador;enlace;vence\nDe Ana;evil.example;https://a.example/1;2027-01-31';
    expect(read(text).entries).toEqual([
      {
        kind: 'domain',
        value: 'evil.example',
        note: 'De Ana',
        link: 'https://a.example/1',
        expiresAt: new Date('2027-01-31T00:00:00Z'),
      },
    ]);
  });

  it('as ThreatFox writes it, with the titles in a comment and all between quotes', () => {
    const text = [
      '################################',
      '# ThreatFox IOCs: recent       #',
      '# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias","malware_printable","last_seen_utc","confidence_level","reference","tags","anonymous","reporter"',
      '"2026-12-24 10:00:00", "1", "81.2.69.142:443", "ip:port", "botnet_cc", "win.x", "None", "Family ""X""", "", "100", "https://a.example/ioc/1", "x", "0", "someone"',
      '"2026-12-24 10:00:01", "2", "evil.example", "domain", "botnet_cc", "win.x", "None", "Family X", "", "100", "None", "x", "0", "someone"',
      '# Number of entries: 2',
    ].join('\n');
    expect(read(text)).toMatchObject({
      entries: [
        {
          value: '81.2.69.142',
          note: 'botnet_cc',
          link: 'https://a.example/ioc/1',
          expiresAt: null,
        },
        { value: 'evil.example', link: null },
      ],
      problems: [],
    });
  });

  it('with several hashes of the same file in a row', () => {
    const [a, b] = ['ab'.repeat(32), 'cd'.repeat(16)];
    expect(values(`sha256_hash,md5_hash,signature\n${a},${b},X\n${a},,X`)).toEqual([
      `file ${a}`,
      `file ${b}`,
      `file ${a}`,
    ]);
  });
});

describe('JSON', () => {
  it('an object in each line, with one at the end about the list', () => {
    const text = [
      '{"cidr":"81.2.69.0/24","sblid":"SBL1234","rir":"ripe"}',
      '{"type":"metadata","timestamp":1766577600,"copyright":"(c) somebody"}',
      '{"broken":',
      '["81.2.69.1"]',
    ].join('\n');
    const { entries, problems } = read(text);
    expect(entries).toMatchObject([{ value: '81.2.69.0/24', note: 'SBL1234' }]);
    expect(problems).toMatchObject([{ code: 'unknown', lines: 2 }]);
  });
});

describe('what cannot be used', () => {
  it('is counted by its reason, with the first of each', () => {
    const urls = Array.from({ length: 7 }, (_, n) => `http://evil.example/${n}`);
    const { entries, problems } = read(['10.0.0.1', ...urls, '0.0.0.0/0'].join('\n'));
    expect(entries).toEqual([]);
    expect(problems.map(({ code, lines }) => [code, lines])).toEqual([
      ['url', 7],
      ['not-public', 1],
      ['wide', 1],
    ]);
    expect(problems[0]?.examples).toHaveLength(5);
    expect(problems[0]?.examples[0]).toEqual({ line: 2, value: 'http://evil.example/0' });
  });

  it('says that the date of one has passed', () => {
    const text = 'ip,expires\n81.2.69.1,2026-12-24 11:59:59\n81.2.69.2,2026-12-24T14:00:00+01:00';
    const { entries, problems } = read(text);
    expect(entries).toMatchObject([
      { value: '81.2.69.2', expiresAt: new Date('2026-12-24T13:00:00Z') },
    ]);
    expect(problems).toMatchObject([{ code: 'expired', lines: 1 }]);
  });

  it('says that nobody knows when one ends, and keeps it (S61)', () => {
    const dates = ['31/12/2026', '2026-13-45', '2026-12-31 a las 5', '1798675200'];
    const rows = dates.map((date, n) => `81.2.69.${n + 1},${date}`);
    const { entries, problems } = read(['ip,expires', ...rows].join('\n'));
    expect(entries.map(({ value, expiresAt }) => [value, expiresAt])).toEqual(
      dates.map((_, n) => [`81.2.69.${n + 1}`, null]),
    );
    expect(problems).toEqual([
      {
        code: 'bad-date',
        lines: 4,
        examples: dates.map((value, n) => ({ line: n + 2, value })),
      },
    ]);
  });

  it('says of a line once that its date cannot be read, and only when something of it goes in', () => {
    const [one, two] = ['a'.repeat(32), 'b'.repeat(64)];
    const text = `md5,sha256,expires\n${one},${two},mañana\n10.0.0.1,,mañana`;
    const { entries, problems } = read(text);
    expect(entries).toHaveLength(2);
    expect(problems.map(({ code, lines }) => [code, lines])).toEqual([
      ['bad-date', 1],
      ['not-public', 1],
    ]);
  });

  it.each(['', '-', '--', '0', 'never', 'None', 'N/A', 'nunca'])(
    'takes "%s" in the place of a date for no end',
    (date) => {
      const { entries, problems } = read(`ip,expires\n81.2.69.1,${date}`);
      expect(entries).toMatchObject([{ value: '81.2.69.1', expiresAt: null }]);
      expect(problems).toEqual([]);
    },
  );

  it('is cut before it is shown, and a line has a limit', () => {
    const { problems } = read(`${'x '.repeat(20_000)}\n${'y'.repeat(20_000)}`);
    expect(problems.map(({ code }) => code)).toEqual(['one-word', 'unknown']);
    expect(
      problems.flatMap(({ examples }) => examples).every((one) => one.value.length <= 80),
    ).toBe(true);
  });

  it('is only what it says and never what it brings with it', () => {
    const link = (url: string) => read(`ioc,link\nevil.example,${url}`).entries[0]?.link;
    expect(link('javascript:alert(1)')).toBeNull();
    expect(link('data:text/html,x')).toBeNull();
    expect(link(`https://a.example/${'x'.repeat(600)}`)).toBeNull();
    expect(link('https://a.example/<b>')).toBe('https://a.example/%3Cb%3E');
    // It goes to the second name, and whoever reads it sees the first (S61).
    expect(link('https://ambar.example@evil.example/x')).toBeNull();
    expect(link('https://ambar.example:443@evil.example/x')).toBeNull();
    expect(link('https://a.example/x@y')).toBe('https://a.example/x@y');
    expect(notes('evil.example \u0000')).toEqual([null]);
    expect(notes(`evil.example ${'z'.repeat(1_000)}`)[0]).toHaveLength(MAX_INDICATOR_NOTE);
  });
});

describe('a file', () => {
  async function* chunksOf(...parts: string[]) {
    for (const part of parts) yield await Promise.resolve(Buffer.from(part));
  }

  it('is read as it arrives, with lines that are cut anywhere', async () => {
    const entries: string[] = [];
    const chunks = chunksOf('81.2.69.1\nevil.exa', 'mple # it', ' is\r\n81.2.', '69.2');
    for await (const { value } of readList(chunks, new ListReader(NOW))) entries.push(value);
    expect(entries).toEqual(['81.2.69.1', 'evil.example', '81.2.69.2']);
  });

  it('lets everything else have its turn, also when all of it is already here', async () => {
    const turns = 10;
    let others = 0;
    let reading = true;
    const other = () => {
      others += 1;
      if (reading) setImmediate(other);
    };
    setImmediate(other);
    const whole = chunksOf('81.2.69.1\n'.repeat(turns * LINES_AT_ONCE));
    let entries = 0;
    for await (const _ of readList(whole, new ListReader(NOW))) entries += 1;
    reading = false;
    expect(entries).toBe(turns * LINES_AT_ONCE);
    expect(others).toBeGreaterThanOrEqual(turns - 1);
  });

  it('is read at once also when its lines are made to be slow (S81)', async () => {
    const half = MAX_LIST_LINE / 2 - 8;
    // `.` does not take U+2028, and with two of them the end of the line was never reached.
    const lines = [
      `${'a'.repeat(2 * half)}\u2028b\u2028c`,
      `a${' '.repeat(2 * half)}b\u2028c`,
      `${'a'.repeat(half)}${';'.repeat(half)}b\u2028c`,
    ];
    const file = Array.from({ length: LINES_AT_ONCE }, (_, i) => `${lines[i % lines.length]}\n`);
    const reader = new ListReader(NOW);
    let entries = 0;
    // Before its first turn it took more than two minutes, and now it takes some milliseconds.
    for await (const _ of readList(chunksOf(...file, '81.2.69.1\n'), reader)) entries += 1;
    expect(entries).toBe(1);
    const refused = reader.problems().reduce((sum, { lines: count }) => sum + count, 0);
    expect(refused).toBe(LINES_AT_ONCE);
  }, 10_000);
});

it('divides the cells of a row', () => {
  expect(cellsOf('a, "b, ""c""" ,d', ',')).toEqual(['a', 'b, "c"', 'd']);
  expect(cellsOf('"never closed, a', ',')).toEqual(['never closed, a']);
});
