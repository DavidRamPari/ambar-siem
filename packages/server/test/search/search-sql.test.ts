/**
 * A search in PostgreSQL finds the events that it finds in memory (`match.ts`): over every
 * kind of log in the repository and over events made of what is hard to tell apart in an
 * index, with searches taken at random from what the events say. A condition that an index
 * answers is part of each one, so an event the index would miss is a failure here.
 */
import { parseSearch, type FieldValue, type NormalizedEvent, type Search } from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { mulberry32 } from '../../../loggen/src/prng.js';
import { originsOf } from '../../src/db/event-field-sql.js';
import { storedName } from '../../src/db/event-fields.js';
import { newestSql, readNewest, type Sought, type Way } from '../../src/db/event-search.js';
import { createEventStore } from '../../src/db/events-write.js';
import { askedInSearch, neededFor, WEB_NAMES, wordsOf } from '../../src/db/search-sql.js';
import { SqlParams } from '../../src/db/sql.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { confusingEvents, corpus } from '../db/event-corpus.js';
import { matches } from './match.js';

const random = mulberry32(20);
const pick = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)] as T;
const chance = (of: number) => random() < of;

/** What an index tells apart in its own way: numbers with an e, marks, long words, escapes. */
const HARD = [
  ...['1e5', '12e34', '0E9', 'e', 'E7', 'a', 'Z', '9', '10', 'abc', 'cmd', 'exe', 'null', 'true'],
  ...['ñ', 'É', 'ß', '«', '中', 'e\u0301', '…', '\u{1F600}', '\u00a0', 'ñandú'],
  // What takes no room: a word does not begin after it (S18-S31 review).
  ...['\u00ad', '\u200b', '\u200d', '\ufe0f', '\ufeff'],
  ...['x'.repeat(199), 'y'.repeat(200), 'z'.repeat(201), '7e1'.repeat(90), 'w'.repeat(2500)],
  ...[' ', ' ', ' ', '\t', '\n', '\\n', '\\', '\\\\', '"', "'", '\u0001', '\u007f'],
  ...'!#$%&()*+,-./:;<=>?@[]^_`{|}~',
  ...[
    '<script>',
    '&lt;',
    'http://',
    'a@b.c',
    '../',
    '%27',
    '1,000',
    '0.50',
    '-1',
    'C:\\new\\table',
  ],
];
const hard = (most: number) =>
  Array.from({ length: 1 + Math.floor(random() * most) }, () => pick(HARD)).join('');

/** Values that are in the index with their name, almost, and names that are hard to write. */
const SHORT = [
  ...['7', '10', '443', '999', '1000', '4625', '-1', '0.5', '10.0.0.5', '10.0.0.0/8', '::1'],
  ...['-', '', ' ', "'", "\\'", '\\', '""', '7 | 8', ':*', '=', '٣', '１０', '1'.repeat(45)],
  ...['1 '.repeat(22), '1 '.repeat(23), '\n7', '7\u0007'],
];
const NAMES = [
  ...['Image', 'CommandLine', 'ProcessId', 'LogonType', 'path', 'user', 'n', '"q"', "it's"],
  ...['a\\', "\\'", 'a=1', 'a b', 'ñ', 'N'.repeat(200), 'M'.repeat(201), '~d'],
];

/** What a web log keeps in its line as it is (migration 012). */
const LONG = ['cs-user-agent', 'cs-referer', 'cs-uri-stem', 'cs-uri-query', 'url.original'];

function hardEvent(): NormalizedEvent {
  const fields: Record<string, FieldValue> = {};
  for (let i = Math.floor(random() * 6); i > 0; i -= 1) {
    fields[pick([...NAMES, ...LONG])] = chance(0.6)
      ? hard(6)
      : pick<FieldValue>([...SHORT, 0, 7, 10, 1.5, -1, 1e5, true, null]);
  }
  return {
    id: uuidv7(),
    ts: new Date(Date.UTC(2026, 11, 20, 0, 0, 0, Math.floor(random() * 1e8))).toISOString(),
    ingestedAt: '2026-12-22T12:00:00.000Z',
    source: pick(['nginx_access', 'windows_event', 'syslog', 'journald'] as const),
    logsources: [],
    host: hard(3).trim() || 'h',
    category: 'other',
    action: 'other',
    outcome: 'unknown',
    ...(chance(0.5) ? { user: hard(3).slice(0, 500) } : {}),
    ...(chance(0.5) ? { srcIp: pick(['10.20.0.5', '10.2.0.50', '2001:db8::1', '0.0.0.0']) } : {}),
    ...(chance(0.5) ? { srcPort: pick([0, 22, 443, 51514]) } : {}),
    message: hard(12),
    fields,
  };
}

/** Whether a line has a text on its own, as a web log does, and not inside a word. */
function hasApart(line: string, text: string): boolean {
  if (text === '') return true;
  for (let at = line.indexOf(text); at !== -1; at = line.indexOf(text, at + 1)) {
    const around = `${line[at - 1] ?? ' '}${line[at + text.length] ?? ' '}`;
    if (/^[ "?]{2}$/.test(around)) return true;
  }
  return false;
}

/**
 * Events for the searches, as parsers can give them: a web log's line has its long values,
 * and an action is in lower case. None has the Turkish dotted I: its lower case is one letter
 * for PostgreSQL and two for JavaScript, and it does not matter which.
 */
function manyEvents(): NormalizedEvent[] {
  const events = [
    ...[...corpus().values()].flatMap((all) =>
      all.filter((_, i) => i % 4 === 0 || all.length < 50),
    ),
    ...[...confusingEvents(500)].filter((event) => !/İ|i\u0307/.test(JSON.stringify(event))),
    ...Array.from({ length: 500 }, hardEvent),
  ];
  return events.map((made) => {
    const event = { ...made, action: made.action.toLowerCase() };
    if (event.source !== 'nginx_access' && event.source !== 'apache_access') return event;
    const fields = Object.fromEntries(
      Object.entries(event.fields).filter(([n, v]) => !LONG.includes(n) || typeof v === 'string'),
    );
    const long = LONG.map((name) => fields[name]).filter((value) => typeof value === 'string');
    if (long.every((value) => hasApart(event.message, value))) return { ...event, fields };
    return { ...event, fields, message: [event.message, ...long].join(' ').slice(0, 8192) };
  });
}

const quoted = (text: string) => `"${text.replaceAll('"', '""')}"`;
const otherCase = (text: string) =>
  chance(0.5) ? text : chance(0.5) ? text.toUpperCase() : text.toLowerCase();

/** A text written as a search: whole or a part of it, with wildcards for some of the rest. */
function written(text: string, whole: boolean): string {
  const characters = Array.from(text);
  if (characters.length === 0) return '""';
  const from = whole || chance(0.4) ? 0 : Math.floor(random() * characters.length);
  const to = whole ? characters.length : from + 1 + Math.floor(random() * 12);
  const part = characters.slice(from, to);
  let term = quoted(part.join(''));
  if (part.length > 2 && chance(0.3)) {
    const cut = 1 + Math.floor(random() * (part.length - 2));
    const rest = part.slice(cut + 1).join('');
    term = `${quoted(part.slice(0, cut).join(''))}${pick(['*', '?'])}${quoted(rest)}`;
  }
  const more = whole ? '' : '*';
  return `${from > 0 || chance(0.1) ? more : ''}${term}${to < characters.length ? more : ''}`;
}

const COLUMNS = [
  'source',
  'host',
  'category',
  'action',
  'outcome',
  'user',
  'ip',
  'port',
  'message',
];

function term(events: readonly NormalizedEvent[]): string {
  const event = pick(events);
  const values = Object.entries(event.fields).filter(([name, value]) => value !== null && name);
  if (chance(0.45) || values.length === 0) {
    const said = [event.message, event.host, event.user ?? '', ...values.map(([, v]) => String(v))];
    const text = pick(said.filter((s) => s !== ''));
    const start = chance(0.6) ? Math.max(0, text.search(/[\p{L}\p{N}]/u)) : 0;
    return otherCase(written(text.slice(start), false).replace(/^\*(?=.)/, chance(0.5) ? '*' : ''));
  }
  const { source, host, category, action, outcome, user, srcIp, srcPort, message } = event;
  const columns: Readonly<Record<string, string | number | undefined>> = {
    ...{ source, host, category, action, outcome, user, message, ip: srcIp, port: srcPort },
  };
  const [name, value] = chance(0.2)
    ? pick(COLUMNS.map((column) => [column, columns[column] ?? 'x'] as const))
    : pick(values);
  const field = /^[A-Za-z_@][\w.@-]*$/.test(name) ? name : quoted(name);
  const text = String(value);
  if (chance(0.05)) return `${field}:*`;
  if (/^-?\d+(\.\d+)?$/.test(text) && chance(0.4)) {
    return `${field}${pick(['>', '>=', '<', '<='])}${Number(text) + pick([-1, 0, 0, 0.5, 1])}`.replace(
      /e\+?\d+$/,
      '',
    );
  }
  const [address] = /^\d+\.\d+\.\d+\.\d+$|^[0-9a-f:]+:[0-9a-f:]*$/i.exec(text) ?? [];
  if (address && chance(0.6)) {
    return `${field}:${address}${chance(0.5) ? `/${pick([0, 7, 8, 16, 23, 24, 31, 32])}` : ''}`;
  }
  return `${field}:${otherCase(written(text, chance(0.5)))}`;
}

function anySearch(events: readonly NormalizedEvent[], depth = 0): string {
  if (depth > 2 || chance(0.6)) return term(events);
  const [a, b] = [anySearch(events, depth + 1), anySearch(events, depth + 1)];
  return pick([`(${a}) ${b}`, `(${a} or ${b})`, `not (${a})`, `${a} and not (${b})`]);
}

describe('a search in SQL and in memory', () => {
  let db: TestDatabase;
  let events: NormalizedEvent[] = [];
  beforeAll(async () => {
    db = await createTestDatabase();
    events = manyEvents();
    expect(await createEventStore(db.pool).insertMany(events)).toBeUndefined();
    // A database that was updated has events of every version, and whole ones from before any.
    await db.pool.query(
      `UPDATE events SET fields = named_fields(fields, fields_version), fields_version = 1
        WHERE fields_version = 2 AND right(id::text, 1) < '5'`,
    );
    const whole = events.filter(({ id }) => id.endsWith('f'));
    await db.pool.query(
      `UPDATE events e SET fields = w.fields, fields_version = NULL, fields_absent = NULL
         FROM unnest($1::uuid[], $2::jsonb[]) AS w (id, fields) WHERE e.id = w.id`,
      [whole.map(({ id }) => id), whole.map(({ fields }) => JSON.stringify(fields))],
    );
    const { rows } = await db.pool.query<{ n: number }>(
      'SELECT count(*)::int AS n FROM events GROUP BY fields_version',
    );
    expect(rows.map(({ n }) => n > 100)).toEqual([true, true, true]);
  }, 60_000);
  afterAll(() => db.cleanup());

  async function inDatabase(search: Search) {
    const params = new SqlParams();
    const { exact, indexed } = askedInSearch(search);
    const conditions = indexed ? [indexed(params), exact(params)] : [exact(params)];
    const { rows } = await db.pool.query<{ id: string }>(
      `SELECT e.id FROM events e WHERE ${conditions.join(' AND ')}`,
      params.values,
    );
    return { found: new Set(rows.map(({ id }) => id)), indexed: indexed !== undefined };
  }

  /** The first page of a search, by one way or the other (S20-13), and the one there should be. */
  async function firstPages(search: Search, inMemory: readonly NormalizedEvent[]) {
    const limit = 1 + Math.floor(random() * 40);
    // Looking at few of them it goes by the index, and looking at all, from the newest.
    const lookAt = pick([1, 30, 100_000]);
    const always = { from: new Date(0), to: new Date(Date.UTC(2100, 0, 1)), search };
    const read = async (way: Way, part: Sought) => {
      const params = new SqlParams();
      const sql = newestSql(way, 'e.id', part, params, limit);
      const { rows } = await db.pool.query<{ id: string }>(sql, params.values);
      return { found: rows.length, value: rows.map(({ id }) => id) };
    };
    const newest = inMemory
      .map(({ ts, id }) => `${new Date(ts).toISOString()} ${id}`)
      .sort()
      .reverse()
      .slice(0, limit)
      .map((place) => place.split(' ')[1]);
    return { found: await readNewest(db.pool, always, limit, read, lookAt), newest };
  }

  it('finds the same events, whatever is asked', { timeout: 600_000 }, async () => {
    const wanted = Number(process.env.SEARCHES ?? 400);
    let [asked, some, indexed] = [0, 0, 0];
    while (asked < wanted) {
      const text = anySearch(events);
      const parsed = parseSearch(text);
      if (!parsed.ok) continue;
      const result = await inDatabase(parsed.search);
      const inMemory = events.filter((event) => matches(parsed.search, event));
      asked += 1;
      if (inMemory.length > 0) some += 1;
      if (result.indexed) indexed += 1;
      const missed = inMemory.filter(({ id }) => !result.found.has(id));
      const extra = events.filter(
        (event) => result.found.has(event.id) && !inMemory.includes(event),
      );
      expect({ text, missed: missed.slice(0, 2), extra: extra.slice(0, 2) }).toEqual({
        text,
        missed: [],
        extra: [],
      });
      if (asked % 4 === 0) {
        const { found, newest } = await firstPages(parsed.search, inMemory);
        expect({ text, found }).toEqual({ text, found: newest });
      }
    }
    // Most searches find something, and most have an index to begin with.
    expect(some / asked).toBeGreaterThan(0.6);
    expect(indexed / asked).toBeGreaterThan(0.4);
  });

  it('finds a short value of every field of a web log, by its words', async () => {
    const web = [...WEB_NAMES].map((name) => ({
      ...hardEvent(),
      source: 'nginx_access' as const,
      message: '"7"',
      fields: { [name]: '7' },
    }));
    expect(await createEventStore(db.pool).insertMany(web)).toBeUndefined();
    for (const event of web) {
      const [name] = Object.keys(event.fields);
      const parsed = parseSearch(`"${name}":7`);
      if (!parsed.ok) throw new Error(parsed.error.code);
      expect((await inDatabase(parsed.search)).found, name).toContain(event.id);
    }
  });

  it('can count on the words of Ámbar being in lower case, in every log there is', () => {
    for (const event of [...corpus().values()].flat()) {
      const own = [event.source, event.category, event.action, event.outcome].join(' ');
      expect(own).toBe(own.toLowerCase());
    }
  });

  // What an expression, a LIKE pattern, a word of an index or JSON could take for its own.
  it.each([
    ['*a'.repeat(500)],
    ['a*'.repeat(500)],
    [`a${'?'.repeat(998)}`],
    [`${'a?'.repeat(499)}b`],
    [`CommandLine:${'*a?'.repeat(329)}`],
    [`"${'\\'.repeat(990)}"`],
    [`"${'%_'.repeat(490)}"`],
    [`"${'('.repeat(900)}"`],
    ['[[:alpha:]]+ [^a-z] (?i)root \\y \\1 \\m{2,} a{1,99999} ***:a $ ^ | .*'],
    ["' or 1=1; drop table events; -- "],
    ["''':* & ! <-> root:a | 'b"],
    ['"{\\"a\\": 1}" "\\u0000" "\\x00" $1 $99 {} []'],
    ['\u{1F600}* \u202Etxt.exe \u0085 e\u0301* ﬁ* İ* ß*'],
    [`"${'\u{1F600}'.repeat(400)}"*`],
    ['sc-status>999999999999999.999999 port<-999999999999999 port:>=0'],
    ['ip:0.0.0.0/0 not DestinationIp:::/0 x:255.255.255.255/32 y:::ffff:1.2.3.4/128'],
    ['"":a or __proto__:* or constructor:x or "a b\'c":*'],
    [`"it's":10 or "a\\":10 or "\\'":"'" or "a|b & c":":*" or "":""`],
    [`"${'N'.repeat(500)}":10 or "\u{1F600}":7`],
  ])('answers a hostile text like any other: %s', async (text) => {
    const parsed = parseSearch(text);
    if (!parsed.ok) throw new Error(parsed.error.code);
    // It throws if PostgreSQL refuses what the text became.
    const started = performance.now();
    await inDatabase(parsed.search);
    expect(performance.now() - started).toBeLessThan(10_000);
  });
});

describe('wordsOf', () => {
  const words = (text: string, loose = { start: false, end: false }) => {
    const parsed = parseSearch(`x:${text}`);
    if (!parsed.ok || parsed.search.kind !== 'field' || parsed.search.test.kind !== 'like') {
      throw new Error(text);
    }
    return wordsOf(parsed.search.test.pattern, loose).map((w) => w.text + (w.whole ? '' : '…'));
  };

  it('gives the words a value has to have, whole where the pattern shows both ends', () => {
    expect(words(String.raw`C:\Windows\System32\cmd.exe`)).toEqual([
      'C',
      'Windows',
      'System32',
      'cmd',
      'exe',
    ]);
    expect(words(String.raw`*\cmd.exe`)).toEqual(['cmd', 'exe']);
    expect(words('*cmd.exe')).toEqual(['exe']);
    expect(words('*sqlmap*')).toEqual([]);
    expect(words('sql*map/1.8*')).toEqual(['sql…', '1', '8…']);
    expect(words('web-0?')).toEqual(['web', '0…']);
    expect(words('"root"', { start: false, end: true })).toEqual(['root…']);
    expect(words('"root"', { start: true, end: true })).toEqual([]);
  });

  it('takes a number with an e for how the word begins, and cuts what is too long', () => {
    expect(words('12e34abc')).toEqual(['12e34…']);
    expect(words('12e34')).toEqual(['12e34']);
    expect(words(`${'a'.repeat(300)}`)).toEqual([`${'a'.repeat(200)}…`]);
  });

  it('is sure of letters and of nothing else that is not ASCII', () => {
    expect(words('ñandú')).toEqual(['ñandú']);
    expect(words('caf«x')).toEqual(['caf…']);
    expect(words('«hola')).toEqual([]);
    expect(words('straße')).toEqual(['stra…']);
  });
});

describe('neededFor', () => {
  const needed = (text: string) => {
    const parsed = parseSearch(text);
    if (!parsed.ok) throw new Error(parsed.error.code);
    return neededFor(parsed.search);
  };
  /** A value by each of these names and by its code. */
  const named = (value: string, ...names: string[]) => ({
    kind: 'named',
    values: names.map((name) => `${name}=${value}`),
  });
  const code = (name: string) => storedName(name, 2) ?? '';

  it('goes by the name of the field where the words of the value are in half of the events', () => {
    expect(needed('LogonType:10')).toEqual(named('10', 'LogonType', code('LogonType')));
    expect(needed('DestinationIp:10.0.0.5')).toEqual(
      named('10.0.0.5', 'DestinationIp', code('DestinationIp')),
    );
    // Under each of the names it can be stored with.
    const port = ['destination.port', 'DestinationPort', 'dstport'];
    const asked = needed('destination.port:443');
    expect(asked).toMatchObject({ kind: 'named' });
    expect(new Set(asked?.kind === 'named' ? asked.values : [])).toEqual(
      new Set(port.flatMap((name) => [`${name}=443`, `${code(name)}=443`])),
    );
    expect(needed('EventID:4625')).toEqual({
      kind: 'words',
      words: [{ text: '4625', whole: true }],
    });
    expect(needed('sc-status:404')).toEqual({
      kind: 'words',
      words: [{ text: '404', whole: true }],
    });
  });

  it('goes by the address an event comes from, or a field of its own called ip', () => {
    expect(needed('ip:10.0.0.5')).toEqual({
      kind: 'or',
      parts: [{ kind: 'address', address: '10.0.0.5' }, named('10.0.0.5', 'ip')],
    });
    // An IPv6 address can be written in many ways, and a log's own is as the log wrote it.
    expect(needed('ip:2001:db8::1')).toBeUndefined();
  });
});

describe('originsOf', () => {
  it('says where the value of a name is when it is not stored under it', () => {
    expect(originsOf('CommandLine')).toEqual([]);
    expect(originsOf('host.name')).toEqual([
      expect.objectContaining({ version: 2, from: '@host', derivation: 'same' }),
      expect.objectContaining({ version: 1, from: '@host', derivation: 'same' }),
    ]);
    const windows = ['sysmon', 'windows_event', 'sysmon_linux', 'journald'];
    expect(originsOf('destination.port').map(({ from, sources }) => [from, sources])).toEqual([
      [storedName('DestinationPort', 2), windows],
      [storedName('dstport', 2), ['fortigate']],
      ['DestinationPort', windows],
      ['dstport', ['fortigate']],
    ]);
  });
});
