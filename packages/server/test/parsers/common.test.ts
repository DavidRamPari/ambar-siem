import { isStorable } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import {
  buildEvent,
  fairLength,
  LOG_FLAGS_FIELD,
  MAX_FIELDS_LENGTH,
  MAX_LINE_LENGTH,
  MAX_USER_LENGTH,
  normalizeIp,
  parsePort,
  sanitizeLine,
  toWellFormed,
  truncate,
  TRUNCATED_FLAG,
} from '../../src/parsers/common.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import {
  parseAccessLogTime,
  parseRfc3164Time,
  parseRfc3339Time,
  zonedTimeToUtc,
} from '../../src/parsers/time.js';

describe('normalizeIp', () => {
  it.each([
    ['203.0.113.45', '203.0.113.45'],
    ['2001:DB8:0:0:0:0:0:1', '2001:db8::1'],
    ['[2001:db8::1]', '2001:db8::1'],
    ['fe80::1%eth0', 'fe80::1'],
    ['::ffff:198.51.100.7', '198.51.100.7'],
    ['::1', '::1'],
  ])('%s → %s', (raw, expected) => {
    expect(normalizeIp(raw)).toBe(expected);
  });

  it.each(['', 'scanner.example', '999.1.1.1', '10.1', '0x7f.1', '1.2.3.4.5', 'gggg::1'])(
    'rejects %j',
    (raw) => {
      expect(normalizeIp(raw)).toBeUndefined();
    },
  );
});

describe('parsePort', () => {
  it('accepts 0–65535 and rejects anything else', () => {
    expect(parsePort('22')).toBe(22);
    expect(parsePort('65535')).toBe(65535);
    expect(parsePort('65536')).toBeUndefined();
    expect(parsePort('-1')).toBeUndefined();
    expect(parsePort(undefined)).toBeUndefined();
  });
});

describe('sanitizeLine and truncate', () => {
  it('caps the parsed length and makes the text storable', () => {
    expect(sanitizeLine('x'.repeat(MAX_LINE_LENGTH + 10))).toHaveLength(MAX_LINE_LENGTH);
    expect(sanitizeLine('a\u0000b')).toBe('a�b');
    expect(toWellFormed('a\uDC00b😀')).toBe('a�b😀');
  });

  it('never leaves half a surrogate pair at the cut', () => {
    const text = `${'a'.repeat(9)}😀`;
    expect(truncate(text, 10)).toBe(`${'a'.repeat(9)}�`);
    expect(truncate('short', 10)).toBe('short');
  });

  it('cuts a user name to what the index on events.user_name can hold (S16-R01)', () => {
    // Three bytes of UTF-8 per character, the most a UTF-16 code unit can take.
    const user = '€'.repeat(10_000);
    const result = buildEvent({
      ts: Date.UTC(2026, 9, 21),
      source: 'syslog',
      host: 'h',
      logsources: [],
      category: 'authentication',
      action: 'ssh_invalid_user',
      outcome: 'failure',
      user,
      message: 'm',
      fields: { 'other.name': user },
    });
    if (!result.ok) throw new Error('rejected');
    expect(result.event.user).toBe(user.slice(0, MAX_USER_LENGTH));
    expect(result.event.fields['user.name']).toBe(result.event.user);
    // PostgreSQL refuses btree entries over 2,704 bytes.
    expect(Buffer.byteLength(result.event.user ?? '')).toBeLessThanOrEqual(2000);
    // Another field can be longer (S70).
    expect(result.event.fields['other.name']).toBe(user);
  });
});

describe('how much an event keeps (S69)', () => {
  it('cuts the longest to the same length, and leaves the others whole', () => {
    expect(fairLength([10, 20, 30], 60)).toBe(Infinity);
    expect(fairLength([10, 20, 30], 59)).toBe(29);
    expect(fairLength([1000, 5, 900], 105)).toBe(50);
    expect(fairLength([100, 100, 100], 10)).toBe(3);
    expect(fairLength([], 10)).toBe(Infinity);
    expect(fairLength([5], 0)).toBe(0);
  });

  const eventOf = (fields: Record<string, string>) => {
    const result = buildEvent({
      ts: Date.UTC(2026, 9, 21),
      source: 'windows_event',
      host: 'h',
      logsources: [],
      category: 'other',
      action: 'other',
      outcome: 'unknown',
      message: 'm',
      fields,
    });
    if (!result.ok) throw new Error('rejected');
    return result.event.fields;
  };
  const names = (count: number) => Array.from({ length: count }, (_, i) => `Field${i}`);
  const textIn = (fields: Record<string, unknown>) =>
    Object.values(fields).reduce<number>((sum, value) => sum + String(value).length, 0);

  it('keeps all that a real event has', () => {
    // Windows lets an event have 64 KB of UTF-16, and the command is there twice.
    const command = 'x'.repeat(8_192);
    const fields = eventOf(Object.fromEntries(names(16).map((name) => [name, command])));
    expect(fields).not.toHaveProperty([LOG_FLAGS_FIELD]);
    expect(names(16).every((name) => fields[name] === command)).toBe(true);
  });

  it('cuts one made to be as long as its line, and still says what is short in it', () => {
    const long = Object.fromEntries(names(200).map((name) => [name, 'x'.repeat(8_192)]));
    const fields = eventOf({ ...long, CommandLine: 'vssadmin delete shadows /all' });
    expect(fields).toMatchObject({
      CommandLine: 'vssadmin delete shadows /all',
      'host.name': 'h',
      [LOG_FLAGS_FIELD]: TRUNCATED_FLAG,
    });
    expect(String(fields['Field0']).length).toBe(String(fields['Field199']).length);
    expect(textIn(fields)).toBeLessThanOrEqual(MAX_FIELDS_LENGTH + TRUNCATED_FLAG.length);
    expect(textIn(fields)).toBeGreaterThan(MAX_FIELDS_LENGTH - 1_000);
  });
});

describe('buildEvent', () => {
  it('leaves no half of a pair in an event, wherever a parser found one', () => {
    // JSON writes half a surrogate pair as `\ud800`, so a parser that reads a line of JSON can
    // make one out of a line that had none. PostgreSQL refuses it in `jsonb` as it refuses a null
    // character, and a refused event is never evaluated (unseen review, R08).
    const result = buildEvent({
      ts: Date.UTC(2026, 9, 21),
      source: 'caddy_access',
      host: 'h\ud800ost',
      logsources: [],
      category: 'web',
      action: 'http_request',
      outcome: 'success',
      user: 'a\udc00na',
      message: 'm\ud800',
      fields: { decoded: 'q=\ud800', pair: 'a😀b', number: 7, both: '\udc00\ud800\u0000' },
    });
    if (!result.ok) throw new Error('rejected');
    const { event } = result;
    const texts = [event.host, event.user, event.message, ...Object.values(event.fields)];
    for (const text of texts) if (typeof text === 'string') expect(isStorable(text)).toBe(true);
    expect(event).toMatchObject({
      host: 'h\uFFFDost',
      user: 'a\uFFFDna',
      message: 'm\uFFFD',
      // A whole pair stays as it is.
      fields: { decoded: 'q=\uFFFD', pair: 'a😀b', number: 7, both: '\uFFFD\uFFFD\uFFFD' },
    });
  });

  it('leaves no null character in an event, wherever a parser found one', () => {
    // A parser that decodes something, as the query of a web request, can make one out of a
    // line that had none. PostgreSQL refuses the event, and a refused event is never evaluated.
    const result = buildEvent({
      ts: Date.UTC(2026, 9, 21),
      source: 'syslog',
      host: 'h\u0000ost',
      logsources: [],
      category: 'web',
      action: 'http_request',
      outcome: 'success',
      user: 'a\u0000na',
      message: 'm\u0000',
      fields: { decoded: 'q=1\u0000', number: 7, 'another.one': '\u0000\u0000' },
    });
    if (!result.ok) throw new Error('rejected');
    expect(JSON.stringify(result.event)).not.toContain('\\u0000');
    expect(result.event).toMatchObject({
      host: 'h\uFFFDost',
      user: 'a\uFFFDna',
      message: 'm\uFFFD',
      fields: { decoded: 'q=1\uFFFD', number: 7, 'another.one': '\uFFFD\uFFFD' },
    });
    expect(result.event.fields['host.name']).toBe('h\uFFFDost');
    expect(result.event.fields['user.name']).toBe('a\uFFFDna');
  });
});

describe('time helpers', () => {
  const received = new Date('2026-10-26T12:00:00Z');

  it('converts wall time in a DST zone, including the repeated and skipped hours', () => {
    const t = { year: 2026, month: 7, day: 1, hour: 12, minute: 0, second: 0, millisecond: 0 };
    expect(new Date(zonedTimeToUtc(t, 'Europe/Madrid')).toISOString()).toBe(
      '2026-07-01T10:00:00.000Z',
    );
    expect(new Date(zonedTimeToUtc({ ...t, month: 1 }, 'Europe/Madrid')).toISOString()).toBe(
      '2026-01-01T11:00:00.000Z',
    );
    // 2026-03-29 02:30 does not exist in Madrid (clocks jump 02:00 → 03:00).
    const gap = zonedTimeToUtc({ ...t, month: 3, day: 29, hour: 2, minute: 30 }, 'Europe/Madrid');
    expect(new Date(gap).toISOString()).toBe('2026-03-29T01:30:00.000Z');
  });

  it('parses RFC 3164 with year inference', () => {
    expect(new Date(parseRfc3164Time('Oct 25 14:03:12', 'UTC', received) ?? 0).toISOString()).toBe(
      '2026-10-25T14:03:12.000Z',
    );
    expect(parseRfc3164Time('Oct 25 14:03', 'UTC', received)).toBeUndefined();
  });

  it('accepts Feb 29 from a leap year when the inferred year is not one', () => {
    const march2029 = new Date('2029-03-01T00:00:00Z');
    expect(new Date(parseRfc3164Time('Feb 29 10:00:00', 'UTC', march2029) ?? 0).toISOString()).toBe(
      '2028-02-29T10:00:00.000Z',
    );
  });

  it('parses RFC 3339 variants', () => {
    expect(parseRfc3339Time('2026-10-25T14:03:12.1-05:30', 'UTC')).toBe(
      Date.parse('2026-10-25T19:33:12.100Z'),
    );
    expect(parseRfc3339Time('2026-12-31T23:59:60Z', 'UTC')).toBe(
      Date.parse('2026-12-31T23:59:59Z'),
    );
    expect(parseRfc3339Time('2026-10-25 14:03:12Z', 'UTC')).toBeUndefined();
  });

  it('parses access-log time with its offset', () => {
    expect(parseAccessLogTime('25/Oct/2026:14:03:12 +0530')).toBe(
      Date.parse('2026-10-25T08:33:12Z'),
    );
    expect(parseAccessLogTime('25/Oct/2026:14:03:12 +2400')).toBeUndefined();
  });
});

describe('parser registry', () => {
  it('registers the S1 parsers, sysmon (S5), windows_event (S13), syslog and fortigate (S16), sysmon_linux and journald (S15), m365_audit (S17), mikrotik (S66), caddy_access and traefik_access (S68)', () => {
    expect([...createParserRegistry().keys()].sort()).toEqual([
      'apache_access',
      'caddy_access',
      'fortigate',
      'journald',
      'linux_auth',
      'm365_audit',
      'mikrotik',
      'nginx_access',
      'syslog',
      'sysmon',
      'sysmon_linux',
      'traefik_access',
      'windows_event',
    ]);
  });
});
