import { describe, expect, it } from 'vitest';
import { createFormatters, localeFor } from '../src/lib/format';
import { safeHref, techniqueUrl } from '../src/lib/links';
import { applyParamUpdates, readListParam, readTextParam } from '../src/lib/search-params';
import {
  bucketFor,
  fillBuckets,
  rangeQuery,
  readTimeRange,
  seriesQuery,
  writeTimeRange,
} from '../src/lib/time-range';

const NOW = Date.parse('2026-10-25T12:34:56.789Z');

describe('time range', () => {
  it('defaults to the last 24 hours and ignores invalid values', () => {
    expect(readTimeRange(new URLSearchParams())).toEqual({ kind: 'preset', preset: '24h' });
    expect(readTimeRange(new URLSearchParams('range=99y'))).toEqual({
      kind: 'preset',
      preset: '24h',
    });
    expect(readTimeRange(new URLSearchParams('from=yesterday'))).toEqual({
      kind: 'preset',
      preset: '24h',
    });
  });

  it('reads custom ranges and drops a `to` before `from`', () => {
    expect(
      readTimeRange(new URLSearchParams('from=2026-10-20T00:00:00Z&to=2026-10-21T00:00:00Z')),
    ).toEqual({
      kind: 'custom',
      from: '2026-10-20T00:00:00Z',
      to: '2026-10-21T00:00:00Z',
    });
    expect(
      readTimeRange(new URLSearchParams('from=2026-10-20T00:00:00Z&to=2026-10-19T00:00:00Z')),
    ).toEqual({
      kind: 'custom',
      from: '2026-10-20T00:00:00Z',
      to: undefined,
    });
  });

  it('sends only `from` for presets, floored to the minute', () => {
    expect(rangeQuery({ kind: 'preset', preset: '1h' }, NOW)).toEqual({
      from: '2026-10-25T11:34:00.000Z',
    });
    expect(rangeQuery({ kind: 'custom', from: 'a', to: 'b' }, NOW)).toEqual({ from: 'a', to: 'b' });
  });

  it('writes ranges back without the default preset', () => {
    const base = new URLSearchParams('level=high&range=7d');
    expect(writeTimeRange(base, { kind: 'preset', preset: '24h' }).toString()).toBe('level=high');
    expect(writeTimeRange(base, { kind: 'preset', preset: '30d' }).toString()).toBe(
      'level=high&range=30d',
    );
    expect(
      writeTimeRange(base, {
        kind: 'custom',
        from: '2026-10-20T00:00:00.000Z',
        to: undefined,
      }).toString(),
    ).toBe('level=high&from=2026-10-20T00%3A00%3A00.000Z');
  });

  it('picks chart buckets and fills gaps with zeros', () => {
    expect(bucketFor({ kind: 'preset', preset: '1h' })).toBe('5m');
    expect(bucketFor({ kind: 'preset', preset: '24h' })).toBe('1h');
    expect(bucketFor({ kind: 'preset', preset: '30d' })).toBe('1d');
    expect(
      fillBuckets(
        [{ t: '2026-10-25T02:00:00.000Z', count: 3 }],
        '2026-10-25T00:30:00Z',
        '2026-10-25T03:10:00Z',
        { bucket: '1h', utcOffset: 0 },
      ),
    ).toEqual([
      { t: '2026-10-25T00:00:00.000Z', count: 0 },
      { t: '2026-10-25T01:00:00.000Z', count: 0 },
      { t: '2026-10-25T02:00:00.000Z', count: 3 },
      { t: '2026-10-25T03:00:00.000Z', count: 0 },
    ]);
  });

  it('begins the days of a chart at the midnight of who reads it', () => {
    // 10 p.m. of the 19th in Lima is already the 20th in UTC.
    const lima = { bucket: '1d', utcOffset: -300 } as const;
    expect(
      fillBuckets(
        [{ t: '2026-12-19T05:00:00.000Z', count: 7 }],
        '2026-12-20T03:00:00Z',
        '2026-12-21T04:59:59Z',
        lima,
      ),
    ).toEqual([
      { t: '2026-12-19T05:00:00.000Z', count: 7 },
      { t: '2026-12-20T05:00:00.000Z', count: 0 },
    ]);
    // The hours of India begin at the half hour of UTC.
    const india = { bucket: '1h', utcOffset: 330 } as const;
    expect(
      fillBuckets([], '2026-12-20T03:10:00Z', '2026-12-20T03:40:00Z', india).map(({ t }) => t),
    ).toEqual(['2026-12-20T02:30:00.000Z', '2026-12-20T03:30:00.000Z']);
  });

  it('asks for a chart by the clock of the browser', () => {
    const query = seriesQuery({ kind: 'preset', preset: '30d' }, NOW);
    expect(query).toEqual({
      from: '2026-09-25T12:34:00.000Z',
      bucket: '1d',
      utcOffset: 0 - new Date(NOW).getTimezoneOffset(),
    });
  });
});

describe('formatting', () => {
  it('uses Latin American Spanish or US English', () => {
    expect(localeFor('es')).toBe('es-419');
    expect(localeFor('en')).toBe('en-US');
    expect(createFormatters('en-US').number(12345)).toBe('12,345');
    expect(createFormatters('es-419').number(12345)).toBe('12,345');
    expect(createFormatters('en-US').durationMs(1530)).toBe('1.53 s');
    expect(createFormatters('es-419').durationMs(1530)).toBe('1.53 s');
    expect(createFormatters('en-US').bytes(5_242_880)).toBe('5.2 MB');
  });

  it('formats dates for the locale', () => {
    const iso = '2026-10-25T12:00:00Z';
    expect(createFormatters('en-US').dateTime(iso)).toMatch(/Oct/);
    expect(createFormatters('es-419').dateTime(iso)).toMatch(/oct/);
  });

  it('says the year of what is not of these months (S73)', () => {
    const DAY = 86_400_000;
    const ago = (days: number) => new Date(Date.now() - days * DAY).toISOString();
    for (const locale of ['en-US', 'es-419']) {
      const format = createFormatters(locale);
      for (const say of [
        (iso: string) => format.shortDateTime(iso),
        (iso: string) => format.eventTime(iso),
      ]) {
        expect(say(ago(200))).not.toMatch(/\d{4}/);
        for (const days of [400, 2_000, -400]) {
          expect(say(ago(days))).toContain(String(new Date(ago(days)).getFullYear()));
        }
      }
    }
  });

  it('writes the time as the logs do, on the 24-hour clock, in both languages (S50b-01)', () => {
    // Local times: 00:05 and 15:09 wherever the test runs.
    const midnight = new Date(2026, 9, 25, 0, 5, 7).toISOString();
    const afternoon = new Date(2026, 9, 25, 15, 9, 7).toISOString();
    for (const locale of ['en-US', 'es-419']) {
      const format = createFormatters(locale);
      expect(format.time(midnight)).toBe('00:05');
      expect(format.timeWithSeconds(afternoon)).toBe('15:09:07');
      for (const text of [
        format.dateTime(afternoon),
        format.shortDateTime(afternoon),
        format.eventTime(afternoon),
      ]) {
        expect(text).toContain('15:09');
        expect(text).not.toMatch(/[ap]\.?\s?m/i);
      }
    }
  });

  it('says how long ago something was in the unit that it rounds to', () => {
    const format = createFormatters('en-US');
    const ago = (seconds: number) =>
      format.relative(new Date(NOW - seconds * 1000).toISOString(), NOW);
    expect(ago(59)).toBe('59 seconds ago');
    expect(ago(60)).toBe('1 minute ago');
    expect(ago(59 * 60 + 29)).toBe('59 minutes ago');
    expect(ago(59 * 60 + 31)).toBe('1 hour ago');
    expect(ago(23 * 3600 + 29 * 60)).toBe('23 hours ago');
    expect(ago(23 * 3600 + 31 * 60)).toBe('yesterday');
    expect(ago(3 * 86_400)).toBe('3 days ago');
    expect(ago(-59 * 60 - 31)).toBe('in 1 hour');
  });

  it("writes a rule's day as that day in every time zone, and leaves other text alone", () => {
    expect(createFormatters('en-US').day('2022-11-18')).toBe('Nov 18, 2022');
    expect(createFormatters('es-419').day('2022-11-18')).toBe('18 nov 2022');
    expect(createFormatters('es-419').day('2022/11/18')).toBe('2022/11/18');
  });

  it('joins a list as the language does, in parts', () => {
    const joined = (locale: string, ...values: string[]) =>
      createFormatters(locale)
        .list(values)
        .map(({ value }) => value)
        .join('');
    expect(joined('en-US', 'a', 'b', 'c')).toBe('a, b, and c');
    expect(joined('es-419', 'a', 'b', 'c')).toBe('a, b y c');
    expect(createFormatters('en-US').list([' x '])).toEqual([{ type: 'element', value: ' x ' }]);
    expect(createFormatters('en-US').list([])).toEqual([]);
  });

  it('writes a span with the units of the language', () => {
    expect(createFormatters('en-US').span(109_000)).toBe('1m 49s');
    expect(createFormatters('es-419').span(109_000)).toBe('1 min 49 s');
    // Those of Latin America say "3 dd." (S46).
    expect(createFormatters('es-419').span(3 * 86_400_000)).toBe('3 d');
    expect(createFormatters('es-419').span(86_400_000 + 5 * 3_600_000)).toBe('1 d 5 h');
  });
});

describe('URL filters and links', () => {
  it('keeps only allowed list values and bounded text', () => {
    const params = new URLSearchParams(
      `level=high,bogus,critical&host=${'a'.repeat(300)}&q=%20%20`,
    );
    expect(readListParam(params, 'level', ['low', 'high', 'critical'] as const)).toEqual([
      'high',
      'critical',
    ]);
    expect(readTextParam(params, 'host')).toHaveLength(256);
    expect(readTextParam(params, 'q')).toBeUndefined();
    expect(
      applyParamUpdates(params, {
        level: [],
        host: undefined,
        q: 'x',
        status: ['new', 'closed'],
      }).toString(),
    ).toBe('q=x&status=new%2Cclosed');
  });

  it('only turns http(s) URLs into links', () => {
    expect(safeHref('https://github.com/SigmaHQ/sigma')).toBe('https://github.com/SigmaHQ/sigma');
    expect(safeHref('javascript:alert(1)')).toBeUndefined();
    expect(safeHref('data:text/html,<script>')).toBeUndefined();
    expect(safeHref('not a url')).toBeUndefined();
    expect(safeHref(null)).toBeUndefined();
    // Its site is evil.example, whatever comes before.
    expect(safeHref('https://ambar.example@evil.example/')).toBeUndefined();
    expect(safeHref('https://:x@evil.example/')).toBeUndefined();
    expect(safeHref('https://a.example/x@y')).toBe('https://a.example/x@y');
    expect(techniqueUrl('t1110.001')).toBe('https://attack.mitre.org/techniques/T1110/001/');
  });
});
