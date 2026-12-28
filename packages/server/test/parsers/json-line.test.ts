import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { closeJson, MAX_JSON_LINE_LENGTH, readJsonLine } from '../../src/parsers/json-line.js';
import { caddyAccessParser } from '../../src/parsers/web/index.js';
import type { IngestContext } from '../../src/pipeline/types.js';

describe('a JSON line that was cut', () => {
  const whole = {
    a: 1.5,
    'b"c': ['x', { d: 'uno "dos" \\ ñ \u{1F600} \u0007', e: null }, true, -2e3],
    f: { g: {}, h: [], i: 'final' },
    j: false,
  };
  const text = JSON.stringify(whole);

  /** Whether everything that `part` has is in `all`, a text or a list perhaps not to its end. */
  function within(part: unknown, all: unknown): boolean {
    if (typeof part === 'string') return typeof all === 'string' && all.startsWith(part);
    if (Array.isArray(part)) {
      return Array.isArray(all) && part.every((item, i) => within(item, all[i]));
    }
    if (part !== null && typeof part === 'object') {
      return Object.entries(part).every(([name, value]) =>
        within(value, (all as Record<string, unknown>)[name]),
      );
    }
    return part === all;
  }

  it('has what came of it, wherever the cut falls', () => {
    let seen = 0;
    for (let cut = 1; cut < text.length; cut += 1) {
      const line = readJsonLine(text.slice(0, cut));
      const at = text.slice(0, cut);
      expect(line, at).toMatchObject({ cut: true });
      // Half of an emoji is one that was cut, and not another.
      const value = JSON.parse(
        JSON.stringify(line?.value).replace(/\\ud83d(?!\\ude00)/gi, ''),
      ) as unknown;
      expect(within(value, whole), at).toBe(true);
      const size = JSON.stringify(value).length;
      expect(size, at).toBeGreaterThanOrEqual(seen - 12);
      seen = Math.max(seen, size);
    }
    expect(readJsonLine(text)).toEqual({ value: whole, cut: false });
  });

  it('leaves out half of an escape, and not one that only looks like it', () => {
    expect(closeJson('{"a":"x\\')).toBe('{"a":"x"}');
    expect(closeJson('{"a":"x\\u00e')).toBe('{"a":"x"}');
    expect(closeJson('{"a":"x\\u00e1')).toBe('{"a":"x\\u00e1"}');
    expect(closeJson('{"a":"x\\\\')).toBe('{"a":"x\\\\"}');
    expect(closeJson('{"a":"x\\\\u00')).toBe('{"a":"x\\\\u00"}');
    expect(closeJson('{"a":12')).toBe('{}');
    expect(closeJson('{"a":12,"b')).toBe('{"a":12}');
    expect(closeJson('{"a":12,"b":')).toBe('{"a":12}');
    expect(closeJson('{"a":[1,tr')).toBe('{"a":[1]}');
  });

  it('is not one when it never was JSON', () => {
    for (const other of ['', 'GET /', '[1,2', '"texto"', '{a:1}', '{"a" 1}', '}{']) {
      expect(readJsonLine(other), other).toBeUndefined();
    }
  });

  it('ends, whatever is where a space can be', () => {
    // Nothing in this thread can stop a reading that goes on for ever, so the engine does.
    const ending = <T>(read: () => T): T =>
      runInNewContext('read()', { read }, { timeout: 60_000 }) as T;
    const places = (c: string) => [`{${c}`, `{"a":${c}`, `{"a"${c}:1,"b":[1${c},{"c":2${c}`];
    ending(() => {
      for (let code = 0; code <= 0xffff; code += 1) {
        for (const line of places(String.fromCharCode(code))) readJsonLine(line);
      }
    });
    // The ends of the lines of Windows are spaces in JSON, and what came before the cut is there.
    for (const c of [' ', '\t', '\r', '\n', '\r\n']) {
      const [first, second, third] = places(c).map((line) => ending(() => readJsonLine(line)));
      expect(first).toEqual({ value: {}, cut: true });
      expect(second).toEqual({ value: {}, cut: true });
      expect(third).toEqual({ value: { a: 1, b: [1, { c: 2 }] }, cut: true });
    }
    // The others are not JSON, and neither is what has one in the middle.
    expect(ending(() => readJsonLine('{"a":1\u00a0,"b":"x'))).toBeUndefined();
    expect(ending(() => readJsonLine('{\f"a":1}'))).toBeUndefined();
  });

  it('takes as long as its length says', () => {
    for (const piece of ['{"a":', '[', '\\', '"', '{', ']', '1 ', ',"', '\r', '1\f']) {
      const long = `{"a":"${piece.repeat(Math.floor(MAX_JSON_LINE_LENGTH / piece.length))}`;
      const started = performance.now();
      try {
        readJsonLine(long);
        readJsonLine(`{${long.slice(6)}`);
      } catch (err) {
        // An object as deep as this is no line of a log.
        expect(err).toBeInstanceOf(RangeError);
      }
      expect(performance.now() - started, piece).toBeLessThan(5_000);
    }
  });
});

describe('a request of Caddy that is longer than a line may be', () => {
  // As it wrote them: a header of 600,000 quotes made a line of 1,200,492 characters, and a user
  // agent or an address of 200,000 letters one of 200,431.
  const written = readFileSync(new URL('./web/written/caddy.txt', import.meta.url), 'utf8')
    .split('\n')
    .find((line) => line.includes('sqlmap')) as string;
  const ctx: IngestContext = {
    source: 'caddy_access',
    host: 'web-01',
    receivedAt: new Date('2026-12-27T12:00:00Z'),
    timezone: 'UTC',
  };
  const read = (line: string) => {
    const result = caddyAccessParser.parse(line, ctx);
    if (!result.ok) throw new Error(result.reason);
    return result.event;
  };
  const padded = (length: number) =>
    written.replace('"headers":{', `"headers":{"X-Relleno":["${'\\"'.repeat(length)}"],`);

  it('is whole up to a megabyte', () => {
    for (const quotes of [10_000, 500_000]) {
      const event = read(padded(quotes));
      expect(event).toMatchObject({
        srcIp: '127.0.0.1',
        outcome: 'success',
        fields: { 'cs-uri-stem': '/', 'sc-status': 200, 'cs-host': 'tienda.example' },
      });
      expect(event.fields['cs-user-agent']).toMatch(/^sqlmap/);
      expect(event.message).toHaveLength(8_192);
      // Its headers are a field when the line is longer than that (unseen review, R07): the
      // event says that something was left out only when they are more than a field keeps.
      const headers = String(event.fields['http.request.headers']);
      expect(headers.startsWith(`X-Relleno: ${'"'.repeat(1_000)}`)).toBe(true);
      expect(event.fields['log.flags']).toBe(quotes === 10_000 ? undefined : 'truncated');
      expect(headers.includes('sqlmap')).toBe(quotes === 10_000);
    }
  });

  it('is there when a shipper cut it, with what came before the cut', () => {
    for (const line of [padded(600_000), padded(600_000).slice(0, 1_048_575)]) {
      const event = read(line);
      expect(event).toMatchObject({
        ts: '2026-12-27T09:56:48.181Z',
        srcIp: '127.0.0.1',
        action: 'http_request',
        outcome: 'unknown',
        fields: {
          'cs-host': 'tienda.example',
          'cs-method': 'GET',
          'cs-uri-query': 'q=1%27%20UNION%20ALL%20SELECT%20null--',
          'log.flags': 'truncated',
        },
      });
      expect(event.fields).not.toHaveProperty(['sc-status']);
    }
    const address = read(written.replace('/?q=1', `/?q=1${'C'.repeat(2_000_000)}`));
    expect(address.fields).toMatchObject({ 'cs-method': 'GET', 'log.flags': 'truncated' });
    expect(String(address.fields['cs-uri-query'])).toMatch(/^q=1C+$/);
  });

  it('is there with a site as long as somebody wants, and who asked', () => {
    const event = read(written.replace('"tienda.example"', `"${'d'.repeat(2_000_000)}"`));
    expect(event).toMatchObject({ srcIp: '127.0.0.1', action: 'http_malformed' });
    expect(event.fields['log.flags']).toBe('truncated');
  });

  it('is refused when it is of no request, cut or not', () => {
    const others = [
      written.replace('http.log.access.log1', 'http.log.error.log1'),
      '{"level":"info","ts":1798364644.11,"logger":"tls","msg":"cleaning storage unit"}',
      written.slice(0, 40),
      'handled request',
    ];
    for (const line of others) {
      expect(caddyAccessParser.parse(line, ctx), line.slice(0, 80)).toEqual({
        ok: false,
        reason: 'not a line of the access log of Caddy',
      });
    }
  });

  it('knows each of the times that it can be told to write', () => {
    const at = (ts: unknown) =>
      read(written.replace(/"ts":[\d.]+/, `"ts":${JSON.stringify(ts)}`)).ts;
    const same = '2026-12-27T09:56:48.181Z';
    expect(at(1798365408.1813772)).toBe(same);
    expect(at(1798365408181.3772)).toBe(same);
    expect(at(1798365408181377300)).toBe(same);
    expect(at('2026-12-27T04:56:48.181-0500')).toBe(same);
    expect(at('2026-12-27T04:56:48.181377-05:00')).toBe(same);
    expect(at('27/Dec/2026:04:56:48 -0500')).toBe('2026-12-27T09:56:48.000Z');
    for (const ts of ['ayer', 0, -1]) {
      expect(
        caddyAccessParser.parse(written.replace(/"ts":[\d.]+/, `"ts":${JSON.stringify(ts)}`), ctx),
      ).toEqual({ ok: false, reason: 'invalid timestamp' });
    }
  });

  it('reads one of a version that had no `remote_ip`, and one without its logger', () => {
    const old = written
      .replace(
        /"remote_ip":"[^"]*","remote_port":"[^"]*","client_ip":"[^"]*"/,
        '"remote_addr":"[2001:db8::7]:41342"',
      )
      .replace(/"logger":"[^"]*",/, '');
    expect(read(old)).toMatchObject({ srcIp: '2001:db8::7', srcPort: 41342 });
  });
});
