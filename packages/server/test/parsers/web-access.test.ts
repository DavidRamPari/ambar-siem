import { normalizedEventSchema, type NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { apacheAccessParser, decodeQuery, nginxAccessParser } from '../../src/parsers/web/index.js';
import type { IngestContext } from '../../src/pipeline/types.js';
import { LINEAR_MS } from '../helpers/time.js';

const ctx: IngestContext = {
  source: 'nginx_access',
  host: 'web-01',
  receivedAt: new Date('2026-10-26T12:00:00Z'),
  timezone: 'UTC',
};

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;

function parse(line: string, parser = nginxAccessParser): Event {
  const result = parser.parse(line, { ...ctx, source: parser.source });
  if (!result.ok) throw new Error(`rejected: ${result.reason}`);
  normalizedEventSchema.parse({
    ...result.event,
    id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
    ingestedAt: '2026-10-26T12:00:00.000Z',
  });
  return result.event;
}

const UA = 'Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0';
const line = (request: string, status = 200, extra = '') =>
  `198.18.4.20 - - [25/Oct/2026:14:03:12 -0500] "${request}" ${status} 5120 "https://shop.example/" "${UA}"${extra}`;

describe('web access parsers (combined format)', () => {
  it('maps a request to Sigma webserver and ECS fields', () => {
    const event = parse(line('GET /products/zapatillas?color=rojo&talla=42 HTTP/1.1'));
    expect(event).toMatchObject({
      ts: '2026-10-25T19:03:12.000Z',
      source: 'nginx_access',
      host: 'web-01',
      category: 'web',
      action: 'http_request',
      outcome: 'success',
      srcIp: '198.18.4.20',
      logsources: [{ category: 'webserver' }, { service: 'nginx' }],
    });
    expect(event.fields).toMatchObject({
      'c-ip': '198.18.4.20',
      'cs-method': 'GET',
      'cs-uri-stem': '/products/zapatillas',
      'cs-uri-query': 'color=rojo&talla=42',
      'cs-version': 'HTTP/1.1',
      'sc-status': 200,
      'sc-bytes': 5120,
      'cs-referer': 'https://shop.example/',
      'cs-user-agent': UA,
      'http.request.method': 'GET',
      'url.path': '/products/zapatillas',
      'url.query': 'color=rojo&talla=42',
      'url.original': '/products/zapatillas?color=rojo&talla=42',
      'http.response.status_code': 200,
      'http.response.body.bytes': 5120,
      'http.request.referrer': 'https://shop.example/',
      'user_agent.original': UA,
      'http.version': '1.1',
      'event.action': 'http_request',
      'event.outcome': 'success',
      'event.category': 'web',
      'host.name': 'web-01',
      'source.ip': '198.18.4.20',
    });
    expect(event.fields['cs-username']).toBeUndefined();
  });

  it('routes Apache lines to the apache logsource', () => {
    const event = parse(line('GET / HTTP/1.0'), apacheAccessParser);
    expect(event.source).toBe('apache_access');
    expect(event.logsources).toEqual([{ category: 'webserver' }, { service: 'apache' }]);
    expect(event.fields['process.name']).toBe('apache');
  });

  it('keeps the query URL-encoded in Sigma fields and decodes a display copy', () => {
    const event = parse(
      line('GET /download?file=..%252f..%252fetc%252fpasswd&q=caf%C3%A9+con+leche HTTP/1.1'),
    );
    expect(event.fields['cs-uri-query']).toBe(
      'file=..%252f..%252fetc%252fpasswd&q=caf%C3%A9+con+leche',
    );
    expect(event.fields['url.query_decoded']).toBe('file=..%2f..%2fetc%2fpasswd&q=café con leche');
  });

  it('omits the query field for a bare "?"', () => {
    const event = parse(line('GET /search? HTTP/1.1'));
    expect(event.fields['cs-uri-stem']).toBe('/search');
    expect(event.fields['cs-uri-query']).toBeUndefined();
  });

  it('marks status >= 400 as failure', () => {
    expect(parse(line('GET /x HTTP/1.1', 404)).outcome).toBe('failure');
    expect(parse(line('GET /x HTTP/1.1', 399)).outcome).toBe('success');
    expect(parse(line('GET /x HTTP/1.1', 500)).outcome).toBe('failure');
  });

  it('reads the remote user and treats "-" as absent', () => {
    const event = parse(
      '10.20.0.5 - analyst [25/Oct/2026:14:03:12 +0000] "GET /admin HTTP/1.1" 200 - "-" "-"',
    );
    expect(event.user).toBe('analyst');
    expect(event.fields).toMatchObject({ 'cs-username': 'analyst', 'user.name': 'analyst' });
    expect(event.fields['sc-bytes']).toBeUndefined();
    expect(event.fields['cs-referer']).toBeUndefined();
    expect(event.fields['cs-user-agent']).toBeUndefined();
  });

  it('reads an optional trailing request time', () => {
    expect(parse(line('GET / HTTP/1.1', 200, ' 0.123')).fields['http.request.time']).toBe(0.123);
    expect(parse(line('GET / HTTP/1.1', 200, ' 1534 extra')).fields['http.request.time']).toBe(
      1534,
    );
    expect(parse(line('GET / HTTP/1.1')).fields['http.request.time']).toBeUndefined();
  });

  it('accepts IPv6 clients', () => {
    const event = parse(
      '2001:DB8::25 - - [25/Oct/2026:14:03:12 -0500] "GET / HTTP/2.0" 200 10 "-" "curl/8.5.0"',
    );
    expect(event.srcIp).toBe('2001:db8::25');
    expect(event.fields['c-ip']).toBe('2001:DB8::25');
    expect(event.fields['cs-version']).toBe('HTTP/2.0');
  });

  it('keeps a host name client in c-ip without source.ip', () => {
    const event = parse(
      'client.example - - [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 10 "-" "-"',
    );
    expect(event.srcIp).toBeUndefined();
    expect(event.fields['c-ip']).toBe('client.example');
  });

  it('handles escaped quotes inside quoted fields (Apache \\" and nginx \\x22)', () => {
    const apache = parse(
      '192.0.2.10 - - [25/Oct/2026:14:03:12 -0500] "GET /a HTTP/1.1" 200 1 "-" "Mozilla \\"quoted\\""',
    );
    expect(apache.fields['cs-user-agent']).toBe('Mozilla \\"quoted\\"');
    const nginx = parse(
      '192.0.2.10 - - [25/Oct/2026:14:03:12 -0500] "GET /a?x=\\x22 HTTP/1.1" 200 1 "-" "-"',
    );
    expect(nginx.fields['cs-uri-query']).toBe('x=\\x22');
  });

  it.each([
    ['a TLS handshake', '\\x16\\x03\\x01\\x00\\xA5\\x01'],
    ['an empty request', '-'],
    ['a request without a version nor a path', 'GET x'],
    ['a request with spaces in the target', 'GET /a b HTTP/1.1'],
    ['garbage', 'SSH-2.0-Go'],
  ])('keeps %s as http_malformed', (_name, request) => {
    const event = parse(line(request, 400));
    expect(event.action).toBe('http_malformed');
    expect(event.fields['cs-method']).toBeUndefined();
    expect(event.fields['sc-status']).toBe(400);
    expect(event.message).toContain(request);
  });

  it.each([
    ['an empty line', ''],
    ['a syslog line', 'Oct 25 14:03:12 web-01 nginx[1]: started'],
    [
      'a line with a referer and no user agent',
      '1.2.3.4 - - [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 1 "-"',
    ],
    [
      'a line with a non-numeric status',
      '1.2.3.4 - - [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" OK 1 "-" "-"',
    ],
  ])('rejects %s as not an access log line', (_name, text) => {
    expect(nginxAccessParser.parse(text, ctx)).toEqual({
      ok: false,
      reason: 'not an access log line',
    });
  });

  it.each([
    ['an unknown month', '1.2.3.4 - - [25/Foo/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 1 "-" "-"'],
    [
      'an impossible date',
      '1.2.3.4 - - [31/Feb/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 1 "-" "-"',
    ],
    ['a malformed time', '1.2.3.4 - - [yesterday] "GET / HTTP/1.1" 200 1 "-" "-"'],
  ])('rejects %s as an invalid timestamp', (_name, text) => {
    expect(nginxAccessParser.parse(text, ctx)).toEqual({ ok: false, reason: 'invalid timestamp' });
  });

  it('keeps some 32,000 characters of what was asked, and 8,192 of the line', () => {
    const event = parse(line(`GET /search?q=${'A'.repeat(30_000)} HTTP/1.1`));
    expect(event.message).toHaveLength(8192);
    expect(event.fields['cs-uri-query']).toBe(`q=${'A'.repeat(30_000)}`);
    expect(event.fields['sc-status']).toBe(200);
    expect(event.fields).not.toHaveProperty(['log.flags']);
    // It is there four times, and an event has room for four fields of the longest.
    const longer = parse(line(`GET /search?q=${'A'.repeat(40_000)} HTTP/1.1`));
    expect(String(longer.fields['cs-uri-query']).length).toBeGreaterThan(32_000);
    expect(String(longer.fields['cs-uri-query']).length).toBeLessThanOrEqual(32_767);
    expect(longer.fields).toMatchObject({ 'sc-status': 200, 'log.flags': 'truncated' });
  });

  it('rejects a pathological line quickly', () => {
    const hostile = `1.2.3.4 - - [25/Oct/2026:14:03:12 -0500] "${'\\"'.repeat(30_000)}`;
    const started = performance.now();
    expect(nginxAccessParser.parse(hostile, ctx).ok).toBe(false);
    expect(performance.now() - started).toBeLessThan(LINEAR_MS);
  });

  it('keeps hostile content as inert text', () => {
    const event = parse(line(`GET /?q=<script>alert(1)</script>&id=1'%20OR%201=1-- HTTP/1.1`));
    expect(event.fields['cs-uri-query']).toBe("q=<script>alert(1)</script>&id=1'%20OR%201=1--");
  });
});

describe('the user of a request, which is whatever its client wrote', () => {
  // As nginx 1.24 writes them with its `combined` format, for requests with an `Authorization:
  // Basic` header: it logs the user of every request, and escapes neither a space nor a bracket.
  const written = (user: string) =>
    `198.18.4.20 - ${user} [25/Oct/2026:14:03:12 -0500] "GET /buscar?q=2 HTTP/1.1" 200 3 "-" "sqlmap/1.8#stable"`;

  it.each([
    ['a b', 'a b'],
    ['a\\x22b [c] d', 'a\\x22b [c] d'],
    ['x [25/Dec/2026', 'x [25/Dec/2026'],
    ['u\\xC3\\xA9 \\xE2\\x80\\xAE x', 'u\\xC3\\xA9 \\xE2\\x80\\xAE x'],
    [' ', ' '],
    ['[] [ ] ]', '[] [ ] ]'],
  ])('is read with spaces and brackets in it: %j', (user, expected) => {
    const event = parse(written(user));
    expect(event).toMatchObject({
      ts: '2026-10-25T19:03:12.000Z',
      srcIp: '198.18.4.20',
      user: expected,
      fields: {
        'cs-username': expected,
        'cs-uri-query': 'q=2',
        'cs-user-agent': 'sqlmap/1.8#stable',
        'sc-status': 200,
      },
    });
  });

  it('is nobody when the server wrote a dash', () => {
    const event = parse(written('-'));
    expect(event.user).toBeUndefined();
    expect(event.fields['cs-username']).toBeUndefined();
  });

  it('does not move the time of the line, nor what comes after it', () => {
    // The time is the first one that has the quote of the request after it. A request can have
    // another one in it, and a quote in it is escaped by the server.
    const event = parse(
      '198.18.4.20 - a b [25/Oct/2026:14:03:12 -0500] "GET /x [26/Oct/2026:00:00:00 +0000] " 400 166 "-" "-"',
    );
    expect(event).toMatchObject({
      ts: '2026-10-25T19:03:12.000Z',
      user: 'a b',
      action: 'http_malformed',
    });
    expect(event.fields['sc-status']).toBe(400);
  });

  it('still refuses what is not a line of an access log', () => {
    for (const text of [
      '198.18.4.20 - [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 3 "-" "-"',
      '198.18.4.20 [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 3 "-" "-"',
      '198.18.4.20 - a b "GET / HTTP/1.1" 200 3 "-" "-"',
      'a b c d e f g',
      // An address where the identity would be, after something that is no site with its port:
      // it is not read as a user of two words, and nobody knows whose request it is.
      'www.example.com 198.18.4.20 - - [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 3 "-" "-"',
      '2001:db8::25 198.18.4.20 - - [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 3 "-" "-"',
      'www.example.com:443 198.18.4.20 [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 3 "-" "-"',
    ]) {
      expect(nginxAccessParser.parse(text, ctx), text).toMatchObject({ ok: false });
    }
    expect(
      nginxAccessParser.parse('198.18.4.20 - - [yesterday] "GET / HTTP/1.1" 200 3 "-" "-"', ctx),
    ).toEqual({ ok: false, reason: 'invalid timestamp' });
  });

  it('takes as long as its length says, whatever is in it', () => {
    // A line made of what could be the beginning of a time, or of a user, at every place.
    for (const piece of [' [', ' [25/Oct/2026:14:03:12 -0500] ', ' [] "', 'a ', '\\"']) {
      const long = `198.18.4.20 - ${piece.repeat(Math.floor(60_000 / piece.length))}`;
      const started = performance.now();
      nginxAccessParser.parse(long, ctx);
      nginxAccessParser.parse(
        `${long} [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 3 "-" "-"`,
        ctx,
      );
      // Hundreds of times what it takes: a pattern that tried each place again would take seconds.
      expect(performance.now() - started, JSON.stringify(piece)).toBeLessThan(2_000);
    }
  });
});

describe('a line longer than a line may be', () => {
  // A line is read up to 65,536 characters. nginx 1.24 with its default buffers writes one of
  // 94,885 for a request whose address, referer and user agent are of bytes that it escapes
  // with four characters each, and whoever sends the request chooses them.
  const MAX = 65_536;
  const START =
    '198.18.4.20 - - [25/Oct/2026:14:03:12 -0500] "GET /descargar?file=../../../etc/passwd&x=';
  const TAIL = ' HTTP/1.1" 200 5120 "https://shop.example/a\\x22b" "sqlmap/1.8\\x22#stable"';
  /** A line whose first 65,536 characters end `arrived` characters after its address. */
  const cutAfter = (arrived: number, tail = TAIL) =>
    `${START}${'A'.repeat(MAX - START.length - arrived)}${tail} and what the cut leaves out`;

  it('is read up to the cut, as nginx writes it', () => {
    const high = '\\xFF'.repeat(7_900);
    const quotes = '\\x22'.repeat(7_900);
    const written = `${START}${high} HTTP/1.1" 200 5120 "${quotes}" "${quotes}"`;
    expect(written.length).toBeGreaterThan(MAX);
    const event = parse(written);
    expect(event).toMatchObject({
      ts: '2026-10-25T19:03:12.000Z',
      srcIp: '198.18.4.20',
      action: 'http_request',
      outcome: 'success',
      fields: {
        'cs-method': 'GET',
        'cs-uri-stem': '/descargar',
        'sc-status': 200,
        'sc-bytes': 5120,
        'log.flags': 'truncated',
      },
    });
    // The address is there four times and the referer twice, so there is not room for all of it.
    const referer = String(event.fields['cs-referer']);
    expect(referer.length).toBeGreaterThan(20_000);
    expect(quotes.startsWith(referer)).toBe(true);
    // The cut fell in the user agent: what arrived of it is there.
    const agent = String(event.fields['cs-user-agent']);
    expect(agent.length).toBeGreaterThan(1_000);
    expect(agent.length).toBeLessThan(quotes.length);
    expect(quotes.startsWith(agent)).toBe(true);
    expect(String(event.fields['cs-uri-query'])).toMatch(/^file=\.\.\/\.\.\/\.\.\/etc\/passwd&x=/);
  });

  it('gives what arrived, wherever the cut falls after the address', () => {
    const whole = parse(`${START}A${TAIL}`);
    for (let arrived = 0; arrived < TAIL.length; arrived += 1) {
      const event = parse(cutAfter(arrived));
      const at = `cut after ${JSON.stringify(TAIL.slice(0, arrived))}`;
      expect(event.ts, at).toBe(whole.ts);
      expect(event.srcIp, at).toBe('198.18.4.20');
      expect(event.fields['log.flags'], at).toBe('truncated');
      expect(event.fields['cs-method'], at).toBe('GET');
      expect(event.fields['cs-uri-stem'], at).toBe('/descargar');
      expect(String(event.fields['cs-uri-query']), at).toMatch(
        /^file=\.\.\/\.\.\/\.\.\/etc\/passwd&x=A/,
      );
      // A number is whole or is not there: half a status is another status.
      for (const name of ['sc-status', 'sc-bytes', 'http.response.status_code'] as const) {
        const value = event.fields[name];
        if (value !== undefined) expect(value, `${name}, ${at}`).toBe(whole.fields[name]);
      }
      expect(event.outcome, at).toBe(event.fields['sc-status'] === 200 ? 'success' : 'unknown');
      // A text is whole or is its beginning.
      for (const name of ['cs-referer', 'cs-user-agent', 'cs-version'] as const) {
        const value = event.fields[name];
        if (value !== undefined) {
          expect(String(whole.fields[name]).startsWith(String(value)), `${name}, ${at}`).toBe(true);
        }
      }
    }
    // The fields come one after another: what is after the cut is not there.
    expect(parse(cutAfter(' HTTP/1.1" 200 '.length)).fields).toMatchObject({ 'sc-status': 200 });
    expect(parse(cutAfter(' HTTP/1.1" 200 '.length)).fields['sc-bytes']).toBeUndefined();
    expect(parse(cutAfter(' HTTP/1.1" 200 5120 "https'.length)).fields).toMatchObject({
      'sc-bytes': 5120,
      'cs-referer': 'https',
    });
    expect(parse(cutAfter(TAIL.length - 1)).fields).toMatchObject({
      'cs-referer': 'https://shop.example/a\\x22b',
      'cs-user-agent': 'sqlmap/1.8\\x22#stable',
    });
  });

  it('is whole when it is as long as a line may be and nothing is missing', () => {
    // With one more, the quote that ends the user agent is past the cut.
    for (const more of [0, 1]) {
      const letters = 'A'.repeat(MAX - START.length - TAIL.length + more);
      expect(nginxAccessParser.parse(`${START}${letters}${TAIL}`, ctx)).toMatchObject({
        ok: true,
        event: { fields: { 'sc-status': 200, 'cs-user-agent': 'sqlmap/1.8\\x22#stable' } },
      });
    }
  });

  it('reads the method and the address of a request that the cut fell in', () => {
    for (const request of [
      `GET /descargar?file=../../../etc/passwd&x=${'A'.repeat(70_000)} HTTP/1.1`,
      `GET /descargar?file=../../../etc/passwd&x=${'A'.repeat(MAX - START.length - 3)} HTTP/1.1`,
      `GET /descargar?file=../../../etc/passwd&x=${'\\xFF'.repeat(20_000)} HTTP/1.1`,
    ]) {
      const event = parse(line(request).replace('"GET', '"GET'));
      expect(event).toMatchObject({
        action: 'http_request',
        outcome: 'unknown',
        fields: { 'cs-method': 'GET', 'cs-uri-stem': '/descargar', 'log.flags': 'truncated' },
      });
      expect(String(event.fields['cs-uri-query'])).toMatch(
        /^file=\.\.\/\.\.\/\.\.\/etc\/passwd&x=/,
      );
      expect(event.fields['sc-status']).toBeUndefined();
      expect(event.fields['cs-version']).toBeUndefined();
    }
  });

  it('is not an access log line when the cut falls before its request', () => {
    const user = 'a '.repeat(40_000);
    expect(
      nginxAccessParser.parse(
        `198.18.4.20 - ${user} [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 3 "-" "-"`,
        ctx,
      ),
    ).toEqual({ ok: false, reason: 'not an access log line' });
  });

  it('does not read up to a cut a line that was not cut', () => {
    // Shorter than a line may be: it is not the beginning of a longer one.
    for (const text of [
      '1.2.3.4 - - [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" 200',
      '1.2.3.4 - - [25/Oct/2026:14:03:12 -0500] "GET / HTTP/1.1" 200 1 "-" "curl',
      '1.2.3.4 - - [25/Oct/2026:14:03:12 -0500] "GET /?q=1',
      `1.2.3.4 - - [25/Oct/2026:14:03:12 -0500] "GET /?q=${'A'.repeat(60_000)}`,
    ]) {
      expect(nginxAccessParser.parse(text, ctx)).toEqual({
        ok: false,
        reason: 'not an access log line',
      });
    }
  });

  it('takes as long as its length says', () => {
    for (const piece of ['\\"', '\\', '" ', '" 200 ', '" 200 1 "', '" "', 'a b ']) {
      const long = `1.2.3.4 - - [25/Oct/2026:14:03:12 -0500] "${piece.repeat(Math.ceil(MAX / piece.length))}`;
      const started = performance.now();
      for (let i = 0; i < 20; i += 1) nginxAccessParser.parse(long, ctx);
      // Twenty lines in what one would take many times over if a pattern tried each place again.
      expect(performance.now() - started, JSON.stringify(piece)).toBeLessThan(2_000);
    }
  });
});

describe('decodeQuery', () => {
  it('decodes percent escapes and plus signs', () => {
    expect(decodeQuery('a=1%202+3')).toBe('a=1 2 3');
  });

  it('falls back to byte-wise decoding for malformed escapes', () => {
    expect(decodeQuery('a=%E0%A4%A&b=%41')).toBe('a=à¤%A&b=A');
  });

  it('never gives the character that PostgreSQL does not store', () => {
    expect(decodeQuery('q=1%00')).toBe('q=1\uFFFD');
    // Also by the way of the escapes that are wrong.
    expect(decodeQuery('q=%zz%00&b=%41')).toBe('q=%zz\uFFFD&b=A');
  });
});

describe('a request with a null character in its query', () => {
  it('is an event like any other, with nothing that the database refuses', () => {
    const event = parse(line("GET /products?id=1'%20OR%201=1--%00 HTTP/1.1"));
    // What the server logged stays as it was written, for the rules.
    expect(event.fields['cs-uri-query']).toBe("id=1'%20OR%201=1--%00");
    expect(event.fields['url.query_decoded']).toBe("id=1' OR 1=1--\uFFFD");
    expect(JSON.stringify(event)).not.toContain('\\u0000');
  });
});
