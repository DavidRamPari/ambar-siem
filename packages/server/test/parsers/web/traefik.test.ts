import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { traefikAccessParser } from '../../../src/parsers/web/index.js';
import type { IngestContext } from '../../../src/pipeline/types.js';

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;
const ctx: IngestContext = {
  source: 'traefik_access',
  host: 'web-01',
  receivedAt: new Date('2026-12-27T12:00:00Z'),
  timezone: 'UTC',
};

function parse(line: string): Event {
  const result = traefikAccessParser.parse(line, ctx);
  if (!result.ok) throw new Error(`${result.reason}: ${line.slice(0, 200)}`);
  return result.event;
}

interface Request {
  host?: string;
  user?: string;
  path?: string;
  protocol?: string;
  status?: number;
  size?: number;
  referer?: string;
  agent?: string;
}

/** `toLogEntry` of its `logger_formatters.go`: it escapes the quotes of a text, and nothing else. */
const quoted = (text: string | undefined) =>
  text === undefined || text === '' ? '"-"' : `"${text.replaceAll('"', '\\"')}"`;
/** `GenericCLFLogFormatter`, and `CommonLogFormatter` with what it adds. */
const generic = (r: Request) =>
  `${r.host ?? '198.51.100.7'} - ${r.user ?? '-'} [27/Dec/2026:09:44:27 +0000] "GET ${r.path ?? '/'} ${r.protocol ?? 'HTTP/2.0'}" ${r.status ?? 200} ${r.size ?? 19} ${quoted(r.referer)} ${quoted(r.agent)}`;
const common = (r: Request) => `${generic(r)} 7 "shop@docker" "http://172.18.0.3:80" 1534ms`;

describe('the access log of Traefik as text', () => {
  it('says who asked, what for and how long it took', () => {
    const event = parse(
      common({
        path: '/buscar?q=1%27%20OR%201=1',
        agent: 'curl/8.5.0',
        referer: 'https://a.example/',
      }),
    );
    expect(event).toMatchObject({
      ts: '2026-12-27T09:44:27.000Z',
      source: 'traefik_access',
      srcIp: '198.51.100.7',
      action: 'http_request',
      outcome: 'success',
      logsources: [{ category: 'webserver' }, { service: 'traefik' }],
      fields: {
        'process.name': 'traefik',
        'cs-method': 'GET',
        'cs-uri-stem': '/buscar',
        'cs-uri-query': 'q=1%27%20OR%201=1',
        'cs-version': 'HTTP/2.0',
        'sc-status': 200,
        'sc-bytes': 19,
        'cs-referer': 'https://a.example/',
        'cs-user-agent': 'curl/8.5.0',
        'http.request.time': 1.534,
        'traefik.router': 'shop@docker',
      },
    });
    // How many requests it had is not how long this one took.
    expect(event.fields).not.toHaveProperty(['log.flags']);
    expect(event.user).toBeUndefined();
  });

  it('reads the lines of its own tests', () => {
    // `logger_formatters_test.go`, for what it does not have and for one that has everything.
    const empty = parse(
      '10.0.0.1 - Client [10/Nov/2009:23:00:00 +0000] "GET /foo http" - - "-" "-" 0 "-" "-" 123000ms',
    );
    expect(empty).toMatchObject({ user: 'Client', outcome: 'unknown', srcIp: '10.0.0.1' });
    expect(empty.fields).toMatchObject({ 'cs-uri-stem': '/foo', 'http.request.time': 123 });
    for (const name of ['sc-status', 'sc-bytes', 'cs-referer', 'cs-user-agent', 'traefik.router']) {
      expect(empty.fields).not.toHaveProperty([name]);
    }
    const all = parse(
      '10.0.0.1 - Client [10/Nov/2009:14:00:00 -0900] "GET /foo http" 123 132 "referer" "agent" - "foo" "http://10.0.0.2/toto" 123000ms',
    );
    expect(all.ts).toBe('2009-11-10T23:00:00.000Z');
    expect(all.fields).toMatchObject({
      'sc-status': 123,
      'sc-bytes': 132,
      'cs-referer': 'referer',
      'cs-user-agent': 'agent',
      'traefik.router': 'foo',
    });
  });

  // What makes a line that a reader of nginx's format takes for something else.
  const TRICKS: Array<[string, Request]> = [
    ['a user agent that ends in a backslash', { agent: 'x\\' }],
    ['a user agent of backslashes and quotes', { agent: '\\"\\\\" "\\' }],
    ['a user agent like what follows it', { agent: 'x" 9 "otro@docker" "http://x" 1ms' }],
    ['a referer that ends in a backslash', { referer: 'https://a.example/\\', agent: 'x' }],
    ['a referer with quotes', { referer: '" "', agent: '" "' }],
    ['a quote in the query', { path: '/?q="><script>alert(1)</script>' }],
    ['a query like the rest of the line', { path: '/?q="_200_5_"-"_"-"' }],
    ['a user with a time and a request', { user: 'a [27/Dec/2026:00:00:00 +0000] b' }],
  ];

  it.each(TRICKS)('is not moved by %s', (_name, trick) => {
    for (const line of [common(trick), generic(trick)]) {
      const event = parse(line);
      const path = trick.path ?? '/';
      expect(event).toMatchObject({
        ts: '2026-12-27T09:44:27.000Z',
        srcIp: '198.51.100.7',
        action: 'http_request',
        outcome: 'success',
      });
      expect(event.fields).toMatchObject({
        'url.original': path,
        'sc-status': 200,
        'sc-bytes': 19,
      });
      expect(event.user).toBe(trick.user);
      // With its quotes escaped, as the line has them.
      const written = (text: string | undefined) => text?.replaceAll('"', '\\"');
      expect(event.fields['cs-user-agent'], line).toBe(written(trick.agent));
      expect(event.fields['cs-referer'], line).toBe(written(trick.referer));
      expect(event.fields).not.toHaveProperty(['log.flags']);
    }
    expect(parse(common(trick)).fields).toMatchObject({
      'http.request.time': 1.534,
      'traefik.router': 'shop@docker',
    });
  });

  // What Traefik writes as it came, which a reader that goes from the left takes for the end of
  // the request. Go's net/http, which Traefik is built on, hands over the query of an address
  // asked over HTTP/2 with its spaces and quotes (tried with Go 1.27.5 and with Caddy 2.6.2), and
  // `CommonLogFormatter` writes it without escaping anything.
  const WRITTEN: Array<[string, string]> = [
    ['a space in the query', '/h2?id=1 UNION SELECT password FROM users'],
    [
      'a query like the end of a request that was not found',
      '/?q=1%27%20OR%201=1&z= HTTP/1.1" 404 0 "-" "x',
    ],
    [
      'a query like the whole rest of a line',
      '/?q= HTTP/1.1" 404 0 "-" "x" 9 "otro@docker" "http://x" 1ms',
    ],
    ['a query with a time and a request', '/?q= [27/Dec/2026:00:00:00 +0000] "GET /otra HTTP/1.1'],
    ['a query of quotes and spaces', '/?q=" " " "'],
  ];

  it.each(WRITTEN)('reads the request that was made, with %s', (_name, path) => {
    for (const line of [common({ path, agent: 'curl/8.5.0' }), generic({ path, agent: 'x' })]) {
      const event = parse(line);
      expect(event, line).toMatchObject({
        ts: '2026-12-27T09:44:27.000Z',
        srcIp: '198.51.100.7',
        action: 'http_request',
        // What the site answered, and not what the address says that it did.
        outcome: 'success',
      });
      expect(event.fields, line).toMatchObject({
        'cs-method': 'GET',
        'url.original': path,
        'cs-version': 'HTTP/2.0',
        'sc-status': 200,
        'sc-bytes': 19,
      });
      expect(event.fields).not.toHaveProperty(['cs-referer']);
      expect(event.fields).not.toHaveProperty(['log.flags']);
    }
    expect(parse(common({ path, agent: 'curl/8.5.0' })).fields).toMatchObject({
      'cs-user-agent': 'curl/8.5.0',
      'http.request.time': 1.534,
      'traefik.router': 'shop@docker',
    });
  });

  it('has the request of a line that begins like JSON', () => {
    // Its address is what `X-Forwarded-For` said when Traefik trusts whoever brought the request.
    const event = parse(common({ host: '{x, 203.0.113.9', path: '/?q=1%27%20OR%201=1' }));
    expect(event).toMatchObject({ srcIp: '203.0.113.9', action: 'http_request' });
    expect(event.fields).toMatchObject({ 'c-ip': '{x, 203.0.113.9', 'sc-status': 200 });
    expect(parse(common({ host: '{"a":1}' })).fields['c-ip']).toBe('{"a":1}');
  });

  it('has the request of a line that a client began with another one', () => {
    // The user of an address (`GET http://user@site/`) is written as it reads, line breaks too.
    const [first = '', second = ''] = common({ user: 'x\n', path: '/real?q=1' }).split('\n');
    expect(traefikAccessParser.parse(first, ctx).ok).toBe(false);
    const event = parse(second);
    expect(event).toMatchObject({ ts: '2026-12-27T09:44:27.000Z', action: 'http_request' });
    expect(event.fields).toMatchObject({ 'url.original': '/real?q=1', 'sc-status': 200 });
    expect(event.srcIp).toBeUndefined();
    expect(event.user).toBeUndefined();
    expect(event.fields).not.toHaveProperty(['c-ip']);
  });

  it('says no address when what is before the time reads in more than one way', () => {
    // Whoever asks writes the user, and the address too when Traefik trusts who brought the
    // request. With ` - ` in either, which of the addresses is the one that Traefik saw is not
    // in the line: one of them is whatever the client wants.
    for (const [host, user] of [
      ['1.2.3.4 - x, 203.0.113.9', '-'],
      ['203.0.113.9', 'x, 1.2.3.4 - y'],
      ['1.2.3.4 - x, 203.0.113.9', 'y, 5.6.7.8 - z'],
    ]) {
      const event = parse(common({ host, user, path: '/?q=1' }));
      expect(event.srcIp, host).toBeUndefined();
      expect(event.user, host).toBeUndefined();
      // As it was written, for whoever reads it.
      expect(event.fields['c-ip']).toBe(`${host} - ${user}`);
      expect(event.fields).toMatchObject({ 'url.original': '/?q=1', 'sc-status': 200 });
    }
    // One of each reads in one way, whatever else they have.
    expect(parse(common({ host: '203.0.113.9', user: 'ana maria-luisa' }))).toMatchObject({
      srcIp: '203.0.113.9',
      user: 'ana maria-luisa',
    });
  });

  it('takes the last address of whoever brought the request', () => {
    const event = parse(common({ host: '9.9.9.9, 203.0.113.9' }));
    expect(event.srcIp).toBe('203.0.113.9');
    expect(event.fields['c-ip']).toBe('9.9.9.9, 203.0.113.9');
    expect(parse(common({ host: '2001:DB8::25' })).srcIp).toBe('2001:db8::25');
    expect(parse(common({ host: 'cualquier cosa' })).srcIp).toBeUndefined();
  });

  it('reads what came of a line that was cut', () => {
    const agent = parse(common({ path: '/?q=../../etc/passwd', agent: 'A'.repeat(200_000) }));
    expect(agent).toMatchObject({
      outcome: 'success',
      fields: { 'cs-uri-query': 'q=../../etc/passwd', 'sc-status': 200, 'log.flags': 'truncated' },
    });
    const path = parse(common({ path: `/x?q=../../etc/passwd&r=${'A'.repeat(200_000)}` }));
    expect(path).toMatchObject({
      srcIp: '198.51.100.7',
      action: 'http_request',
      outcome: 'unknown',
      fields: { 'cs-method': 'GET', 'cs-uri-stem': '/x', 'log.flags': 'truncated' },
    });
    expect(String(path.fields['cs-uri-query'])).toMatch(/^q=\.\.\/\.\.\/etc\/passwd&r=A+$/);
  });

  it.each([
    ['its own log', 'time="2026-12-27T09:44:27Z" level=info msg="Configuration loaded from file"'],
    ['a line of another program', 'Oct 25 14:03:12 web-01 sshd[1]: Failed password for root'],
    ['nothing', ''],
    ['a request without a status', '1.2.3.4 - - [27/Dec/2026:09:44:27 +0000] "GET / HTTP/1.1"'],
  ])('refuses %s', (_name, line) => {
    expect(traefikAccessParser.parse(line, ctx)).toEqual({
      ok: false,
      reason: 'not a line of the access log of Traefik',
    });
  });

  it('takes as long as its length says, whatever is in it', () => {
    for (const piece of ['" "', ' 1 "', '" 1 "a" "b" 1ms', ' - ', ' [', '\\"', 'a ']) {
      const text = piece.repeat(Math.floor(60_000 / piece.length));
      const started = performance.now();
      for (const line of [
        common({ agent: text }),
        common({ referer: text }),
        `${generic({})} ${text}`,
        text,
        `198.51.100.7 - ${text}`,
      ]) {
        traefikAccessParser.parse(line, ctx);
      }
      expect(performance.now() - started, JSON.stringify(piece)).toBeLessThan(2_000);
    }
  });
});

describe('the access log of Traefik as JSON', () => {
  /** The names of its `logdata.go`, with what a request of one site has. */
  const line = (changes: Record<string, unknown> = {}) =>
    JSON.stringify({
      ClientAddr: '198.51.100.7:41342',
      ClientHost: '198.51.100.7',
      ClientPort: '41342',
      ClientUsername: '-',
      DownstreamContentSize: 19,
      DownstreamStatus: 404,
      Duration: 36_124_000,
      RequestAddr: 'Shop.example:8443',
      RequestCount: 7,
      RequestHost: 'shop.example',
      RequestMethod: 'GET',
      RequestPath: '/buscar?q=1',
      RequestPort: '8443',
      RequestProtocol: 'HTTP/2.0',
      RequestScheme: 'https',
      RouterName: 'shop@docker',
      StartLocal: '2026-12-27T04:44:27.1332154-05:00',
      StartUTC: '2026-12-27T09:44:27.1332154Z',
      entryPointName: 'websecure',
      level: 'info',
      msg: '',
      'request_User-Agent': 'uno "dos" \\',
      request_Referer: 'https://a.example/',
      time: '2026-12-27T04:44:28-05:00',
      ...changes,
    });

  it('says who asked, for which site, what for and how long it took', () => {
    expect(parse(line())).toMatchObject({
      ts: '2026-12-27T09:44:27.133Z',
      srcIp: '198.51.100.7',
      srcPort: 41342,
      outcome: 'failure',
      fields: {
        'cs-host': 'Shop.example:8443',
        'url.domain': 'shop.example',
        'cs-method': 'GET',
        'cs-uri-stem': '/buscar',
        'cs-uri-query': 'q=1',
        'cs-version': 'HTTP/2.0',
        'sc-status': 404,
        'sc-bytes': 19,
        'cs-user-agent': 'uno "dos" \\',
        'cs-referer': 'https://a.example/',
        'http.request.time': 0.036124,
        'traefik.router': 'shop@docker',
      },
    });
  });

  it('says who asked and who brought it', () => {
    const event = parse(
      line({ ClientAddr: '172.18.0.1:5000', ClientHost: '9.9.9.9, 203.0.113.9' }),
    );
    expect(event).toMatchObject({
      srcIp: '203.0.113.9',
      fields: { 'c-ip': '9.9.9.9, 203.0.113.9', 'traefik.peer': '172.18.0.1' },
    });
    expect(event.srcPort).toBeUndefined();
    // Whoever asks can write that header when Traefik trusts anybody (`insecure`).
    const lie = parse(line({ ClientHost: 'nadie' }));
    expect(lie.srcIp).toBe('198.51.100.7');
    expect(lie.fields['c-ip']).toBe('nadie');
  });

  it('needs none of what it can be told to leave out, but for when it was', () => {
    const few = parse(
      JSON.stringify({
        RequestMethod: 'GET',
        RequestPath: '/',
        time: '2026-12-27T04:44:28-05:00',
        ClientAddr: '[2001:db8::7]:41342',
      }),
    );
    expect(few).toMatchObject({
      ts: '2026-12-27T09:44:28.000Z',
      srcIp: '2001:db8::7',
      outcome: 'unknown',
    });
    expect(
      traefikAccessParser.parse(line({ StartUTC: 1, StartLocal: null, time: 'ayer' }), ctx),
    ).toEqual({ ok: false, reason: 'invalid timestamp' });
  });

  it.each([
    ['its own log', '{"level":"info","time":"2026-12-27T09:44:27Z","message":"Starting provider"}'],
    ['something that is not an object', '["GET","/"]'],
    ['something that is not JSON', '{GET /}'],
  ])('refuses %s', (_name, text) => {
    expect(traefikAccessParser.parse(text, ctx)).toEqual({
      ok: false,
      reason: 'not a line of the access log of Traefik',
    });
  });
});
