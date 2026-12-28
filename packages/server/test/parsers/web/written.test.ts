/**
 * What real servers wrote for the same requests, some of them as whoever attacks would send them:
 * nginx 1.24 with the two formats of Nginx Proxy Manager, Apache 2.4.58 with the ones of Debian
 * and of Red Hat, Caddy 2.10.2, and Traefik 3.8.3 with what the panel says to write in its
 * configuration (S68). `written/` has their lines as they are, but for the ones of more than 3,000
 * characters.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { normalizedEventSchema, type NormalizedEvent, type WebLogSource } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createEngine } from '../../../src/detection/engine.js';
import { createParserRegistry } from '../../../src/parsers/index.js';
import { repoRoot } from '../../../src/paths.js';
import type { IngestContext } from '../../../src/pipeline/types.js';
import { ruleSetFrom, testId } from '../../detection/helpers.js';

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;
const registry = createParserRegistry();
const ctx: IngestContext = {
  source: 'nginx_access',
  host: 'web-01',
  receivedAt: new Date('2026-12-27T12:00:00Z'),
  timezone: 'UTC',
};

const written = (file: string): string[] =>
  readFileSync(new URL(`./written/${file}.txt`, import.meta.url), 'utf8')
    .split('\n')
    .filter((line) => line !== '');

function read(source: WebLogSource, lines: readonly string[]): Event[] {
  return lines.map((line) => {
    const result = registry.get(source)?.parse(line, { ...ctx, source });
    if (result?.ok !== true) throw new Error(`${result?.reason}: ${line}`);
    normalizedEventSchema.parse({
      ...result.event,
      id: '01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f',
      ingestedAt: '2026-12-27T12:00:00.000Z',
    });
    return result.event;
  });
}

const BROWSER = 'Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0';
const SQL = 'q=1%27%20UNION%20ALL%20SELECT%20null--';
/** The event of the only request that has this in a field. */
function only(events: readonly Event[], name: string, value: string): Event {
  const found = events.filter((event) => event.fields[name] === value);
  expect(found, `${name}=${value}`).toHaveLength(1);
  return found[0] as Event;
}
const methods = (events: readonly Event[]) =>
  new Set(
    events.map((event) => event.fields['cs-method']).filter((method) => method !== undefined),
  );

describe('Nginx Proxy Manager', () => {
  const events = read('nginx_access', written('npm-proxy'));

  it('says who asked, for which site and what for', () => {
    const attack = only(events, 'cs-uri-query', SQL);
    expect(attack).toMatchObject({
      ts: '2026-12-27T09:44:22.000Z',
      source: 'nginx_access',
      srcIp: '127.0.0.1',
      action: 'http_request',
      outcome: 'success',
      logsources: [{ category: 'webserver' }, { service: 'nginx' }],
    });
    expect(attack.fields).toMatchObject({
      'c-ip': '127.0.0.1',
      'cs-host': 'tienda.example',
      'url.domain': 'tienda.example',
      'cs-method': 'GET',
      'cs-uri-stem': '/',
      'sc-status': 200,
      'sc-bytes': 142,
      'cs-user-agent': 'sqlmap/1.8#stable (https://sqlmap.org)',
    });
    expect(attack.fields).not.toHaveProperty('cs-version');
    expect(attack.fields).not.toHaveProperty(['log.flags']);
    expect(only(events, 'cs-uri-stem', '/x').fields['cs-host']).toBe('otro.example');
    expect(methods(events)).toEqual(new Set(['GET', 'HEAD', 'POST', 'PROPFIND']));
  });

  it('reads what a client wrote as nginx escaped it', () => {
    only(events, 'cs-uri-query', 'q=\\x22><script>alert(1)</script>');
    only(events, 'cs-user-agent', 'uno \\x22dos\\x22 tres');
    only(events, 'cs-user-agent', 'termina en barra\\x5C');
    only(events, 'cs-user-agent', 'bytes \\xFF\\xFE \\xC3\\xB1');
    expect(only(events, 'cs-user-agent', 'barra y comillas \\x5C\\x22').fields['cs-referer']).toBe(
      'https://a.example/\\x22x\\x22 \\x22y\\x5C',
    );
    expect(only(events, 'cs-host', 'raro\\x22x]y').fields['sc-status']).toBe(200);
  });

  it('has the requests that nginx refused, with nothing asked for', () => {
    const refused = events.filter((event) => event.action === 'http_malformed');
    expect(refused).toHaveLength(5);
    for (const event of refused) {
      expect(event.fields).toMatchObject({ 'sc-status': 400, 'sc-bytes': 166 });
      expect(event.fields).not.toHaveProperty(['cs-uri-stem']);
      expect(event.srcIp).toBe('127.0.0.1');
    }
    expect(events).toHaveLength(28);
  });

  it('answers some by itself, in its other format', () => {
    const [event, ...others] = read('nginx_access', written('npm-standard'));
    expect(others).toEqual([]);
    expect(event).toMatchObject({ srcIp: '127.0.0.1', action: 'http_request' });
    expect(event?.fields).toMatchObject({
      'cs-host': 'vieja.example',
      'cs-uri-stem': '/',
      'sc-status': 301,
      'sc-bytes': 178,
      'cs-user-agent': BROWSER,
    });
  });
});

describe('Apache', () => {
  it('writes the site first where no site has a log of its own, as Debian has it', () => {
    const events = read('apache_access', written('apache-vhosts'));
    expect(events).toHaveLength(28);
    expect(only(events, 'cs-uri-query', SQL)).toMatchObject({
      ts: '2026-12-27T09:44:22.000Z',
      srcIp: '127.0.0.1',
      fields: {
        'c-ip': '127.0.0.1',
        'cs-host': 'tienda.example',
        'url.domain': 'tienda.example',
        'cs-version': 'HTTP/1.1',
        'sc-status': 200,
        'sc-bytes': 224,
        'cs-user-agent': 'sqlmap/1.8#stable (https://sqlmap.org)',
      },
    });
    for (const event of events) expect(event.fields).not.toHaveProperty(['cs-username']);
    only(events, 'cs-uri-stem', '/../../etc/passwd');
    only(events, 'cs-user-agent', 'termina en barra\\\\');
    expect(only(events, 'cs-user-agent', 'barra y comillas \\\\\\"').fields['cs-referer']).toBe(
      'https://a.example/\\"x\\" \\"y\\\\',
    );
    // What it refused: what a TLS client says first, and an address with a space.
    expect(events.filter((event) => event.action === 'http_malformed')).toHaveLength(2);
    // It answered the one without a version, which is of HTTP/0.9 and a request (unseen review).
    const old = events.filter((event) => event.fields['cs-version'] === undefined);
    expect(
      old.map(({ action, outcome, fields }) => [action, outcome, fields['url.original']]),
    ).toEqual([
      ['http_malformed', 'failure', undefined],
      ['http_malformed', 'failure', undefined],
      ['http_request', 'success', '/'],
    ]);
  });

  it('has neither a referer nor a user agent for HTTPS, as Red Hat has it', () => {
    const [event, ...others] = read('apache_access', written('apache-common'));
    expect(others).toEqual([]);
    expect(event).toMatchObject({ srcIp: '127.0.0.1', outcome: 'success' });
    expect(event?.fields).toMatchObject({
      'cs-method': 'GET',
      'cs-uri-stem': '/',
      'sc-status': 200,
      'sc-bytes': 224,
    });
    for (const name of ['cs-referer', 'cs-user-agent', 'log.flags', 'cs-host']) {
      expect(event?.fields).not.toHaveProperty([name]);
    }
  });
});

describe('Caddy', () => {
  const events = read('caddy_access', written('caddy'));

  it('says who asked, for which site, what for and how long it took', () => {
    expect(events).toHaveLength(23);
    const attack = only(events, 'cs-uri-query', SQL);
    expect(attack).toMatchObject({
      ts: '2026-12-27T09:56:48.181Z',
      source: 'caddy_access',
      srcIp: '127.0.0.1',
      srcPort: 53810,
      action: 'http_request',
      outcome: 'success',
      logsources: [{ category: 'webserver' }, { service: 'caddy' }],
      fields: {
        'process.name': 'caddy',
        'cs-host': 'tienda.example',
        'url.domain': 'tienda.example',
        'cs-method': 'GET',
        'cs-uri-stem': '/',
        'cs-version': 'HTTP/1.1',
        'sc-status': 200,
        'sc-bytes': 5,
        'cs-user-agent': 'sqlmap/1.8#stable (https://sqlmap.org)',
        'http.request.time': 0.000062035,
      },
    });
    expect(only(events, 'cs-uri-stem', '/roto/x')).toMatchObject({
      outcome: 'failure',
      fields: { 'sc-status': 502 },
    });
    only(events, 'cs-uri-stem', '/../../etc/passwd');
  });

  it('reads what a client wrote as they wrote it', () => {
    only(events, 'cs-uri-query', 'q="><script>alert(1)</script>');
    only(events, 'cs-user-agent', 'uno "dos" tres');
    only(events, 'cs-user-agent', 'termina en barra\\');
    only(events, 'cs-user-agent', 'bytes \uFFFD\uFFFD ñ');
    expect(only(events, 'cs-user-agent', 'barra y comillas \\"').fields['cs-referer']).toBe(
      'https://a.example/"x" "y\\',
    );
  });

  it('refuses a time that no date can have', () => {
    const [line = ''] = written('caddy').filter((one) => one.startsWith('{'));
    const parser = registry.get('caddy_access');
    const at = (ts: string) =>
      parser?.parse(line.replace(/"ts":[\d.]+/, `"ts":${ts}`), {
        source: 'caddy_access',
        host: 'h',
        timezone: 'UTC',
        receivedAt: new Date('2026-12-27T00:00:00Z'),
      });
    expect(at('1798364667.13')).toMatchObject({ ok: true });
    for (const ts of ['1.8e40', '8640000000000001000000']) {
      expect(at(ts), ts).toEqual({ ok: false, reason: 'invalid timestamp' });
    }
  });

  it('names somebody only when Caddy let them in', () => {
    const private_ = events.filter((event) => event.fields['cs-uri-stem'] === '/privado/x');
    expect(private_.map((event) => [event.fields['sc-status'], event.user])).toEqual([
      [401, undefined],
      [404, 'ana'],
      [401, undefined],
    ]);
  });

  it('says who asked and who brought it when Caddy trusts whoever did', () => {
    const brought = only(events, 'cs-host', 'detras.example');
    expect(brought.srcIp).toBe('9.9.9.9');
    expect(brought.srcPort).toBeUndefined();
    expect(brought.fields).toMatchObject({ 'c-ip': '9.9.9.9', 'caddy.peer': '127.0.0.1' });
    expect(events.filter((event) => event.fields['caddy.peer'] !== undefined)).toHaveLength(1);
  });
});

describe('Traefik', () => {
  it('says as JSON who asked, for which site, what for and how long it took', () => {
    const events = read('traefik_access', written('traefik'));
    expect(events).toHaveLength(30);
    expect(only(events, 'cs-uri-query', SQL)).toMatchObject({
      ts: '2026-12-27T15:57:46.238Z',
      source: 'traefik_access',
      srcIp: '127.0.0.1',
      action: 'http_request',
      outcome: 'success',
      logsources: [{ category: 'webserver' }, { service: 'traefik' }],
      fields: {
        'process.name': 'traefik',
        'cs-host': 'tienda.example',
        'url.domain': 'tienda.example',
        'cs-method': 'GET',
        'cs-uri-stem': '/',
        'cs-version': 'HTTP/1.1',
        'sc-status': 200,
        'sc-bytes': 5,
        'cs-user-agent': 'sqlmap/1.8#stable (https://sqlmap.org)',
        'traefik.router': 'tienda@file',
      },
    });
    expect(only(events, 'cs-uri-stem', '/roto/x')).toMatchObject({
      outcome: 'failure',
      fields: { 'sc-status': 502 },
    });
    expect(methods(events)).toEqual(new Set(['GET', 'HEAD', 'POST', 'PROPFIND']));
    // It writes where a request went, and not what was asked for to get out of the site.
    expect(events.filter((event) => event.fields['cs-uri-stem'] === '/etc/passwd')).toHaveLength(2);
  });

  it.each([
    ['traefik', '"'],
    // The text has them as it escapes them.
    ['traefik-text', '\\"'],
  ])('reads what a client wrote as they wrote it: %s', (file, quote) => {
    const events = read('traefik_access', written(file));
    only(events, 'cs-uri-query', 'q="><script>alert(1)</script>');
    only(events, 'cs-user-agent', `uno ${quote}dos${quote} tres`);
    only(events, 'cs-user-agent', 'termina en barra\\');
    only(events, 'cs-user-agent', 'bytes \uFFFD\uFFFD ñ');
    expect(only(events, 'cs-user-agent', `barra y comillas \\${quote}`).fields['cs-referer']).toBe(
      `https://a.example/${quote}x${quote} ${quote}y\\`,
    );
  });

  it.each(['traefik', 'traefik-text'])('says who it was, let in or not: %s', (file) => {
    const events = read('traefik_access', written(file));
    const private_ = events.filter((event) => event.fields['cs-uri-stem'] === '/privado/x');
    expect(private_.map((event) => [event.fields['sc-status'], event.user])).toEqual([
      [401, 'ana'],
      [200, 'ana'],
      [401, 'otra'],
    ]);
  });

  it.each(['traefik', 'traefik-text'])(
    'says who asked when it trusts whoever brought it: %s',
    (file) => {
      // It got `9.9.9.9, 203.0.113.9`: the first one is what somebody said.
      const events = read('traefik_access', written(file));
      expect(events.filter((event) => event.srcIp === '203.0.113.9')).toHaveLength(1);
      expect(events.filter((event) => event.srcIp === '127.0.0.1')).toHaveLength(events.length - 1);
    },
  );
});

describe('the rules', () => {
  const PATHS = [
    'sigma/web/webserver_generic/web_sql_injection_in_access_logs.yml',
    'sigma/web/webserver_generic/web_susp_useragents.yml',
    'centinela/web/web_request_cut.yml',
  ];
  const rules = ruleSetFrom(
    Object.fromEntries(
      PATHS.map((path) => [path, readFileSync(join(repoRoot, 'rules', path), 'utf8')]),
    ),
  );
  /** The rules that find something in the lines, each with what was asked for. */
  const foundIn = (source: WebLogSource, lines: readonly string[]) => {
    const engine = createEngine(rules);
    return read(source, lines)
      .flatMap((event) =>
        engine
          .process({ ...event, id: testId(), ingestedAt: event.ts })
          .map(({ rule }) => [rules.rule(rule.id)?.meta.title, event.fields['cs-uri-query']]),
      )
      .toSorted();
  };
  const LOGS: Array<[WebLogSource, string, string[]]> = [
    ['nginx_access', 'Nginx Proxy Manager', written('npm-proxy')],
    ['apache_access', 'Apache, with the site first', written('apache-vhosts')],
    ['caddy_access', 'Caddy', written('caddy')],
    ['traefik_access', 'Traefik, as text', written('traefik-text')],
    ['traefik_access', 'Traefik, as JSON', written('traefik')],
  ];

  it.each(LOGS)('find the same attack in %s: %s', (source, _name, lines) => {
    expect(foundIn(source, lines)).toEqual([
      ['SQL Injection Strings In URI', SQL],
      ['Suspicious User-Agents Related To Recon Tools', SQL],
    ]);
  });

  it.each(LOGS)(
    'find it behind 20,000 letters, and say when it was not read to its end (S70), in %s: %s',
    (source, _name, lines) => {
      const behind = (letters: number) => `p=${'x'.repeat(letters)}&${SQL}`;
      const asked = (letters: number) => lines.map((line) => line.replace(SQL, behind(letters)));
      expect(foundIn(source, asked(20_000))).toEqual([
        ['SQL Injection Strings In URI', behind(20_000)],
        ['Suspicious User-Agents Related To Recon Tools', behind(20_000)],
      ]);
      const cut = foundIn(source, asked(40_000));
      expect(cut.map(([title]) => title)).toEqual([
        'Suspicious User-Agents Related To Recon Tools',
        'Web request too long to be read whole',
      ]);
      // The address is there four times, and an event has room for four fields of the longest.
      for (const [, query] of cut) {
        expect(String(query).length).toBeGreaterThan(32_000);
        expect(behind(40_000).startsWith(String(query))).toBe(true);
      }
    },
  );
});
