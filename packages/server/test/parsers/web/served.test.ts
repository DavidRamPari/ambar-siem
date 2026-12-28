/**
 * Requests that a server answered, written in a way that is not the usual one. The lines are the
 * ones of nginx 1.24.0 and of Apache 2.4.58 as Ubuntu 24.04 has them, with nothing changed in
 * either, for the same SQL injection asked for in four ways (unseen review, R04).
 *
 * A request without a version is one of HTTP/0.9, which both still answer, and nginx takes more
 * than one space between the parts of a request. Each was read as what a scanner sends to a port
 * that is not its own, with no method and no address: the rules of SigmaHQ that ask for a `GET`
 * found nothing in a request that got its answer.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { NormalizedEvent, WebLogSource } from '@centinela/shared';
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
  receivedAt: new Date('2026-12-28T01:00:00Z'),
  timezone: 'UTC',
};

function read(source: WebLogSource, line: string): Event {
  const result = registry.get(source)?.parse(line, { ...ctx, source });
  if (result?.ok !== true) throw new Error(`${result?.reason}: ${line}`);
  return result.event;
}

const SQL = 'q=1%27%20UNION%20ALL%20SELECT%20null--';
const WHEN = '127.0.0.1 - - [27/Dec/2026:19:17:06 -0500]';
/** As each wrote it: the usual request, and the same one in the ways that it also answers. */
const NGINX = {
  usual: `${WHEN} "GET /buscar?${SQL} HTTP/1.1" 200 5 "-" "-"`,
  noVersion: `${WHEN} "GET /buscar?${SQL}" 200 5 "-" "-"`,
  twoSpaces: `${WHEN} "GET  /buscar?${SQL}  HTTP/1.1" 200 5 "-" "-"`,
};
const APACHE = {
  usual: `${WHEN} "GET /buscar?${SQL} HTTP/1.1" 200 162 "-" "-"`,
  noVersion: `${WHEN} "GET /buscar?${SQL}" 200 5 "-" "-"`,
};
/** What they refused, as they wrote it: a tab between the parts, a space in the address. */
const REFUSED: Array<[WebLogSource, string]> = [
  ['nginx_access', `${WHEN} "GET\\x09/buscar?${SQL}\\x09HTTP/1.1" 400 166 "-" "-"`],
  ['nginx_access', `${WHEN} "GET /h1?q=a b HTTP/1.1" 400 166 "-" "-"`],
  ['nginx_access', `${WHEN} "-" 400 166 "-" "-"`],
  ['nginx_access', `${WHEN} "hola que tal" 400 166 "-" "-"`],
  ['apache_access', `${WHEN} "GET /t17#frag ment" 400 423 "-" "-"`],
  ['apache_access', `${WHEN} "hola que tal" 400 423 "-" "-"`],
];

describe('a request that the server answered', () => {
  const SERVED: Array<[string, WebLogSource, string, string | undefined]> = [
    ['nginx, the usual one', 'nginx_access', NGINX.usual, 'HTTP/1.1'],
    ['nginx, without a version', 'nginx_access', NGINX.noVersion, undefined],
    ['nginx, with two spaces', 'nginx_access', NGINX.twoSpaces, 'HTTP/1.1'],
    ['Apache, the usual one', 'apache_access', APACHE.usual, 'HTTP/1.1'],
    ['Apache, without a version', 'apache_access', APACHE.noVersion, undefined],
  ];

  it.each(SERVED)('is a request with what was asked for: %s', (_name, source, line, version) => {
    const event = read(source, line);
    expect(event).toMatchObject({
      ts: '2026-12-28T00:17:06.000Z',
      srcIp: '127.0.0.1',
      action: 'http_request',
      outcome: 'success',
    });
    expect(event.fields).toMatchObject({
      'cs-method': 'GET',
      'cs-uri-stem': '/buscar',
      'cs-uri-query': SQL,
      'url.original': `/buscar?${SQL}`,
      'sc-status': 200,
    });
    expect(event.fields['cs-version']).toBe(version);
    expect(event.fields).not.toHaveProperty(['log.flags']);
  });

  const rules = ruleSetFrom({
    'sigma/web/webserver_generic/web_sql_injection_in_access_logs.yml': readFileSync(
      join(repoRoot, 'rules', 'sigma/web/webserver_generic/web_sql_injection_in_access_logs.yml'),
      'utf8',
    ),
  });

  it.each(SERVED)('raises what it raises as the usual one: %s', (_name, source, line) => {
    const event = read(source, line);
    const found = createEngine(rules)
      .process({ ...event, id: testId(), ingestedAt: event.ts })
      .map(({ rule }) => rule.title);
    expect(found).toEqual(['SQL Injection Strings In URI']);
  });

  it.each(REFUSED)('is still none when the server refused it: %s %s', (source, line) => {
    const event = read(source, line);
    expect(event).toMatchObject({ action: 'http_malformed', outcome: 'failure' });
    expect(event.fields).not.toHaveProperty(['cs-method']);
    expect(event.fields).not.toHaveProperty(['cs-uri-stem']);
  });

  it('is none without an address that begins as one, whatever it has', () => {
    // Two words are a request of HTTP/0.9 only when the second is a path.
    for (const request of ['hola que', 'GET que', 'SSH-2.0-Go x', 'GET', 'GET ']) {
      const event = read('nginx_access', `${WHEN} "${request}" 400 166 "-" "-"`);
      expect(event.action, request).toBe('http_malformed');
    }
  });
});

describe('a request for an address with its site', () => {
  // `GET http://tienda.example/wp-login.php HTTP/1.1`: a client may write what it asks for with
  // the site in it, and nginx 1.24.0, Apache 2.4.58 and Caddy 2.6.2 answered it. They wrote this.
  const caddy = (uri: string, host: string) =>
    `{"level":"info","ts":1798417416.3649535,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"127.0.0.1","remote_port":"52308","proto":"HTTP/1.1","method":"GET","host":"${host}","uri":"${uri}","headers":{"Connection":["close"]}},"user_id":"","duration":0.001166981,"size":5,"status":200,"resp_headers":{"Content-Type":["text/plain"],"Content-Length":["5"],"Server":["Caddy","BaseHTTP/0.6 Python/3.13.18"],"Date":["Mon, 28 Dec 2026 00:23:36 GMT"]}}`;
  const ASKED: Array<[string, WebLogSource, (uri: string, host: string) => string]> = [
    ['nginx', 'nginx_access', (uri) => `${WHEN} "GET ${uri} HTTP/1.1" 200 5 "-" "-"`],
    ['Apache', 'apache_access', (uri) => `${WHEN} "GET ${uri} HTTP/1.1" 200 162 "-" "-"`],
    ['Caddy', 'caddy_access', caddy],
  ];

  it.each(ASKED)('has the path that was asked for: %s', (_name, source, written) => {
    const login = read(source, written('http://tienda.example/wp-login.php?x=1', 'tienda.example'));
    expect(login).toMatchObject({ action: 'http_request', outcome: 'success' });
    expect(login.fields).toMatchObject({
      'cs-uri-stem': '/wp-login.php',
      'url.path': '/wp-login.php',
      'cs-uri-query': 'x=1',
      // As it was written, for whoever reads it.
      'url.original': 'http://tienda.example/wp-login.php?x=1',
    });
    const git = read(source, written('HTTP://TIENDA.example:80/.git/config', 'TIENDA.example:80'));
    expect(git.fields).toMatchObject({ 'cs-uri-stem': '/.git/config' });
    expect(git.fields).not.toHaveProperty(['cs-uri-query']);
  });

  it.each(ASKED)('has a path when the address ends with the site: %s', (_name, source, written) => {
    const site = read(source, written('http://tienda.example', 'tienda.example'));
    expect(site.fields).toMatchObject({ 'cs-uri-stem': '/' });
    const query = read(source, written('https://tienda.example?x=1', 'tienda.example'));
    expect(query.fields).toMatchObject({ 'cs-uri-stem': '/', 'cs-uri-query': 'x=1' });
  });

  it.each(ASKED)('is as it was written when it has no site: %s', (_name, source, written) => {
    for (const path of ['/a?u=http://b.example/c', '//b.example/c', '/http://b.example', '*']) {
      const event = read(source, written(path, 'tienda.example'));
      const at = path.indexOf('?');
      expect(event.fields['cs-uri-stem'], path).toBe(at === -1 ? path : path.slice(0, at));
    }
  });
});

describe('a method that is not a word of letters', () => {
  // A method is any token (RFC 9110, 5.6.2). nginx 1.24.0 takes capitals, `_` and `-`, however
  // many, and Apache 2.4.58 any token; each passed these to PHP-FPM 8.3.6, which ran the page and
  // answered 200. They wrote these lines (unseen review, R06).
  const AT = '127.0.0.1 - - [27/Dec/2026:19:34:48 -0500]';
  const LONG = 'A'.repeat(40);
  const SHELL = '/wp-content/plugins/wp2shell_demo/s.php?cmd=id';
  const UP = '/buscar.php?q=../../../etc/passwd';
  const WRITTEN: Array<[string, WebLogSource, string, string, string]> = [
    ['nginx', 'nginx_access', 'GET', SHELL, `${AT} "GET ${SHELL} HTTP/1.1" 200 29 "-" "-"`],
    ['nginx', 'nginx_access', LONG, SHELL, `${AT} "${LONG} ${SHELL} HTTP/1.1" 200 66 "-" "-"`],
    ['nginx', 'nginx_access', '_GET', SHELL, `${AT} "_GET ${SHELL} HTTP/1.1" 200 30 "-" "-"`],
    ['nginx', 'nginx_access', 'GET-', SHELL, `${AT} "GET- ${SHELL} HTTP/1.1" 200 30 "-" "-"`],
    ['nginx', 'nginx_access', LONG, UP, `${AT} "${LONG} ${UP} HTTP/1.1" 200 81 "-" "-"`],
    ['nginx', 'nginx_access', '_GET', UP, `${AT} "_GET ${UP} HTTP/1.1" 200 45 "-" "-"`],
    ['Apache', 'apache_access', 'GET', SHELL, `${AT} "GET ${SHELL} HTTP/1.1" 200 245 "-" "-"`],
    ['Apache', 'apache_access', 'GE.T', SHELL, `${AT} "GE.T ${SHELL} HTTP/1.1" 200 246 "-" "-"`],
    ['Apache', 'apache_access', 'G!T', SHELL, `${AT} "G!T ${SHELL} HTTP/1.1" 200 245 "-" "-"`],
    ['Apache', 'apache_access', 'GET~', SHELL, `${AT} "GET~ ${SHELL} HTTP/1.1" 200 246 "-" "-"`],
    ['Apache', 'apache_access', LONG, SHELL, `${AT} "${LONG} ${SHELL} HTTP/1.1" 200 282 "-" "-"`],
    ['Apache', 'apache_access', 'GE.T', UP, `${AT} "GE.T ${UP} HTTP/1.1" 200 261 "-" "-"`],
    ['Apache', 'apache_access', "G'T", UP, `${AT} "G'T ${UP} HTTP/1.1" 200 260 "-" "-"`],
    ['Apache', 'apache_access', 'G|T', UP, `${AT} "G|T ${UP} HTTP/1.1" 200 260 "-" "-"`],
  ];
  const rule = (path: string) => readFileSync(join(repoRoot, 'rules', path), 'utf8');
  const PLUGIN =
    'sigma/emerging-threats/2026/Exploits/CVE-2026-63030/web_exploit_cve_2026_63030_webshell_plugin_access.yml';
  const TRAVERSAL = 'sigma/web/webserver_generic/web_path_traversal_exploitation_attempt.yml';
  const rules = ruleSetFrom({ [PLUGIN]: rule(PLUGIN), [TRAVERSAL]: rule(TRAVERSAL) });

  it.each(WRITTEN)('is a request: %s %s %s', (_name, source, method, asked, line) => {
    const event = read(source, line);
    expect(event).toMatchObject({ action: 'http_request', outcome: 'success' });
    const at = asked.indexOf('?');
    expect(event.fields).toMatchObject({
      'cs-method': method,
      'cs-uri-stem': asked.slice(0, at),
      'cs-uri-query': asked.slice(at + 1),
      'cs-version': 'HTTP/1.1',
      'sc-status': 200,
    });
  });

  it.each(WRITTEN)('raises what a GET raises: %s %s %s', (_name, source, _method, asked, line) => {
    const event = read(source, line);
    const found = createEngine(rules)
      .process({ ...event, id: testId(), ingestedAt: event.ts })
      .map(({ rule: { title } }) => title);
    expect(found).toEqual([
      asked === SHELL
        ? 'WordPress Wp2shell Webshell Plugin Access'
        : 'Path Traversal Exploitation Attempts',
    ]);
  });

  it('is cut where the line was, with the method that it has', () => {
    const long = `${AT} "GE.T /buscar.php?q=${'a'.repeat(70_000)}`;
    const event = read('apache_access', long);
    expect(event.fields).toMatchObject({ 'cs-method': 'GE.T', 'cs-uri-stem': '/buscar.php' });
    expect(event.fields['log.flags']).toBe('truncated');
  });

  it('is still none when it is not a token', () => {
    // What a client of TLS, of SSH or of nothing says first, as nginx and Apache write it.
    for (const request of [
      '\\x16\\x03\\x01\\x02\\x00\\x01\\x00\\x01\\xFC\\x03\\x03',
      'G\\x00T / HTTP/1.1',
      'G(T / HTTP/1.1',
      'G:T / HTTP/1.1',
      'G"T / HTTP/1.1'.replace('"', '\\x22'),
      ' / HTTP/1.1',
    ]) {
      const event = read('nginx_access', `${AT} "${request}" 400 166 "-" "-"`);
      expect(event.action, request).toBe('http_malformed');
    }
  });
});

describe('a user that is empty', () => {
  it('is no user, as Apache writes it (S77)', () => {
    // `curl -u ':x'`: a user with no letters, which Apache writes as two quotes.
    const line = (user: string) =>
      `127.0.0.1 - ${user} [27/Dec/2026:19:17:06 -0500] "GET / HTTP/1.1" 401 381 "-" "curl/8.5.0"`;
    expect(read('apache_access', line('""'))).not.toHaveProperty('user');
    expect(read('apache_access', line('""')).fields).not.toHaveProperty('cs-username');
    expect(read('apache_access', line('ana')).user).toBe('ana');
  });
});
