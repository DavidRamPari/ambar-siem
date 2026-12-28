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
