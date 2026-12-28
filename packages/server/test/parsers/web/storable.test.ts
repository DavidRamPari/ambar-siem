/**
 * A line of JSON can say half a surrogate pair (`\ud800`) or a null character (`\u0000`) where
 * the line itself has neither. The readers of Caddy and of Traefik gave the texts of such a line
 * to the event as JSON decodes them, and PostgreSQL refused the event: of two requests with the
 * same SQL injection, the one with `&x=\ud800` behind it was never evaluated (unseen review,
 * R08). Neither server writes that by itself, so it takes somebody who writes in its log or has
 * the token of the host.
 */
import { isStorable, type NormalizedEvent, type WebLogSource } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createParserRegistry } from '../../../src/parsers/index.js';
import type { IngestContext } from '../../../src/pipeline/types.js';

type Event = Omit<NormalizedEvent, 'id' | 'ingestedAt'>;
const registry = createParserRegistry();
const ctx: IngestContext = {
  source: 'caddy_access',
  host: 'web-01',
  receivedAt: new Date('2026-12-28T01:00:00Z'),
  timezone: 'UTC',
};

function read(source: WebLogSource, line: string): Event {
  const result = registry.get(source)?.parse(line, { ...ctx, source });
  if (result?.ok !== true) throw new Error(`${result?.reason}: ${line}`);
  return result.event;
}

/** Every text of an event that the database is given. */
function textsOf(event: Event): Array<[string, string]> {
  const all: Array<[string, unknown]> = [
    ['host', event.host],
    ['user', event.user],
    ['message', event.message],
    ...Object.entries(event.fields),
  ];
  return all.flatMap(([name, value]) => (typeof value === 'string' ? [[name, value]] : []));
}

// The escapes are in the line as six characters each: `\ud800`, `\udc00`, `\u0000`.
const HALF = String.raw`\ud800`;
const OTHER = String.raw`\udc00`;
const NUL = String.raw`\u0000`;
const CADDY = `{"level":"info","ts":1798419989.26,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"198.51.100.7${HALF}","remote_port":"35576","client_ip":"203.0.113.9${OTHER}","proto":"HTTP/1.1${HALF}","method":"GET${HALF}","host":"tienda${HALF}.example","uri":"/buscar${HALF}?q=1%27%20UNION%20ALL%20SELECT%20null--&x=${OTHER}${NUL}","headers":{"User-Agent":["curl${HALF}/8.5.0"],"Referer":["https://otro.example/${OTHER}"]}},"user_id":"ana${HALF}","duration":0.001,"size":5,"status":200}`;
const TRAEFIK = `{"ClientAddr":"198.51.100.7:52508","ClientHost":"198.51.100.7","ClientUsername":"ana${HALF}","DownstreamContentSize":5,"DownstreamStatus":200,"Duration":2312786,"RequestAddr":"tienda${HALF}.example","RequestHost":"tienda.example","RequestMethod":"GET${HALF}","RequestPath":"/buscar${HALF}?q=1%27%20UNION%20ALL%20SELECT%20null--&x=${OTHER}${NUL}","RequestProtocol":"HTTP/1.1${HALF}","RouterName":"tienda${HALF}@file","StartUTC":"2026-12-27T09:44:22.1Z","request_User-Agent":"curl${HALF}/8.5.0","request_Referer":"https://otro.example/${OTHER}"}`;

describe('a line of JSON with what PostgreSQL does not keep', () => {
  it.each([
    ['Caddy', 'caddy_access', CADDY],
    ['Traefik', 'traefik_access', TRAEFIK],
  ] as const)('gives an event that it keeps: %s', (_name, source, line) => {
    const event = read(source, line);
    expect(event).toMatchObject({ action: 'http_request', outcome: 'success' });
    for (const [name, text] of textsOf(event)) expect(isStorable(text), name).toBe(true);
    // What is around is as it was, and the half is the character that says so.
    expect(event.fields).toMatchObject({
      'cs-uri-stem': '/buscar\uFFFD',
      'cs-uri-query': 'q=1%27%20UNION%20ALL%20SELECT%20null--&x=\uFFFD\uFFFD',
      'cs-user-agent': 'curl\uFFFD/8.5.0',
      'cs-referer': 'https://otro.example/\uFFFD',
    });
    expect(event.user).toBe('ana\uFFFD');
  });
});
