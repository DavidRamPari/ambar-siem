/**
 * A character that ends a line for a regular expression, in a request (unseen review, R12).
 *
 * nginx and Apache write U+2028 or a hard space as escapes, so none of their usual lines has one.
 * With `escape=json` or `escape=none` in a format of nginx, which is what somebody writes to read
 * addresses with accents, the line has what the client sent. With a hard space in its address a
 * request was garbage then, with no path for a rule to look at.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { WebLogSource } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createEngine } from '../../../src/detection/engine.js';
import { loadRuleSet } from '../../../src/detection/index.js';
import { createParserRegistry } from '../../../src/parsers/index.js';
import { repoRoot } from '../../../src/paths.js';
import type { ParseResult } from '../../../src/pipeline/types.js';
import { testId } from '../../detection/helpers.js';

const parsers = createParserRegistry();
const read = (source: WebLogSource, line: string): ParseResult | undefined =>
  parsers.get(source)?.parse(line, {
    ...{ source, host: 'web-01', timezone: 'UTC' },
    receivedAt: new Date('2026-12-28T05:30:00Z'),
  });
/**
 * What a line is for a rule: a request, its method, how it was answered and which of its parts
 * there are. A method has none of those characters, and a server refuses one that has.
 */
function what(result: ParseResult | undefined): string {
  if (result?.ok !== true) return `refused: ${result?.reason}`;
  const { action, outcome, fields } = result.event;
  const there = ['url.path', 'url.query', 'cs-user-agent', 'cs-referer'].filter(
    (name) => fields[name] !== undefined && fields[name] !== null,
  );
  return [action, String(fields['cs-method']), outcome, String(fields['sc-status']), ...there].join(
    ' ',
  );
}

/** What ends a line for `.`, and what `\S` takes for a space though it is none of ASCII. */
const ODD = ['\r', '\u2028', '\u2029', '\u0085', '\u00a0', '\u3000'];
const written = (file: string): string[] =>
  readFileSync(join(import.meta.dirname, 'written', `${file}.txt`), 'utf8')
    .split('\n')
    .filter((line) => line !== '');

/** What nginx 1.24.0 wrote with the text of `combined` and `escape=none`, with U+00A0 in a path. */
const AS_SENT =
  '127.0.0.1 -  [27/Dec/2026:23:57:47 -0500] "GET /a\u00a0b?q=1%27%20UNION%20ALL%20SELECT%20null-- HTTP/1.1" 200 5 "" "Mozilla/5.0"';

describe('a request with one of those characters', () => {
  it.each<[string, WebLogSource]>([
    ['npm-proxy', 'nginx_access'],
    ['npm-standard', 'nginx_access'],
    ['apache-common', 'apache_access'],
    ['apache-vhosts', 'apache_access'],
  ])('is what it was with one wherever a letter changes nothing: %s', (file, source) => {
    const lost: string[] = [];
    let places = 0;
    for (const line of written(file)) {
      const was = what(read(source, line));
      for (let at = 0; at <= line.length; at += 1) {
        const withA = (c: string) => what(read(source, line.slice(0, at) + c + line.slice(at)));
        if (withA('x') !== was) continue;
        places += 1;
        for (const c of ODD) {
          const now = withA(c);
          const code = c.charCodeAt(0).toString(16).padStart(4, '0');
          if (now !== was) lost.push(`U+${code} at ${at}: ${now}, and not ${was} <- ${line}`);
        }
      }
    }
    expect(lost).toEqual([]);
    expect(places).toBeGreaterThan(10);
  });

  it('has its address, and the rules see it', () => {
    const result = read('nginx_access', AS_SENT);
    if (result?.ok !== true) throw new Error(result?.reason);
    expect(result.event).toMatchObject({
      action: 'http_request',
      fields: { 'cs-method': 'GET', 'url.path': '/a\u00a0b', 'sc-status': 200 },
    });
    const engine = createEngine(loadRuleSet(join(repoRoot, 'rules')));
    const alerts = engine.process({ ...result.event, id: testId(), ingestedAt: result.event.ts });
    expect(alerts.map(({ rule }) => rule.title)).toContain('SQL Injection Strings In URI');
  });
});
