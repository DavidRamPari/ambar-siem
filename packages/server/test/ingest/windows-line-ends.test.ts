/**
 * A log with the line ends of Windows: one that was saved or copied there, or that a server wrote
 * there. A line of a delivery of text ended at the line feed and kept the carriage return before
 * it, and the parsers of auth.log, nginx and Apache took no line with it. Every line of such a
 * file was refused, as `not a syslog line` or `not an access log line`, so nothing in it raised
 * an alert, and the page that says which log a file is did not know an auth.log (unseen review,
 * R11).
 *
 * The lines are what real servers wrote (`test/parsers/recorded`, `test/parsers/web/written`).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import type { SourceType } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { decodeBody } from '../../src/ingest/body.js';
import { readLines } from '../../src/ingest/lines.js';
import { createParserRegistry, parserInputOf } from '../../src/parsers/index.js';
import type { ParseResult } from '../../src/pipeline/types.js';

const parsers = createParserRegistry();
const written = (file: string): string[] =>
  readFileSync(join(import.meta.dirname, '../parsers', file), 'utf8')
    .split('\n')
    .filter((line) => line !== '' && !line.startsWith('#'));

function read(source: SourceType, lines: readonly string[]): ParseResult[] {
  const parser = parsers.get(source);
  if (!parser) throw new Error(`no parser of ${source}`);
  return lines.map((line) =>
    parser.parse(line, {
      source,
      host: 'host01',
      receivedAt: new Date('2026-12-28T04:00:00Z'),
      timezone: 'America/Lima',
    }),
  );
}

const REAL: Array<[file: string, source: SourceType]> = [
  ['recorded/ubuntu-24.04-auth.log', 'linux_auth'],
  ['recorded/ubuntu-24.04-sysmon.log', 'sysmon_linux'],
  ['recorded/ubuntu-24.04-journal.ndjson', 'journald'],
  ['web/written/apache-vhosts.txt', 'apache_access'],
  ['web/written/apache-common.txt', 'apache_access'],
  ['web/written/apache-vhosts.txt', 'nginx_access'],
  ['web/written/npm-proxy.txt', 'nginx_access'],
  ['web/written/npm-standard.txt', 'nginx_access'],
  ['web/written/caddy.txt', 'caddy_access'],
  ['web/written/traefik.txt', 'traefik_access'],
  ['web/written/traefik-text.txt', 'traefik_access'],
];

describe('a log with the line ends of Windows', () => {
  it.each(REAL)('is the same log in a delivery of text (%s as %s)', (file, source) => {
    const lines = written(file);
    const expected = read(source, lines);
    expect(expected.filter((result) => result.ok).length).toBeGreaterThan(0);
    const delivery = decodeBody(`${lines.join('\r\n')}\r\n`, 'text', parserInputOf(source));
    expect(delivery.rejections).toEqual([]);
    expect(delivery.lines).toEqual(lines);
    expect(read(source, delivery.lines)).toEqual(expected);
  });

  it.each(REAL)('is the same log for whoever reads a file (%s as %s)', async (file, source) => {
    const lines = written(file);
    const text = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
    // In pieces of any length, as a file is read: one may end between the two characters.
    const pieces: Buffer[] = [];
    for (let at = 0; at < text.length; at += 4_099) pieces.push(text.subarray(at, at + 4_099));
    const got: string[] = [];
    for await (const line of readLines(Readable.from(pieces), 1_100_000)) got.push(line);
    expect(got).toEqual(lines);
    expect(read(source, got)).toEqual(read(source, lines));
  });

  it('is the same line when a shipper sends it with its line end', () => {
    const [line = ''] = written('recorded/ubuntu-24.04-auth.log').filter((each) =>
      each.includes('Failed password'),
    );
    const [plain] = read('linux_auth', [line]);
    expect(plain).toMatchObject({ ok: true, event: { action: 'ssh_login', outcome: 'failure' } });
    for (const end of ['\n', '\r\n', '\r']) {
      const sent = `${JSON.stringify({ message: `${line}${end}` })}\n`;
      const { lines } = decodeBody(sent, 'ndjson', 'line');
      expect(lines).toEqual([line]);
      expect(read('linux_auth', lines)).toEqual([plain]);
    }
  });
});
