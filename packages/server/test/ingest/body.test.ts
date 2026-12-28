import { Readable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import {
  DeliveryReader,
  LINE_COST,
  MAX_DELIVERY,
  MAX_DELIVERY_LINE,
  TOO_LONG_REASON,
  decodeBody,
  linesOf,
  mergeRejections,
} from '../../src/ingest/body.js';
import { readLines } from '../../src/ingest/lines.js';
import type { IngestSummary } from '../../src/pipeline/types.js';

describe('decodeBody', () => {
  it('splits on newlines and ignores one trailing newline', () => {
    const lines = (body: string) => decodeBody(body, 'text', 'line').lines;
    expect(lines('')).toEqual([]);
    expect(lines('a\nb\n')).toEqual(['a', 'b']);
    expect(lines('a\n\nb')).toEqual(['a', '', 'b']);
  });

  it('ends a line at the line end of Windows too', () => {
    const lines = (body: string) => decodeBody(body, 'text', 'line').lines;
    // The carriage return before a line feed is of the line end, and of no line (unseen review,
    // R11). Until then it stayed, and the parsers of auth.log, nginx and Apache took no such line.
    expect(lines('a\r\nb')).toEqual(['a', 'b']);
    expect(lines('a\r\n\r\nb\r\n')).toEqual(['a', '', 'b']);
    expect(lines('a\r')).toEqual(['a']);
    // One that is not before a line end is of the line, and so is all but the last of several.
    expect(lines('a\rb\n')).toEqual(['a\rb']);
    expect(lines('a\r\r\n')).toEqual(['a\r']);
    // In pieces, as a delivery comes.
    const reader = new DeliveryReader('text', 'line');
    for (const piece of ['a', '\r', '\nb\r', '\n', 'c\r']) reader.push(piece);
    expect(reader.end()).toEqual({ lines: ['a', 'b', 'c'], rejections: [] });
    // An object of NDJSON is the same with either line end.
    expect(decodeBody('{"message":"x"}\r\n{"message":"y"}\r\n', 'ndjson', 'line').lines).toEqual([
      'x',
      'y',
    ]);
  });

  it('passes text lines through', () => {
    expect(decodeBody('x\ny', 'text', 'line')).toEqual({ lines: ['x', 'y'], rejections: [] });
    expect(decodeBody('{"a":1}', 'text', 'object')).toEqual({
      lines: ['{"a":1}'],
      rejections: [],
    });
  });

  // ARCHITECTURE §9: what each JSON value becomes for a `line` and an `object` source.
  const SYSMON = '{"EventID":1,"Computer":"ws-0142","Image":"C:\\\\Windows\\\\cmd.exe"}';
  const WRAPPED = '{"message":"Process Create: ...","EventID":1,"Computer":"ws-0142"}';
  it.each([
    [
      'a string',
      '"Oct 25 14:03:12 h sshd[1]: x"',
      'Oct 25 14:03:12 h sshd[1]: x',
      'Oct 25 14:03:12 h sshd[1]: x',
    ],
    ['a string with a newline', '"multi\\nline"', 'multi line', 'multi line'],
    // The line breaks at its end are where it ends, and no space after it (unseen review, R11).
    ['a string that ends with a line break', '"multi\\nline\\r\\n"', 'multi line', 'multi line'],
    [
      'an object whose message ends with a line break',
      '{"message":"Process Create: ...\\n"}',
      'Process Create: ...',
      '{"message":"Process Create: ...\\n"}',
    ],
    ['a string holding JSON', JSON.stringify(SYSMON), SYSMON, SYSMON],
    ['an object with a message', WRAPPED, 'Process Create: ...', WRAPPED],
    ['an object without a message', SYSMON, 'no message in object', SYSMON],
    [
      'an object whose message is not a string',
      '{"message":42}',
      'no message in object',
      '{"message":42}',
    ],
    [
      'an object with a blank message',
      '{"message":"  "}',
      'no message in object',
      '{"message":"  "}',
    ],
    ['a blank string', '"   "', 'invalid NDJSON line', 'invalid NDJSON line'],
    ['a number', '42', 'invalid NDJSON line', 'invalid NDJSON line'],
    ['an array', '[{"message":"x"}]', 'invalid NDJSON line', 'invalid NDJSON line'],
    ['null', 'null', 'invalid NDJSON line', 'invalid NDJSON line'],
    ['a boolean', 'true', 'invalid NDJSON line', 'invalid NDJSON line'],
    ['text that is not JSON', 'not json', 'invalid NDJSON line', 'invalid NDJSON line'],
    ['a truncated object', '{"message":"x"', 'invalid NDJSON line', 'invalid NDJSON line'],
  ])('%s: for a line source and an object source', (_name, value, forLine, forObject) => {
    const reasons = new Set(['invalid NDJSON line', 'no message in object']);
    for (const [input, expected] of [
      ['line', forLine],
      ['object', forObject],
    ] as const) {
      const decoded = decodeBody(`${value}\n`, 'ndjson', input);
      if (reasons.has(expected)) {
        expect(decoded, input).toEqual({
          lines: [''],
          rejections: [{ line: 1, reason: expected, text: value }],
        });
      } else {
        expect(decoded, input).toEqual({ lines: [expected], rejections: [] });
      }
    }
  });

  it('rejects invalid NDJSON lines but keeps line numbers', () => {
    const decoded = decodeBody('"ok"\nnot json\n42\n[1]\nnull\n"   "\n"ok"', 'ndjson', 'line');
    expect(decoded.lines).toEqual(['ok', '', '', '', '', '', 'ok']);
    expect(decoded.rejections.map((r) => r.line)).toEqual([2, 3, 4, 5, 6]);
    expect(decoded.rejections.every((r) => r.reason === 'invalid NDJSON line')).toBe(true);
  });

  it('says from which file a line comes, when who sends it does (S68)', () => {
    const body = [
      { file: '/var/log/nginx/blog.access.log', message: 'a' },
      { message: 'b' },
      { file: '/var/log/nginx/shop.access.log', message: ' ' },
      { file: 7, message: 'c' },
      { file: '', message: 'd' },
      { file: `/${'x'.repeat(1_024)}`, message: 'e' },
      { file: '/srv/f.log', message: 'f' },
    ].map((record) => JSON.stringify(record));
    const { lines, files, rejections } = decodeBody(body.join('\n'), 'ndjson', 'line');
    expect(lines).toEqual(['a', 'b', '', 'c', 'd', 'e', 'f']);
    expect(rejections.map(({ line }) => line)).toEqual([3]);
    expect(lines.map((_, n) => files?.[n])).toEqual([
      '/var/log/nginx/blog.access.log',
      ...Array.from({ length: 5 }, () => undefined),
      '/srv/f.log',
    ]);
    // An object source reads the whole object, and what is in it is of its log.
    expect(decodeBody(body[0] ?? '', 'ndjson', 'object')).not.toHaveProperty('files');
  });

  it('keeps blank lines blank, without a rejection', () => {
    expect(decodeBody('"a"\n\n  \n"b"', 'ndjson', 'line')).toEqual({
      lines: ['a', '', '', 'b'],
      rejections: [],
    });
  });
});

/** S69: how long a delivery is, is not only up to who sends it. */
describe('a delivery that is long', () => {
  /** What is taken of a body that comes in pieces of so many characters. */
  const taken = (body: string, format: 'text' | 'ndjson' = 'text', piece = 65_536) => {
    const reader = new DeliveryReader(format, 'line');
    for (let at = 0; at < body.length; at += piece) reader.push(body.slice(at, at + piece));
    return reader.end();
  };

  it('is the same in one piece and in many', () => {
    const body = '"a"\n\n{"message":"b","file":"/f"}\nnot json\n"c"\n';
    const whole = decodeBody(body, 'ndjson', 'line');
    expect(whole.lines).toEqual(['a', '', 'b', '', 'c']);
    for (const piece of [1, 2, 3, 7, 1_000]) expect(taken(body, 'ndjson', piece)).toEqual(whole);
  });

  it('has each line read up to where one may go, and goes on with the next', () => {
    const long = 'x'.repeat(MAX_DELIVERY_LINE + 100_000);
    const { lines, rejections } = taken(`before\n${long}\nafter\n`);
    expect(lines.map((line) => line.length)).toEqual([6, MAX_DELIVERY_LINE, 5]);
    expect(lines[2]).toBe('after');
    expect(rejections).toEqual([]);
  });

  it('keeps what came of a JSON that was cut, for a source of lines and for one of objects', () => {
    const file = '/var/log/caddy/access.log';
    const long = JSON.stringify({ file, message: 'é'.repeat(MAX_DELIVERY_LINE) });
    const body = `${long}\n"after"\n`;
    const line = taken(body, 'ndjson');
    const before = JSON.stringify({ file, message: '' }).length - '"}'.length;
    expect(line.lines.map((text) => text.length)).toEqual([MAX_DELIVERY_LINE - before, 5]);
    expect(line.files).toEqual([file]);
    expect(line.rejections).toEqual([]);

    const object = decodeBody(body, 'ndjson', 'object');
    expect(JSON.parse(object.lines[0] ?? '')).toEqual({ file, message: line.lines[0] });
    expect(object.lines[1]).toBe('after');
  });

  it('says how many lines did not fit, and which was the first', () => {
    const line = 'x'.repeat(1_000 - LINE_COST);
    const fit = Math.floor(MAX_DELIVERY / 1_000);
    const { lines, rejections } = taken(`${`${line}\n`.repeat(fit + 5)}\n\nlast`);
    expect(lines).toHaveLength(fit);
    // Nobody wrote anything in the two that are empty.
    expect(rejections).toEqual([{ line: fit + 1, reason: TOO_LONG_REASON, text: line, lines: 6 }]);
    expect(linesOf(rejections)).toBe(6);
  });

  it('does not hold an endless number of empty lines', () => {
    const { lines, rejections } = taken('\n'.repeat(1_000_000));
    expect(lines).toHaveLength(MAX_DELIVERY / LINE_COST);
    expect(rejections).toEqual([]);
  });

  it('says that there was more when nobody read the end of it', () => {
    const reader = new DeliveryReader('ndjson', 'line');
    reader.push('"a"\n"b');
    expect(reader.end(false)).toEqual({
      lines: ['a', 'b'],
      rejections: [{ line: 3, reason: TOO_LONG_REASON, text: '', lines: 1 }],
    });
  });

  it('tells how much it holds with each line, and stops when it is told to', () => {
    const held: number[] = [];
    const reader = new DeliveryReader('text', 'line', (cost) => {
      if (held.length === 2) throw new Error('no room');
      held.push(cost);
    });
    reader.push('abc\n\nd');
    expect(held).toEqual([3 + LINE_COST, LINE_COST]);
    expect(() => reader.push('\n')).toThrow('no room');
  });
});

describe('mergeRejections', () => {
  const summary: IngestSummary = {
    accepted: 1,
    rejected: 2,
    rejections: [
      { line: 1, reason: 'a' },
      { line: 5, reason: 'b' },
    ],
    alertsCreated: 0,
    alertsUpdated: 0,
    durationMs: 1,
    pending: 0,
    late: 0,
    period: null,
  };

  it('adds counts and keeps samples in line order, capped', () => {
    const merged = mergeRejections(summary, [{ line: 3, reason: 'invalid NDJSON line' }], 2);
    expect(merged.rejected).toBe(3);
    expect(merged.rejections).toEqual([
      { line: 1, reason: 'a' },
      { line: 3, reason: 'invalid NDJSON line' },
    ]);
  });

  it('returns the summary unchanged without extra rejections', () => {
    expect(mergeRejections(summary, [], 20)).toBe(summary);
  });
});

async function collect(chunks: Array<Buffer | string>, max?: number): Promise<string[]> {
  const out: string[] = [];
  for await (const line of readLines(Readable.from(chunks), max)) out.push(line);
  return out;
}

describe('readLines', () => {
  it('reassembles lines split across chunks', async () => {
    expect(await collect(['ab', 'c\nde', 'f\n', 'g'])).toEqual(['abc', 'def', 'g']);
  });

  it('keeps empty lines and drops nothing at the end', async () => {
    expect(await collect(['a\n\nb\n'])).toEqual(['a', '', 'b']);
  });

  it('ends a line at the line end of Windows too', async () => {
    expect(await collect(['a\r', '\nb\r\n\r\n', 'c\rd\r'])).toEqual(['a', 'b', '', 'c\rd']);
  });

  it('decodes UTF-8 characters split across chunks', async () => {
    const bytes = Buffer.from('ñandú\n', 'utf8');
    expect(await collect([bytes.subarray(0, 2), bytes.subarray(2, 5), bytes.subarray(5)])).toEqual([
      'ñandú',
    ]);
  });

  it('caps very long lines without buffering them', async () => {
    const lines = await collect(['x'.repeat(10), 'y'.repeat(10), '\nnext\n'], 15);
    expect(lines).toEqual([`${'x'.repeat(10)}${'y'.repeat(5)}`, 'next']);
  });
});
