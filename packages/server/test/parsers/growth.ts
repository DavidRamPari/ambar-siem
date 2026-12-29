/**
 * Long texts that are made to be slow (S81): a real line of a log with, in the place of one of its
 * words, one or two parts that repeat. What takes the square of a length shows itself with one of
 * them, and nobody sees it by reading. Whoever attacks chooses that text, so four times as long
 * can take four times as long and no more.
 *
 * It measures time, so it is for `npm run fuzz -- --long` and not for the tests.
 */
import type { SourceType } from '@centinela/shared';
import { createParserRegistry } from '../../src/parsers/index.js';
import type { Detector } from '../../src/pipeline/index.js';
import { randomFrom, realLines } from './deformed.js';

const FIRST = ['', 'a', ' ', '/', '=', '"', '\\', '0', '.', '%41', 'a ', '../', '&', '-', '{', '('];
const THEN = [
  ...['a', '0', '.', ':', '/', '\\', '"', '\\"', "'", ' ', '\t', '=', '&', '?', '%', '%41', '%25'],
  ...['%2f', '+', '-', '_', '*', '#', ';', ',', '|', '(', ')', '[', ']', '{', '}', '<', '>'],
  ...['<a>', '/>', '/*', '*/', '/**/', '--', '-- ', '../', './', '//', '/b/..', 'b/../'],
  ...['a=', 'a=b ', 'a="b" ', 'k=v&', 'a,b ', '\\u0041', '\\x41', '&lt;', '&#65;', '1.1.1.1 '],
  ...['::', 'a:', '@', 'a@', '$', '^', '`', '!', 'a: ', '; a=b', 'user=', ' from ', ' for '],
  ...['""', '\\\\"', 'C:\\', '-a ', '/a ', '^a', '\r', '\0', '\u00a0', '\u2028', 'é', '\u{1f600}'],
];
/** The second one ends in what `.` does not take, so that an expression goes back over it all. */
const LAST = ['', 'X\u2028X'];

const SHORT = 7_500;
/** What takes less than this with a text four times as long is not looked at again. */
const NOTICED_MS = 2;
/**
 * How many times each length is measured, and measured again while it seems to be slow. The least
 * of many is the time without the pauses of the machine. Somebody who did something else in it for
 * a moment had a place named that was not slow, so it has to be slow in all of them.
 */
const TIMES = [3, 25, 25, 25] as const;

export interface Growth {
  source: SourceType;
  /** What goes before the text, in its line, and the parts of the text. */
  after: string;
  parts: readonly [string, string, string];
  /** With the short text, with one twice as long and with one four times as long. */
  ms: readonly [number, number, number];
}

interface Place {
  source: SourceType;
  line: string;
  from: number;
  to: number;
}

/** One place of each kind in the real lines: what goes before it, without its numbers. */
function placesOf(): Place[] {
  const places = new Map<string, Place>();
  for (const [source, lines] of realLines()) {
    for (const line of lines) {
      for (const word of line.matchAll(/[^\s"'=:,[\]{}()<>|]+/g)) {
        const from = word.index;
        const before = line.slice(Math.max(0, from - 14), from).replaceAll(/\d+/g, '0');
        const key = `${source} ${before}`;
        if (places.has(key)) continue;
        places.set(key, { source, line, from, to: from + word[0].length });
      }
    }
  }
  return [...places.values()];
}

const repeated = (part: string, length: number): string =>
  part === '' ? '' : part.repeat(Math.ceil(length / part.length));

export function createGrower(seed: number, detector: Detector) {
  const random = randomFrom(seed);
  const oneOf = <T>(list: readonly T[]): T => list[Math.floor(random() * list.length)] as T;
  const places = placesOf();
  const parsers = createParserRegistry();
  const receivedAt = new Date('2026-12-27T00:00:00Z');
  let count = 0;

  function timeOf({ source, line, from, to }: Place, parts: Growth['parts'], length: number) {
    const parser = parsers.get(source);
    if (parser === undefined) throw new Error(`nobody reads ${source}`);
    const [first, then, last] = parts;
    count += 1;
    // Another text each time: what was read once is kept.
    const text =
      count.toString(36) +
      (first === ''
        ? repeated(then, length)
        : repeated(first, length / 2) + repeated(then, length / 2)) +
      last;
    const written = line.startsWith('{') ? JSON.stringify(text).slice(1, -1) : text;
    const whole = line.slice(0, from) + written + line.slice(to);
    const id = `01930f6e-8a4b-7c2d-9e1f-${count.toString(16).padStart(12, '0')}`;
    const began = performance.now();
    const read = parser.parse(whole, { source, host: 'h', timezone: 'UTC', receivedAt });
    if (read.ok) {
      const event = { ...read.event, id, ingestedAt: receivedAt.toISOString() };
      detector.process(event, Date.parse(event.ts));
    }
    return performance.now() - began;
  }

  return {
    places: places.length,
    /** Tries one more; what it is, when its time grows as the square of its length. */
    next(): Growth | null {
      const place = oneOf(places);
      const parts = [oneOf(FIRST), oneOf(THEN), oneOf(LAST)] as const;
      if (timeOf(place, parts, 4 * SHORT) < NOTICED_MS) return null;
      let ms: Growth['ms'] = [0, 0, 0];
      for (const times of TIMES) {
        // One of each length after the other: what slows the machine down for a moment slows the three.
        let [short, twice, long] = [Infinity, Infinity, Infinity];
        for (let n = 0; n < times; n += 1) {
          short = Math.min(short, timeOf(place, parts, SHORT));
          twice = Math.min(twice, timeOf(place, parts, 2 * SHORT));
          long = Math.min(long, timeOf(place, parts, 4 * SHORT));
        }
        // As its length it would be 2 and 4, and as the square of it, 4 and 16.
        if (long < NOTICED_MS || long / twice < 2.8 || long / short < 7) return null;
        ms = [short, twice, long];
      }
      const { source, line, from } = place;
      return { source, after: line.slice(Math.max(0, from - 40), from), parts, ms };
    },
  };
}
