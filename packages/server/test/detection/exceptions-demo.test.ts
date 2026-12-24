/**
 * The demo data against the real rules with exceptions taken at random from its own alerts
 * (S26). An exception takes away the alerts that it names and nothing else: what is left is
 * what there was without them, in the same order, and each one that is gone was counted.
 */
import { join } from 'node:path';
import type { ExceptionCondition, ExceptionKind, NormalizedEvent } from '@centinela/shared';
import { beforeAll, describe, expect, it } from 'vitest';
import { FILE_SOURCES, generate } from '../../../loggen/src/index.js';
import { mulberry32 } from '../../../loggen/src/prng.js';
import { createDetector, type ExceptionInForce } from '../../src/detection/index.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import type { AlertCandidate } from '../../src/pipeline/types.js';

const START_MS = Date.parse('2026-10-20T00:00:00Z');
const RECEIVED_AT = new Date('2026-10-26T00:00:00Z');
/** More of them with `EXCEPTION_DRAWS=300`. */
const DRAWS = Number(process.env['EXCEPTION_DRAWS'] ?? 12);

type Said = ReadonlyMap<string, string>;

let events: NormalizedEvent[];
let byId: Map<string, NormalizedEvent>;
let alone: AlertCandidate[];

function run(exceptions: ExceptionInForce[]) {
  const detector = createDetector({ rulesDir: join(repoRoot, 'rules') });
  detector.setExceptions(exceptions);
  const raised = events.flatMap((event) => detector.process(event));
  raised.push(...detector.flush(new Date(events.at(-1)?.ts ?? START_MS)));
  return { raised, leftOut: detector.takeLeftOut() };
}

beforeAll(() => {
  const parsers = createParserRegistry();
  const { lines } = generate({ seed: 42, days: 3, startMs: START_MS, small: true });
  events = lines.map((line, i): NormalizedEvent => {
    const source = FILE_SOURCES[line.file];
    const context = { source, host: line.host, receivedAt: RECEIVED_AT, timezone: 'UTC' };
    const parsed = parsers.get(source)?.parse(line.text, context);
    if (!parsed?.ok) throw new Error(`unparsed line: ${line.text}`);
    const id = `01930f6e-8a4b-7c2d-9e1f-${i.toString(16).padStart(12, '0')}`;
    return { ...parsed.event, id, ingestedAt: RECEIVED_AT.toISOString() };
  });
  events.sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
  byId = new Map(events.map((event) => [event.id, event]));
  alone = run([]).raised;
}, 120_000);

/** What an exception looks at for an alert, worked out apart from the engine. */
function saidOf(alert: AlertCandidate): Said {
  if (alert.rule.type === 'correlation') {
    const pairs = (alert.groupKey ?? '').split(',').map((pair) => pair.split('='));
    return new Map(pairs.map(([field = '', value = '']) => [field, value]));
  }
  const fields = Object.entries(byId.get(alert.eventIds[0] ?? '')?.fields ?? {});
  return new Map(
    fields.flatMap(([field, value]) => (value === null ? [] : [[field, String(value)]])),
  );
}

/** The same question as the engine's, asked in the plainest way. */
function covers({ ruleId, conditions, until }: ExceptionInForce, alert: AlertCandidate): boolean {
  if (ruleId !== null && ruleId !== alert.rule.id) return false;
  if (Date.parse(alert.silentSince ?? alert.lastSeen) >= until) return false;
  const said = saidOf(alert);
  return conditions.every(({ field, kind, values }) => {
    const text = said.get(field)?.toLowerCase();
    if (text === undefined) return false;
    return values.some((value) => {
      const wanted = value.toLowerCase();
      if (kind === 'is') return text === wanted;
      const at = kind === 'ends' ? text.length - wanted.length : text.indexOf(wanted);
      return at >= 0 && text.slice(at).startsWith(wanted) && (kind !== 'starts' || at === 0);
    });
  });
}

describe('exceptions over the demo data', () => {
  it('has alerts of single events and of correlations to begin with', () => {
    const types = new Set(alone.map((alert) => alert.rule.type));
    expect(types).toEqual(new Set(['sigma', 'correlation']));
    expect(alone.length).toBeGreaterThan(60);
  });

  it.each(Array.from({ length: DRAWS }, (_, i) => i + 1))('draw %d', (seed) => {
    const random = mulberry32(seed);
    const pick = <T>(items: readonly T[]): T => {
      const item = items[Math.floor(random() * items.length)];
      if (item === undefined) throw new Error('nothing to pick');
      return item;
    };
    const condition = (said: Said): ExceptionCondition => {
      const [field, value] = pick([...said]);
      const kind = pick<ExceptionKind>(['is', 'is', 'starts', 'ends', 'contains']);
      const half = Math.ceil(value.length / 2);
      const part = {
        is: value,
        starts: value.slice(0, half),
        ends: value.slice(-half),
        contains: value.slice(Math.floor(half / 2), Math.floor(half / 2) + half),
        network: value,
      }[kind];
      const wanted = random() < 0.5 ? part.toUpperCase() : part;
      return { field, kind, values: random() < 0.3 ? ['nothing says this', wanted] : [wanted] };
    };
    const exceptions = Array.from({ length: 1 + Math.floor(random() * 6) }, (_, i) => {
      const alert = pick(alone);
      const said = saidOf(alert);
      const own: ExceptionInForce = {
        id: `exception ${i}`,
        ruleId: random() < 0.3 ? null : alert.rule.id,
        conditions: Array.from({ length: 1 + Math.floor(random() * 3) }, () => condition(said)),
        until: START_MS + Math.floor(random() * 4 * 24 * 60 * 60 * 1000),
      };
      return own;
    });

    const { raised, leftOut } = run(exceptions);
    const gone = alone.filter((alert) => exceptions.some((one) => covers(one, alert)));
    expect(raised).toEqual(alone.filter((alert) => !gone.includes(alert)));
    expect(leftOut.reduce((sum, { times }) => sum + times, 0)).toBe(gone.length);
    // The last thing that each one left out is one of those that it covers.
    for (const { exceptionId, last } of leftOut) {
      const own = exceptions.find(({ id }) => id === exceptionId);
      const times = gone
        .filter((alert) => own && covers(own, alert))
        .map((alert) => alert.lastSeen);
      expect(times).toContain(last);
    }
  });
});
