/**
 * Correlations against a reference that does it the long way (S24, ARCHITECTURE §6): it keeps
 * every match and goes over all of them again each time. Rules and events are drawn at random,
 * from a seed that a failure names. `CORRELATION_SEEDS` runs more of them.
 */
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createEngine } from '../../src/detection/engine.js';
import type { AlertCandidate } from '../../src/pipeline/types.js';
import { correlationRule, makeEvent, ruleSetFrom, sigmaRule } from './helpers.js';

const SEEDS = Number(process.env['CORRELATION_SEEDS'] ?? 400);

/** mulberry32: small, and the same everywhere. */
function randomFrom(seed: number): () => number {
  let state = seed;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

interface Asked {
  type: string;
  condition?: Record<string, number>;
}

const COUNTS: Record<string, number>[] = [
  { gte: 3 },
  { gt: 1 },
  { lt: 3 },
  { lte: 1 },
  { eq: 2 },
  { neq: 2 },
  { gte: 2, lte: 3 },
  { eq: 0 },
  { lt: 1 },
];
const NUMBERS: Record<string, number>[] = [
  { gt: 20 },
  { gte: 8 },
  { lt: 12 },
  { lte: 7 },
  { gte: 6, lt: 15 },
  { eq: 9 },
];
const ASKED: Asked[] = [
  ...COUNTS.flatMap((condition) => [
    { type: 'event_count', condition },
    { type: 'value_count', condition },
  ]),
  ...NUMBERS.flatMap((condition) => [
    { type: 'value_sum', condition },
    { type: 'value_avg', condition },
    { type: 'value_median', condition },
    { type: 'value_percentile', condition: { ...condition, percentile: 80 } },
  ]),
  { type: 'temporal' },
  { type: 'temporal', condition: { gte: 2 } },
  { type: 'temporal', condition: { eq: 1 } },
  { type: 'temporal', condition: { lt: 2 } },
  { type: 'temporal', condition: { neq: 3 } },
  { type: 'temporal', condition: { eq: 0 } },
  { type: 'temporal_ordered' },
  { type: 'temporal_ordered', condition: { gte: 2 } },
];

const STEPS = ['a', 'b', 'c'];
const TIMESPANS = { '30s': 30_000, '10m': 600_000 };

interface Seen {
  time: number;
  id: string;
  action: string;
  bytes: number | null;
}
interface Found {
  user: string;
  /** What is told apart: when it was last seen and, but for the ordered ones, its events. */
  at: number;
  silence: boolean;
  ids: string[];
}

const holds = (limits: Record<string, number>, n: number) =>
  Object.entries(limits).every(([is, limit]) => {
    if (is === 'gt') return n > limit;
    if (is === 'gte') return n >= limit;
    if (is === 'lt') return n < limit;
    if (is === 'lte') return n <= limit;
    if (is === 'eq') return n === limit;
    return n !== limit;
  });

function percentile(numbers: number[], p: number): number {
  const sorted = [...numbers].sort((a, b) => a - b);
  const place = (p / 100) * (sorted.length - 1);
  const [low, high] = [sorted[Math.floor(place)] ?? NaN, sorted[Math.ceil(place)] ?? NaN];
  return low + (high - low) * (place - Math.floor(place));
}

/**
 * How many of the steps come in their order, trying every choice of them. An event that is
 * several of the steps is only one of those that come one after the other.
 */
function inOrder(actions: string[]): number {
  let most = 0;
  for (let chosen = 0; chosen < 2 ** STEPS.length; chosen += 1) {
    const wanted = STEPS.filter((_, i) => chosen & (1 << i));
    let next = 0;
    for (const action of actions) if (action.includes(wanted[next] ?? '-')) next += 1;
    if (next === wanted.length) most = Math.max(most, next);
  }
  return most;
}

function numberOf({ type, condition }: Asked, matches: readonly Seen[]): number {
  const bytes = matches.map((match) => match.bytes ?? 0);
  const sum = bytes.reduce((a, b) => a + b, 0);
  switch (type) {
    case 'event_count':
      return matches.length;
    case 'value_count':
      return new Set(bytes).size;
    case 'value_sum':
      return sum;
    case 'value_avg':
      return sum / bytes.length;
    case 'value_median':
      return percentile(bytes, 50);
    case 'value_percentile':
      return percentile(bytes, condition?.['percentile'] ?? 50);
    case 'temporal':
      return new Set(matches.flatMap(({ action }) => [...action])).size;
    default:
      return inOrder(matches.map(({ action }) => action));
  }
}

/** What there is to find in the matches of one group, which come in order, until `end`. */
function reference(asked: Asked, matches: readonly Seen[], span: number, end: number) {
  const { percentile: _, ...limits } = asked.condition ?? { gte: STEPS.length };
  const wait = Math.min(60_000, span);
  const meets = (some: readonly Seen[]) => holds(limits, numberOf(asked, some));
  const found: Omit<Found, 'user'>[] = [];
  const ids = (some: readonly Seen[]) => some.map(({ id }) => id);
  const upper = Object.keys(limits).some((key) => key !== 'gt' && key !== 'gte');
  const grows = !['value_avg', 'value_median', 'value_percentile'].includes(asked.type);

  if (grows && !upper) {
    let from = 0;
    matches.forEach(({ time }, i) => {
      const inside = matches.slice(from, i + 1).filter((match) => match.time >= time - span);
      if (!meets(inside)) return;
      // Of each value it has the newest event.
      const kept = inside.filter(
        ({ bytes }, j) =>
          asked.type !== 'value_count' ||
          !inside.slice(j + 1).some((later) => later.bytes === bytes),
      );
      found.push({ at: time, silence: false, ids: ids(kept) });
      from = i + 1;
    });
    return found;
  }

  const counts = ['event_count', 'value_count', 'temporal'].includes(asked.type);
  const nothingMeets = counts && holds(limits, 0);
  const somethingMeets = !counts || [1, 2, 3, 4].some((n) => holds(limits, n));
  if (!somethingMeets) {
    matches.forEach((match, i) => {
      const next = matches[i + 1]?.time ?? Infinity;
      const decided = match.time + span + wait;
      if (decided > end || next < decided) return;
      found.push({ at: match.time + span, silence: true, ids: [match.id] });
    });
    return found;
  }

  for (let i = 0; i < matches.length;) {
    const start = matches[i]?.time ?? 0;
    const inside = matches.filter((match, j) => j >= i && match.time <= start + span);
    i += inside.length;
    if (start + span + wait > end) break;
    if (meets(inside)) {
      found.push({ at: inside.at(-1)?.time ?? 0, silence: false, ids: ids(inside) });
      continue;
    }
    const silent = start + 2 * span + wait;
    if (nothingMeets && silent <= end && (matches[i]?.time ?? Infinity) >= silent) {
      found.push({ at: start + 2 * span, silence: true, ids: ids(inside) });
    }
  }
  return found;
}

interface Drawn {
  asked: Asked;
  span: number;
  end: number;
  events: NormalizedEvent[];
  ruleSet: ReturnType<typeof ruleSetFrom>;
}

function draw(random: () => number): Drawn {
  const pick = <T>(values: readonly T[]): T => {
    const value = values[Math.floor(random() * values.length)];
    if (value === undefined) throw new Error('nothing to pick from');
    return value;
  };
  const asked = pick(ASKED);
  const [timespan, span] = pick(Object.entries(TIMESPANS));
  const field = asked.type.startsWith('value_') ? { field: 'bytes' } : {};
  const ruleSet = ruleSetFrom({
    ...Object.fromEntries(
      STEPS.map((name) => [
        `centinela/${name}.yml`,
        sigmaRule({ name, detection: { s: { 'event.action|contains': name }, condition: 's' } }),
      ]),
    ),
    'correlation/x.yml': correlationRule({
      name: 'x',
      correlation: {
        type: asked.type,
        rules: STEPS,
        'group-by': ['user.name'],
        timespan,
        ...(asked.condition && { condition: { ...asked.condition, ...field } }),
      },
    }),
  });
  let time = Date.parse('2026-10-25T03:00:00Z');
  const events = Array.from({ length: 5 + Math.floor(random() * 60) }, () => {
    // Now and then two at once, and now and then a long time without any.
    const gap = random();
    time += gap < 0.1 ? 0 : Math.floor(span * (gap > 0.93 ? 1 + 2 * random() : 0.3 * random()));
    const bytes = random();
    return makeEvent({
      ts: new Date(time).toISOString(),
      user: pick(['ana', 'ana', 'eva', 'leo']),
      fields: {
        // Some events are two or three of the steps at once.
        'event.action': pick([...STEPS, ...STEPS, 'other', 'other', 'ab', 'bc', 'abc']),
        ...(bytes < 0.9 && { bytes: bytes < 0.05 ? 'none' : Math.floor(bytes * 20) }),
      },
    });
  });
  return { asked, span, end: time + Math.floor(random() * 4 * span), events, ruleSet };
}

const bytesOf = ({ fields }: NormalizedEvent) =>
  typeof fields['bytes'] === 'number' ? fields['bytes'] : null;

function expected({ asked, span, end, events }: Drawn): Found[] {
  const takesPart = (event: NormalizedEvent) => {
    if (!STEPS.some((step) => String(event.fields['event.action']).includes(step))) return false;
    if (asked.type === 'value_count') return event.fields['bytes'] !== undefined;
    return !asked.type.startsWith('value_') || bytesOf(event) !== null;
  };
  return ['ana', 'eva', 'leo'].flatMap((user) => {
    const matches = events
      .filter((event) => event.user === user && takesPart(event))
      .map((event) => ({
        time: Date.parse(event.ts),
        id: event.id,
        action: String(event.fields['event.action']),
        // "none" is a value like the others when they are counted.
        bytes: bytesOf(event) ?? (asked.type === 'value_count' ? -1 : null),
      }));
    return reference(asked, matches, span, end).map((found) => ({ user, ...found }));
  });
}

const foundIn = ({ ruleSet }: Drawn, candidates: readonly AlertCandidate[]): Found[] => {
  const x = ruleSet.rules.find((rule) => rule.meta.name === 'x')?.meta.id;
  return candidates
    .filter((candidate) => candidate.rule.id === x)
    .map(({ groupKey, lastSeen, silentSince, eventIds }) => ({
      user: String(groupKey).replace('user.name=', ''),
      at: Date.parse(lastSeen),
      silence: silentSince !== undefined,
      ids: eventIds,
    }));
};

/** In no particular order. An ordered one says which its events are in its own tests. */
const comparable = (found: readonly Found[], { asked }: Drawn) =>
  found
    .map(({ user, at, silence, ids }) =>
      JSON.stringify([user, at, silence, asked.type === 'temporal_ordered' ? null : ids]),
    )
    .sort();

describe('correlations at random', () => {
  it(`find what the reference finds, in ${SEEDS} draws`, () => {
    let found = 0;
    const kinds = new Set<string>();
    for (let seed = 1; seed <= SEEDS; seed += 1) {
      const drawn = draw(randomFrom(seed));
      const engine = createEngine(drawn.ruleSet);
      const candidates = drawn.events.flatMap((event) => engine.process(event));
      candidates.push(...engine.flush(new Date(drawn.end)));
      const own = foundIn(drawn, candidates);
      const label = `seed ${seed}: ${JSON.stringify(drawn.asked)}`;
      expect(comparable(own, drawn), label).toEqual(comparable(expected(drawn), drawn));
      found += own.length;
      if (own.length > 0) kinds.add(JSON.stringify(drawn.asked));
    }
    // Draws where there is nothing to find would prove nothing.
    expect(found).toBeGreaterThan(SEEDS);
    expect(kinds.size).toBeGreaterThan(ASKED.length * 0.9);
  });

  it('find the same, in the same order, when the server restarts in between', () => {
    for (let seed = 1; seed <= SEEDS; seed += 1) {
      const random = randomFrom(seed);
      const drawn = draw(random);
      const all = createEngine(drawn.ruleSet);
      let some = createEngine(drawn.ruleSet);
      const label = `seed ${seed}: ${JSON.stringify(drawn.asked)}`;
      for (const event of drawn.events) {
        if (random() < 0.2) {
          const saved: unknown = JSON.parse(JSON.stringify(some.snapshot()));
          some = createEngine(drawn.ruleSet);
          some.restore(saved);
          expect(some.snapshot(), label).toEqual(all.snapshot());
        }
        expect(some.process(event), label).toEqual(all.process(event));
      }
      const end = new Date(drawn.end);
      expect(some.flush(end), label).toEqual(all.flush(end));
    }
  });

  it('find the same in three files, whichever goes first, when a match decides (S80)', () => {
    let found = 0;
    for (let seed = 1; seed <= SEEDS; seed += 1) {
      const random = randomFrom(seed);
      const drawn = draw(random);
      if (drawn.ruleSet.correlations[0]?.decidedBy !== 'match') continue;
      // Each one is of later than the one before, by more than a window and what can be late.
      const times = drawn.events.map(({ ts }) => Date.parse(ts));
      const length = Math.max(...times) - Math.min(...times) + drawn.span + 60_001;
      const files = [0, 1, 2].map((file) =>
        drawn.events.map((event, i) => ({
          ...event,
          id: `${event.id}-${file}`,
          ts: new Date((times[i] ?? 0) + file * length).toISOString(),
        })),
      );
      const run = (order: readonly NormalizedEvent[][], restarts: number) => {
        let engine = createEngine(drawn.ruleSet);
        const candidates = order.flat().flatMap((event) => {
          if (random() < restarts) {
            const saved: unknown = JSON.parse(JSON.stringify(engine.snapshot()));
            engine = createEngine(drawn.ruleSet);
            engine.restore(saved);
          }
          return engine.process(event);
        });
        return candidates.map((candidate) => JSON.stringify(candidate)).sort();
      };
      const inOrder = run(files, 0);
      const shuffled = files
        .map((file) => ({ file, place: random() }))
        .sort((a, b) => a.place - b.place)
        .map(({ file }) => file);
      const label = `seed ${seed}: ${JSON.stringify(drawn.asked)}`;
      expect(run(files.toReversed(), 0), label).toEqual(inOrder);
      expect(run(shuffled, 0.05), label).toEqual(inOrder);
      found += inOrder.length;
    }
    expect(found).toBeGreaterThan(SEEDS);
  });

  it('decide the same windows when the events arrive some seconds late', () => {
    for (let seed = 1; seed <= SEEDS; seed += 1) {
      const random = randomFrom(seed);
      const drawn = draw(random);
      const compiled = drawn.ruleSet.correlations[0];
      if (compiled?.decidedBy !== 'window') continue;
      const wait = Math.min(60_000, drawn.span);
      const late = drawn.events
        .map((event) => ({ event, arrives: Date.parse(event.ts) + random() * wait * 0.99 }))
        .sort((a, b) => a.arrives - b.arrives);
      const run = (events: readonly NormalizedEvent[]) => {
        const engine = createEngine(drawn.ruleSet);
        const candidates = events.flatMap((event) => engine.process(event));
        candidates.push(...engine.flush(new Date(drawn.end + 10 * drawn.span)));
        // A silence that is only a little longer than the timespan can be told or not.
        return foundIn(drawn, candidates).filter(({ silence }) => !silence);
      };
      const label = `seed ${seed}: ${JSON.stringify(drawn.asked)}`;
      const sorted = (found: Found[]) => found.map((one) => ({ ...one, ids: one.ids.toSorted() }));
      expect(comparable(sorted(run(late.map(({ event }) => event))), drawn), label).toEqual(
        comparable(sorted(run(drawn.events)), drawn),
      );
    }
  });
});
