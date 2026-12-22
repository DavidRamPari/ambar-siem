import { v7 as uuidv7, validate, version } from 'uuid';
import { describe, expect, it } from 'vitest';
import {
  createEventIds,
  firstIdOf,
  idTime,
  MAX_IDS_AHEAD_MS,
} from '../../src/pipeline/event-ids.js';

const T0 = Date.parse('2026-12-22T10:00:00Z');

/** A clock the test moves. */
function clockAt(ms: number) {
  const clock = { ms };
  return { clock, now: () => clock.ms };
}

describe('the time of an id', () => {
  it('is the millisecond it was made, and its first id is not greater than any of it', () => {
    const id = uuidv7({ msecs: T0 + 123 });
    expect(idTime(id)).toBe(T0 + 123);
    expect(idTime(firstIdOf(T0 + 123))).toBe(T0 + 123);
    expect(firstIdOf(T0 + 123) <= id).toBe(true);
    expect(firstIdOf(T0 + 124) > id).toBe(true);
  });

  it('starts at the beginning of the ids for a time before 1970', () => {
    expect(firstIdOf(-5)).toBe('00000000-0000-0000-0000-000000000000');
  });
});

describe('event ids', () => {
  it('are UUIDv7 of the current millisecond that only grow, also within it', () => {
    const { clock, now } = clockAt(T0);
    const ids = createEventIds(now);
    const made: string[] = [];
    for (let i = 0; i < 3000; i += 1) {
      if (i % 1000 === 999) clock.ms += 1;
      made.push(ids.next());
    }
    expect(made.every((id) => validate(id) && version(id) === 7)).toBe(true);
    expect(made).toEqual([...made].sort());
    expect(new Set(made).size).toBe(made.length);
    expect(idTime(made[0] ?? '')).toBe(T0);
    expect(idTime(made.at(-1) ?? '')).toBe(T0 + 3);
  });

  it('keep growing while the clock is set back by less than a day', () => {
    const { clock, now } = clockAt(T0);
    const ids = createEventIds(now);
    const before = ids.next();
    clock.ms -= MAX_IDS_AHEAD_MS - 1000;
    const after = ids.next();
    expect(after > before).toBe(true);
    expect(idTime(after)).toBe(T0);
  });

  it('go on after the ids of another run, whose clock was ahead', () => {
    const ids = createEventIds(() => T0);
    const last = uuidv7({ msecs: T0 + 90 * 60_000 });
    expect(ids.startAfter(last)).toBe(90 * 60_000);
    const made = [ids.next(), ids.next()];
    expect([last, ...made]).toEqual([last, ...made].sort());
  });

  it('ignore an older id and one of the same clock', () => {
    const ids = createEventIds(() => T0);
    expect(ids.startAfter(uuidv7({ msecs: T0 - 5000 }))).toBe(0);
    expect(idTime(ids.next())).toBe(T0);
  });

  it('do not follow a clock that was more than a day ahead, and say how far it was', () => {
    const { clock, now } = clockAt(T0);
    const ids = createEventIds(now);
    const wrong = uuidv7({ msecs: T0 + 10 * 365 * 24 * 60 * 60_000 });
    expect(ids.startAfter(wrong)).toBe(10 * 365 * 24 * 60 * 60_000);
    expect(idTime(ids.next())).toBe(T0);
    // Nor its own past: a jump ahead for a moment does not date every later event wrong.
    clock.ms = T0 + 400 * 24 * 60 * 60_000;
    ids.next();
    clock.ms = T0 + 1;
    expect(idTime(ids.next())).toBe(T0 + 1);
  });

  it('go on in the next millisecond when one has no numbers left', () => {
    const ids = createEventIds(
      () => T0,
      () => 0xfffffffe,
    );
    const made = [ids.next(), ids.next(), ids.next(), ids.next()];
    expect(made.map(idTime)).toEqual([T0, T0, T0 + 1, T0 + 1]);
    expect(made).toEqual([...made].sort());
  });
});
