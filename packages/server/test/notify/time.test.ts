/** When somebody is told (S34): working hours, where the destination is, and the daily summary. */
import { LEVELS, type DestinationRules } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { isTimeToTell, retryAfter } from '../../src/notify/index.js';
import { inWorkingHours, localTime, summaryDue, whenTold } from '../../src/notify/time.js';

const LIMA = 'America/Lima';
const rules = (change: Partial<DestinationRules> = {}): DestinationRules => ({
  level: 'high',
  hours: { days: [1, 2, 3, 4, 5], from: '09:00', to: '18:00', outside: 'critical' },
  cases: false,
  summaryAt: null,
  summaryOf: 'day',
  timeZone: LIMA,
  ...change,
});
const utc = (text: string) => new Date(`${text}Z`);

describe('the clock where a destination is', () => {
  it('says the day, the day of the week and the time', () => {
    // In Lima it is still Thursday.
    expect(localTime(utc('2026-12-25T03:30'), LIMA)).toEqual({
      day: '2026-12-24',
      weekday: 4,
      time: '22:30',
    });
    expect(localTime(utc('2026-12-27T00:05'), 'UTC')).toEqual({
      day: '2026-12-27',
      weekday: 7,
      time: '00:05',
    });
  });

  it('goes with the changes of the hour', () => {
    // Madrid went back from 03:00 to 02:00 on 25 October 2026.
    const at = (text: string) => localTime(utc(text), 'Europe/Madrid').time;
    expect([at('2026-10-25T00:30'), at('2026-10-25T01:30')]).toEqual(['02:30', '02:30']);
    const early = rules({
      timeZone: 'Europe/Madrid',
      hours: { days: [7], from: '03:00', to: '04:00', outside: null },
    });
    expect(inWorkingHours(early, utc('2026-10-25T01:59'))).toBe(false);
    expect(inWorkingHours(early, utc('2026-10-25T02:00'))).toBe(true);
  });
});

describe('the working hours', () => {
  it('begin at their first minute and end before their last one', () => {
    const at = (text: string) => inWorkingHours(rules(), utc(text));
    expect(at('2026-12-24T13:59')).toBe(false); // 08:59 on Thursday.
    expect(at('2026-12-24T14:00')).toBe(true);
    expect(at('2026-12-24T22:59')).toBe(true);
    expect(at('2026-12-24T23:00')).toBe(false); // 18:00.
    expect(at('2026-12-26T16:00')).toBe(false); // Saturday.
    expect(inWorkingHours(rules({ hours: null }), utc('2026-12-26T06:00'))).toBe(true);
  });

  it('decide which alerts are told, and when', () => {
    const told = (change: Partial<DestinationRules>, working: boolean) =>
      Object.fromEntries(
        LEVELS.map((level) => [level, whenTold(rules(change), level, working)] as const),
      );
    const never = { informational: 'never', low: 'never', medium: 'never' };
    expect(told({}, true)).toEqual({ ...never, high: 'now', critical: 'now' });
    // What is not told at night is told in the morning, and not forgotten.
    expect(told({}, false)).toEqual({ ...never, high: 'later', critical: 'now' });
    const quiet = { days: [1], from: '09:00', to: '18:00', outside: null };
    expect(told({ hours: quiet }, false)).toEqual({ ...never, high: 'later', critical: 'later' });
    // Somebody can want only what happens at night.
    expect(told({ level: null }, true)).toEqual({ ...never, high: 'never', critical: 'never' });
    expect(told({ level: null }, false)).toEqual({ ...never, high: 'never', critical: 'now' });
  });
});

describe('the summary of the day', () => {
  const due = (last: string | null, text: string) =>
    summaryDue(rules({ summaryAt: '08:00' }), last, utc(text));

  it('is made once, at its time or when the server is back', () => {
    expect(due('2026-12-23', '2026-12-24T12:59')).toBeNull(); // 07:59.
    expect(due('2026-12-23', '2026-12-24T13:00')).toBe('2026-12-24');
    expect(due('2026-12-24', '2026-12-24T13:00')).toBeNull();
    expect(due('2026-12-23', '2026-12-24T18:59')).toBe('2026-12-24'); // 13:59.
    // In the afternoon the one of the morning says nothing any more.
    expect(due('2026-12-23', '2026-12-24T19:01')).toBeNull();
    expect(due('2026-12-24', '2026-12-25T13:00')).toBe('2026-12-25');
    expect(summaryDue(rules(), null, utc('2026-12-24T13:00'))).toBeNull();
  });
});

describe('the summary of the week', () => {
  const weekly = rules({ summaryAt: '08:00', summaryOf: 'week' });
  const due = (last: string | null, text: string) => summaryDue(weekly, last, utc(text));

  it('is made on Mondays, once', () => {
    expect(due('2026-12-21', '2026-12-28T12:59')).toBeNull(); // Monday, 07:59.
    expect(due('2026-12-21', '2026-12-28T13:00')).toBe('2026-12-28');
    expect(due('2026-12-28', '2026-12-28T13:00')).toBeNull();
    expect(due('2026-12-28', '2027-01-03T23:00')).toBeNull(); // The Sunday after.
    expect(due('2026-12-28', '2027-01-04T13:00')).toBe('2027-01-04');
  });

  it('is made on another day when the server was off on Monday', () => {
    expect(due('2026-12-21', '2026-12-30T05:30')).toBe('2026-12-28'); // Wednesday, 00:30.
    // Off for a month: only the last week is told.
    expect(due('2026-11-30', '2026-12-30T05:30')).toBe('2026-12-28');
  });

  it('does not come at once to whoever had the one of the day', () => {
    // The last one of the days was on Thursday, after the Monday of that week.
    expect(due('2026-12-24', '2026-12-25T13:00')).toBeNull();
    expect(due('2026-12-24', '2026-12-28T13:00')).toBe('2026-12-28');
  });
});

describe('how long something waits', () => {
  const now = utc('2026-12-24T12:00');
  const ago = (seconds: number) => new Date(now.getTime() - seconds * 1000);

  it('gathers what comes together, for longer while messages go one after another', () => {
    const tell = (oldest: number | null, critical: number | null, sent: number | null) =>
      isTimeToTell(
        {
          oldest: oldest === null ? null : ago(oldest),
          critical: critical === null ? null : ago(critical),
        },
        sent === null ? null : ago(sent).toISOString(),
        now,
      );
    expect(tell(null, null, null)).toBe(false);
    expect([tell(9, null, null), tell(10, null, null)]).toEqual([false, true]);
    // Something went out five minutes ago.
    expect([tell(60, null, 300), tell(120, null, 300)]).toEqual([false, true]);
    expect(tell(60, 10, 300)).toBe(true);
    expect(tell(10, null, 11 * 60)).toBe(true);
  });

  it('tries again later and later, but always again', () => {
    const minutes = [1, 2, 3, 4, 5, 6, 7, 8, 500].map((n) => retryAfter(n) / 60_000);
    expect(minutes).toEqual([0.5, 1, 2, 5, 10, 20, 30, 30, 30]);
  });
});
