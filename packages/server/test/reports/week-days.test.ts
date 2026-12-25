/** When the days of a week begin, where the reader is (S35). */
import { describe, expect, it } from 'vitest';
import { daysOfWeek, startOfDay } from '../../src/reports/week-days.js';

const start = (day: string, timeZone: string) => startOfDay(day, timeZone).toISOString();

describe('startOfDay', () => {
  it.each([
    ['UTC', '2026-12-14T00:00:00.000Z'],
    ['America/Lima', '2026-12-14T05:00:00.000Z'],
    ['Asia/Kolkata', '2026-12-13T18:30:00.000Z'],
    ['Asia/Kathmandu', '2026-12-13T18:15:00.000Z'],
    // The furthest from UTC, on each side.
    ['Pacific/Kiritimati', '2026-12-13T10:00:00.000Z'],
    ['Pacific/Pago_Pago', '2026-12-14T11:00:00.000Z'],
  ])('is midnight in %s', (timeZone, at) => {
    expect(start('2026-12-14', timeZone)).toBe(at);
  });

  it('is the first moment there is of a day that begins at one', () => {
    // In Chile the clocks went from 23:59 to 01:00 on 6 September 2026.
    expect(start('2026-09-06', 'America/Santiago')).toBe('2026-09-06T04:00:00.000Z');
    expect(start('2026-09-07', 'America/Santiago')).toBe('2026-09-07T03:00:00.000Z');
  });
});

describe('daysOfWeek', () => {
  it('has seven days, and knows when it ends and when the one before began', () => {
    const { before, days, to } = daysOfWeek('2026-12-14', 'America/Lima');
    expect(before.toISOString()).toBe('2026-12-07T05:00:00.000Z');
    expect(days.map(({ day }) => day)).toEqual([
      '2026-12-14',
      '2026-12-15',
      '2026-12-16',
      '2026-12-17',
      '2026-12-18',
      '2026-12-19',
      '2026-12-20',
    ]);
    expect(days[6]?.from.toISOString()).toBe('2026-12-20T05:00:00.000Z');
    expect(to.toISOString()).toBe('2026-12-21T05:00:00.000Z');
  });

  it('is an hour shorter or longer when the clocks change', () => {
    const hours = (monday: string) => {
      const { days, to } = daysOfWeek(monday, 'Europe/Madrid');
      return (to.getTime() - (days[0]?.from.getTime() ?? 0)) / 3_600_000;
    };
    expect(hours('2026-03-23')).toBe(7 * 24 - 1);
    expect(hours('2026-10-19')).toBe(7 * 24 + 1);
    expect(hours('2026-12-14')).toBe(7 * 24);
  });
});
