/** Weeks and files of the reports (S35). */
import { describe, expect, it } from 'vitest';
import {
  addDays,
  evidenceFileName,
  mondayOf,
  weekReportQuerySchema,
  weekSchema,
} from '../src/reports.js';

describe('weeks', () => {
  it.each([
    ['2026-12-14', '2026-12-14'],
    ['2026-12-15', '2026-12-14'],
    ['2026-12-20', '2026-12-14'],
    ['2026-12-21', '2026-12-21'],
    // Across a year, and across the day that only some have.
    ['2027-01-03', '2026-12-28'],
    ['2028-03-01', '2028-02-28'],
  ])('the Monday of %s is %s', (day, monday) => {
    expect(mondayOf(day)).toBe(monday);
    expect(weekSchema.parse(monday)).toBe(monday);
  });

  it('goes some days forward or back', () => {
    expect(addDays('2026-12-28', 7)).toBe('2027-01-04');
    expect(addDays('2028-03-01', -1)).toBe('2028-02-29');
    expect(addDays('2026-12-28', 0)).toBe('2026-12-28');
  });

  it.each(['2026-12-15', '2026-02-30', '1999-12-27', '2100-01-04', '2026-12-14T00:00:00Z', ''])(
    'does not take %j for a week',
    (week) => {
      expect(weekSchema.safeParse(week).success).toBe(false);
    },
  );

  it('is asked with a place that this machine knows, in English unless another is said', () => {
    const asked = { week: '2026-12-14', timeZone: 'America/Lima' };
    expect(weekReportQuerySchema.parse(asked)).toEqual({ ...asked, lang: 'en' });
    expect(weekReportQuerySchema.safeParse({ ...asked, timeZone: 'Lima' }).success).toBe(false);
  });
});

it('the file of evidence has the number of its case', () => {
  expect(evidenceFileName(14)).toBe('case-14-evidence.ndjson');
});
