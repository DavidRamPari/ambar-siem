import { describe, expect, it } from 'vitest';
import type { LoadStep } from '../../src/capacity/load.js';
import type { SearchResult, StatementPlan, Storage } from '../../src/capacity/measure.js';
import {
  capacityMarkdown,
  describePlan,
  formatBytes,
  formatMs,
  mergeSteps,
} from '../../src/capacity/report.js';

const step = (events: number, seconds: number): LoadStep => ({
  events,
  alerts: 1,
  seconds,
  storeSeconds: seconds / 2,
});

const plan = (overrides: Partial<StatementPlan> = {}): StatementPlan => ({
  scans: ['Index Scan events_ts_idx'],
  days: 0,
  discarded: 0,
  pages: 12,
  ms: 1,
  ...overrides,
});

const storage: Storage = {
  events: 2_000_000,
  alerts: 700,
  tableBytes: 3_000_000_000,
  toastBytes: 500_000_000,
  totalBytes: 4_000_000_000,
  indexes: [{ name: 'events_message_fts', bytes: 500_000_000 }],
  sources: [
    { source: 'sysmon', events: 20_000, rowBytes: 4096, messageBytes: 1800, fieldsBytes: 2100 },
  ],
};

const search: SearchResult = {
  id: 'events-24h',
  label: 'Events, last 24 hours',
  firstMs: 12.4,
  medianMs: 3.21,
  slowestMs: 1530,
  statements: [plan({ discarded: 41_220 })],
};

describe('formats', () => {
  it('writes sizes in decimal units and times with the precision that matters', () => {
    expect([999_400, 431_000_000, 2_140_000_000].map(formatBytes)).toEqual([
      '999 kB',
      '431 MB',
      '2.14 GB',
    ]);
    expect([0.84, 9.96, 42.4, 3100].map(formatMs)).toEqual([
      '0.8 ms',
      '10.0 ms',
      '42 ms',
      '3.10 s',
    ]);
  });
});

describe('mergeSteps', () => {
  it('keeps every event in stretches of about the same size', () => {
    const merged = mergeSteps(
      Array.from({ length: 30 }, () => step(100, 1)),
      5,
    );
    expect(merged.map((s) => s.events)).toEqual([600, 600, 600, 600, 600]);
    expect(merged.reduce((sum, s) => sum + s.seconds, 0)).toBe(30);
  });

  it('gives fewer stretches than asked when there are fewer days', () => {
    expect(mergeSteps([step(10, 1), step(10, 1)], 5).map((s) => s.events)).toEqual([10, 10]);
    expect(mergeSteps([], 5)).toEqual([]);
  });
});

describe('describePlan', () => {
  it('tells how the slowest statement finds its rows and what it reads in vain', () => {
    expect(describePlan([plan(), plan({ ms: 9, discarded: 41_220, pages: 5_000 })])).toBe(
      'Index Scan `events_ts_idx`, 41,220 rows read and discarded, 5,000 pages',
    );
    expect(describePlan([plan({ days: 1 })])).toBe('Index Scan `events_ts_idx`, 1 day, 12 pages');
    expect(describePlan([plan({ days: 31 })])).toBe(
      'Index Scan `events_ts_idx`, 31 days, 12 pages',
    );
    expect(describePlan([])).toBe('');
  });
});

describe('capacityMarkdown', () => {
  it('puts every number next to what it was measured on', () => {
    const text = capacityMarkdown({
      machine: '2 CPU (test), 8 GiB of memory',
      versions: 'PostgreSQL 16.15, Node v22',
      settings: { shared_buffers: '128MB' },
      load: { days: 2, sites: 1, seed: 42, steps: [step(1_000_000, 100), step(1_000_000, 200)] },
      storage,
      searches: [search],
    });
    expect(text).toContain('2 days of 1 site (seed 42), 2,000,000 events and 700 alerts');
    expect(text).toContain('| 0 to 1,000,000 | 10,000 | 20,000 | 50% |');
    expect(text).toContain('| 1,000,000 to 2,000,000 | 5,000 | 10,000 | 50% |');
    expect(text).toContain('| `events_message_fts` | 500 MB | 250 MB | 12.5% |');
    expect(text).toContain('| `sysmon` | 20,000 | 4,096 B | 1,800 B | 2,100 B |');
    expect(text).toContain('| Events, last 24 hours | 12 ms | 3.2 ms | 1.53 s |');
  });

  it('leaves the ingest table out when nothing was loaded', () => {
    const text = capacityMarkdown({
      machine: 'm',
      versions: 'v',
      settings: {},
      load: null,
      storage,
      searches: [],
    });
    expect(text).toContain('an existing database');
    expect(text).not.toContain('### Ingest');
  });
});
