/**
 * Counts by step of time, for the charts (ARCHITECTURE §9). The steps are aligned to the
 * clock of who reads them, and only those that have something are there; the dashboard fills
 * the gaps (S3-03).
 */
import type { Bucket } from '@centinela/shared';
import { toCount, type SqlParams } from './sql.js';

const INTERVALS: Readonly<Record<Bucket, string>> = {
  '5m': '5 minutes',
  '1h': '1 hour',
  '1d': '1 day',
};

export interface Steps {
  readonly bucket: Bucket;
  /** Minutes the reader's clock is ahead of UTC. */
  readonly utcOffset: number;
}

/** Where the step that `time` belongs to begins: aligned to a midnight of the reader. */
export function stepOf(time: string, { bucket, utcOffset }: Steps, params: SqlParams): string {
  // Worked out here once: PostgreSQL would do it again for every row.
  const midnight = new Date(-utcOffset * 60_000);
  return `date_bin(${params.add(INTERVALS[bucket])}::interval, ${time}, ${params.add(midnight)}::timestamptz)`;
}

const LENGTHS_MS: Readonly<Record<Bucket, number>> = {
  '5m': 5 * 60_000,
  '1h': 60 * 60_000,
  '1d': 24 * 60 * 60_000,
};

/** The same for a time in epoch milliseconds that is not in the database. */
export function stepOfTime(ms: number, { bucket, utcOffset }: Steps): number {
  const ahead = utcOffset * 60_000;
  return Math.floor((ms + ahead) / LENGTHS_MS[bucket]) * LENGTHS_MS[bucket] - ahead;
}

export interface SeriesRow {
  t: Date;
  count: string;
}

export const toSeries = (rows: readonly SeriesRow[]) =>
  rows.map((row) => ({ t: row.t.toISOString(), count: toCount(row.count) }));
