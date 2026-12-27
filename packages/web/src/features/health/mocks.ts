/**
 * How the server of the mock is (S46), used in tests and with VITE_USE_MOCKS=true. What is wrong
 * with it is what the other pages of the mock show: a host that is silent, a connector and a
 * destination that fail. `mockProblems` puts others in their place.
 */
import {
  STATUS_BUCKET_MINUTES,
  STATUS_DAYS,
  STATUS_HOURS,
  type Disk,
  type Status,
  type StatusProblem,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import type { MockDb } from '../../mocks/fixtures/build';
import { mockPeople } from '../auth/account-mocks';
import { mockConnectors } from '../connectors/mocks';
import { mockHosts } from '../hosts/mocks';
import { mockDestinations } from '../notifications/mocks';

const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const GB = 1e9;
const ROOMY: Disk = { free: 171 * GB, total: 250 * GB, daysLeft: null };

let problems: readonly StatusProblem[] | null = null;
let disk: Disk | null = ROOMY;
let empty = false;
let copied = true;

export function resetHealthMock(): void {
  problems = null;
  disk = ROOMY;
  empty = false;
  copied = true;
}

/** A server of which nobody takes copies. */
export function mockNoCopies(): void {
  copied = false;
}

/** What is wrong, instead of what the other pages say. */
export function mockProblems(next: readonly StatusProblem[]): void {
  problems = next;
}

/** A server that was just installed: nothing has arrived and nothing was set (S43). */
export function mockNothingYet(): void {
  empty = true;
  problems = [];
}

export function mockDisk(next: Disk | null): void {
  disk = next;
}

const PASSING: readonly string[] = ['unreachable', 'busy', 'failing'];

function problemsOfTheOthers(): StatusProblem[] {
  const silent = mockHosts().filter(({ status }) => status === 'silent').length;
  const connectors = mockConnectors().filter(({ status }) => status === 'failing');
  // The server says at once what does not pass by itself, and the rest after two minutes: here the
  // destination that is only busy stays in its own page.
  const untold = mockDestinations().filter(
    (one) =>
      one.enabled &&
      one.failingSince !== null &&
      !(one.proven && PASSING.includes(one.error?.code ?? '')),
  );
  return [
    ...(silent > 0 ? [{ code: 'hosts_silent' as const, hosts: silent }] : []),
    ...(connectors.length > 0
      ? [{ code: 'connectors_failing' as const, names: connectors.map(({ name }) => name) }]
      : []),
    ...(untold.length > 0
      ? [{ code: 'notices_stuck' as const, names: untold.map(({ name }) => name) }]
      : []),
  ];
}

/** The size of a database that keeps ninety days and has fifty. */
function sizes(now: number): Status['days'] {
  return Array.from({ length: STATUS_DAYS }, (_, index) => {
    const ago = STATUS_DAYS - 1 - index;
    return {
      day: new Date(now - ago * DAY).toISOString().slice(0, 10),
      bytes: Math.round((4.9 - ago * 0.094 + 0.02 * Math.sin(index)) * GB),
    };
  });
}

export function mockStatus(db: MockDb): Status {
  const now = Date.now();
  const bucket = STATUS_BUCKET_MINUTES * MINUTE;
  const from = now - STATUS_HOURS * 60 * MINUTE;
  const counts = new Map<number, number>();
  for (const { ts } of db.events) {
    const time = Date.parse(ts);
    if (time <= from || time > now) continue;
    const start = Math.floor(time / bucket) * bucket;
    counts.set(start, (counts.get(start) ?? 0) + 1);
  }
  const events = [...counts.values()].reduce((sum, count) => sum + count, 0);
  return {
    at: new Date(now).toISOString(),
    version: '0.4.2',
    startedAt: new Date(now - 12 * DAY - 5 * 60 * MINUTE).toISOString(),
    problems: [...(problems ?? problemsOfTheOthers())],
    ingest: {
      perMinute: events / (STATUS_HOURS * 60),
      events,
      rejected: 3,
      lastAt: empty ? null : new Date(now - MINUTE).toISOString(),
    },
    detection: {
      rules: db.rules.filter(({ enabled }) => enabled).length,
      delayMs: 14_200,
      windowMs: 10_000,
      busy: 0.03,
      waiting: 4,
    },
    database: { bytes: 4.9 * GB, perDay: 94e6, keepDays: 90, keepBytes: null },
    disk,
    copy: copied
      ? {
          at: new Date(now - 5 * 60 * MINUTE).toISOString(),
          events: 17_200_000,
          bytes: 0.31 * GB,
        }
      : null,
    memory: 312e6,
    hours: [...counts]
      .sort(([a], [b]) => a - b)
      .map(([start, count], index) => ({
        at: new Date(start).toISOString(),
        events: count,
        delayMs: 11_000 + ((index * 1_700) % 4_300),
      })),
    days: sizes(now),
    steps: {
      host: !empty,
      notices: !empty && mockDestinations().some(({ enabled, proven }) => enabled && proven),
      noticesAdded: !empty && mockDestinations().some(({ enabled }) => enabled),
      retention: true,
      people: !empty && mockPeople().length > 1,
    },
  };
}

export function createHealthHandlers(getDb: () => MockDb) {
  return [http.get('/api/status', () => HttpResponse.json(mockStatus(getDb())))];
}
