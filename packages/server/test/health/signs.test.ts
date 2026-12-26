/** What is wrong with Ámbar itself, from numbers (S46, ARCHITECTURE §7.7). */
import { describe, expect, it } from 'vitest';
import {
  copiesProblem,
  createRefusals,
  createUnread,
  daysLeft,
  isDiskLow,
  lateHosts,
  readSign,
  signOfLate,
  signOfUnread,
  type CopyRow,
  type StreamCount,
} from '../../src/health/signs.js';
import type { SenderState } from '../../src/pipeline/index.js';

const GB = 1e9;
const none = { days: null, maxBytes: null };

describe('the disk', () => {
  it('is low with little room, or when it will not last a week', () => {
    const disk = (free: number, total: number, left: number | null, reserve = 0) =>
      isDiskLow({ free: free * GB, total: total * GB, daysLeft: left }, reserve * GB);
    expect(disk(40, 100, null)).toBe(false);
    expect(disk(4.9, 100, null)).toBe(true);
    // Of a small disk a share says little: PostgreSQL alone writes about a gigabyte ahead.
    expect(disk(0.9, 10, null)).toBe(true);
    expect(disk(1.1, 10, null)).toBe(false);
    expect(disk(40, 100, 7)).toBe(false);
    expect(disk(40, 100, 6)).toBe(true);
    // Long before there is only what is never used for events (S41).
    expect(disk(2.9, 10, null, 1)).toBe(true);
    expect(disk(3.1, 10, null, 1)).toBe(false);
  });

  it('fills when the database goes on growing as it does', () => {
    const growth = { bytes: 10 * GB, perDay: 2 * GB, days: 5 };
    expect(daysLeft(21 * GB, growth, none)).toBe(10);
    expect(daysLeft(21 * GB, { ...growth, perDay: null }, none)).toBeNull();
    expect(daysLeft(21 * GB, { ...growth, perDay: 0 }, none)).toBeNull();
    expect(daysLeft(21 * GB, { ...growth, perDay: -GB }, none)).toBeNull();
  });

  it('does not when the days that leave make room before', () => {
    const growth = { bytes: 10 * GB, perDay: 2 * GB, days: 5 };
    // Ten days more until it has the fifteen that it keeps: 20 GB, and there are 21.
    expect(daysLeft(21 * GB, growth, { days: 15, maxBytes: null })).toBeNull();
    expect(daysLeft(21 * GB, growth, { days: 16, maxBytes: null })).toBe(10);
    // It has them all already.
    expect(daysLeft(GB, { ...growth, days: 40 }, { days: 30, maxBytes: null })).toBeNull();
    expect(daysLeft(21 * GB, growth, { days: null, maxBytes: 30 * GB })).toBeNull();
    expect(daysLeft(21 * GB, growth, { days: null, maxBytes: 32 * GB })).toBe(10);
    // Whichever comes first.
    expect(daysLeft(21 * GB, growth, { days: 90, maxBytes: 30 * GB })).toBeNull();
  });
});

describe('those who are told to wait', () => {
  it('count when it goes on for half of ten minutes', () => {
    const refusals = createRefusals();
    for (const refused of [40, 0, 0, 0, 12, 0, 3]) refusals.add(refused);
    expect(refusals.sustained()).toBe(0);
    refusals.add(1);
    expect(refusals.sustained()).toBe(0);
    refusals.add(1);
    expect(refusals.sustained()).toBe(57);
    // The first minute is no longer one of the ten.
    refusals.add(0);
    refusals.add(0);
    expect(refusals.sustained()).toBe(0);
  });
});

const at = (minutes: number) => new Date(Date.UTC(2026, 11, 25, 0, minutes));
const stream = (counts: Partial<StreamCount>): StreamCount => ({
  id: 'one',
  kind: 'token',
  host: 'web-01',
  source: 'nginx_access',
  accepted: 0,
  rejected: 0,
  ...counts,
});

describe('the copies of the database', () => {
  const now = new Date('2026-12-25T12:00:00.000Z');
  const taken = (hoursAgo: number, problem: CopyRow['problem'] = null): CopyRow => ({
    at: new Date(now.getTime() - hoursAgo * 3_600_000),
    problem,
    events: 5,
    bytes: 100,
  });

  it('are right with a good one each day, and where nobody takes them', () => {
    expect(copiesProblem({ last: null, good: null }, now)).toBeNull();
    expect(copiesProblem({ last: taken(9), good: taken(9) }, now)).toBeNull();
    // The machine was off at that hour of the night.
    expect(copiesProblem({ last: taken(35), good: taken(35) }, now)).toBeNull();
  });

  it('are not when the last one was not good, or there is none any more', () => {
    const good = taken(33);
    expect(copiesProblem({ last: taken(9, 'trial'), good }, now)).toEqual({
      why: 'trial',
      goodAt: good.at,
    });
    expect(copiesProblem({ last: taken(9, 'folder'), good: null }, now)).toEqual({
      why: 'folder',
      goodAt: null,
    });
    const old = taken(37);
    expect(copiesProblem({ last: old, good: old }, now)).toEqual({ why: null, goodAt: old.at });
  });
});

describe('lines that nobody can read', () => {
  const senders = new Map<string, SenderState>([
    ['one', { rejection: 'not an access log line', lag: null }],
    ['two', { rejection: 'invalid timestamp', lag: null }],
  ]);

  it('are told by host and source when they are most of the last hour', () => {
    const unread = createUnread();
    // What was lost before the server started is of another hour.
    unread.add(at(0), [stream({ accepted: 10, rejected: 900 })]);
    expect(unread.hosts(senders)).toEqual([]);
    unread.add(at(1), [stream({ accepted: 40, rejected: 929 })]);
    expect(unread.hosts(senders)).toEqual([]);
    unread.add(at(2), [stream({ accepted: 40, rejected: 931 })]);
    expect(unread.hosts(senders)).toEqual([
      {
        host: 'web-01',
        source: 'nginx_access',
        unread: 31,
        lines: 61,
        reason: 'not an access log line',
      },
    ]);
  });

  it('need to be some, and leave when an hour has gone by', () => {
    const unread = createUnread();
    unread.add(at(0), [stream({})]);
    unread.add(at(1), [stream({ rejected: 19 })]);
    expect(unread.hosts(senders)).toEqual([]);
    unread.add(at(2), [stream({ rejected: 20 })]);
    expect(unread.hosts(senders)).toHaveLength(1);
    for (let minute = 3; minute < 67; minute += 1)
      unread.add(at(minute), [stream({ rejected: 20 })]);
    expect(unread.hosts(senders)).toEqual([]);
  });

  it('are added up when a host sends the same log with two tokens', () => {
    const unread = createUnread();
    unread.add(at(0), []);
    unread.add(at(5), [
      stream({ rejected: 15 }),
      stream({ id: 'two', accepted: 5, rejected: 10 }),
      stream({ id: 'three', host: 'web-02', accepted: 90, rejected: 60 }),
      stream({ id: 'four', host: 'web-03', source: 'linux_auth', rejected: 80 }),
    ]);
    expect(unread.hosts(senders)).toEqual([
      { host: 'web-03', source: 'linux_auth', unread: 80, lines: 80, reason: null },
      {
        host: 'web-01',
        source: 'nginx_access',
        unread: 25,
        lines: 30,
        reason: 'invalid timestamp',
      },
    ]);
  });

  it('have a name with the host whole, whatever it has', () => {
    const odd = { host: 'a|b', source: 'linux_auth' };
    expect(readSign(signOfUnread(odd))).toEqual({ name: 'lines_unread', log: odd });
    expect(readSign(signOfLate(odd))).toEqual({ name: 'hosts_late', log: odd });
    expect(readSign('disk_low')).toEqual({ name: 'disk_low', log: null });
  });
});

describe('events that say another hour', () => {
  const SECOND = 1000;
  const lag = (minutes: number, seen = 0): SenderState => ({
    rejection: null,
    lag: { ms: minutes * 60 * SECOND, at: at(seen) },
  });

  it('are of the hosts whose last ones are far from the hour at which they came', () => {
    const streams = [
      stream({ id: 'fine' }),
      stream({ id: 'zone', host: 'db-01', source: 'linux_auth' }),
      stream({ id: 'fast', host: 'pc-07', source: 'windows_event' }),
      stream({ id: 'office', host: 'office', source: 'm365_audit', kind: 'connector' }),
      stream({ id: 'nothing yet', host: 'new' }),
    ];
    const senders = new Map([
      ['fine', lag(14)],
      ['zone', lag(300)],
      ['fast', lag(-20)],
      ['office', lag(90)],
    ]);
    expect(lateHosts(streams, senders, at(1))).toEqual([
      { host: 'db-01', source: 'linux_auth', lagSeconds: 18_000 },
      { host: 'pc-07', source: 'windows_event', lagSeconds: -1200 },
    ]);
  });

  it('count while they come, and once when two tokens bring them', () => {
    const streams = [stream({ id: 'one' }), stream({ id: 'two' })];
    const senders = new Map([
      ['one', lag(40)],
      ['two', lag(60)],
    ]);
    expect(lateHosts(streams, senders, at(10))).toEqual([
      { host: 'web-01', source: 'nginx_access', lagSeconds: 3600 },
    ]);
    expect(lateHosts(streams, senders, at(11))).toEqual([]);
  });
});
