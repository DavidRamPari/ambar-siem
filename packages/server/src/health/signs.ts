/**
 * What is wrong with Ámbar itself (S46, ARCHITECTURE §7.7), from numbers and a clock that is given.
 * Each sign has a name that is written down with the sample of its minute: since when it is there
 * can be told also after the server starts again.
 */
import type { CopyProblem, Disk, Late, Unread } from '@centinela/shared';
import type { RetentionPolicy } from '../db/event-days.js';
import type { SenderState } from '../pipeline/orchestrator.js';
import type { StreamKind } from '../pipeline/types.js';

const MINUTE_MS = 60_000;

// ---- the disk --------------------------------------------------------------------------

/** PostgreSQL stops when its disk is full, and then no event is stored. */
const LOW_SHARE = 0.05;
const LOW_BYTES = 1e9;
const LOW_RESERVES = 3;
export const LOW_DAYS = 7;

/** Said well before `reserveBytes`, from which on no event is taken (`room.ts`). */
export function isDiskLow(disk: Disk, reserveBytes: number): boolean {
  const low = Math.max(disk.total * LOW_SHARE, LOW_BYTES, reserveBytes * LOW_RESERVES);
  if (disk.free < low) return true;
  return disk.daysLeft !== null && disk.daysLeft < LOW_DAYS;
}

export interface Growth {
  /** What the database takes now, and what it grows each day; null when nobody knows yet. */
  bytes: number;
  perDay: number | null;
  /** Days of events that it has. */
  days: number;
}

/**
 * Whole days until the disk fills, or null when it does not. While the first days that are kept
 * have not all gone by, the database grows although it will stop: what it still has to grow is
 * what the days that are missing will take.
 */
export function daysLeft(free: number, growth: Growth, policy: RetentionPolicy): number | null {
  const { bytes, perDay, days } = growth;
  if (perDay === null || perDay <= 0) return null;
  const toGrow = Math.min(
    policy.days === null ? Infinity : Math.max(0, policy.days - days) * perDay,
    policy.maxBytes === null ? Infinity : Math.max(0, policy.maxBytes - bytes),
  );
  return toGrow < free ? null : Math.floor(free / perDay);
}

// ---- those who send ----------------------------------------------------------------------

/** Whoever sends is told to wait now and then, when it brings what it kept, and that is fine. */
const BUSY_WINDOW_MINUTES = 10;
const BUSY_MINUTES = 5;

/** The requests that were told to wait, minute by minute. */
export function createRefusals() {
  let minutes: number[] = [];
  return {
    /** What there was in the minute that ended. */
    add(refused: number): void {
      minutes = [...minutes, refused].slice(-BUSY_WINDOW_MINUTES);
    },
    /** How many in the last ten minutes, when it was in half of them; zero when it was not. */
    sustained(): number {
      const busy = minutes.filter((refused) => refused > 0).length;
      return busy < BUSY_MINUTES ? 0 : minutes.reduce((sum, refused) => sum + refused, 0);
    },
  };
}

/** What a stream has counted since it exists. */
export interface StreamCount {
  id: string;
  kind: StreamKind;
  host: string;
  source: string;
  accepted: number;
  rejected: number;
}

const UNREAD_WINDOW_MS = 60 * MINUTE_MS;
/** Between two readings that are kept to compare with, so an hour of them takes little memory. */
const UNREAD_STEP_MS = 5 * MINUTE_MS;
/** Fewer lines than these say nothing. */
const UNREAD_LINES = 20;

/**
 * The counts of the last hour, or since the start when it was less than an hour ago. Each reading
 * has every stream: one that was not in the first of them began after it.
 */
export function createUnread() {
  let kept: { at: number; streams: ReadonlyMap<string, StreamCount> }[] = [];
  let latest: readonly StreamCount[] = [];
  return {
    add(at: Date, streams: readonly StreamCount[]): void {
      const now = at.getTime();
      latest = streams;
      const last = kept.at(-1);
      if (last === undefined || now - last.at >= UNREAD_STEP_MS) {
        kept.push({ at: now, streams: new Map(streams.map((one) => [one.id, one])) });
      }
      // The one that the hour begins with stays.
      const first = kept.findLastIndex((reading) => reading.at <= now - UNREAD_WINDOW_MS);
      if (first > 0) kept = kept.slice(first);
    },
    /** The hosts and sources more than half of whose lines were lost, the worst first. */
    hosts(senders: ReadonlyMap<string, SenderState>): Unread[] {
      const before = kept[0]?.streams;
      const found = new Map<string, Unread>();
      for (const stream of latest) {
        const old = before?.get(stream.id);
        const unread = stream.rejected - (old?.rejected ?? 0);
        const lines = unread + stream.accepted - (old?.accepted ?? 0);
        const key = signOfUnread(stream);
        // The same host can send the same source with two tokens.
        const sum = found.get(key) ?? {
          host: stream.host,
          source: stream.source,
          unread: 0,
          lines: 0,
          reason: null,
        };
        found.set(key, {
          ...sum,
          unread: sum.unread + unread,
          lines: sum.lines + lines,
          reason: (unread > 0 ? senders.get(stream.id)?.rejection : null) ?? sum.reason,
        });
      }
      return [...found.values()]
        .filter(({ unread, lines }) => unread >= UNREAD_LINES && unread * 2 > lines)
        .sort((a, b) => b.unread - a.unread || (a.host < b.host ? -1 : 1));
    },
  };
}

/** A machine that sends what it wrote takes seconds. */
const LATE_MS = 15 * MINUTE_MS;
/** What somebody sent before this says nothing of how its clock is now. */
const LATE_SEEN_MS = 10 * MINUTE_MS;

/**
 * How late the last events of a stream came, in milliseconds. Null when it has sent none for ten
 * minutes, and for a connector, whose events are late because the other side writes them late.
 */
export function lagNow(
  { id, kind }: StreamCount,
  senders: ReadonlyMap<string, SenderState>,
  now: Date,
): number | null {
  const lag = senders.get(id)?.lag ?? null;
  if (kind === 'connector' || lag === null) return null;
  return now.getTime() - lag.at.getTime() > LATE_SEEN_MS ? null : lag.ms;
}

/**
 * The hosts whose last events say another hour than the one at which they came: because they are
 * sending what they had kept, or because their clock or their time zone is wrong.
 */
export function lateHosts(
  streams: readonly StreamCount[],
  senders: ReadonlyMap<string, SenderState>,
  now: Date,
): Late[] {
  const found = new Map<string, Late>();
  for (const stream of streams) {
    const lag = lagNow(stream, senders, now);
    if (lag === null || Math.abs(lag) < LATE_MS) continue;
    const { host, source } = stream;
    const late = { host, source, lagSeconds: Math.round(lag / 1000) };
    const known = found.get(signOfLate(late));
    if (known === undefined || Math.abs(known.lagSeconds) < Math.abs(late.lagSeconds)) {
      found.set(signOfLate(late), late);
    }
  }
  return [...found.values()].sort(
    (a, b) =>
      Math.abs(b.lagSeconds) - Math.abs(a.lagSeconds) || (signOfLate(a) < signOfLate(b) ? -1 : 1),
  );
}

// ---- the copies --------------------------------------------------------------------------

/** One that deploy/backup.sh took, or tried to. */
export interface CopyRow {
  at: Date;
  problem: CopyProblem | null;
  events: number;
  bytes: number;
}
/** The last one, and the last one that was good, which can be the same. */
export interface Copies {
  last: CopyRow | null;
  good: CopyRow | null;
}

/** There is one each day, and a machine can be off at that hour. */
const COPY_LATE_MS = 36 * 60 * MINUTE_MS;

/**
 * What is wrong with the copies, or null. Where nobody ever took one it is not something that
 * broke: it is something that nobody has set, and the page says so in another place.
 */
export function copiesProblem(
  { last, good }: Copies,
  now: Date,
): { why: CopyProblem | null; goodAt: Date | null } | null {
  if (last === null) return null;
  const goodAt = good?.at ?? null;
  if (last.problem !== null) return { why: last.problem, goodAt };
  return now.getTime() - last.at.getTime() > COPY_LATE_MS ? { why: null, goodAt } : null;
}

// ---- their names ---------------------------------------------------------------------------

export const RECORDS_SIGN = 'records_changed';
export const SET_ASIDE_SIGN = 'set_aside';
export const DISK_FULL_SIGN = 'disk_full';
export const DISK_LOW_SIGN = 'disk_low';
export const TOKEN_SPENT_SIGN = 'token_spent';
export const INGEST_BUSY_SIGN = 'ingest_busy';
export const COLLECTOR_SIGN = 'collector_away';
export const UNREAD_SIGN = 'lines_unread';
export const LATE_SIGN = 'hosts_late';
export const COPIES_SIGN = 'copies_failing';
export const CERTIFICATE_SIGN = 'certificate_ending';
export const CONNECTORS_SIGN = 'connectors_failing';

/** One log of one host. */
type Log = Pick<Unread, 'host' | 'source'>;
const signOf = (name: string, { host, source }: Log): string => `${name}|${source}|${host}`;
export const signOfUnread = (log: Log): string => signOf(UNREAD_SIGN, log);
export const signOfLate = (log: Log): string => signOf(LATE_SIGN, log);
/** Of the server itself when what left it stuck was not of any log. */
export const signOfAside = (log: Log): string =>
  log.source === '' ? SET_ASIDE_SIGN : signOf(SET_ASIDE_SIGN, log);

/** What a sign is about; `log` is null for one of the server itself. */
export function readSign(sign: string): { name: string; log: Log | null } {
  const [name = '', source, ...host] = sign.split('|');
  return { name, log: source === undefined ? null : { source, host: host.join('|') } };
}
