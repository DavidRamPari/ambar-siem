/**
 * How Ámbar itself is (S46, ARCHITECTURE §7.7). Each minute it writes down what it took in, how
 * long the rules needed, the size of the database, the room of its disk and what is wrong. From
 * that come the page of Health, the metrics and some of the monitors.
 *
 * It reads the wall clock and is outside the detection engine: no alert of a rule depends on it.
 */
import {
  HOST_STATUSES,
  MAX_STATUS_HOSTS,
  STATUS_PROBLEM_CODES,
  type Disk,
  type Status,
  type StatusProblem,
} from '@centinela/shared';
import type { Pool } from 'pg';
import type { EventArchive } from '../archive/index.js';
import { failingConnectors } from '../connectors/store.js';
import type { Connectors } from '../connectors/index.js';
import { isDatabaseAway } from '../db/away.js';
import { deviceHosts } from '../db/devices.js';
import { dayName, readEventDays, type RetentionPolicy } from '../db/event-days.js';
import { hostStates, type HostState } from '../db/hosts.js';
import { forgetAside, setAsideSince, type SetAside } from '../db/set-aside.js';
import { forgetUnread } from '../db/unread-lines.js';
import { createFailureLog } from '../failure-log.js';
import type { Logger } from '../logger.js';
import { failingDestinations } from '../notify/store.js';
import type { Pipeline } from '../pipeline/orchestrator.js';
import type { RuleCatalog } from '../pipeline/rule-catalog.js';
import type { Records } from '../records/index.js';
import { version } from '../version.js';
import {
  endsSoon,
  readCertificate,
  type CertificateDates,
  type CertificatePlace,
} from './certificate.js';
import type { CollectorHeard } from './collector.js';
import { diskRoom, type DiskRoom } from './disk.js';
import { metricsText, type Metric } from './metrics.js';
import { isDiskFull, type Room } from './room.js';
import type { Rounds } from './rounds.js';
import {
  CERTIFICATE_SIGN,
  COLLECTOR_SIGN,
  CONNECTORS_SIGN,
  copiesProblem,
  COPIES_SIGN,
  createRefusals,
  createUnread,
  daysLeft,
  DISK_FULL_SIGN,
  DISK_LOW_SIGN,
  INGEST_BUSY_SIGN,
  isDiskLow,
  lagNow,
  lateHosts,
  RECORDS_SIGN,
  signOfLate,
  signOfAside,
  signOfUnread,
  TOKEN_SPENT_SIGN,
  type Copies,
  type StreamCount,
} from './signs.js';
import {
  databaseBytes,
  forgetSamples,
  growthPerDay,
  insertSample,
  labelsOfTokens,
  lastArrival,
  lastCopies,
  stepsDone,
  readHistory,
  streamCounts,
  type Sample,
} from './store.js';

export const HEALTH_INTERVAL_MS = 60_000;
/** What fails for less than this may only be somebody who is starting it again. */
const STUCK_AFTER_MS = 10 * 60_000;
/** The same for a destination of notifications that worked and does not answer now (S54). */
const UNTOLD_AFTER_MS = 2 * 60_000;
/** Samples between two times that the old ones are deleted. */
const FORGET_EVERY = 60;
/** Samples between two times that the certificate is looked at. */
const CERTIFICATE_EVERY = 10;
/** What is wrong with each of a thousand hosts is one thing, and does not go in every sample. */
const MAX_SIGNS = 100;
/** What left the server stuck is told once an hour, and the page has it for a day (S74). */
const ASIDE_SIGN_MS = 60 * 60_000;
const ASIDE_SHOWN_MS = 24 * 60 * 60_000;

export interface Health {
  /** Somebody who sends, with a token that is right, was told to wait. */
  toldToWait(): void;
  /** Write down how things are now. */
  sampleOnce(): Promise<void>;
  /** What the page shows. */
  read(): Promise<Status>;
  /** What Prometheus reads. */
  metrics(): Promise<string>;
  /** Take a sample now and another one each minute. */
  start(): void;
  stop(): Promise<void>;
}

export interface HealthOptions {
  pool: Pool;
  pipeline: Pick<Pipeline, 'stats' | 'takeWork' | 'senders'>;
  rules: Pick<RuleCatalog, 'list'>;
  archive: Pick<EventArchive, 'failingSince' | 'askedDays'>;
  connectors?: Pick<Connectors, 'available'> | undefined;
  records: Pick<Records, 'last'>;
  room: Pick<Room, 'spent'>;
  /** The syslog collector of the installation (S65). */
  collector?: Pick<CollectorHeard, 'awaySince'> | undefined;
  /** The settings that still have the secret of before another one (docs/SECURITY.md). */
  secretsBefore?: readonly string[];
  /** What the server does again and again, to say when it stops. */
  rounds?: Pick<Rounds, 'begin' | 'done' | 'stopped'>;
  /** Who has the certificate that hosts and browsers see; null when nobody said. */
  certificate?: CertificatePlace | null;
  retention: RetentionPolicy;
  /** What an event waits on purpose for those of slower machines. */
  reorderWindowMs: number;
  /** A folder of the disk whose room is told, and the part of it that is not for events. */
  diskPath: string;
  reserveBytes: number;
  log: Pick<Logger, 'error' | 'info'>;
  now?: () => Date;
  intervalMs?: number;
  readDisk?: (path: string) => Promise<DiskRoom | null>;
  readDates?: (place: CertificatePlace) => Promise<CertificateDates | null>;
}

/** The last sample with what is only in the memory of the server. */
interface Reading {
  sample: Sample;
  disk: Disk | null;
  perDay: number | null;
}

export function createHealth(options: HealthOptions): Health {
  const { pool, pipeline, retention, reserveBytes, room, log, secretsBefore = [] } = options;
  const { certificate = null, rounds } = options;
  const now = options.now ?? (() => new Date());
  const readDisk = options.readDisk ?? diskRoom;
  const readDates = options.readDates ?? readCertificate;
  const startedAt = now();
  const refusals = createRefusals();
  const unread = createUnread();
  let streams: readonly StreamCount[] = [];
  let refused = 0;
  let refusedTotal = 0;
  let rulesMs = 0;
  let busyMs = 0;
  let before = pipeline.stats();
  let samples = 0;
  let dates: CertificateDates | null = null;
  let latest: Reading | undefined;
  let running: Promise<void> | undefined;
  let timer: NodeJS.Timeout | undefined;
  const watched = createFailureLog(log, 'could not write down how the server is');

  /** Days of events in the database, without those that somebody brought back for a while. */
  async function daysOfEvents(at: Date): Promise<number> {
    const asked = new Set((await options.archive.askedDays()).map(({ day }) => day));
    const days = await readEventDays(pool);
    return days.filter(({ startMs }) => startMs <= at.getTime() && !asked.has(dayName(startMs)))
      .length;
  }

  async function take(): Promise<void> {
    const at = now();
    const bytes = await databaseBytes(pool);
    const perDay = await growthPerDay(pool, at);
    const days = await daysOfEvents(at);
    streams = await streamCounts(pool);
    unread.add(at, streams);
    const left = await readDisk(options.diskPath);
    const disk =
      left === null
        ? null
        : { ...left, daysLeft: daysLeft(left.free, { bytes, perDay, days }, retention) };
    const copies = await lastCopies(pool);
    const stuckIn = await setAsideSince(pool, new Date(at.getTime() - ASIDE_SIGN_MS));
    const unheard = await unheardConnectors(at);
    const away = await collectorAway();
    // Not with the first sample: the proxy starts after the server, and until it is there its name
    // is nobody's. Docker then asks the network for it, where another machine can be called so (S78).
    if (certificate !== null && samples % CERTIFICATE_EVERY === 1) {
      // Who does not answer now may be starting: what it showed before is still so.
      dates = (await readDates(certificate)) ?? dates;
    }
    // What was counted is taken only now that nothing before it can fail, and is lost with a
    // sample that the database does not take: the minutes that it was down have none.
    const stats = pipeline.stats();
    const work = pipeline.takeWork();
    rulesMs += work.rulesMs;
    busyMs += work.busyMs;
    refusals.add(refused);
    const signs = [
      ...(options.records.last().total > 0 ? [RECORDS_SIGN] : []),
      ...new Set(stuckIn.map(signOfAside)),
      ...(disk === null ? [] : signsOfDisk(disk)),
      ...(room.spent().length > 0 ? [TOKEN_SPENT_SIGN] : []),
      ...(refusals.sustained() > 0 ? [INGEST_BUSY_SIGN] : []),
      ...(away !== null ? [COLLECTOR_SIGN] : []),
      ...unread.hosts(pipeline.senders).map(signOfUnread),
      ...(copiesProblem(copies, at) !== null ? [COPIES_SIGN] : []),
      ...(dates !== null && endsSoon(dates, at) ? [CERTIFICATE_SIGN] : []),
      ...(unheard.length > 0 ? [CONNECTORS_SIGN] : []),
      ...lateHosts(streams, pipeline.senders, at).map(signOfLate),
    ].slice(0, MAX_SIGNS);
    const sample: Sample = {
      at,
      events: stats.accepted - before.accepted,
      rejected: stats.rejected - before.rejected,
      refused,
      busyMs: work.busyMs,
      evaluated: work.evaluated,
      rulesMs: work.rulesMs,
      longestWaitMs: work.longestWaitMs,
      waiting: stats.buffered,
      heldAlerts: stats.heldAlerts,
      databaseBytes: bytes,
      disk: left,
      memoryBytes: process.memoryUsage.rss(),
      signs,
    };
    before = stats;
    refused = 0;
    latest = { sample, disk, perDay };
    await insertSample(pool, sample);
    if (samples % FORGET_EVERY === 0) {
      await forgetSamples(pool, at);
      await forgetUnread(pool, at);
      await forgetAside(pool, at);
    }
    samples += 1;
    rounds?.done('samples');
  }

  // One at a time: a slow database must not have two that count the same minute.
  const sampleOnce = (): Promise<void> => {
    running ??= take().finally(() => {
      running = undefined;
    });
    return running;
  };

  /** The last reading; the first one is taken when somebody looks before it is time. */
  async function reading(): Promise<Reading> {
    if (latest === undefined) await sampleOnce();
    if (latest === undefined) throw new Error('there is no sample yet');
    return latest;
  }

  /** Full, or on the way to be: not both. */
  const signsOfDisk = (disk: Disk): (typeof DISK_FULL_SIGN | typeof DISK_LOW_SIGN)[] =>
    isDiskFull(disk, reserveBytes)
      ? [DISK_FULL_SIGN]
      : isDiskLow(disk, reserveBytes)
        ? [DISK_LOW_SIGN]
        : [];

  const stuckSince = (since: Date | null, at: Date): Date | null =>
    since !== null && at.getTime() - since.getTime() >= STUCK_AFTER_MS ? since : null;

  /** The connectors that have not been able to read for longer than what passes by itself. */
  const unheardConnectors = async (at: Date): Promise<string[]> =>
    (await failingConnectors(pool, options.connectors?.available ?? false))
      .filter(({ since }) => stuckSince(since, at) !== null)
      .map(({ name }) => name);

  /** Since when nobody takes what the devices send; null also when there are no devices. */
  const collectorAway = async (): Promise<Date | null> => {
    const since = options.collector?.awaySince() ?? null;
    return since !== null && (await deviceHosts(pool)).length > 0 ? since : null;
  };

  /** What is wrong now, what loses something first. */
  async function problemsAt(
    at: Date,
    disk: Disk | null,
    hosts: readonly HostState[],
    copies: Copies,
  ): Promise<StatusProblem[]> {
    const held = pipeline.stats().heldAlerts;
    const waits = refusals.sustained();
    const lost = unread.hosts(pipeline.senders);
    const late = lateHosts(streams, pipeline.senders, at);
    const stuck = stuckSince(options.archive.failingSince(), at);
    // An alert that nobody is told of is said at once, but for what passes by itself.
    const untold = (await failingDestinations(pool))
      .filter(({ since, passing }) => !passing || at.getTime() - since.getTime() >= UNTOLD_AFTER_MS)
      .map(({ name }) => name);
    const unheard = await unheardConnectors(at);
    const away = await collectorAway();
    const stopped = rounds?.stopped(at) ?? [];
    const silent = hosts.filter(({ status }) => status === 'silent').length;
    const copy = copiesProblem(copies, at);
    const { total: wrong } = options.records.last();
    const spent = await labelsOfTokens(pool, room.spent());
    const aside = await setAsideSince(pool, new Date(at.getTime() - ASIDE_SHOWN_MS));
    return [
      ...(wrong > 0 ? [{ code: 'records_changed' as const, entries: wrong }] : []),
      ...problemOfAside(aside),
      ...(held > 0 ? [{ code: 'alerts_held' as const, alerts: held }] : []),
      ...(stopped.length > 0
        ? [
            {
              code: 'work_stopped' as const,
              works: stopped.map(({ work, since }) => ({ work, since: since.toISOString() })),
            },
          ]
        : []),
      ...(disk === null ? [] : signsOfDisk(disk).map((code) => ({ code, disk }))),
      ...(spent.length > 0 ? [{ code: 'token_spent' as const, names: spent }] : []),
      ...(waits > 0 ? [{ code: 'ingest_busy' as const, refused: waits }] : []),
      ...(away === null ? [] : [{ code: 'collector_away' as const, since: away.toISOString() }]),
      ...(lost.length > 0 ? [{ code: 'lines_unread' as const, ...some(lost) }] : []),
      ...(dates !== null && endsSoon(dates, at)
        ? [{ code: 'certificate_ending' as const, endsAt: dates.to.toISOString() }]
        : []),
      ...(silent > 0 ? [{ code: 'hosts_silent' as const, hosts: silent }] : []),
      ...(late.length > 0 ? [{ code: 'hosts_late' as const, ...some(late) }] : []),
      ...(unheard.length > 0 ? [{ code: 'connectors_failing' as const, names: unheard }] : []),
      ...(untold.length > 0 ? [{ code: 'notices_stuck' as const, names: untold }] : []),
      ...(stuck === null ? [] : [{ code: 'archive_stuck' as const, since: stuck.toISOString() }]),
      ...(copy === null
        ? []
        : [
            {
              code: 'copies_failing' as const,
              why: copy.why,
              goodAt: copy.goodAt?.toISOString() ?? null,
            },
          ]),
      ...(secretsBefore.length > 0
        ? [{ code: 'secret_before' as const, names: [...secretsBefore] }]
        : []),
    ];
  }

  /** One for all that left the server stuck, with the logs that it was of. */
  function problemOfAside(aside: readonly SetAside[]): StatusProblem[] {
    const [last] = aside;
    if (last === undefined) return [];
    const logs = new Map(
      aside
        .filter(({ source }) => source !== '')
        .map(({ host, source }) => [signOfAside({ host, source }), { host, source }]),
    );
    const { hosts, more } = some([...logs.values()]);
    return [
      { code: 'set_aside', times: aside.length, at: last.at.toISOString(), logs: hosts, more },
    ];
  }

  /** The first of them, and how many more there are. */
  const some = <T>(hosts: readonly T[]): { hosts: T[]; more: number } => ({
    hosts: hosts.slice(0, MAX_STATUS_HOSTS),
    more: Math.max(0, hosts.length - MAX_STATUS_HOSTS),
  });

  /** What the metrics have of the database; null when it cannot be used. */
  async function fromDatabase(at: Date) {
    try {
      const { disk } = await reading();
      const hosts = await hostStates(pool, at);
      const copies = await lastCopies(pool);
      return { hosts, copies, problems: await problemsAt(at, disk, hosts, copies) };
    } catch (err) {
      if (isDatabaseAway(err)) return null;
      throw err;
    }
  }

  const enabledRules = (): number => options.rules.list().filter((rule) => rule.enabled).length;

  return {
    toldToWait() {
      refused += 1;
      refusedTotal += 1;
    },

    sampleOnce,

    async read() {
      const { sample, disk, perDay } = await reading();
      const at = now();
      const { hours, days, events, rejected, perMinute, busy, delayMs } = await readHistory(
        pool,
        at,
      );
      const lastAt = await lastArrival(pool);
      const copies = await lastCopies(pool);
      return {
        at: at.toISOString(),
        version,
        startedAt: startedAt.toISOString(),
        problems: await problemsAt(at, disk, await hostStates(pool, at), copies),
        ingest: { perMinute, events, rejected, lastAt: lastAt?.toISOString() ?? null },
        detection: {
          rules: enabledRules(),
          delayMs,
          windowMs: options.reorderWindowMs,
          busy,
          waiting: pipeline.stats().buffered,
        },
        database: {
          bytes: sample.databaseBytes,
          perDay,
          keepDays: retention.days,
          keepBytes: retention.maxBytes,
        },
        disk,
        copy: copies.good && {
          at: copies.good.at.toISOString(),
          events: copies.good.events,
          bytes: copies.good.bytes,
        },
        memory: sample.memoryBytes,
        hours,
        days,
        steps: {
          ...(await stepsDone(pool)),
          retention: retention.days !== null || retention.maxBytes !== null,
        },
      };
    },

    async metrics() {
      const at = now();
      const stats = pipeline.stats();
      // What is in the memory of the server is told also while there is no database.
      const known = await fromDatabase(at);
      const sample = latest?.sample;
      const room = await readDisk(options.diskPath);
      const { user, system } = process.cpuUsage();
      const metrics: Metric[] = [
        {
          name: 'centinela_info',
          help: 'The version of the server.',
          type: 'gauge',
          value: { label: 'version', values: [[version, 1]] },
        },
        {
          name: 'centinela_database_up',
          help: 'Whether the database can be used: 1 when it can.',
          type: 'gauge',
          value: known === null ? 0 : 1,
        },
        {
          name: 'centinela_events_total',
          help: 'Events stored since the start.',
          type: 'counter',
          value: stats.accepted,
        },
        {
          name: 'centinela_lines_rejected_total',
          help: 'Lines that arrived and could not be made into an event.',
          type: 'counter',
          value: stats.rejected,
        },
        {
          name: 'centinela_requests_told_to_wait_total',
          help: 'Requests of a sender with a valid token that were answered 429 or 503.',
          type: 'counter',
          value: refusedTotal,
        },
        {
          name: 'centinela_events_evaluated_total',
          help: 'Events that the rules have looked at.',
          type: 'counter',
          value: stats.evaluated,
        },
        {
          name: 'centinela_events_late_total',
          help: 'Events that arrived after others that happened later had been looked at.',
          type: 'counter',
          value: stats.late,
        },
        {
          name: 'centinela_busy_seconds_total',
          help: 'Time that it has been taking something in, one call at a time, as of the last minute.',
          type: 'counter',
          value: busyMs / 1000,
        },
        {
          name: 'centinela_rules_seconds_total',
          help: 'Of that, the time that the rules have worked, as of the last minute.',
          type: 'counter',
          value: rulesMs / 1000,
        },
        {
          name: 'centinela_detection_delay_seconds',
          help: 'The longest that an event of the last minute waited for the rules.',
          type: 'gauge',
          value: typeof sample?.longestWaitMs === 'number' ? sample.longestWaitMs / 1000 : null,
        },
        {
          name: 'centinela_ingest_lag_seconds',
          help: 'The most that the events of a host that sends now are late, or early.',
          type: 'gauge',
          value:
            streams.reduce(
              (most, one) => Math.max(most, Math.abs(lagNow(one, pipeline.senders, at) ?? 0)),
              0,
            ) / 1000,
        },
        {
          name: 'centinela_events_waiting',
          help: 'Events stored that the rules have not looked at yet.',
          type: 'gauge',
          value: stats.buffered,
        },
        {
          name: 'centinela_alerts_held',
          help: 'Alerts that wait because the database did not take them.',
          type: 'gauge',
          value: stats.heldAlerts,
        },
        {
          name: 'centinela_rules_enabled',
          help: 'Rules that are on.',
          type: 'gauge',
          value: enabledRules(),
        },
        {
          name: 'centinela_hosts',
          help: 'Hosts by how they are.',
          type: 'gauge',
          value: known && {
            label: 'status',
            values: HOST_STATUSES.map((status) => [
              status,
              known.hosts.filter((host) => host.status === status).length,
            ]),
          },
        },
        {
          name: 'centinela_database_bytes',
          help: 'Size of the database.',
          type: 'gauge',
          value: sample?.databaseBytes ?? null,
        },
        {
          name: 'centinela_copy_timestamp_seconds',
          help: 'When the last good copy of the database was taken.',
          type: 'gauge',
          value: known?.copies.good ? known.copies.good.at.getTime() / 1000 : null,
        },
        {
          name: 'centinela_certificate_end_timestamp_seconds',
          help: 'When the certificate ends that hosts and browsers see.',
          type: 'gauge',
          value: dates === null ? null : dates.to.getTime() / 1000,
        },
        {
          name: 'centinela_disk_free_bytes',
          help: 'Room that is left in the disk.',
          type: 'gauge',
          value: room?.free ?? null,
        },
        {
          name: 'centinela_disk_size_bytes',
          help: 'Size of the disk.',
          type: 'gauge',
          value: room?.total ?? null,
        },
        {
          name: 'centinela_problem',
          help: 'What the Health page says that is wrong: 1 while it is.',
          type: 'gauge',
          value: known && {
            label: 'code',
            values: STATUS_PROBLEM_CODES.map((code) => [
              code,
              known.problems.some((problem) => problem.code === code) ? 1 : 0,
            ]),
          },
        },
        {
          name: 'process_resident_memory_bytes',
          help: 'Memory of the server.',
          type: 'gauge',
          value: process.memoryUsage.rss(),
        },
        {
          name: 'process_cpu_seconds_total',
          help: 'Processor time of the server.',
          type: 'counter',
          value: (user + system) / 1e6,
        },
        {
          name: 'process_start_time_seconds',
          help: 'When the server started, in seconds since 1970.',
          type: 'gauge',
          value: startedAt.getTime() / 1000,
        },
      ];
      return metricsText(metrics);
    },

    start() {
      if (timer !== undefined) return;
      const run = () => {
        void watched(sampleOnce());
      };
      rounds?.begin('samples');
      run();
      timer = setInterval(run, options.intervalMs ?? HEALTH_INTERVAL_MS);
      timer.unref();
    },

    async stop() {
      clearInterval(timer);
      timer = undefined;
      await running?.catch(() => undefined);
    },
  };
}
