/**
 * The notifier (S34, ARCHITECTURE §7.4): it takes what waits to be told, makes messages of it
 * and takes them to their destinations. Every few seconds it looks at each destination:
 *
 * 1. In one transaction it makes a message of what waits, and the summary of the day or of the
 *    week when it is time, and says that nobody else works on that destination for a while.
 * 2. It sends the first message that has not gone out, with no transaction open.
 * 3. It writes down that it went out, or why not and when to try again.
 *
 * A message is written before it is sent and says the same however many times it is tried, so
 * none is lost when the other side, the network or this server fails. When a server stops
 * between sending one and writing it down, it is sent again: a webhook knows it by its id, and
 * for a chat it is better twice than never.
 */
import {
  DEFAULT_TENANT_ID,
  addDays,
  type Destination,
  type DestinationTest,
} from '@centinela/shared';
import type { Pool } from 'pg';
import { MAX_RETRY_AFTER_MS, type Fetch } from '../connectors/http.js';
import { withTransaction } from '../db/sql.js';
import { createFailureLog } from '../failure-log.js';
import { deriveKey, seal, unseal, type SealedColumn } from '../security/seal.js';
import {
  alertsContent,
  casesContent,
  summaryContent,
  weekContent,
  type Content,
} from './content.js';
import {
  CREDENTIALS_SCHEMAS,
  deliver,
  type Credentials,
  type DeliverOptions,
  type OutgoingMessage,
} from './deliver.js';
import { DeliveryFailure } from './failure.js';
import {
  forgetSent,
  holdUntil,
  insertMessage,
  listDestinations,
  lockDestination,
  nextMessage,
  noteFailure,
  noteSent,
  noteTest,
  noteSummary,
  readWaiting,
  takeWaiting,
  type StoredDestination,
  type StoredMessage,
  type Waiting,
} from './store.js';
import type { Reader } from './text.js';
import { inWorkingHours, summaryDue } from './time.js';

/** How often the notifier looks at the destinations. */
export const NOTIFIER_INTERVAL_MS = 3_000;
/** What waits goes together with what comes in the next seconds: an attack is one message. */
export const GATHER_MS = 10_000;
/** While one message follows another, more is gathered; a critical alert does not wait for it. */
export const GATHER_BUSY_MS = 2 * 60_000;
const BUSY_FOR_MS = 10 * 60_000;
/** Between two messages, for the destinations that count them by the second. */
const PAUSE_MS = 3_000;
/** For how long a destination is of whoever is sending something to it. */
const LEASE_MS = 60_000;
/** After so many refusals only that there is something is said. */
const REFUSALS_BEFORE_SHORT = 3;
/** The wait after each failure in a row; the last one goes on until it works. */
const RETRY_MS = [30_000, 60_000, 2 * 60_000, 5 * 60_000, 10 * 60_000, 20 * 60_000, 30 * 60_000];
/** How long a message that went out is kept, to say that it did. */
const KEEP_SENT_MS = 30 * 24 * 60 * 60_000;
const HOUR_MS = 60 * 60_000;

export function retryAfter(failures: number): number {
  return RETRY_MS[Math.min(failures, RETRY_MS.length) - 1] ?? 0;
}

/** Whether what waits has waited enough to go. */
export function isTimeToTell(
  { oldest, critical }: Waiting,
  lastSentAt: string | null,
  now: Date,
): boolean {
  const waited = (since: Date | null, ms: number) =>
    since !== null && now.getTime() - since.getTime() >= ms;
  const busy = lastSentAt !== null && now.getTime() - Date.parse(lastSentAt) < BUSY_FOR_MS;
  return waited(critical, GATHER_MS) || waited(oldest, busy ? GATHER_BUSY_MS : GATHER_MS);
}

export interface NotifierLog {
  info(details: object, message: string): void;
  warn(details: object, message: string): void;
  error(details: object, message: string): void;
}

export interface NotifierOptions {
  pool: Pool;
  /** Where the key of the credentials comes from. */
  sessionSecret: string;
  log: NotifierLog;
  /** The network; the tests put another one. */
  fetch?: Fetch;
  mail?: DeliverOptions['mail'];
  now?: () => Date;
  intervalMs?: number;
  /** A round ended as it has to. */
  onRound?: () => void;
}

type Sealed = Pick<Destination, 'id' | 'kind'>;

const PURPOSE = 'centinela destination credentials v1';
const bindingOf = (id: string, kind: string) =>
  `centinela:destination:v1:${DEFAULT_TENANT_ID}:${id}:${kind}`;
export const DESTINATION_CREDENTIALS: SealedColumn = {
  purpose: PURPOSE,
  table: 'destinations',
  column: 'credentials',
  row: ['id', 'kind'],
  belongsTo: ({ id = '', kind = '' }) => bindingOf(id, kind),
};

export interface Notifier {
  seal(destination: Sealed, credentials: Credentials['credentials']): Buffer;
  /** What was sealed, or undefined when it cannot be read with this SESSION_SECRET. */
  open(destination: StoredDestination): Credentials | undefined;
  /** Sends a message of trial now. */
  test(destination: StoredDestination): Promise<DestinationTest>;
  /** Does once what there is to do; resolves when it is done. */
  runOnce(): Promise<void>;
  start(): void;
  /** No more messages; what is being sent is cut, and is sent again after the next start. */
  stop(): Promise<void>;
}

export function readerOf({ language, rules, dashboardUrl }: Destination): Reader {
  return { language, timeZone: rules.timeZone, dashboardUrl };
}

export function createNotifier(options: NotifierOptions): Notifier {
  const { pool, log } = options;
  const now = options.now ?? (() => new Date());
  const fetch: Fetch = options.fetch ?? ((url, init) => globalThis.fetch(url, init));
  const key = deriveKey(options.sessionSecret, PURPOSE);
  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  const watched = createFailureLog(log, 'the notifier could not work');
  let running: Promise<void> | undefined;
  let forgotAt = 0;

  function open({ shown, credentials }: StoredDestination): Credentials | undefined {
    const text = unseal(key, credentials, bindingOf(shown.id, shown.kind));
    if (text === undefined) return undefined;
    const read = CREDENTIALS_SCHEMAS[shown.kind].safeParse(JSON.parse(text));
    if (!read.success) return undefined;
    // The schema is the one of its kind, which TypeScript cannot follow through the table.
    return { kind: shown.kind, settings: shown.settings, credentials: read.data } as Credentials;
  }

  /** Sends a message; the failure if it did not go out. */
  async function send(
    destination: StoredDestination,
    message: OutgoingMessage,
  ): Promise<DeliveryFailure | null> {
    const to = open(destination);
    if (to === undefined) return new DeliveryFailure('unreadable');
    try {
      await deliver({
        to,
        message,
        reader: readerOf(destination.shown),
        now: now(),
        fetch,
        ...(options.mail && { mail: options.mail }),
        signal: controller.signal,
      });
      return null;
    } catch (err) {
      if (err instanceof DeliveryFailure) return err;
      log.error({ destination: destination.shown.name, err }, 'a notification failed');
      return new DeliveryFailure('internal');
    }
  }

  /** What is to be sent to a destination now, which is of this process until the lease ends. */
  function prepare(
    id: string,
  ): Promise<{ destination: StoredDestination; message: StoredMessage } | undefined> {
    return withTransaction(pool, async (client) => {
      const at = now();
      const destination = await lockDestination(client, id);
      if (destination === undefined || !isDue(destination, at)) return undefined;
      const { rules, lastSentAt } = destination.shown;
      const day = summaryDue(rules, destination.summaryDay, at);
      if (day !== null) {
        const { summaryOf, timeZone } = rules;
        const content =
          summaryOf === 'week'
            ? await weekContent(client, { week: addDays(day, -7), timeZone }, at)
            : await summaryContent(client, at);
        await insertMessage(client, id, content, at);
        await noteSummary(client, id, day);
      }
      let message = await nextMessage(client, id);
      if (message === undefined) {
        // What waits goes on waiting while a message does not go out, and then goes together.
        const working = inWorkingHours(rules, at);
        if (!isTimeToTell(await readWaiting(client, id, working), lastSentAt, at)) return undefined;
        const { alerts, caseEntries } = await takeWaiting(client, id, working);
        const contents: (Content | null)[] = [
          alerts.length > 0 ? await alertsContent(client, alerts) : null,
          caseEntries.length > 0 ? await casesContent(client, caseEntries) : null,
        ];
        for (const content of contents) if (content) await insertMessage(client, id, content, at);
        message = await nextMessage(client, id);
      }
      if (message === undefined) return undefined;
      await holdUntil(client, id, new Date(at.getTime() + LEASE_MS));
      return { destination, message };
    });
  }

  async function work(id: string): Promise<void> {
    const prepared = await prepare(id);
    if (prepared === undefined) return;
    const { destination, message } = prepared;
    const failure =
      message.content === null
        ? null // Another version wrote it, and nobody here can read it.
        : await send(destination, {
            id: message.id,
            content: message.content,
            createdAt: message.createdAt,
            short: message.refusals >= REFUSALS_BEFORE_SHORT,
          });
    // The server is stopping: the message did not go out because of that.
    if (failure !== null && controller.signal.aborted) return;
    const at = now();
    const { name } = destination.shown;
    if (failure === null) {
      const nextAttemptAt = new Date(at.getTime() + PAUSE_MS);
      await withTransaction(pool, (client) =>
        noteSent(client, id, message.id, { at, nextAttemptAt }),
      );
      log.info({ destination: name, message: message.id }, 'notification sent');
      return;
    }
    const failures = destination.failures + 1;
    // Telegram says how long to wait in its answer, without a limit. A wait of hours is taken
    // for one that a clock wrote before it was set back (`isDue`), and is not waited for at all.
    const asked = Math.min(failure.retryAfterMs ?? 0, MAX_RETRY_AFTER_MS);
    const wait = Math.max(retryAfter(failures), asked);
    const nextAttemptAt = new Date(at.getTime() + wait);
    await withTransaction(pool, (client) =>
      noteFailure(client, id, message.id, failure, { at, nextAttemptAt }),
    );
    log.warn(
      {
        destination: name,
        code: failure.code,
        status: failure.status,
        failures,
        waitSeconds: Math.round(wait / 1000),
      },
      'a notification did not go out; it is tried again later',
    );
  }

  async function run(): Promise<void> {
    const at = now();
    const due = (await listDestinations(pool)).items.filter(
      (destination) =>
        isDue(destination, at) &&
        (destination.shown.waiting > 0 ||
          summaryDue(destination.shown.rules, destination.summaryDay, at) !== null),
    );
    // One that is slow does not hold back the others.
    const results = await Promise.allSettled(due.map(({ shown }) => work(shown.id)));
    for (const result of results) {
      if (result.status === 'rejected') {
        log.error({ err: result.reason as unknown }, 'the notifier could not work');
      }
    }
    if (at.getTime() - forgotAt > HOUR_MS) {
      forgotAt = at.getTime();
      await forgetSent(pool, new Date(at.getTime() - KEEP_SENT_MS));
    }
  }

  // One run at a time: a slow database does not stack them.
  const runOnce = (): Promise<void> =>
    (running ??= run().finally(() => {
      running = undefined;
    }));

  return {
    seal: ({ id, kind }, credentials) =>
      seal(key, JSON.stringify(credentials), bindingOf(id, kind)),
    open,

    async test(destination) {
      const at = now();
      const message = {
        id: crypto.randomUUID(),
        content: { kind: 'test' },
        createdAt: at,
      } as const;
      const failure = await send(destination, { ...message, short: false });
      await noteTest(pool, destination.shown.id, failure, at);
      if (failure === null) return { ok: true, error: null };
      const { code, status } = failure;
      return { ok: false, error: { code, status, at: at.toISOString() } };
    },

    runOnce,

    start() {
      if (timer !== undefined) return;
      timer = setInterval(() => {
        void watched(runOnce().then(() => options.onRound?.()));
      }, options.intervalMs ?? NOTIFIER_INTERVAL_MS);
      timer.unref();
    },

    async stop() {
      clearInterval(timer);
      timer = undefined;
      controller.abort();
      await running?.catch(() => undefined);
    },
  };
}

/** Whether a destination can be sent something now. */
function isDue({ shown: { enabled, nextAttemptAt } }: StoredDestination, now: Date): boolean {
  if (!enabled) return false;
  if (nextAttemptAt === null) return true;
  const next = Date.parse(nextAttemptAt);
  // No wait is of hours: one that is was written by a clock that has been set back since.
  return next <= now.getTime() || next > now.getTime() + 2 * HOUR_MS;
}
