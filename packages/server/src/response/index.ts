/**
 * The responder (S36, ARCHITECTURE §7.6): it tells the programs of the organization what
 * somebody approved, and writes in the case what came of it. It decides nothing: it only takes
 * what is in the state that an approval leaves.
 *
 * What is sent was written when it was approved, and is the same each time that it is tried. It
 * is tried for about two minutes and then given up: somebody approved it for now, and not for
 * whenever the other side comes back, or this server does. When a server stops between sending
 * it and writing it down, it is sent again with the same id, by which the other side knows that
 * it did it.
 */
import {
  DEFAULT_TENANT_ID,
  type ActionBody,
  type CaseAction,
  type DeliveryErrorCode,
  type DestinationTest,
  type RunError,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { recordAudit } from '../auth/audit.js';
import type { Fetch } from '../connectors/http.js';
import { lockCase, writeEntry } from '../db/cases.js';
import { withTransaction } from '../db/sql.js';
import { createFailureLog } from '../failure-log.js';
import { DeliveryFailure } from '../notify/failure.js';
import type { NotifierLog } from '../notify/index.js';
import { postSigned, storedWebhookSchema, type StoredWebhook } from '../notify/webhook.js';
import type { SseHub } from '../realtime/hub.js';
import { deriveKey, seal, unseal, type SealedColumn } from '../security/seal.js';
import {
  dueRuns,
  endRun,
  getAction,
  lockRun,
  noteAttempt,
  noteRunFailure,
  type StoredAction,
  type StoredRun,
} from './store.js';

export const RESPONDER_INTERVAL_MS = 3_000;
/** For how long a run is of whoever is sending it. */
const LEASE_MS = 60_000;
/** The wait after each try that failed; after the last one it is given up. */
export const RETRY_MS = [10_000, 30_000, 60_000] as const;
/** The longest wait, whatever the other side asks for. */
export const MAX_WAIT_MS = 2 * 60_000;
/** All the tries end before this. What is still there after it is of a server that was off. */
export const LATE_MS = 10 * 60_000;
/** What can be another thing a moment later. The rest would fail again. */
const PASSING: ReadonlySet<DeliveryErrorCode> = new Set(['unreachable', 'busy', 'failing']);

/** Who writes in a case what came of an action. */
export const RESPONDER_NAME = 'Ámbar';

export interface ResponderOptions {
  pool: Pool;
  hub: Pick<SseHub, 'caseChanged'>;
  /** Where the key of the credentials comes from. */
  sessionSecret: string;
  log: NotifierLog;
  /** The network; the tests put another one. */
  fetch?: Fetch;
  now?: () => Date;
  intervalMs?: number;
  /** A round ended as it has to. */
  onRound?: () => void;
}

export interface Responder {
  seal(actionId: string, credentials: StoredWebhook): Buffer;
  /** What was sealed, or undefined when it cannot be read with this SESSION_SECRET. */
  open(action: StoredAction): StoredWebhook | undefined;
  /** Sends a message of trial now, which asks for nothing. */
  test(action: StoredAction): Promise<DestinationTest>;
  /** Does once what there is to do; resolves when it is done. */
  runOnce(): Promise<void>;
  /** There is something to send: it does not have to wait for the next round. */
  wake(): void;
  start(): void;
  /** Nothing more is sent; what is on its way is cut, and sent again after the next start. */
  stop(): Promise<void>;
}

const PURPOSE = 'centinela action credentials v1';
const bindingOf = (id: string) => `centinela:action:v1:${DEFAULT_TENANT_ID}:${id}`;
export const ACTION_CREDENTIALS: SealedColumn = {
  purpose: PURPOSE,
  table: 'actions',
  column: 'credentials',
  row: ['id'],
  belongsTo: ({ id = '' }) => bindingOf(id),
};

export function createResponder(options: ResponderOptions): Responder {
  const { pool, hub, log } = options;
  const now = options.now ?? (() => new Date());
  const fetch: Fetch = options.fetch ?? ((url, init) => globalThis.fetch(url, init));
  const key = deriveKey(options.sessionSecret, PURPOSE);
  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  let running: Promise<void> | undefined;

  function open({ shown, credentials }: StoredAction): StoredWebhook | undefined {
    const text = unseal(key, credentials, bindingOf(shown.id));
    return text === undefined ? undefined : storedWebhookSchema.safeParse(JSON.parse(text)).data;
  }

  async function send(
    to: StoredWebhook,
    id: string,
    body: string,
  ): Promise<DeliveryFailure | null> {
    try {
      await postSigned(to, `msg_${id}`, { body, now: now(), fetch, signal: controller.signal });
      return null;
    } catch (err) {
      if (err instanceof DeliveryFailure) return err;
      log.error({ err }, 'an action could not be sent');
      return new DeliveryFailure('internal');
    }
  }

  /** Writes how a run ended, in it, in its case and in the audit log. */
  async function end(
    client: PoolClient,
    { id, caseId, action, target }: StoredRun,
    state: 'done' | 'failed' | 'expired',
    failure: Pick<RunError, 'code' | 'status'> | null,
    at: Date,
  ): Promise<void> {
    await endRun(client, id, state, at, failure);
    const error = failure === null ? null : { code: failure.code, status: failure.status };
    const entry: CaseAction = { kind: 'ran', run: id, action: action.name, target, state, error };
    await writeEntry(client, caseId, { username: RESPONDER_NAME, key: null }, entry, at);
    await recordAudit(client, {
      actor: null,
      origin: null,
      action: 'action.run',
      target: id,
      details: { case: caseId, name: action.name, target: { ...target }, state, error },
    });
  }

  /**
   * What there is to do with a run: nothing, end it, or send it, and then it is of this process
   * until the lease ends. The case goes first, as whoever changes it from the dashboard does.
   */
  function prepare(
    id: string,
    caseId: string,
  ): Promise<{ run: StoredRun; to: StoredWebhook } | 'ended' | undefined> {
    return withTransaction(pool, async (client) => {
      const at = now();
      await lockCase(client, caseId);
      const run = await lockRun(client, id);
      if (run === undefined) return undefined;
      if (run.state === 'waiting' && Date.parse(run.expiresAt) <= at.getTime()) {
        await end(client, run, 'expired', null, at);
        return 'ended';
      }
      if (run.state !== 'sending' || run.nextAttemptAt === null || run.nextAttemptAt > at) {
        return undefined;
      }
      if (run.decidedAt === null || at.getTime() - Date.parse(run.decidedAt) > LATE_MS) {
        await end(client, run, 'failed', { code: 'late', status: null }, at);
        return 'ended';
      }
      const action = run.action.id === null ? undefined : await getAction(client, run.action.id);
      // Changed or deleted since it was approved: what somebody approved is not there any more.
      const same = action?.version === run.actionVersion ? action : undefined;
      const to = same && open(same);
      if (to === undefined || run.body === null) {
        await end(client, run, 'failed', new DeliveryFailure(same ? 'unreadable' : 'gone'), at);
        return 'ended';
      }
      await noteAttempt(client, id, new Date(at.getTime() + LEASE_MS));
      return { run: { ...run, attempts: run.attempts + 1 }, to };
    });
  }

  async function work(id: string, caseId: string): Promise<void> {
    const prepared = await prepare(id, caseId);
    if (prepared === undefined) return;
    if (prepared !== 'ended') {
      const { run, to } = prepared;
      const failure = await send(to, id, run.body ?? '');
      // The server is stopping: it did not go out because of that.
      if (failure !== null && controller.signal.aborted) return;
      await withTransaction(pool, async (client) => {
        const at = now();
        await lockCase(client, caseId);
        const wait = RETRY_MS[run.attempts - 1];
        if (failure === null) await end(client, run, 'done', null, at);
        else if (wait !== undefined && PASSING.has(failure.code)) {
          const asked = Math.min(failure.retryAfterMs ?? 0, MAX_WAIT_MS);
          const nextAttemptAt = new Date(at.getTime() + Math.max(wait, asked));
          await noteRunFailure(client, id, failure, { at, nextAttemptAt });
        } else await end(client, run, 'failed', failure, at);
      });
      const told = { action: run.action.name, run: id, attempt: run.attempts };
      if (failure === null) log.info(told, 'action sent');
      else {
        const { code, status } = failure;
        log.warn({ ...told, code, status }, 'an action was not taken');
      }
    }
    hub.caseChanged(caseId);
  }

  async function run(): Promise<void> {
    const due = await dueRuns(pool, now());
    // One that is slow does not hold back the others.
    const results = await Promise.allSettled(due.map(({ id, caseId }) => work(id, caseId)));
    for (const result of results) {
      if (result.status === 'rejected') {
        log.error({ err: result.reason as unknown }, 'the responder could not work');
      }
    }
  }

  // One round at a time: a slow database does not stack them.
  const runOnce = (): Promise<void> =>
    (running ??= run().finally(() => {
      running = undefined;
    }));
  const watched = createFailureLog(log, 'the responder could not work');

  return {
    seal: (id, credentials) => seal(key, JSON.stringify(credentials), bindingOf(id)),
    open,

    async test(action) {
      const at = now();
      const to = open(action);
      const body: ActionBody = {
        type: 'test',
        timestamp: at.toISOString(),
        data: {
          action: action.shown.name,
          target: null,
          reason: null,
          case: null,
          askedBy: null,
          approvedBy: null,
        },
      };
      const failure =
        to === undefined
          ? new DeliveryFailure('unreadable')
          : await send(to, uuidv7(), JSON.stringify(body));
      if (failure === null) return { ok: true, error: null };
      const { code, status } = failure;
      return { ok: false, error: { code, status, at: at.toISOString() } };
    },

    runOnce,

    wake() {
      if (controller.signal.aborted) return;
      // The round that is going on may have looked before this one was there.
      void watched(
        Promise.resolve(running)
          .catch(() => undefined)
          .then(runOnce),
      );
    },

    start() {
      if (timer !== undefined) return;
      timer = setInterval(() => {
        void watched(runOnce().then(() => options.onRound?.()));
      }, options.intervalMs ?? RESPONDER_INTERVAL_MS);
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
