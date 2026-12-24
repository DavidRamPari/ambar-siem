import {
  EXCEPTION_REACH_DAYS,
  MAX_EVERY_RULE_DAYS,
  MAX_EXCEPTIONS,
  exceptionBodySchema,
  exceptionPatchBodySchema,
  exceptionReachBodySchema,
  exceptionsQuerySchema,
  noiseQuerySchema,
  uuidParamsSchema,
  type Alert,
  type ExceptionCondition,
  type ExceptionCreated,
  type ExceptionList,
  type ExceptionReach,
  type Noise,
  type RuleException,
} from '@centinela/shared';
import { Router } from 'express';
import type { PoolClient } from 'pg';
import { recordAudit } from '../auth/audit.js';
import { authOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { triageAlerts } from '../db/alerts.js';
import { exceptionReach } from '../db/exception-reach.js';
import {
  changeException,
  createException,
  isFull,
  listExceptions,
  lockException,
  type StoredException,
} from '../db/exceptions.js';
import { readNoise } from '../db/noise.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { clientIp } from '../security/client-ip.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const daysAfter = (from: Date, days: number) => new Date(from.getTime() + days * DAY_MS);

/**
 * Exceptions and the noise they are for (S26, ARCHITECTURE §5.9 and §9). A change is written
 * with its audit row in one transaction and then given to the engine, which applies it from the
 * next event on.
 */
export function createExceptionsRouter({
  pool,
  rules,
  hub,
  logger,
}: Pick<AppDeps, 'pool' | 'rules' | 'hub' | 'logger'>): Router {
  const router = Router();

  const titled = (exception: StoredException): RuleException => ({
    ...exception,
    ruleTitle: exception.ruleId === null ? null : (rules.get(exception.ruleId)?.meta.title ?? null),
  });
  const nameOf = ({ ruleId, ruleTitle }: RuleException) =>
    ruleId === null ? null : (ruleTitle ?? ruleId);

  /** The id of the rule as its file has it, once it is known that an exception can be for it. */
  function checkScope(ruleId: string | null, conditions: readonly ExceptionCondition[]) {
    if (ruleId === null) return null;
    const refuse = (path: string, message: string) =>
      new HttpError(400, 'Invalid body', [{ path, message }]);
    const rule = rules.get(ruleId)?.meta;
    if (!rule) throw refuse('ruleId', 'there is no such rule');
    if (!rule.supported || rule.buildingBlock) {
      throw refuse('ruleId', 'this rule raises no alerts of its own');
    }
    const common = rules.groupBy(rule.id);
    if (common !== null) {
      if (common.length === 0) {
        throw refuse('ruleId', 'the events of this correlation have nothing in common to look at');
      }
      const known = new Set(common.map((field) => field.toLowerCase()));
      for (const [i, { field }] of conditions.entries()) {
        if (known.has(field.toLowerCase())) continue;
        throw refuse(
          `conditions.${i}.field`,
          `must be something its events have in common: ${common.join(', ')}`,
        );
      }
    }
    return rule.id;
  }

  async function checkRoom(client: PoolClient, now: Date): Promise<void> {
    if (!(await isFull(client, now))) return;
    throw new HttpError(409, `At most ${MAX_EXCEPTIONS} exceptions in force; end one first`);
  }

  /** The change is stored. If the engine cannot be told, it reads it again before its next batch. */
  async function apply(): Promise<void> {
    try {
      await rules.readExceptions();
    } catch (err) {
      logger.error({ err }, 'the exceptions could not be read; the next batch tries again');
    }
  }

  router.get('/exceptions', allow('viewer'), async (req, res) => {
    const query = validate(exceptionsQuerySchema, req.query, 'query');
    const stored = await listExceptions(pool, query);
    const response: ExceptionList = { items: stored.map(titled) };
    res.json(response);
  });

  router.post('/exceptions/reach', allow('analyst'), async (req, res) => {
    const { ruleId, conditions } = validate(exceptionReachBodySchema, req.body, 'body');
    await rules.ready();
    const body = { ruleId: checkScope(ruleId, conditions), conditions };
    const since = daysAfter(new Date(), -EXCEPTION_REACH_DAYS);
    const { alerts, looked, covered, open } = await exceptionReach(pool, body, since, (id) =>
      rules.groupBy(id),
    );
    const response: ExceptionReach = { alerts, looked, covered, open };
    res.json(response);
  });

  router.post('/exceptions', allow('analyst'), async (req, res) => {
    const body = validate(exceptionBodySchema, req.body, 'body');
    await rules.ready();
    const { conditions, reason, days, closeOpen } = body;
    const ruleId = checkScope(body.ruleId, conditions);
    const now = new Date();
    const since = daysAfter(now, -EXCEPTION_REACH_DAYS);
    const { openIds } = closeOpen
      ? await exceptionReach(pool, { ruleId, conditions }, since, (id) => rules.groupBy(id))
      : { openIds: [] };
    const actor = authOf(res).session.account.username;
    const until = daysAfter(now, days);
    const { exception, closed } = await withTransaction(pool, async (client) => {
      await checkRoom(client, now);
      const exception = titled(
        await createException(client, {
          ruleId,
          conditions,
          reason,
          createdBy: actor,
          createdAt: now,
          until,
        }),
      );
      const closed: Alert[] =
        openIds.length === 0
          ? []
          : await triageAlerts(client, openIds, {
              status: 'closed',
              resolution: 'false_positive',
              noteIfNone: reason,
              // Not one that somebody closed meanwhile, who may have said something else.
              from: ['new', 'acknowledged'],
            });
      await recordAudit(client, {
        actor,
        action: 'exception.create',
        target: exception.id,
        ip: clientIp(req),
        details: {
          rule: nameOf(exception),
          reason,
          until: exception.until,
          closed: closed.map((alert) => alert.id),
        },
      });
      return { exception, closed };
    });
    await apply();
    for (const alert of closed) hub.publish({ type: 'alert.updated', alert });
    const response: ExceptionCreated = { exception, closed: closed.length };
    res.status(201).json(response);
  });

  /** A new reason, or some days more from now. What it looks for is never changed. */
  router.patch('/exceptions/:id', allow('analyst'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const { reason, days } = validate(exceptionPatchBodySchema, req.body, 'body');
    const actor = authOf(res).session.account.username;
    const now = new Date();
    const changed = await withTransaction(pool, async (client) => {
      const before = await lockException(client, id, now);
      if (before === undefined) throw new HttpError(404, 'Exception not found');
      if (before.state === 'ended') throw new HttpError(409, 'This exception was ended');
      if (days !== undefined && before.ruleId === null && days > MAX_EVERY_RULE_DAYS) {
        const message = `at most ${MAX_EVERY_RULE_DAYS} days when it is for every rule`;
        throw new HttpError(400, 'Invalid body', [{ path: 'days', message }]);
      }
      if (days !== undefined && before.state === 'expired') await checkRoom(client, now);
      const until = days === undefined ? undefined : daysAfter(now, days);
      const exception = titled(await changeException(client, id, { reason, until }, now));
      await recordAudit(client, {
        actor,
        action: 'exception.update',
        target: id,
        ip: clientIp(req),
        details: {
          rule: nameOf(exception),
          ...(reason !== undefined && { reason }),
          ...(until !== undefined && { until: exception.until }),
        },
      });
      return exception;
    });
    await apply();
    res.json(changed);
  });

  /** It leaves out nothing more. Ending one that was ended changes nothing. */
  router.post('/exceptions/:id/end', allow('analyst'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const actor = authOf(res).session.account.username;
    const now = new Date();
    const ended = await withTransaction(pool, async (client) => {
      const before = await lockException(client, id, now);
      if (before === undefined) throw new HttpError(404, 'Exception not found');
      if (before.state === 'ended') return titled(before);
      const exception = titled(await changeException(client, id, { endedBy: actor }, now));
      await recordAudit(client, {
        actor,
        action: 'exception.end',
        target: id,
        ip: clientIp(req),
        details: { rule: nameOf(exception), leftOut: exception.leftOut },
      });
      return exception;
    });
    await apply();
    res.json(ended);
  });

  router.get('/noise', allow('viewer'), async (req, res) => {
    const { days } = validate(noiseQuerySchema, req.query, 'query');
    await rules.ready();
    const now = new Date();
    const from = daysAfter(now, -days);
    const { alerts, rules: noisy } = await readNoise(pool, from, now);
    const response: Noise = {
      days,
      from: from.toISOString(),
      alerts,
      rules: noisy.map((rule) => {
        const meta = rules.get(rule.id)?.meta;
        return { ...rule, level: meta?.level ?? null, enabled: meta?.enabled ?? false };
      }),
    };
    res.json(response);
  });

  return router;
}
