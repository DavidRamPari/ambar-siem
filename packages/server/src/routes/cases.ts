/**
 * Cases (S33, ARCHITECTURE §7.3 and §9). A change is written in one transaction with its entry
 * in the case, what it does to the alerts and its row in the audit log; then whoever has the
 * dashboard open is told. Each one answers with the whole case, as it is after it.
 */
import {
  MAX_CASE_ALERTS,
  caseAlertsBodySchema,
  caseCloseBodySchema,
  caseCommentBodySchema,
  caseCreateBodySchema,
  caseNearQuerySchema,
  caseUpdateBodySchema,
  casesQuerySchema,
  looseAlertsQuerySchema,
  uuidParamsSchema,
  type Alert,
  type CaseAction,
  type CaseNear,
  type CasePage,
  type CasePeople,
  type CasePerson,
  type CaseTimes,
  type LooseAlerts,
} from '@centinela/shared';
import { Router } from 'express';
import type { PoolClient } from 'pg';
import { recordAudit } from '../auth/audit.js';
import { authOf, originOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { getAlert, triageAlerts } from '../db/alerts.js';
import {
  addAlerts,
  alertsNear,
  alertsOfCase,
  casePeople,
  caseTimes,
  casesNear,
  doneSince,
  getCase,
  listCases,
  looseAlerts,
  openCase,
  removeAlerts,
  waitToOpenCase,
  writeCase,
  writeEnd,
  writeEntry,
  type MovedAlerts,
} from '../db/cases.js';
import { withTransaction } from '../db/sql.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { rejectRun, runsOfCase } from '../response/store.js';
import { caseNotFound, conflict, createCaseChanges, type CaseDeps } from './case-changes.js';
import { invalidQuery } from './query.js';

/** A page goes on after the number of the last case of the one before. */
const cursorOf = (number: number) => Buffer.from(String(number), 'utf8').toString('base64url');
function numberIn(cursor: string | undefined): number | undefined {
  if (cursor === undefined) return undefined;
  const text = Buffer.from(cursor, 'base64url').toString('utf8');
  if (!/^[1-9]\d{0,8}$/.test(text)) throw invalidQuery('cursor', 'invalid cursor');
  return Number(text);
}

export function createCasesRouter(deps: CaseDeps): Router {
  const { pool } = deps;
  const router = Router();
  const { change, answer, detailOf } = createCaseChanges(deps);

  /** The person who is to have a case, or a `409` when that account cannot. */
  async function checkOwner(client: PoolClient, id: string): Promise<CasePerson> {
    const person = (await casePeople(client)).find((known) => known.id === id);
    if (person === undefined) throw conflict('owner', 'this account cannot have a case');
    return person;
  }

  /** Puts alerts in a case. Somebody has them now, so those that were new are acknowledged. */
  async function bring(
    client: PoolClient,
    id: string,
    alertIds: readonly string[],
    by: string,
    now: Date,
  ): Promise<{ added: MovedAlerts; acknowledged: Alert[] }> {
    const added = await addAlerts(client, id, alertIds, by, now);
    if ('taken' in added) throw conflict('in-other-case', added.taken.join(', '));
    const acknowledged = await triageAlerts(
      client,
      added.ids,
      { status: 'acknowledged', from: ['new'] },
      now,
    );
    return { added, acknowledged };
  }

  router.get('/cases', allow('viewer'), async (req, res) => {
    const { state, owner, q, cursor, limit } = validate(casesQuerySchema, req.query, 'query');
    const { items, more } = await listCases(pool, {
      state,
      ownerId: owner === 'me' ? authOf(res).session.account.id : owner === 'nobody' ? null : owner,
      text: q,
      before: numberIn(cursor),
      limit,
    });
    const last = items.at(-1);
    const page: CasePage = { items, nextCursor: more && last ? cursorOf(last.number) : null };
    res.json(page);
  });

  router.post('/cases', allow('analyst'), async (req, res) => {
    const { title, alertIds, ownerId } = validate(caseCreateBodySchema, req.body, 'body');
    const { id: own, username: by } = authOf(res).session.account;
    const origin = originOf(req, res);
    const { id, acknowledged } = await withTransaction(pool, async (client) => {
      const owner = ownerId === null ? null : await checkOwner(client, ownerId ?? own);
      // The time is read once it is its turn, so a higher number is never an earlier case.
      await waitToOpenCase(client);
      const now = new Date();
      const { id, number } = await openCase(client, { title, ownerId: owner?.id ?? null, by, now });
      const { added, acknowledged } = await bring(client, id, alertIds, by, now);
      const opened: CaseAction = { kind: 'opened', alerts: added.ids.length };
      await writeEntry(client, id, { username: by, key: origin.key }, opened, now);
      await recordAudit(client, {
        actor: by,
        action: 'case.open',
        target: id,
        origin,
        details: { number, title, owner: owner?.username ?? null, alerts: added.ids.length },
      });
      return { id, acknowledged };
    });
    res.status(201);
    await answer(res, id, acknowledged);
  });

  router.get('/cases/people', allow('viewer'), async (_req, res) => {
    const response: CasePeople = { items: await casePeople(pool) };
    res.json(response);
  });

  router.get('/cases/times', allow('viewer'), async (_req, res) => {
    const response: CaseTimes = await caseTimes(pool);
    res.json(response);
  });

  router.get('/cases/near', allow('viewer'), async (req, res) => {
    const { alert: id } = validate(caseNearQuerySchema, req.query, 'query');
    const alert = await getAlert(pool, id);
    if (!alert) throw new HttpError(404, 'Alert not found');
    const response: CaseNear = {
      alerts: await alertsNear(pool, [alert]),
      cases: await casesNear(pool, alert),
    };
    res.json(response);
  });

  router.get('/cases/loose-alerts', allow('viewer'), async (req, res) => {
    const { about } = validate(looseAlertsQuerySchema, req.query, 'query');
    const response: LooseAlerts = { alerts: await looseAlerts(pool, about) };
    res.json(response);
  });

  router.get('/cases/:id', allow('viewer'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const found = await getCase(pool, id);
    if (found === undefined) throw caseNotFound();
    res.json(await detailOf(found));
  });

  router.patch('/cases/:id', allow('analyst'), async (req, res) => {
    const body = validate(caseUpdateBodySchema, req.body, 'body');
    await change(req, res, 'case.update', 'open', async (client, found, { by, now }) => {
      const title = body.title ?? found.title;
      const owner =
        body.ownerId === undefined || body.ownerId === (found.owner?.id ?? null)
          ? found.owner
          : body.ownerId === null
            ? null
            : await checkOwner(client, body.ownerId);
      const [before, after] = [found.owner?.username ?? null, owner?.username ?? null];
      const renamed: CaseAction | null =
        title === found.title ? null : { kind: 'title', from: found.title, to: title };
      const given: CaseAction | null =
        before === after ? null : { kind: 'owner', from: before, to: after };
      if (renamed === null && given === null) return { action: null };
      await writeCase(client, found.id, { title, ownerId: owner?.id ?? null });
      // Two things at once are two entries.
      if (renamed !== null && given !== null) {
        await writeEntry(client, found.id, by, renamed, now);
      }
      return {
        action: given ?? renamed,
        audit: {
          ...(renamed && { title, titleBefore: found.title }),
          ...(given && { owner: after, ownerBefore: before }),
        },
      };
    });
  });

  router.post('/cases/:id/alerts', allow('analyst'), async (req, res) => {
    const { alertIds } = validate(caseAlertsBodySchema, req.body, 'body');
    await change(req, res, 'case.update', 'open', async (client, found, { by, now }) => {
      const { added, acknowledged } = await bring(client, found.id, alertIds, by.username, now);
      if (found.alerts + added.ids.length > MAX_CASE_ALERTS) {
        throw conflict('too-many-alerts', `at most ${MAX_CASE_ALERTS}`);
      }
      if (added.ids.length === 0) return { action: null };
      return {
        action: { kind: 'added', alerts: added.named },
        audit: { added: added.ids },
        alerts: acknowledged,
      };
    });
  });

  router.post('/cases/:id/alerts/remove', allow('analyst'), async (req, res) => {
    const { alertIds } = validate(caseAlertsBodySchema, req.body, 'body');
    await change(req, res, 'case.update', 'open', async (client, found) => {
      const removed = await removeAlerts(client, found.id, alertIds);
      if (removed.ids.length === 0) return { action: null };
      return {
        action: { kind: 'removed', alerts: removed.named },
        audit: { removed: removed.ids },
      };
    });
  });

  // Also once it is closed: what was learned is often written the day after.
  router.post('/cases/:id/comments', allow('analyst'), async (req, res) => {
    const { text } = validate(caseCommentBodySchema, req.body, 'body');
    await change(req, res, 'case.comment', undefined, () =>
      Promise.resolve({ action: { kind: 'comment', text }, audit: { length: text.length } }),
    );
  });

  router.post('/cases/:id/close', allow('analyst'), async (req, res) => {
    const { resolution, summary, seen } = validate(caseCloseBodySchema, req.body, 'body');
    await change(req, res, 'case.close', 'open', async (client, found, { by, now }) => {
      if (seen !== undefined && (await doneSince(client, found.id, seen, by))) {
        throw conflict('something-new', 'somebody did something in it since it was read');
      }
      const its = await alertsOfCase(client, found.id);
      if (resolution === 'mistake' && its.length > 0) {
        throw conflict('has-alerts', 'it has alerts, so it ends as they do');
      }
      const open = its.filter(({ status }) => status !== 'closed');
      // What the case says is the note of the alerts that have none of their own.
      const alerts =
        resolution === 'mistake'
          ? []
          : await triageAlerts(
              client,
              open.map(({ id }) => id),
              { status: 'closed', resolution, noteIfNone: summary, from: ['new', 'acknowledged'] },
              now,
            );
      await writeEnd(client, found.id, { at: now, by: by.username, resolution, summary });
      // What nobody had approved is not going to be: the case is over.
      const rejected: string[] = [];
      for (const { id, state, action, target } of await runsOfCase(client, found.id)) {
        if (state !== 'waiting') continue;
        rejected.push(id);
        await rejectRun(client, id, { by: by.username, now, note: null });
        const entry: CaseAction = {
          kind: 'rejected',
          run: id,
          action: action.name,
          target,
          note: null,
        };
        await writeEntry(client, found.id, by, entry, now);
      }
      return {
        action: { kind: 'closed', resolution, summary, alerts: alerts.length },
        audit: { resolution, alerts: alerts.map(({ id }) => id), rejected },
        alerts,
      };
    });
  });

  router.post('/cases/:id/reopen', allow('analyst'), async (req, res) => {
    await change(req, res, 'case.reopen', 'closed', async (client, found) => {
      await writeEnd(client, found.id, null);
      return { action: { kind: 'reopened' } };
    });
  });

  return router;
}
