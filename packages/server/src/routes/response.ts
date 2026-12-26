/**
 * What there is to do in a case, and the actions that somebody asks for in it (S36, ARCHITECTURE
 * §7.6 and §9). Asking, approving and sending are three steps: whoever asks does not send
 * anything, and what is sent is written when somebody approves it, in the same transaction.
 */
import {
  APPROVAL_HOURS,
  MAX_CASE_TASKS,
  MAX_NAMED_ALERTS,
  caseRunParamsSchema,
  caseTaskParamsSchema,
  caseTaskUpdateBodySchema,
  caseTasksBodySchema,
  isTargetOf,
  reportQuerySchema,
  runCreateBodySchema,
  runRejectBodySchema,
  uuidParamsSchema,
  type ActionBody,
  type CaseGuides,
} from '@centinela/shared';
import { Router } from 'express';
import type { PoolClient } from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { allow } from '../auth/roles.js';
import {
  addedSteps,
  countTasks,
  getTask,
  insertTasks,
  writeTask,
  type NewTask,
} from '../db/case-tasks.js';
import { alertsOfCase, getCase } from '../db/cases.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { normalizeIp } from '../parsers/common.js';
import { guidesOf } from '../response/guides.js';
import {
  approveRun,
  getAction,
  insertRun,
  lockRun,
  rejectRun,
  runsOfCase,
  type StoredRun,
} from '../response/store.js';
import { caseNotFound, conflict, createCaseChanges, type CaseDeps } from './case-changes.js';

const invalidBody = (path: string, message: string) =>
  new HttpError(400, 'Invalid body', [{ path, message }]);

/** What an entry of the case says of a run. */
const entryOf = ({ id: run, action, target }: Pick<StoredRun, 'id' | 'action' | 'target'>) => ({
  run,
  action: action.name,
  target,
});

export function createResponseRouter(
  deps: CaseDeps & Pick<AppDeps, 'config' | 'responder'>,
): Router {
  const { pool, responder } = deps;
  const router = Router();
  const { change } = createCaseChanges(deps);

  // -------------------------------------------------------------------------
  // Tasks
  // -------------------------------------------------------------------------

  router.get('/cases/:id/guides', allow('viewer'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const { lang } = validate(reportQuerySchema, req.query, 'query');
    if ((await getCase(pool, id)) === undefined) throw caseNotFound();
    const alerts = await alertsOfCase(pool, id);
    const response: CaseGuides = guidesOf(deps, alerts, lang, await addedSteps(pool, id));
    res.json(response);
  });

  router.post('/cases/:id/tasks', allow('analyst'), async (req, res) => {
    const body = validate(caseTasksBodySchema, req.body, 'body');
    await change(req, res, 'case.task', 'open', async (client, found, { by, now }) => {
      const tasks = 'text' in body ? [{ text: body.text, guide: null }] : await stepsAsked(client);
      const added = await insertTasks(client, found.id, tasks, by.username, now);
      if ((await countTasks(client, found.id)) > MAX_CASE_TASKS) {
        throw conflict('too-many-tasks', `at most ${MAX_CASE_TASKS}`);
      }
      if (added.length === 0) return { action: null };
      return {
        action: {
          kind: 'tasks',
          count: added.length,
          first: added.slice(0, MAX_NAMED_ALERTS).map(({ text }) => text),
        },
        audit: { added: added.map(({ id }) => id) },
      };

      /** The steps as their guides say them, of rules that raised some alert of the case. */
      async function stepsAsked(db: PoolClient): Promise<NewTask[]> {
        if ('text' in body) return [];
        const { items } = guidesOf(deps, await alertsOfCase(db, found.id), body.lang, []);
        return body.steps.map((step, i): NewTask => {
          const guide = items.find(({ ruleId }) => ruleId === step.ruleId);
          const text = guide?.steps.find(
            ({ part, index }) => part === step.part && index === step.index,
          )?.text;
          if (guide === undefined || text === undefined) {
            throw invalidBody(`steps.${i}`, 'no guide of this case has this step');
          }
          return { text, guide: { ...step, title: guide.title } };
        });
      }
    });
  });

  router.patch('/cases/:id/tasks/:taskId', allow('analyst'), async (req, res) => {
    const { taskId } = validate(caseTaskParamsSchema, req.params, 'path');
    const { state, note } = validate(caseTaskUpdateBodySchema, req.body, 'body');
    await change(req, res, 'case.task', 'open', async (client, found, { by, now }) => {
      const task = await getTask(client, found.id, taskId);
      if (task === undefined) throw new HttpError(404, 'Task not found');
      if (task.state === state && task.note === note) return { action: null };
      await writeTask(client, taskId, { state, note, by: by.username, now });
      return {
        action: { kind: 'task', text: task.text, state, note },
        audit: { task: taskId, state },
      };
    });
  });

  // -------------------------------------------------------------------------
  // Actions
  // -------------------------------------------------------------------------

  router.post('/cases/:id/runs', allow('analyst'), async (req, res) => {
    const { actionId, target: written, reason } = validate(runCreateBodySchema, req.body, 'body');
    await change(req, res, 'action.ask', 'open', async (client, found, { by, now }) => {
      const action = await getAction(client, actionId);
      if (action === undefined || !action.shown.enabled) {
        throw conflict('action-off', 'this action is not there, or it is off');
      }
      const { target: kind } = action.shown;
      if (!isTargetOf(kind, written)) {
        throw invalidBody(
          'target',
          kind === 'address' ? 'must be an IP address' : 'must be a name in one line',
        );
      }
      // An address is written in only one way, the one of the alerts and of the inventory.
      // In another one, whoever approves would be told that nothing is known of it.
      const name = kind === 'address' ? (normalizeIp(written) ?? written) : written;
      const target = { kind, name };
      const same = (await runsOfCase(client, found.id)).some(
        (run) =>
          run.state === 'waiting' &&
          run.action.id === actionId &&
          run.target.name.toLowerCase() === name.toLowerCase(),
      );
      if (same) throw conflict('asked-already', 'it waits for approval already');
      const id = uuidv7();
      const expiresAt = new Date(now.getTime() + APPROVAL_HOURS * 60 * 60_000);
      await insertRun(client, {
        id,
        caseId: found.id,
        action,
        target,
        reason,
        by,
        now,
        expiresAt,
      });
      const { shown } = action;
      return {
        action: { kind: 'asked', ...entryOf({ id, action: shown, target }), reason },
        audit: { run: id, name: shown.name, action: actionId, target },
      };
    });
  });

  /** One that waits for somebody to decide, or a `409` that says why it does not. */
  async function waitingRun(
    client: PoolClient,
    caseId: string,
    runId: string,
    now: Date,
  ): Promise<StoredRun> {
    const run = await lockRun(client, runId, { caseId });
    if (run === undefined) throw new HttpError(404, 'Run not found');
    if (run.state !== 'waiting' || Date.parse(run.expiresAt) <= now.getTime()) {
      throw conflict('not-waiting', 'somebody decided on it already, or its time is over');
    }
    return run;
  }

  // What decides on an action is a person: nothing runs by itself, also with a key (S41).
  const somebody = allow('analyst', { peopleOnly: true });

  router.post('/cases/:id/runs/:runId/approve', somebody, async (req, res) => {
    const { runId } = validate(caseRunParamsSchema, req.params, 'path');
    await change(req, res, 'action.approve', 'open', async (client, found, { by, now }) => {
      const run = await waitingRun(client, found.id, runId, now);
      const action = run.action.id === null ? undefined : await getAction(client, run.action.id);
      if (action === undefined || !action.shown.enabled) {
        throw conflict('action-off', 'this action is not there any more, or it is off');
      }
      // What somebody asked for is what is approved, and not what it has become since.
      if (action.version !== run.actionVersion) {
        throw conflict('action-changed', 'the action changed after it was asked for');
      }
      if (run.action.approvers === 'other' && run.askedById === by.id) {
        throw conflict('own-request', 'somebody else has to approve it');
      }
      const body: ActionBody = {
        type: 'action.run',
        timestamp: now.toISOString(),
        data: {
          action: run.action.name,
          target: run.target,
          reason: run.reason,
          case: { number: found.number, title: found.title },
          askedBy: run.askedBy,
          approvedBy: by.username,
        },
      };
      await approveRun(client, runId, { by: by.username, now, body: JSON.stringify(body) });
      return {
        action: { kind: 'approved', ...entryOf(run) },
        audit: { run: runId, name: run.action.name, target: run.target, askedBy: run.askedBy },
      };
    });
    responder.wake();
  });

  router.post('/cases/:id/runs/:runId/reject', somebody, async (req, res) => {
    const { runId } = validate(caseRunParamsSchema, req.params, 'path');
    const { note } = validate(runRejectBodySchema, req.body, 'body');
    await change(req, res, 'action.reject', 'open', async (client, found, { by, now }) => {
      const run = await waitingRun(client, found.id, runId, now);
      await rejectRun(client, runId, { by: by.username, now, note });
      return {
        action: { kind: 'rejected', ...entryOf(run), note },
        audit: { run: runId, name: run.action.name, target: run.target, askedBy: run.askedBy },
      };
    });
  });

  return router;
}
