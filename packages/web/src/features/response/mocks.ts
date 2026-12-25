/**
 * MSW handlers for the tasks and the actions of the cases (S36), used in tests, with
 * VITE_USE_MOCKS=true and in the demo on the web. Bodies are validated with the shared schemas
 * and refused as the server does. Nothing is sent to anybody: what somebody approves is done a
 * moment later.
 */
import {
  APPROVAL_HOURS,
  LEVELS,
  MAX_ACTIONS,
  MAX_NAMED_ALERTS,
  actionCreateBodySchema,
  actionUpdateBodySchema,
  caseRunParamsSchema,
  caseTaskParamsSchema,
  caseTaskUpdateBodySchema,
  caseTasksBodySchema,
  isTargetOf,
  reportQuerySchema,
  runCreateBodySchema,
  runRejectBodySchema,
  uuidParamsSchema,
  type Action,
  type ActionConflict,
  type ActionCreated,
  type AuditAction,
  type CaseGuides,
  type CaseTask,
  type DestinationTest,
  type GuidePart,
  type PlaybookLanguage,
} from '@centinela/shared';
import { HttpResponse, http, type PathParams } from 'msw';
import type { MockDb } from '../../mocks/fixtures/build';
import { playbookOf } from '../../mocks/playbook';
import { jsonBody, problem, queryObject, validationProblem } from '../../mocks/respond';
import { audit, mockActor, mockSignedIn } from '../auth/mocks';
import {
  caseConflict,
  createCaseChange,
  findMockCase,
  mockCaseDetail,
  newMockId,
  rejectMockRun,
  write,
  type MockCase,
} from '../cases/mocks';
import { firstActions } from './mock-actions';

const SECRET = 'whsec_QSBrZXkgdGhhdCBvbmx5IHRoZSBkZW1vIGhhcywgMzI=';
const HOUR = 60 * 60_000;

let actions: Action[] | undefined;
/** What the program of an action answers to a test. */
let answer: DestinationTest['error'] = null;

export function resetActionsMock(): void {
  actions = undefined;
  answer = null;
}
/** Before the page is opened: the ones that there are. */
export function setMockActions(items: Action[]): void {
  actions = items;
}
export function setMockActionTest(error: DestinationTest['error']): void {
  answer = error;
}

const current = (): Action[] => (actions ??= firstActions());
function put(action: Action): void {
  actions = [...current().filter(({ id }) => id !== action.id), action].toSorted((a, b) =>
    a.name.localeCompare(b.name),
  );
}

const unauthorized = () => problem(401, 'Unauthorized', 'Sign in to continue');
const conflict = (reason: ActionConflict) =>
  problem(409, 'Conflict', 'The action cannot be so', [{ path: reason, message: reason }]);
const taken = (name: string, besides?: string) =>
  current().some(
    (action) => action.id !== besides && action.name.toLowerCase() === name.toLowerCase(),
  );
const note = (action: AuditAction, target: string, details: { name: string }) =>
  audit({ actor: mockActor(), action, target, details });

function findAction(params: PathParams): Action | Response {
  if (!mockSignedIn()) return unauthorized();
  const path = uuidParamsSchema.safeParse(params);
  if (!path.success) return validationProblem(path.error);
  return (
    current().find(({ id }) => id === path.data.id) ?? problem(404, 'Not Found', 'Action not found')
  );
}

/** The steps of the guides of the rules of a case, the highest rule first. */
async function guidesOf(
  db: MockDb,
  { id, tasks }: MockCase,
  lang: PlaybookLanguage,
): Promise<CaseGuides['items']> {
  const rules = new Map(mockCaseDetail(db, id)?.alerts.map((alert) => [alert.ruleId, alert]));
  const sorted = [...rules.values()].toSorted(
    (a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level),
  );
  const items = await Promise.all(
    sorted.map(async ({ ruleId, ruleTitle: title, level }) => {
      const playbook = await playbookOf(ruleId, lang);
      if (playbook === null) return [];
      const stepsOf = (part: GuidePart, texts: readonly string[]) =>
        texts.map((text, index) => ({
          part,
          index,
          text,
          added: tasks.some(
            ({ guide, index: place }) =>
              guide?.ruleId === ruleId && guide.part === part && place === index,
          ),
        }));
      const steps = [
        ...stepsOf('triage', playbook.triageSteps),
        ...stepsOf('response', playbook.responseSteps),
      ];
      return [{ ruleId, title, level, steps }];
    }),
  );
  return items.flat();
}

type MockTask = MockCase['tasks'][number];

const newTask = (text: string, guide: CaseTask['guide'], index: number | null): MockTask => ({
  id: newMockId(),
  text,
  state: 'open',
  guide,
  index,
  addedAt: new Date().toISOString(),
  addedBy: mockActor(),
  endedAt: null,
  endedBy: null,
  note: null,
});

function addTasks(found: MockCase, added: readonly MockTask[]): void {
  if (added.length === 0) return;
  found.tasks.push(...added);
  const first = added.slice(0, MAX_NAMED_ALERTS).map(({ text }) => text);
  write(found, { kind: 'tasks', count: added.length, first });
}

/** One that waits for somebody to decide on it, or why it does not. */
function waiting(found: MockCase, params: PathParams): MockCase['runs'][number] | Response {
  const path = caseRunParamsSchema.safeParse(params);
  const run = found.runs.find(({ id }) => id === path.data?.runId);
  if (run === undefined) return problem(404, 'Not Found', 'Run not found');
  return run.state === 'waiting' ? run : caseConflict('not-waiting');
}

export function createResponseHandlers(getDb: () => MockDb) {
  const change = createCaseChange(getDb);

  return [
    http.get('/api/cases/:id/guides', async ({ params, request }) => {
      if (!mockSignedIn()) return unauthorized();
      const path = uuidParamsSchema.safeParse(params);
      if (!path.success) return validationProblem(path.error);
      const query = reportQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const found = findMockCase(getDb(), path.data.id);
      if (found === undefined) return problem(404, 'Not Found', 'Case not found');
      const items = await guidesOf(getDb(), found, query.data.lang);
      return HttpResponse.json<CaseGuides>({ items });
    }),

    http.post('/api/cases/:id/tasks', ({ params, request }) =>
      change(
        params,
        request,
        { schema: caseTasksBodySchema, action: 'case.task', needs: 'open' },
        async (found, body, db) => {
          if ('text' in body) {
            addTasks(found, [newTask(body.text, null, null)]);
            return undefined;
          }
          const guides = await guidesOf(db, found, body.lang);
          const added: MockTask[] = [];
          for (const { ruleId, part, index } of body.steps) {
            const guide = guides.find((item) => item.ruleId === ruleId);
            const step = guide?.steps.find((one) => one.part === part && one.index === index);
            if (guide === undefined || step === undefined) {
              return problem(400, 'Bad Request', 'Invalid body', [
                { path: 'steps', message: 'no guide of this case has this step' },
              ]);
            }
            const { title } = guide;
            if (!step.added) added.push(newTask(step.text, { ruleId, title, part }, index));
          }
          addTasks(found, added);
          return undefined;
        },
      ),
    ),

    http.patch('/api/cases/:id/tasks/:taskId', ({ params, request }) =>
      change(
        params,
        request,
        { schema: caseTaskUpdateBodySchema, action: 'case.task', needs: 'open' },
        (found, { state, note: said }) => {
          const path = caseTaskParamsSchema.safeParse(params);
          const task = found.tasks.find(({ id }) => id === path.data?.taskId);
          if (task === undefined) return problem(404, 'Not Found', 'Task not found');
          if (task.state === state && task.note === said) return undefined;
          task.state = state;
          task.note = said;
          task.endedAt = state === 'open' ? null : new Date().toISOString();
          task.endedBy = state === 'open' ? null : mockActor();
          write(found, { kind: 'task', text: task.text, state, note: said });
          return undefined;
        },
      ),
    ),

    http.post('/api/cases/:id/runs', ({ params, request }) =>
      change(
        params,
        request,
        { schema: runCreateBodySchema, action: 'action.ask', needs: 'open' },
        (found, { actionId, target: name, reason }) => {
          const action = current().find(({ id, enabled }) => id === actionId && enabled);
          if (action === undefined) return caseConflict('action-off');
          const target = { kind: action.target, name };
          if (!isTargetOf(action.target, name)) {
            return problem(400, 'Bad Request', 'Invalid body', [
              { path: 'target', message: 'must be an IP address' },
            ]);
          }
          const same = found.runs.some(
            (run) =>
              run.state === 'waiting' && run.action.id === actionId && run.target.name === name,
          );
          if (same) return caseConflict('asked-already');
          const { id, name: title, description, host, approvers } = action;
          const now = Date.now();
          const run = newMockId();
          found.runs.unshift({
            id: run,
            action: { id, name: title, description, host, approvers },
            target,
            reason,
            state: 'waiting',
            askedAt: new Date(now).toISOString(),
            askedBy: mockActor(),
            expiresAt: new Date(now + APPROVAL_HOURS * HOUR).toISOString(),
            decidedAt: null,
            decidedBy: null,
            note: null,
            endedAt: null,
            error: null,
          });
          write(found, { kind: 'asked', run, action: title, target, reason });
          return undefined;
        },
      ),
    ),

    http.post('/api/cases/:id/runs/:runId/approve', ({ params, request }) =>
      change(
        params,
        request,
        { schema: runRejectBodySchema, action: 'action.approve', needs: 'open' },
        (found) => {
          const run = waiting(found, params);
          if (run instanceof Response) return run;
          const action = current().find(({ id }) => id === run.action.id);
          if (action === undefined || !action.enabled) return caseConflict('action-off');
          if (Date.parse(action.updatedAt) > Date.parse(run.askedAt)) {
            return caseConflict('action-changed');
          }
          if (run.action.approvers === 'other' && run.askedBy === mockActor()) {
            return caseConflict('own-request');
          }
          run.state = 'sending';
          run.decidedAt = new Date().toISOString();
          run.decidedBy = mockActor();
          const { id, target } = run;
          write(found, { kind: 'approved', run: id, action: run.action.name, target });
          action.lastRun = { at: run.decidedAt, state: 'done' };
          return undefined;
        },
      ),
    ),

    http.post('/api/cases/:id/runs/:runId/reject', ({ params, request }) =>
      change(
        params,
        request,
        { schema: runRejectBodySchema, action: 'action.reject', needs: 'open' },
        (found, { note: said }) => {
          const run = waiting(found, params);
          if (run instanceof Response) return run;
          rejectMockRun(found, run, said);
          return undefined;
        },
      ),
    ),

    http.get('/api/actions', () =>
      mockSignedIn() ? HttpResponse.json({ items: current() }) : unauthorized(),
    ),

    http.post('/api/actions', async ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const body = actionCreateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { credentials, ...written } = body.data;
      if (current().length >= MAX_ACTIONS) return conflict('too-many');
      if (taken(written.name)) return conflict('name-taken');
      const at = new Date().toISOString();
      const action: Action = {
        ...written,
        id: newMockId(),
        enabled: true,
        host: new URL(credentials.url).host,
        lastRun: null,
        createdAt: at,
        updatedAt: at,
      };
      put(action);
      note('action.create', action.id, { name: action.name });
      return HttpResponse.json<ActionCreated>({ action, signingSecret: SECRET }, { status: 201 });
    }),

    http.patch('/api/actions/:id', async ({ params, request }) => {
      const found = findAction(params);
      if (found instanceof Response) return found;
      const body = actionUpdateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { credentials, ...written } = body.data;
      if (written.name !== undefined && taken(written.name, found.id)) {
        return conflict('name-taken');
      }
      const action: Action = {
        id: found.id,
        name: written.name ?? found.name,
        description: written.description ?? found.description,
        target: written.target ?? found.target,
        approvers: written.approvers ?? found.approvers,
        enabled: written.enabled ?? found.enabled,
        host: credentials === undefined ? found.host : new URL(credentials.url).host,
        lastRun: found.lastRun,
        createdAt: found.createdAt,
        updatedAt: new Date().toISOString(),
      };
      put(action);
      note('action.update', action.id, { name: action.name });
      return HttpResponse.json<ActionCreated>({ action, signingSecret: null });
    }),

    http.delete('/api/actions/:id', ({ params }) => {
      const found = findAction(params);
      if (found instanceof Response) return found;
      actions = current().filter(({ id }) => id !== found.id);
      note('action.delete', found.id, { name: found.name });
      return new HttpResponse(null, { status: 204 });
    }),

    http.post('/api/actions/:id/test', ({ params }) => {
      const found = findAction(params);
      if (found instanceof Response) return found;
      note('action.test', found.id, { name: found.name });
      return HttpResponse.json<DestinationTest>({ ok: answer === null, error: answer });
    }),
  ];
}
