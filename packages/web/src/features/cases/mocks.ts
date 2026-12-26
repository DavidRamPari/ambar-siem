/**
 * MSW handlers for cases (S33), used in tests, with VITE_USE_MOCKS=true and in the demo on the
 * web. Bodies are validated with the shared schemas and refused as the server does. It begins
 * with a case that is open and another that was closed, of alerts that the fixtures have as
 * acknowledged and closed already.
 */
import {
  APPROVAL_HOURS,
  CASE_TIMES_DAYS,
  MAX_CASE_ALERTS,
  MAX_NAMED_ALERTS,
  MAX_NEAR_ALERTS,
  NEAR_HOURS,
  caseAlertsBodySchema,
  caseCloseBodySchema,
  caseCommentBodySchema,
  caseCreateBodySchema,
  caseNearQuerySchema,
  caseSummaryBodySchema,
  caseSummaryQuerySchema,
  caseUpdateBodySchema,
  casesQuerySchema,
  isSharedAccount,
  looseAlertsQuerySchema,
  uuidParamsSchema,
  type ActionRun,
  type Alert,
  type AuditAction,
  type Case,
  type CaseAction,
  type CaseConflict,
  type CaseDetail,
  type CaseEntry,
  type CaseLink,
  type CaseResolution,
  type CaseSummaryDraft,
  type CaseTask,
  type CaseTimes,
  type SummaryWriter,
} from '@centinela/shared';
import { HttpResponse, http, type PathParams } from 'msw';
import { z } from 'zod';
import { levelWeight } from '../../lib/levels';
import type { MockDb } from '../../mocks/fixtures/build';
import { jsonBody, problem, queryObject, validationProblem } from '../../mocks/respond';
import { MOCK_ACCOUNT_OF, MOCK_USERNAME, mockPeople, mockSession } from '../auth/account-mocks';
import { audit, mockActor, mockSignedIn } from '../auth/mocks';
import { mockEntity } from '../entities/mocks';
import { BLOCK_ADDRESS_ID, firstActions } from '../response/mock-actions';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

export interface MockCase {
  id: string;
  number: number;
  title: string;
  ownerId: string | null;
  openedAt: string;
  openedBy: string;
  end: { at: string; by: string; resolution: CaseResolution; summary: string } | null;
  updatedAt: string;
  alertIds: Set<string>;
  entries: CaseEntry[];
  /** `index` is the place of a step in its guide, which the page does not get. */
  tasks: (CaseTask & { index: number | null })[];
  /** The last one that somebody asked for goes first. */
  runs: Omit<ActionRun, 'named' | 'about' | 'signedIn'>[];
}

const uuid = (n: number) => `01930f6e-8a4b-7c2d-9e1f-ca5e${n.toString(16).padStart(8, '0')}`;

let cases: MockCase[] | undefined;
let made = 0;
let writer: SummaryWriter | null = null;

export function resetCasesMock(): void {
  cases = undefined;
  made = 0;
  writer = null;
}

/** Tests: a server that has an AI to ask for the summaries (S37). The demo on the web has none. */
export function mockSummaryWriter(own: SummaryWriter): void {
  writer = own;
}

/** An id that nobody has. */
export function newMockId(): string {
  made += 1;
  return uuid(made);
}

export function write(
  found: MockCase,
  action: CaseAction,
  by = mockActor(),
  at = new Date(),
): void {
  found.entries.push({ id: newMockId(), at: at.toISOString(), by, action });
  found.updatedAt = at.toISOString();
}

function begin(all: MockCase[], title: string, by: string, at = new Date()): MockCase {
  const found: MockCase = {
    id: newMockId(),
    number: Math.max(0, ...all.map(({ number }) => number)) + 1,
    title,
    ownerId: null,
    openedAt: at.toISOString(),
    openedBy: by,
    end: null,
    updatedAt: at.toISOString(),
    alertIds: new Set(),
    entries: [],
    tasks: [],
    runs: [],
  };
  all.push(found);
  return found;
}

/** Alerts, as an entry says which ones they are. */
const named = (alerts: readonly Alert[]) => ({
  count: alerts.length,
  first: alerts.slice(0, MAX_NAMED_ALERTS).map(({ id, ruleTitle: title }) => ({ id, title })),
});

/** Who guessed the password of `deploy`, and came back hours later through the web. */
const INTRUDER = '203.0.113.77';
/** Where the team of the mock signs in from. */
export const MOCK_OFFICE = '192.0.2.10';
const SCANNER = '10.20.9.5';

/** The ones that there are at the beginning: one that was closed, and one that goes on. */
function first({ alerts }: MockDb): MockCase[] {
  const all: MockCase[] = [];
  const analyst = MOCK_ACCOUNT_OF.analyst;
  const idOf = (username: string) =>
    mockPeople().find((person) => person.username === username)?.id ?? null;
  const about = (ip: string) =>
    alerts
      .filter(({ status, entities }) => status !== 'new' && entities.ips.includes(ip))
      .toSorted((a, b) => Date.parse(a.firstSeen) - Date.parse(b.firstSeen));
  const after = (alert: Alert | undefined, minutes: number) =>
    new Date(Date.parse(alert?.firstSeen ?? new Date().toISOString()) + minutes * MINUTE);

  const scan = about(SCANNER);
  const opened = after(scan[0], 35);
  const closed = begin(all, 'Something is trying every page of web-02', MOCK_USERNAME, opened);
  closed.ownerId = idOf(MOCK_USERNAME);
  closed.alertIds = new Set(scan.map(({ id }) => id));
  write(closed, { kind: 'opened', alerts: scan.length }, MOCK_USERNAME, opened);
  const summary =
    'It is our own scanner, which runs once a month. Next time there will be an exception for its address.';
  const end = { by: MOCK_USERNAME, resolution: 'false_positive', summary } as const;
  closed.end = { ...end, at: after(scan[0], 110).toISOString() };
  const { by, ...how } = end;
  write(closed, { kind: 'closed', ...how, alerts: 0 }, by, after(scan[0], 110));

  const [guessed, back] = about(INTRUDER);
  const open = begin(
    all,
    'Somebody got into bastion-01 as deploy',
    MOCK_USERNAME,
    after(guessed, 20),
  );
  open.ownerId = idOf(analyst);
  open.alertIds = new Set([guessed, back].flatMap((alert) => alert?.id ?? []));
  write(open, { kind: 'opened', alerts: 1 }, MOCK_USERNAME, after(guessed, 20));
  write(
    open,
    { kind: 'owner', from: MOCK_USERNAME, to: analyst },
    MOCK_USERNAME,
    after(guessed, 21),
  );
  const said =
    'I called whoever uses deploy: it was not them.\nThe account is closed, its keys are changed, and the disk of the machine is being copied.';
  write(open, { kind: 'comment', text: said }, analyst, after(guessed, 75));
  if (back) write(open, { kind: 'added', alerts: named([back]) }, analyst, after(back, 4));
  const text = 'The same address is on web-01 now. I am looking at what it left there.';
  write(open, { kind: 'comment', text }, analyst, after(back, 9));
  begun(open, analyst, after(guessed, 22), after(back, 12));
  return all;
}

/** What there is to do in the open one, and what somebody asked for in it. */
function begun(open: MockCase, analyst: string, first: Date, last: Date): void {
  const todo = (
    text: string,
    end: { at: Date; note: string } | null,
  ): MockCase['tasks'][number] => ({
    id: newMockId(),
    text,
    state: end === null ? 'open' : 'done',
    guide: null,
    index: null,
    addedAt: first.toISOString(),
    addedBy: analyst,
    endedAt: end?.at.toISOString() ?? null,
    endedBy: end === null ? null : analyst,
    note: end?.note ?? null,
  });
  open.tasks = [
    todo('Change the keys of deploy on every server that has them', {
      at: last,
      note: 'It had one on six servers. All of them are new.',
    }),
    todo('Look for the same address in the other servers, a week back', null),
  ];
  const [block] = firstActions().filter(({ id }) => id === BLOCK_ADDRESS_ID);
  if (block === undefined) return;
  const { id, name, description, host, approvers } = block;
  const run = {
    id: newMockId(),
    action: { id, name, description, host, approvers },
    target: { kind: 'address', name: INTRUDER },
    reason: 'It guessed the password of deploy, and hours later it came back through the web.',
    state: 'waiting',
    // Somebody asked for it a moment ago, whenever the demo is opened.
    askedAt: new Date(Date.now() - 6 * MINUTE).toISOString(),
    askedBy: analyst,
    expiresAt: new Date(Date.now() - 6 * MINUTE + APPROVAL_HOURS * HOUR).toISOString(),
    decidedAt: null,
    decidedBy: null,
    note: null,
    endedAt: null,
    error: null,
  } as const;
  open.runs = [run];
  const { target, reason } = run;
  const asked: CaseAction = { kind: 'asked', run: run.id, action: name, target, reason };
  write(open, asked, analyst, new Date(run.askedAt));
}

const casesOf = (db: MockDb) => (cases ??= first(db));

const linkOf = ({ id, number, title, end }: MockCase): CaseLink => ({
  id,
  number,
  title,
  state: end === null ? 'open' : 'closed',
});

/** The case that an alert is in. */
export function mockCaseOf(db: MockDb, alertId: string): CaseLink | null {
  const found = casesOf(db).find(({ alertIds }) => alertIds.has(alertId));
  return found === undefined ? null : linkOf(found);
}

const alertsOf = (db: MockDb, { alertIds }: MockCase): Alert[] =>
  db.alerts
    .filter(({ id }) => alertIds.has(id))
    .toSorted((a, b) => Date.parse(a.firstSeen) - Date.parse(b.firstSeen));

function caseFrom(db: MockDb, found: MockCase): Case {
  const alerts = alertsOf(db, found);
  const raised = alerts.map(({ createdAt }) => createdAt).toSorted();
  return {
    ...linkOf(found),
    level: alerts.toSorted((a, b) => levelWeight(b.level) - levelWeight(a.level))[0]?.level ?? null,
    owner: mockPeople(true).find(({ id }) => id === found.ownerId) ?? null,
    alerts: alerts.length,
    openAlerts: alerts.filter(({ status }) => status !== 'closed').length,
    firstAlertAt: raised[0] ?? null,
    openedAt: found.openedAt,
    openedBy: found.openedBy,
    closedAt: found.end?.at ?? null,
    closedBy: found.end?.by ?? null,
    resolution: found.end?.resolution ?? null,
    summary: found.end?.summary ?? null,
    waitingActions: found.runs.filter(({ state }) => state === 'waiting').length,
    updatedAt: found.updatedAt,
  };
}

/** Whether two alerts name the same host, user or address, at most a day apart. */
function areNear(a: Alert, b: Alert): boolean {
  const names = ({ host, entities: { hosts, users, ips } }: Alert) => [
    ...[host ?? [], hosts].flat().map((name) => `host ${name.toLowerCase()}`),
    ...users.filter((name) => !isSharedAccount(name)).map((name) => `user ${name.toLowerCase()}`),
    ...ips.map((name) => `address ${name}`),
  ];
  const others = new Set(names(b));
  const apart = NEAR_HOURS * HOUR;
  return (
    Date.parse(a.firstSeen) <= Date.parse(b.lastSeen) + apart &&
    Date.parse(b.firstSeen) <= Date.parse(a.lastSeen) + apart &&
    names(a).some((name) => others.has(name))
  );
}

const highestFirst = (a: Alert, b: Alert) =>
  levelWeight(b.level) - levelWeight(a.level) || Date.parse(b.lastSeen) - Date.parse(a.lastSeen);

function near(db: MockDb, alerts: readonly Alert[]): Alert[] {
  const ids = new Set(alerts.map(({ id }) => id));
  return db.alerts
    .filter(({ id, status }) => status !== 'closed' && !ids.has(id) && !mockCaseOf(db, id))
    .filter((alert) => alerts.some((other) => areNear(alert, other)))
    .toSorted(highestFirst)
    .slice(0, MAX_NEAR_ALERTS);
}

/** How long an action is on its way, which nobody does in the demo. */
const SENDING_MS = 1_500;

/** What came of what somebody approved a moment ago. */
function settle(found: MockCase): void {
  for (const run of found.runs) {
    if (run.state !== 'sending' || run.decidedAt === null) continue;
    const at = new Date(Date.parse(run.decidedAt) + SENDING_MS);
    if (at.getTime() > Date.now()) continue;
    run.state = 'done';
    run.endedAt = at.toISOString();
    const { id, action, target } = run;
    const ran = { kind: 'ran', run: id, action: action.name, target, state: 'done' } as const;
    write(found, { ...ran, error: null }, 'Ámbar', at);
  }
}

/** Somebody says no to what was asked for, or closes its case. */
export function rejectMockRun(
  found: MockCase,
  run: MockCase['runs'][number],
  note: string | null,
): void {
  const at = new Date().toISOString();
  const { id, action, target } = run;
  Object.assign(run, {
    state: 'rejected',
    decidedAt: at,
    decidedBy: mockActor(),
    endedAt: at,
    note,
  });
  write(found, { kind: 'rejected', run: id, action: action.name, target, note });
}

function detailOf(db: MockDb, found: MockCase): CaseDetail {
  const alerts = alertsOf(db, found);
  settle(found);
  return {
    case: caseFrom(db, found),
    alerts,
    entries: found.entries,
    near: found.end === null ? near(db, alerts) : [],
    tasks: found.tasks.map(({ index: _, ...task }) => task),
    runs: found.runs.map((run) => {
      const { kind, name } = run.target;
      const { importance, owner, address } = mockEntity(db, kind, name);
      return {
        ...run,
        named: alerts.some(({ host, entities }) =>
          (kind === 'address'
            ? entities.ips
            : kind === 'user'
              ? entities.users
              : [host ?? [], entities.hosts].flat()
          ).includes(name),
        ),
        about: { importance, owner, address },
        signedIn: name === MOCK_OFFICE ? { people: 2, lastAt: new Date().toISOString() } : null,
      };
    }),
    writer,
  };
}

/** As the mock has it, to see more than the page does. */
export const findMockCase = (db: MockDb, id: string): MockCase | undefined =>
  casesOf(db).find((found) => found.id === id);

/** Every case, and one of them whole, for the reports. */
export const mockCases = (db: MockDb): Case[] => casesOf(db).map((found) => caseFrom(db, found));
export function mockCaseDetail(db: MockDb, id: string): CaseDetail | undefined {
  const found = casesOf(db).find((one) => one.id === id);
  return found && detailOf(db, found);
}

export const caseConflict = (reason: CaseConflict, message: string = reason) =>
  problem(409, 'Conflict', 'The case cannot be changed so', [{ path: reason, message }]);
const notFound = () => problem(404, 'Not Found', 'Case not found');
const unauthorized = () => problem(401, 'Unauthorized', 'Sign in to continue');

/** Puts alerts in a case, or says why not. */
function bring(db: MockDb, found: MockCase, ids: readonly string[]): Response | Alert[] {
  const others = casesOf(db).filter(
    (other) => other !== found && ids.some((id) => other.alertIds.has(id)),
  );
  if (others.length > 0) {
    return caseConflict('in-other-case', others.map(({ number }) => number).join(', '));
  }
  const added = db.alerts.filter(({ id }) => ids.includes(id) && !found.alertIds.has(id));
  if (found.alertIds.size + added.length > MAX_CASE_ALERTS) return caseConflict('too-many-alerts');
  for (const alert of added) {
    found.alertIds.add(alert.id);
    if (alert.status === 'new') alert.status = 'acknowledged';
  }
  return added;
}

const median = (values: number[]): number | null => {
  const sorted = values.toSorted((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  if (sorted.length === 0) return null;
  return sorted.length % 2 === 1
    ? (sorted[middle] ?? null)
    : ((sorted[middle - 1] ?? 0) + (sorted[middle] ?? 0)) / 2;
};

/** What the changes of the cases have in common, here and in the mocks of the actions. */
export function createCaseChange(getDb: () => MockDb) {
  /** What each change of a case has in common; `work` answers itself when it cannot be done. */
  return async function change<T extends z.ZodType>(
    params: PathParams,
    request: Request,
    { schema, action, needs }: { schema: T; action: AuditAction; needs?: Case['state'] },
    work: (
      found: MockCase,
      body: z.output<T>,
      db: MockDb,
    ) => Response | undefined | Promise<Response | undefined>,
  ): Promise<Response> {
    if (!mockSignedIn()) return unauthorized();
    const path = uuidParamsSchema.safeParse(params);
    if (!path.success) return validationProblem(path.error);
    const body = schema.safeParse(await jsonBody(request));
    if (!body.success) return validationProblem(body.error);
    const db = getDb();
    const found = casesOf(db).find(({ id }) => id === path.data.id);
    if (found === undefined) return notFound();
    if (needs !== undefined && linkOf(found).state !== needs) {
      return caseConflict(needs === 'open' ? 'closed' : 'not-closed');
    }
    const before = found.entries.length;
    const refused = await work(found, body.data, db);
    if (refused) return refused;
    if (found.entries.length > before) {
      const { number } = found;
      audit({ actor: mockActor(), action, target: found.id, details: { number } });
    }
    return HttpResponse.json(detailOf(db, found));
  };
}

export function createCasesHandlers(getDb: () => MockDb) {
  const change = createCaseChange(getDb);
  return [
    http.get('/api/cases', ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const query = casesQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const { state, owner, q, cursor, limit } = query.data;
      const db = getDb();
      const ownerId = owner === 'me' ? mockSession()?.id : owner === 'nobody' ? null : owner;
      const items = casesOf(db)
        .filter((found) => !state || state.includes(linkOf(found).state))
        .filter((found) => ownerId === undefined || found.ownerId === ownerId)
        .filter(({ title, number }) =>
          (q?.toLowerCase().split(/\s+/) ?? []).every(
            (word) => title.toLowerCase().includes(word) || word.replace('#', '') === `${number}`,
          ),
        )
        .filter(({ number }) => cursor === undefined || number < Number(atob(cursor)))
        .toSorted((a, b) => b.number - a.number);
      const page = items.slice(0, limit);
      const last = page.at(-1);
      return HttpResponse.json({
        items: page.map((found) => caseFrom(db, found)),
        nextCursor: items.length > limit && last ? btoa(`${last.number}`).replace(/=+$/, '') : null,
      });
    }),

    http.post('/api/cases', async ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const body = caseCreateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const db = getDb();
      const all = casesOf(db);
      const { title, alertIds, ownerId = mockSession()?.id ?? null } = body.data;
      if (ownerId !== null && !mockPeople().some(({ id }) => id === ownerId)) {
        return caseConflict('owner');
      }
      const found = begin(all, title, mockActor());
      const added = bring(db, found, alertIds);
      if (added instanceof Response) {
        all.pop();
        return added;
      }
      found.ownerId = ownerId;
      write(found, { kind: 'opened', alerts: added.length });
      audit({
        actor: mockActor(),
        action: 'case.open',
        target: found.id,
        details: { number: found.number, title, alerts: added.length },
      });
      return HttpResponse.json(detailOf(db, found), { status: 201 });
    }),

    http.get('/api/cases/people', () =>
      mockSignedIn() ? HttpResponse.json({ items: mockPeople() }) : unauthorized(),
    ),

    http.get('/api/cases/times', () => {
      if (!mockSignedIn()) return unauthorized();
      const db = getDb();
      const all = casesOf(db).map((found) => caseFrom(db, found));
      const since = ({ openedAt, firstAlertAt }: Case) =>
        Math.min(Date.parse(openedAt), Date.parse(firstAlertAt ?? openedAt));
      const seconds = (found: Case, until: string) => (Date.parse(until) - since(found)) / 1000;
      const open = all.filter(({ state }) => state === 'open');
      const times: CaseTimes = {
        days: CASE_TIMES_DAYS,
        opened: all.length,
        closed: all.length - open.length,
        open: open.length,
        withoutOwner: open.filter(({ owner }) => owner === null).length,
        toOpen: median(all.map((found) => seconds(found, found.openedAt)).filter((n) => n > 0)),
        toClose: median(
          all.flatMap((found) => (found.closedAt === null ? [] : [seconds(found, found.closedAt)])),
        ),
      };
      return HttpResponse.json(times);
    }),

    http.get('/api/cases/near', ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const query = caseNearQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const db = getDb();
      const alert = db.alerts.find(({ id }) => id === query.data.alert);
      if (!alert) return problem(404, 'Not Found', 'Alert not found');
      return HttpResponse.json({
        alerts: near(db, [alert]),
        cases: casesOf(db)
          .filter(({ end }) => end === null)
          .filter((found) => alertsOf(db, found).some((other) => areNear(alert, other)))
          .toReversed()
          .slice(0, 5)
          .map(linkOf),
      });
    }),

    http.get('/api/cases/loose-alerts', ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const query = looseAlertsQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const about = query.data.about?.toLowerCase() ?? '';
      const db = getDb();
      const alerts = db.alerts
        .filter(({ id, status }) => status !== 'closed' && !mockCaseOf(db, id))
        .filter(({ host, entities: { hosts, users, ips } }) =>
          [host ?? '', ...hosts, ...users, ...ips].some((name) =>
            name.toLowerCase().includes(about),
          ),
        )
        .toSorted(highestFirst)
        .slice(0, MAX_NEAR_ALERTS);
      return HttpResponse.json({ alerts });
    }),

    http.get('/api/cases/:id', ({ params }) => {
      if (!mockSignedIn()) return unauthorized();
      const path = uuidParamsSchema.safeParse(params);
      if (!path.success) return validationProblem(path.error);
      const db = getDb();
      const found = casesOf(db).find(({ id }) => id === path.data.id);
      return found === undefined ? notFound() : HttpResponse.json(detailOf(db, found));
    }),

    http.patch('/api/cases/:id', ({ params, request }) =>
      change(
        params,
        request,
        { schema: caseUpdateBodySchema, action: 'case.update', needs: 'open' },
        (found, { title, ownerId }) => {
          const nameOf = (id: string | null) =>
            mockPeople(true).find((person) => person.id === id)?.username ?? null;
          if (ownerId && !mockPeople().some(({ id }) => id === ownerId))
            return caseConflict('owner');
          if (title !== undefined && title !== found.title) {
            write(found, { kind: 'title', from: found.title, to: title });
            found.title = title;
          }
          if (ownerId !== undefined && ownerId !== found.ownerId) {
            write(found, { kind: 'owner', from: nameOf(found.ownerId), to: nameOf(ownerId) });
            found.ownerId = ownerId;
          }
          return undefined;
        },
      ),
    ),

    http.post('/api/cases/:id/alerts', ({ params, request }) =>
      change(
        params,
        request,
        { schema: caseAlertsBodySchema, action: 'case.update', needs: 'open' },
        (found, { alertIds }, db) => {
          const added = bring(db, found, alertIds);
          if (added instanceof Response) return added;
          if (added.length > 0) write(found, { kind: 'added', alerts: named(added) });
          return undefined;
        },
      ),
    ),

    http.post('/api/cases/:id/alerts/remove', ({ params, request }) =>
      change(
        params,
        request,
        { schema: caseAlertsBodySchema, action: 'case.update', needs: 'open' },
        (found, { alertIds }, db) => {
          const removed = alertsOf(db, found).filter(({ id }) => alertIds.includes(id));
          for (const { id } of removed) found.alertIds.delete(id);
          if (removed.length > 0) write(found, { kind: 'removed', alerts: named(removed) });
          return undefined;
        },
      ),
    ),

    http.post('/api/cases/:id/comments', ({ params, request }) =>
      change(
        params,
        request,
        { schema: caseCommentBodySchema, action: 'case.comment' },
        (found, { text }) => {
          write(found, { kind: 'comment', text });
          return undefined;
        },
      ),
    ),

    http.post('/api/cases/:id/close', ({ params, request }) =>
      change(
        params,
        request,
        { schema: caseCloseBodySchema, action: 'case.close', needs: 'open' },
        (found, { resolution, summary, seen }, db) => {
          const its = alertsOf(db, found);
          const read = found.entries.findIndex(({ id }) => id === seen);
          const later = found.entries.slice(read + 1).some(({ by }) => by !== mockActor());
          if (seen !== undefined && later) return caseConflict('something-new');
          if (resolution === 'mistake' && its.length > 0) {
            return caseConflict('has-alerts', 'it has alerts, so it ends as they do');
          }
          const open = its.filter(({ status }) => status !== 'closed');
          for (const alert of open) {
            Object.assign(alert, { status: 'closed', resolution, note: alert.note ?? summary });
          }
          const at = new Date();
          for (const run of found.runs.filter(({ state }) => state === 'waiting')) {
            rejectMockRun(found, run, null);
          }
          found.end = { at: at.toISOString(), by: mockActor(), resolution, summary };
          write(found, { kind: 'closed', resolution, summary, alerts: open.length }, undefined, at);
          return undefined;
        },
      ),
    ),

    http.post('/api/cases/:id/reopen', ({ params, request }) =>
      change(
        params,
        request,
        // It takes no body.
        { schema: z.unknown(), action: 'case.reopen', needs: 'closed' },
        (found) => {
          found.end = null;
          write(found, { kind: 'reopened' });
          return undefined;
        },
      ),
    ),

    http.get('/api/cases/:id/summary', ({ params, request }) => {
      if (!mockSignedIn()) return unauthorized();
      const query = caseSummaryQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const found = casesOf(getDb()).find(({ id }) => id === params['id']);
      if (found === undefined || writer === null) return notFound();
      return HttpResponse.json(summaryDraft(found, writer, query.data.written === true));
    }),

    http.post('/api/cases/:id/summary', ({ params, request }) =>
      change(
        params,
        request,
        { schema: caseSummaryBodySchema, action: 'case.summary' },
        (found, { written, sha256, lang }) => {
          if (writer === null) return notFound();
          if (sha256 !== summaryDraft(found, writer, written).sha256) {
            return caseConflict('other-facts');
          }
          const { host, model } = writer;
          const text = 'Somebody guessed a password and got in.\n\nThe password was changed.';
          write(found, { kind: 'summary', text, lang, host, model });
          return undefined;
        },
      ),
    ),
  ];
}

/** Shorter than the real one, and another one when something was done in the case. */
function summaryDraft(found: MockCase, by: SummaryWriter, written: boolean): CaseSummaryDraft {
  const title = written ? `\nIts title: «${found.title}»` : '';
  return {
    writer: by,
    instructions: 'You write the summary of a security case.',
    facts: `CASE ${found.number}${title}\nPERSON-1 did ${found.entries.length} things on HOST-1.`,
    labels: 2,
    written: { words: written ? found.title.split(' ').length : 0, labels: 0 },
    sha256: `${written ? '1' : '0'}${String(found.entries.length).padStart(63, '0')}`,
  };
}
