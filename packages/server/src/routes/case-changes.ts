/**
 * What each change of a case has in common (S33, S36): it is written in one transaction with its
 * entry in the case and its row in the audit log, and then whoever has the dashboard open is
 * told. Each one answers with the whole case, as it is after it.
 */
import {
  uuidParamsSchema,
  type ActionRun,
  type ActionTarget,
  type Alert,
  type AuditAction,
  type Case,
  type CaseAction,
  type CaseConflict,
  type CaseDetail,
} from '@centinela/shared';
import type { Request, Response } from 'express';
import type { PoolClient } from 'pg';
import { recordAudit, signInsFrom, type JsonValue } from '../auth/audit.js';
import { authOf, originOf } from '../auth/guard.js';
import { addressFacts } from '../context/addresses.js';
import { NO_COUNTRIES } from '../context/countries.js';
import { tasksOfCase } from '../db/case-tasks.js';
import {
  alertsNear,
  alertsOfCase,
  entriesOfCase,
  getCase,
  lockCase,
  writeEntry,
} from '../db/cases.js';
import { findEntities } from '../db/entities.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { runsOfCase } from '../response/store.js';

export type CaseDeps = Pick<AppDeps, 'pool' | 'hub' | 'countries' | 'summaries'>;

export const conflict = (reason: CaseConflict, message: string) =>
  new HttpError(409, 'The case cannot be changed so', [{ path: reason, message }]);
export const caseNotFound = () => new HttpError(404, 'Case not found');

/** What a change did, for its entry, for the audit log and for those who are looking. */
export interface Done {
  /** Nothing to write: it was so already. */
  action: CaseAction | null;
  audit?: Record<string, JsonValue>;
  /** Alerts that have another status now. */
  alerts?: Alert[];
}

/** Who does it, with which key when it is a program of theirs (S41), and when. */
export interface Doing {
  by: { id: string; username: string; key: string | null };
  now: Date;
}

/** For how long an address is one of the team, after somebody signed in from it. */
const SIGN_INS_MS = 30 * 24 * 60 * 60_000;

type CaseAudit = Extract<AuditAction, `case.${string}` | `action.${string}`>;

/** Whether some of these alerts names it. Upper and lower case are the same name. */
function isNamed(alerts: readonly Alert[], { kind, name }: ActionTarget): boolean {
  const wanted = name.toLowerCase();
  return alerts.some(({ host, entities }) => {
    const names =
      kind === 'address'
        ? entities.ips
        : kind === 'user'
          ? entities.users
          : [host ?? [], entities.hosts].flat();
    return names.some((other) => other.toLowerCase() === wanted);
  });
}

export function createCaseChanges({ pool, hub, countries = NO_COUNTRIES, summaries }: CaseDeps) {
  /** What somebody asked for in a case, with what is known of each target. */
  async function runsOf(id: string, alerts: readonly Alert[]): Promise<ActionRun[]> {
    const runs = await runsOfCase(pool, id);
    const about = await findEntities(
      pool,
      new Date(),
      runs.map(({ target }) => target),
      (address) => addressFacts(address, countries),
    );
    const addresses = runs.flatMap(({ target }) => (target.kind === 'address' ? target.name : []));
    const signIns = await signInsFrom(
      pool,
      [...new Set(addresses)],
      new Date(Date.now() - SIGN_INS_MS),
    );
    const keyOf = ({ kind, name }: ActionTarget) => `${kind} ${name.toLowerCase()}`;
    const known = new Map(about.map((entity) => [keyOf(entity), entity]));
    return runs.map((run): ActionRun => {
      const entity = known.get(keyOf(run.target));
      return {
        id: run.id,
        action: run.action,
        target: run.target,
        named: isNamed(alerts, run.target),
        about: entity
          ? { importance: entity.importance, owner: entity.owner, address: entity.address }
          : null,
        signedIn: (run.target.kind === 'address' && signIns.get(run.target.name)) || null,
        reason: run.reason,
        state: run.state,
        askedAt: run.askedAt,
        askedBy: run.askedBy,
        expiresAt: run.expiresAt,
        decidedAt: run.decidedAt,
        decidedBy: run.decidedBy,
        note: run.note,
        endedAt: run.endedAt,
        error: run.error,
      };
    });
  }

  async function detailOf(found: Case): Promise<CaseDetail> {
    const alerts = await alertsOfCase(pool, found.id);
    return {
      case: found,
      alerts,
      entries: await entriesOfCase(pool, found.id),
      near: found.state === 'open' ? await alertsNear(pool, alerts) : [],
      tasks: await tasksOfCase(pool, found.id),
      runs: await runsOf(found.id, alerts),
      writer: summaries?.writer ?? null,
    };
  }

  async function answer(res: Response, id: string, changed: readonly Alert[] = []): Promise<void> {
    for (const alert of changed) hub.publish({ type: 'alert.updated', alert });
    hub.caseChanged(id);
    const found = await getCase(pool, id);
    if (found === undefined) throw caseNotFound();
    res.json(await detailOf(found));
  }

  async function change(
    req: Request,
    res: Response,
    auditAs: CaseAudit,
    /** The state in which it can be done; absent, in any. */
    needs: Case['state'] | undefined,
    /** Says what it did, or throws. */
    work: (client: PoolClient, found: Case, doing: Doing) => Promise<Done>,
  ): Promise<void> {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const { id: accountId, username } = authOf(res).session.account;
    const origin = originOf(req, res);
    const changed = await withTransaction(pool, async (client) => {
      const found = await lockCase(client, id);
      if (found === undefined) throw caseNotFound();
      // Read once nobody else is in the case: the time of a request that had to wait is the
      // time at which it was done, so the entries never go back in time.
      const now = new Date();
      if (needs !== undefined && found.state !== needs) {
        throw needs === 'open'
          ? conflict('closed', 'it is closed; open it again first')
          : conflict('not-closed', 'it is not closed');
      }
      const doing: Doing = { by: { id: accountId, username, key: origin.key }, now };
      const { action, audit = {}, alerts = [] } = await work(client, found, doing);
      if (action === null) return alerts;
      await writeEntry(client, id, doing.by, action, now);
      await recordAudit(client, {
        actor: username,
        action: auditAs,
        target: id,
        origin,
        details: { number: found.number, ...audit },
      });
      return alerts;
    });
    await answer(res, id, changed);
  }

  return { change, answer, detailOf };
}
