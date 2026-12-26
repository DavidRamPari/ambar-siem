/**
 * The summary of a case that an AI writes (S37, ARCHITECTURE §7.8 and §9). First somebody sees
 * all that would be sent, and then asks for it with the SHA-256 of what they saw: if the case is
 * another one meanwhile, nothing is sent. What comes back stays in the case, as what it is.
 */
import { createHash } from 'node:crypto';
import {
  MAX_SUMMARY_LENGTH,
  SUMMARY_ERRORS,
  caseSummaryBodySchema,
  caseSummaryQuerySchema,
  uuidParamsSchema,
  type AttackIndex,
  type CaseSummaryDraft,
  type PlaybookLanguage,
} from '@centinela/shared';
import { loadAttackIndexSync } from '@centinela/shared/node';
import { Router } from 'express';
import { namesOfPeople } from '../auth/accounts.js';
import { recordAudit } from '../auth/audit.js';
import { authOf, originOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { tasksOfCase } from '../db/case-tasks.js';
import { alertsOfCase, entriesOfCase, getCase, lockCase, writeEntry } from '../db/cases.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { monitorMeta } from '../monitors/index.js';
import { DeliveryFailure } from '../notify/failure.js';
import { involvedIn } from '../reports/case-report.js';
import { createExplain } from '../reports/explain.js';
import { createWindowCounter } from '../security/rate-limit.js';
import { instructionsFor, tellCase } from '../summary/facts.js';
import { cut, type Summaries } from '../summary/index.js';
import type { Labels } from '../summary/labels.js';
import { caseNotFound, conflict, createCaseChanges, type CaseDeps } from './case-changes.js';

/** Each one can cost money, and nobody needs more: of one account, in an hour. */
export const SUMMARIES_PER_HOUR = 20;

export function createCaseSummaryRouter(
  deps: CaseDeps & Pick<AppDeps, 'rules' | 'config' | 'indicators' | 'logger'>,
): Router {
  const { pool, summaries, config, rules, logger } = deps;
  const router = Router();
  const { answer } = createCaseChanges(deps);
  const asked = createWindowCounter({ windowMs: 60 * 60_000, limit: SUMMARIES_PER_HOUR });
  let attack: AttackIndex | undefined;

  /** What the AI would be told of a case now, and who would be asked. */
  async function draftOf(
    id: string,
    lang: PlaybookLanguage,
    written: boolean,
  ): Promise<{ service: Summaries; number: number; draft: CaseSummaryDraft; labels: Labels }> {
    if (summaries === undefined) {
      throw new HttpError(404, 'Nobody said with which service the summaries are written');
    }
    const found = await getCase(pool, id);
    if (found === undefined) throw caseNotFound();
    const alerts = await alertsOfCase(pool, id);
    await rules.ready();
    const { text: facts, labels } = tellCase({
      found,
      alerts,
      entries: await entriesOfCase(pool, id),
      tasks: await tasksOfCase(pool, id),
      involved: await involvedIn(deps, alerts, new Date()),
      people: await namesOfPeople(pool),
      explain: createExplain({ config, rules }, lang),
      // One that is not there any more can be one that the organization wrote.
      ours: (ruleId) =>
        monitorMeta(ruleId) !== undefined ||
        (rules.get(ruleId) !== undefined && rules.own(ruleId) === undefined),
      attack: (attack ??= loadAttackIndexSync()),
      lang,
      written,
    });
    const instructions = instructionsFor(lang);
    const sha256 = createHash('sha256').update(`${instructions}\n\n${facts}`).digest('hex');
    return {
      service: summaries,
      number: found.number,
      labels,
      draft: {
        writer: summaries.writer,
        instructions,
        facts,
        labels: labels.count(),
        written: labels.inWritten(),
        sha256,
      },
    };
  }

  router.get('/cases/:id/summary', allow('analyst'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const { lang, written = false } = validate(caseSummaryQuerySchema, req.query, 'query');
    const { draft } = await draftOf(id, lang, written);
    res.json(draft);
  });

  // A program does not see what is sent, so it cannot ask for it either.
  router.post('/cases/:id/summary', allow('analyst', { peopleOnly: true }), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const { lang, written, sha256 } = validate(caseSummaryBodySchema, req.body, 'body');
    const { service, number, draft, labels } = await draftOf(id, lang, written);
    if (draft.sha256 !== sha256) {
      throw conflict('other-facts', 'the case is not as it was when this was shown');
    }
    const { id: account, username } = authOf(res).session.account;
    const wait = asked.wait(account);
    if (wait > 0) {
      const detail = `At most ${SUMMARIES_PER_HOUR} summaries an hour`;
      throw new HttpError(429, detail, undefined, { 'Retry-After': String(wait) });
    }
    asked.add(account);

    const { host, model } = draft.writer;
    // Before it leaves, so that it is known also when nothing comes back. Which text it was is
    // said by its SHA-256.
    await withTransaction(pool, (client) =>
      recordAudit(client, {
        actor: username,
        action: 'case.summary',
        target: id,
        origin: originOf(req, res),
        details: { number, host, model, lang, written, sha256 },
      }),
    );

    const gone = new AbortController();
    res.on('close', () => gone.abort());
    let text: string;
    try {
      // Cut before too: an answer that is one label again and again, with a long name in the place
      // of each one, would be hundreds of megabytes for a moment.
      const said = cut(await service.write(draft, gone.signal), MAX_SUMMARY_LENGTH);
      text = cut(labels.show(said), MAX_SUMMARY_LENGTH);
    } catch (err) {
      // Whoever asked went away: there is nobody to tell it to.
      if (gone.signal.aborted) return;
      if (!(err instanceof DeliveryFailure)) throw err;
      const code = SUMMARY_ERRORS.find((known) => known === err.code) ?? 'failing';
      logger.warn({ code, status: err.status }, 'the summary of a case was not written');
      throw new HttpError(502, 'The service did not write the summary', [
        { path: code, message: err.status === null ? '' : String(err.status) },
      ]);
    }
    await withTransaction(pool, async (client) => {
      if ((await lockCase(client, id)) === undefined) throw caseNotFound();
      const by = { username, key: null };
      const now = new Date();
      await writeEntry(client, id, by, { kind: 'summary', text, lang, host, model }, now);
    });
    await answer(res, id);
  });

  return router;
}
