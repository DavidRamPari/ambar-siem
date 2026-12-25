/**
 * Reports (S35, ARCHITECTURE §7.5 and §9): the one of a case, the file with its evidence, and
 * the summary of a week. They are made when somebody asks for them and nothing of them is kept;
 * who takes the evidence, and which file it was, is in the audit log.
 */
import { createHash } from 'node:crypto';
import {
  evidenceFileName,
  reportQuerySchema,
  uuidParamsSchema,
  weekReportQuerySchema,
  type CaseReport,
  type WeekReport,
} from '@centinela/shared';
import { Router } from 'express';
import { recordAudit } from '../auth/audit.js';
import { withTransaction } from '../db/sql.js';
import { authOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { alertsOfCase, getCase } from '../db/cases.js';
import { EXPORT_TYPES } from '../db/event-export.js';
import { eventsKeptBy } from '../db/evidence.js';
import { createSearches, SEARCH_LIMITS } from '../db/search-reader.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { writePiece } from '../http/write-piece.js';
import { makeCaseReport } from '../reports/case-report.js';
import { describeEvidence, EvidenceChanged, writeEvidence } from '../reports/evidence.js';
import { makeWeekReport } from '../reports/week-report.js';
import { clientIp } from '../security/client-ip.js';
import { searchesOf } from './searching.js';

export function createReportsRouter(
  deps: Pick<AppDeps, 'pool' | 'rules' | 'config' | 'countries' | 'indicators' | 'searchLimits'>,
): Router {
  const { pool, searchLimits = SEARCH_LIMITS } = deps;
  const router = Router();
  // One at a time: with the searches of the events, there are connections left for the rest.
  const searches = createSearches(pool, { ...searchLimits, atOnce: 1 });

  router.get('/cases/:id/report', allow('viewer'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const { lang } = validate(reportQuerySchema, req.query, 'query');
    const found = await getCase(pool, id);
    if (found === undefined) throw new HttpError(404, 'Case not found');
    const report: CaseReport = await makeCaseReport(
      deps,
      searchesOf(searches, res),
      found,
      lang,
      new Date(),
    );
    res.json(report);
  });

  router.get('/cases/:id/evidence', allow('analyst'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const found = await getCase(pool, id);
    if (found === undefined) throw new HttpError(404, 'Case not found');
    const alerts = (await alertsOfCase(pool, id)).map((alert) => alert.id);
    const run = searchesOf(searches, res);
    const evidence = await run((db) => eventsKeptBy(db, alerts));
    const { events, bytes, sha256 } = await describeEvidence(run, evidence);
    await withTransaction(pool, (client) =>
      recordAudit(client, {
        actor: authOf(res).session.account.username,
        action: 'case.evidence',
        target: id,
        ip: clientIp(req),
        details: { number: found.number, events, bytes, sha256 },
      }),
    );
    res.setHeader('Content-Type', EXPORT_TYPES.ndjson);
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="${evidenceFileName(found.number)}"`,
    );
    const hash = createHash('sha256');
    try {
      for await (const piece of writeEvidence(run, evidence.kept)) {
        hash.update(piece);
        await writePiece(res, piece);
      }
      if (hash.digest('hex') !== sha256) throw new EvidenceChanged();
    } catch (err) {
      // The connection is cut before the end is said, so another file, or half of it, is never
      // taken for the one of the audit log.
      if (!res.destroyed) throw err;
    }
    res.end();
  });

  router.get('/reports/week', allow('viewer'), async (req, res) => {
    const asked = validate(weekReportQuerySchema, req.query, 'query');
    const report: WeekReport = await makeWeekReport(deps, asked, new Date());
    res.json(report);
  });

  return router;
}
