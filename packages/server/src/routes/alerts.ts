import {
  MAX_ALERT_DETAIL_EVENTS,
  alertBulkBodySchema,
  alertPatchBodySchema,
  alertsQuerySchema,
  isSharedAccount,
  uuidParamsSchema,
  type Alert,
  type AlertBulkResponse,
  type AlertDetailResponse,
} from '@centinela/shared';
import { Router } from 'express';
import { recordAudit } from '../auth/audit.js';
import { authOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { addressFacts } from '../context/addresses.js';
import { NO_COUNTRIES } from '../context/countries.js';
import { getAlert, listAlerts, triageAlert, triageAlerts } from '../db/alerts.js';
import { caseOfAlert } from '../db/cases.js';
import { findEntities, type EntityName } from '../db/entities.js';
import { eventsForAlert } from '../db/events-read.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { differentValues, valuesOf, type EventValue } from '../indicators/values.js';
import { monitorMeta } from '../monitors/index.js';
import { clientIp } from '../security/client-ip.js';
import { checkIp, parseCursor, resolveTimeRange } from './query.js';

/** Whoever an alert names, but for the accounts that every machine has (S28). */
function namesOf({ host, entities }: Alert): EntityName[] {
  const hosts = host === null ? entities.hosts : [host, ...entities.hosts];
  return [
    ...hosts.map((name) => ({ kind: 'host' as const, name })),
    ...entities.users
      .filter((name) => !isSharedAccount(name))
      .map((name) => ({ kind: 'user' as const, name })),
    ...entities.ips.map((name) => ({ kind: 'address' as const, name })),
  ];
}

/**
 * Alerts (ARCHITECTURE §7, §9): list, detail with rule and timeline, triage of one alert
 * and bulk triage. Triage changes are published on the live stream as `alert.updated` and
 * written to the audit log in the same transaction as the change.
 */
export function createAlertsRouter({
  pool,
  rules,
  hub,
  countries = NO_COUNTRIES,
  indicators,
}: Pick<AppDeps, 'pool' | 'rules' | 'hub' | 'countries' | 'indicators'>) {
  const router = Router();

  router.get('/alerts', allow('viewer'), async (req, res) => {
    const query = validate(alertsQuerySchema, req.query, 'query');
    const page = await listAlerts(pool, {
      ...resolveTimeRange(query),
      status: query.status,
      level: query.level,
      ruleId: query.ruleId,
      technique: query.technique,
      host: query.host,
      ip: checkIp(query.ip),
      user: query.user,
      after: parseCursor(query.cursor),
      limit: query.limit,
    });
    res.json(page);
  });

  router.post('/alerts/bulk', allow('analyst'), async (req, res) => {
    const body = validate(alertBulkBodySchema, req.body, 'body');
    const actor = authOf(res).session.account.username;
    const updated = await withTransaction(pool, async (client) => {
      const alerts = await triageAlerts(client, body.ids, body);
      await recordAudit(client, {
        actor,
        action: 'alert.bulk_triage',
        ip: clientIp(req),
        details: {
          status: body.status,
          resolution: body.resolution ?? null,
          requested: body.ids.length,
          updated: alerts.map((alert) => alert.id),
        },
      });
      return alerts;
    });
    for (const alert of updated) hub.publish({ type: 'alert.updated', alert });
    const response: AlertBulkResponse = { updated: updated.length };
    res.json(response);
  });

  router.get('/alerts/:id', allow('viewer'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const alert = await getAlert(pool, id);
    if (!alert) throw new HttpError(404, 'Alert not found');
    const events = await eventsForAlert(pool, id, MAX_ALERT_DETAIL_EVENTS);
    const about = await findEntities(pool, new Date(), namesOf(alert), (address) =>
      addressFacts(address, countries),
    );
    // What its events say, and the addresses that it keeps of others that it no longer has.
    const values = differentValues([
      ...events.flatMap(valuesOf),
      ...alert.entities.ips.map((value): EventValue => ({
        kind: 'address',
        value,
        field: 'source.ip',
      })),
    ]);
    const threats = (await indicators?.known(values)) ?? [];
    await rules.ready();
    const response: AlertDetailResponse = {
      alert,
      rule: alert.ruleType === 'system' ? null : (rules.get(alert.ruleId)?.meta ?? null),
      monitor: alert.ruleType === 'system' ? (monitorMeta(alert.ruleId) ?? null) : null,
      events,
      why: alert.ruleType === 'system' ? null : rules.why(alert.ruleId, events),
      about,
      countries: about.some(({ address }) => address?.country) ? countries.source() : null,
      threats,
      inCase: await caseOfAlert(pool, id),
    };
    res.json(response);
  });

  router.patch('/alerts/:id', allow('analyst'), async (req, res) => {
    const { id } = validate(uuidParamsSchema, req.params, 'path');
    const body = validate(alertPatchBodySchema, req.body, 'body');
    const actor = authOf(res).session.account.username;
    const result = await withTransaction(pool, async (client) => {
      const triaged = await triageAlert(client, id, body);
      if (triaged.ok) {
        await recordAudit(client, {
          actor,
          action: 'alert.triage',
          target: id,
          ip: clientIp(req),
          details: {
            status: body.status,
            resolution: body.resolution ?? null,
            note: body.note === undefined ? 'kept' : body.note === null ? 'cleared' : 'set',
          },
        });
      }
      return triaged;
    });
    if (!result.ok) {
      if (result.reason === 'not-found') throw new HttpError(404, 'Alert not found');
      throw new HttpError(409, `An alert cannot go from ${result.current} to ${body.status}`);
    }
    hub.publish({ type: 'alert.updated', alert: result.alert });
    res.json(result.alert);
  });

  return router;
}
