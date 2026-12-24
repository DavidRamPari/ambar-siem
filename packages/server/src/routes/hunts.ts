import {
  huntBodySchema,
  ruleIdParamsSchema,
  type HuntResponse,
  type RuleMeta,
} from '@centinela/shared';
import { Router, type Request } from 'express';
import { recordAudit } from '../auth/audit.js';
import { authOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { readHunt } from '../db/hunts.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { clientIp } from '../security/client-ip.js';

/** `/api/rules/:id/hunt`: a rule over the stored events (ARCHITECTURE §5.7 and §9). */
export function createHuntsRouter({
  pool,
  rules,
  hunts,
}: Pick<AppDeps, 'pool' | 'rules' | 'hunts'>): Router {
  const router = Router();

  function ruleOf(req: Request): RuleMeta {
    const { id } = validate(ruleIdParamsSchema, req.params, 'path');
    const rule = rules.get(id);
    if (!rule) throw new HttpError(404, 'Rule not found');
    return rule.meta;
  }
  const lastOf = async (rule: RuleMeta): Promise<HuntResponse> => ({
    hunt: await readHunt(pool, rule.id),
  });

  router.get('/rules/:id/hunt', allow('viewer'), async (req, res) => {
    res.json(await lastOf(ruleOf(req)));
  });

  router.post('/rules/:id/hunt', allow('analyst'), async (req, res) => {
    const rule = ruleOf(req);
    const { from, to, utcOffset } = validate(huntBodySchema, req.body, 'body');
    const result = await hunts.start({
      ruleId: rule.id,
      from: new Date(from),
      to: new Date(to),
      utcOffset,
      actor: authOf(res).session.account.username,
      ip: clientIp(req),
    });
    if (result === 'unknown') throw new HttpError(409, 'The engine cannot run this rule');
    if (result === 'busy') throw new HttpError(409, 'Another hunt is running');
    res.status(201).json(await lastOf(rule));
  });

  /** Stops it, and keeps what it found. One that ended meanwhile is left as it is. */
  router.post('/rules/:id/hunt/stop', allow('analyst'), async (req, res) => {
    const rule = ruleOf(req);
    if (await hunts.stop(rule.id)) {
      await recordAudit(pool, {
        actor: authOf(res).session.account.username,
        action: 'hunt.stop',
        target: rule.id,
        ip: clientIp(req),
        details: { title: rule.title },
      });
    }
    res.json(await lastOf(rule));
  });

  return router;
}
