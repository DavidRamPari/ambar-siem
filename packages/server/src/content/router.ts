/**
 * `GET /api/rules/:id/playbook?lang=en|es` (ARCHITECTURE §9, session S7): the content-pack
 * playbook of a rule in one language, with the rule's attribution (author, link, license,
 * as DRL 1.1 requires) and the generator's notice. `404` when the rule is unknown or has
 * no playbook (10 vendored rules have none, see content/README.md).
 *
 * `GET /api/playbooks/in-short?lang=en|es&rules=…` (S54): the first sentence of each one, for the
 * lists.
 */
import {
  firstSentence,
  inShortQuerySchema,
  playbookQuerySchema,
  ruleIdParamsSchema,
  type InShortResponse,
  type PlaybookResponse,
  type RuleMeta,
} from '@centinela/shared';
import { Router } from 'express';
import { allow } from '../auth/roles.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import type { RuleRecord } from '../detection/rules/ruleset.js';
import { loadContentPack, type StoredPlaybook } from './pack.js';
import { markOf } from './read-with.js';

/** A day of a rule, which SigmaHQ wrote with slashes until 2024. */
function dayOf(written: string | null): string | null {
  const day = written?.trim().replaceAll('/', '-');
  return day !== undefined && /^\d{4}-\d{2}-\d{2}$/.test(day) ? day : null;
}

/**
 * The day on which a rule changed, when it looks for something else than what its playbook was
 * read with (S60). Of a playbook that nobody marked, what there is are the two dates.
 */
export function changedSince(
  rule: Pick<RuleRecord, 'source'> & { meta: Pick<RuleMeta, 'date' | 'modified'> },
  { readWith, generated }: Pick<StoredPlaybook, 'readWith'> & { generated: { at: string } },
): string | null {
  const written = generated.at.slice(0, 10);
  const modified = dayOf(rule.meta.modified);
  if (readWith === null) return modified !== null && modified > written ? modified : null;
  return readWith === markOf(rule.source) ? null : (modified ?? dayOf(rule.meta.date) ?? written);
}

export function createPlaybookRouter({ config, rules }: Pick<AppDeps, 'config' | 'rules'>): Router {
  const router = Router();

  router.get('/rules/:id/playbook', allow('viewer'), (req, res) => {
    const { id } = validate(ruleIdParamsSchema, req.params, 'path');
    const { lang } = validate(playbookQuerySchema, req.query, 'query');
    const rule = rules.get(id);
    if (!rule) throw new HttpError(404, 'Rule not found');
    const stored = loadContentPack(config.contentDir).get(rule.meta.id);
    if (!stored) throw new HttpError(404, 'No playbook for this rule');
    const response: PlaybookResponse = {
      ruleId: rule.meta.id,
      lang,
      playbook: stored.playbooks[lang],
      rule: {
        title: rule.meta.title,
        author: rule.meta.author,
        url: rule.meta.url,
        license: rule.meta.license,
      },
      generated: stored.generated,
      ruleChanged: changedSince(rule, stored),
    };
    res.json(response);
  });

  router.get('/playbooks/in-short', allow('viewer'), (req, res) => {
    const { lang, rules: ids } = validate(inShortQuerySchema, req.query, 'query');
    const pack = loadContentPack(config.contentDir);
    const response: InShortResponse = {
      items: ids.flatMap((ruleId) => {
        const stored = pack.get(ruleId);
        return stored ? [{ ruleId, text: firstSentence(stored.playbooks[lang].summary) }] : [];
      }),
    };
    res.json(response);
  });

  return router;
}
