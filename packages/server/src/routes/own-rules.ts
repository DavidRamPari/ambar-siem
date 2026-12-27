import { randomUUID } from 'node:crypto';
import {
  MAX_OWN_RULES,
  MAX_OWN_RULES_LENGTH,
  MAX_RULE_TEXT_PER_DAY,
  changedRuleBodySchema,
  newRuleBodySchema,
  ruleCheckBodySchema,
  ruleDraftQuerySchema,
  ruleIdParamsSchema,
  ruleTryBodySchema,
  type OwnRuleInfo,
  type RuleDraft,
  type RuleDraftQuery,
  type RuleMeta,
  type RuleProblem,
  type RuleRefusal,
  type RuleVersions,
} from '@centinela/shared';
import express, { Router } from 'express';
import type { PoolClient } from 'pg';
import { recordAudit, type AuditRecord } from '../auth/audit.js';
import { authOf, originOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { getEvent } from '../db/events-read.js';
import { endExceptionsOf } from '../db/exceptions.js';
import { forgetHunt } from '../db/hunts.js';
import {
  lastVersion,
  textKeptSince,
  versionsOf,
  writeVersion,
  type OwnRule,
} from '../db/own-rules.js';
import { forgetRuleState, saveRuleState } from '../db/rule-state.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { checkRule } from '../detection/check.js';
import { draftFromEvent, draftFromRule, exampleDraft } from '../detection/draft.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { createRuleReader } from '../rule-check.js';
import { createTrials } from '../trials.js';

/** A rule and a line to try it with, both as long as they can be. */
const BODY_LIMIT = '500kb';
const DAY_MS = 86_400_000;

export const ownRuleInfo = (rule: OwnRule): OwnRuleInfo => ({
  version: rule.version,
  createdBy: rule.createdBy,
  createdAt: rule.createdAt.toISOString(),
  changedBy: rule.writtenBy,
  changedAt: rule.writtenAt.toISOString(),
});

/** The dashboard says it with its words; this is for whoever uses the API. */
function sayProblem({ line, code, detail }: RuleProblem): string {
  const where = line === null ? '' : `line ${line}: `;
  return `${where}${code}${detail === null ? '' : ` (${detail})`}`;
}

function refuseText(problems: readonly RuleProblem[]): HttpError {
  const errors = problems
    .filter(({ severity }) => severity === 'error')
    .map((problem) => ({ path: 'source', message: sayProblem(problem) }));
  return new HttpError(400, 'The rule cannot run as it is written', errors);
}

const refuse = (why: RuleRefusal, detail: string, about: readonly string[] = [detail]) =>
  new HttpError(
    409,
    detail,
    about.map((message) => ({ path: why, message })),
  );

/**
 * Rules that are written in the dashboard (S30, ARCHITECTURE §5.12 and §9). A change is written
 * with its audit row in one transaction and then given to the engine, which applies it from the
 * next event on. A new rule is off until somebody turns it on.
 */
export function createOwnRulesRouter({
  pool,
  rules,
  hunts,
  logger,
}: Pick<AppDeps, 'pool' | 'rules' | 'hunts' | 'logger'>): Router {
  const router = Router();
  const json = express.json({ limit: BODY_LIMIT });
  const reader = createRuleReader({ pool, rules });
  const tryRule = createTrials();

  /** One change at a time: each is checked against the rules that the one before it left. */
  let turn: Promise<unknown> = Promise.resolve();
  function inTurn<T>(change: () => Promise<T>): Promise<T> {
    const next = turn.then(change);
    turn = next.catch(() => undefined);
    return next;
  }

  const readOwnRules = () => rules.readOwnRules();
  const readExceptions = () => rules.readExceptions();

  /** The change is stored. If the engine cannot be told, it reads it before its next batch. */
  async function apply(...reads: Array<() => Promise<void>>): Promise<void> {
    try {
      for (const read of reads) await read();
    } catch (err) {
      logger.error({ err }, 'the rules could not be read; the next batch tries again');
      throw new HttpError(503, 'It was kept, and it is applied as soon as the database answers');
    }
  }

  /**
   * Room for a text in the place of another one. One that is shorter than what it replaces always
   * has it in the engine, also when there is more than what fits.
   */
  async function refuseTooMuch(source: string, before = ''): Promise<void> {
    const together = rules.ownLength() - before.length + source.length;
    if (source.length > before.length && together > MAX_OWN_RULES_LENGTH) {
      const most = `At most ${MAX_OWN_RULES_LENGTH} characters in all the rules together`;
      throw refuse('too-long', `${most}; delete or shorten one first`);
    }
    const kept = await textKeptSince(pool, new Date(Date.now() - DAY_MS));
    if (kept + source.length > MAX_RULE_TEXT_PER_DAY) {
      throw refuse('too-often', `At most ${MAX_RULE_TEXT_PER_DAY} characters of rules in a day`);
    }
  }

  /** Not a rule more that stops running because of a change in another. */
  function refuseBreaking(id: string, source: string | null): void {
    const broken = rules.brokenBy(id, source);
    if (broken.length === 0) return;
    const titles = broken.map(({ title }) => title);
    const detail = `Other rules look at this one and could not run: ${titles.join(', ')}`;
    throw refuse('breaks', detail, titles);
  }

  /** As its text says, once the engine has it. */
  function loadedRule(id: string): RuleMeta {
    const meta = rules.get(id)?.meta;
    if (meta === undefined) throw new Error(`the rule ${id} was kept and is not there`);
    return meta;
  }

  /** What a text that can be kept says of itself. */
  async function readable(source: string, id?: string): Promise<RuleMeta> {
    const { problems, loaded } = checkRule(source, await reader.context(source, id));
    if (loaded === null) throw refuseText(problems);
    return loaded.record.meta;
  }

  /** A rule that can be changed here, with its id as its text has it. */
  function ownRule(asked: string): { rule: OwnRule; id: string; title: string } {
    const meta = rules.get(asked)?.meta;
    if (meta === undefined) throw new HttpError(404, 'Rule not found');
    const rule = rules.own(asked);
    if (rule === undefined) throw refuse('not-own', 'This rule is not one of the dashboard');
    return { rule, id: meta.id, title: meta.title };
  }

  async function write(
    client: PoolClient,
    version: Parameters<typeof writeVersion>[1],
    audit: Pick<AuditRecord, 'action' | 'origin' | 'details'>,
  ): Promise<void> {
    if (!(await writeVersion(client, version))) {
      throw refuse('changed', 'Somebody changed this rule meanwhile');
    }
    await recordAudit(client, { ...audit, actor: version.writtenBy, target: version.id });
  }

  async function draft({ from, event: eventId, language }: RuleDraftQuery, author: string) {
    const options = {
      id: randomUUID(),
      author,
      today: new Date().toISOString().slice(0, 10),
      language,
    };
    if (from !== undefined) {
      const record = rules.ruleSet.rule(from);
      const copy = record && draftFromRule(record, options);
      if (!copy) throw new HttpError(404, 'Rule not found');
      return copy;
    }
    if (eventId === undefined) return exampleDraft(options);
    const event = await getEvent(pool, eventId);
    if (event === undefined) throw new HttpError(404, 'Event not found');
    return draftFromEvent(event, rules.ruleSet, options);
  }

  router.get('/rules/new', allow('analyst'), async (req, res) => {
    const query = validate(ruleDraftQuerySchema, req.query, 'query');
    await rules.ready();
    const response: RuleDraft = {
      source: await draft(query, authOf(res).session.account.username),
    };
    res.json(response);
  });

  router.post('/rules/check', allow('analyst'), json, async (req, res) => {
    res.json(await reader.check(validate(ruleCheckBodySchema, req.body, 'body')));
  });

  router.post('/rules/try', allow('analyst'), json, async (req, res) => {
    const body = validate(ruleTryBodySchema, req.body, 'body');
    const gone = new AbortController();
    res.on('close', () => gone.abort());
    const context = await reader.context(body.source, body.id);
    const answer = await tryRule(body, { pool, context, signal: gone.signal }).catch(
      (err: unknown) => {
        if (gone.signal.aborted) return undefined;
        throw err;
      },
    );
    if (answer === undefined) return;
    if ('problems' in answer) throw refuseText(answer.problems);
    if ('missing' in answer) throw new HttpError(404, 'Event not found');
    if ('unread' in answer) {
      const error = { path: 'with.text', message: answer.unread };
      throw new HttpError(400, 'The line cannot be read', [error]);
    }
    res.json(answer.tried);
  });

  router.post('/rules', allow('analyst'), json, async (req, res) => {
    const { source } = validate(newRuleBodySchema, req.body, 'body');
    const writtenBy = authOf(res).session.account.username;
    const origin = originOf(req, res);
    const rule = await inTurn(async () => {
      const { id, title } = await readable(source);
      if (rules.ownCount() >= MAX_OWN_RULES) {
        throw refuse('too-many', `At most ${MAX_OWN_RULES} rules; delete one first`);
      }
      await refuseTooMuch(source);
      await withTransaction(pool, async (client) => {
        // One more than the last when a rule with this id was deleted.
        const version = (await lastVersion(client, id)) + 1;
        const written = { id, version, source, writtenBy, writtenAt: new Date() };
        await write(client, written, {
          action: 'rule.create',
          origin,
          details: { title, version },
        });
        await saveRuleState(client, id, { enabled: false, level: null });
      });
      await apply(readOwnRules);
      return loadedRule(id);
    });
    res.status(201).json(rule);
  });

  router.put('/rules/:id', allow('analyst'), json, async (req, res) => {
    const { id: asked } = validate(ruleIdParamsSchema, req.params, 'path');
    const { source, version: before } = validate(changedRuleBodySchema, req.body, 'body');
    const writtenBy = authOf(res).session.account.username;
    const origin = originOf(req, res);
    const rule = await inTurn(async () => {
      await rules.ready();
      const { rule: current, id } = ownRule(asked);
      if (current.version !== before) {
        throw refuse('changed', 'Somebody changed this rule meanwhile');
      }
      const { title } = await readable(source, id);
      if (source !== current.source) {
        await refuseTooMuch(source, current.source);
        refuseBreaking(id, source);
        await hunts.stop(id);
        const version = before + 1;
        await withTransaction(pool, async (client) => {
          const written = { id, version, source, writtenBy, writtenAt: new Date() };
          await write(client, written, {
            action: 'rule.edit',
            origin,
            details: { title, version },
          });
          // What a hunt found is of the text that it had.
          await forgetHunt(client, id);
        });
        await apply(readOwnRules);
      }
      return loadedRule(id);
    });
    res.json(rule);
  });

  router.delete('/rules/:id', allow('analyst'), async (req, res) => {
    const { id: asked } = validate(ruleIdParamsSchema, req.params, 'path');
    const writtenBy = authOf(res).session.account.username;
    const origin = originOf(req, res);
    await inTurn(async () => {
      await rules.ready();
      const { rule: current, id, title } = ownRule(asked);
      refuseBreaking(id, null);
      await hunts.stop(id);
      await withTransaction(pool, async (client) => {
        const writtenAt = new Date();
        const version = current.version + 1;
        const exceptions = await endExceptionsOf(client, id, writtenBy, writtenAt);
        const details = { title, version, exceptions };
        const written = { id, version, source: null, writtenBy, writtenAt };
        await write(client, written, { action: 'rule.delete', origin, details });
        await forgetRuleState(client, id);
        await forgetHunt(client, id);
      });
      await apply(readOwnRules, readExceptions);
    });
    res.status(204).end();
  });

  router.get('/rules/:id/versions', allow('viewer'), async (req, res) => {
    const { id } = validate(ruleIdParamsSchema, req.params, 'path');
    await rules.ready();
    const response: RuleVersions = { items: await versionsOf(pool, ownRule(id).id) };
    res.json(response);
  });

  return router;
}
