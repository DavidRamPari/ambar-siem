import {
  MAX_INVENTORY_PROBLEMS,
  MAX_STATED_ENTITIES,
  entitiesQuerySchema,
  entityParamsSchema,
  entityPatchBodySchema,
  inventoryBodySchema,
  isSharedAccount,
  type Entity,
  type EntityDetail,
  type EntityList,
  type InventoryResult,
} from '@centinela/shared';
import express, { Router } from 'express';
import type { PoolClient } from 'pg';
import { recordAudit } from '../auth/audit.js';
import { authOf } from '../auth/guard.js';
import { allow } from '../auth/roles.js';
import { addressFacts } from '../context/addresses.js';
import { NO_COUNTRIES } from '../context/countries.js';
import { inventoryFile, readInventory } from '../context/inventory-file.js';
import {
  alertsOfEntity,
  countStated,
  findEntities,
  listEntities,
  listInventory,
  readStatements,
  riskReasons,
  sameStatement,
  saysNothing,
  stateEntities,
  type EntityName,
  type Statement,
} from '../db/entities.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import type { EventValue } from '../indicators/values.js';
import { normalizeIp } from '../parsers/common.js';
import { clientIp } from '../security/client-ip.js';

/** An inventory of two million characters, as JSON writes them. */
const FILE_LIMIT = '8mb';

const NOTHING: Statement = { importance: 'normal', owner: null, note: null };

/**
 * The inventory as a file, whose body is longer than the others (S28, ARCHITECTURE §9): what a
 * CSV would change, and changing it. It is all or nothing, and one row in the audit log.
 */
export function createInventoryRouter({ pool }: Pick<AppDeps, 'pool'>): Router {
  const router = Router();

  router.get('/inventory', allow('analyst'), async (_req, res) => {
    const day = new Date().toISOString().slice(0, 10);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="inventory-${day}.csv"`);
    res.send(inventoryFile(await listInventory(pool)));
  });

  router.post(
    '/inventory',
    allow('analyst'),
    express.json({ limit: FILE_LIMIT }),
    async (req, res) => {
      const { text, apply } = validate(inventoryBodySchema, req.body, 'body');
      const { rows, problems } = readInventory(text);
      const actor = authOf(res).session.account.username;
      const at = new Date();
      const result = await withTransaction(pool, async (client): Promise<InventoryResult> => {
        const before = await readStatements(client, rows);
        const changes = rows.map(({ kind, name, ...said }, i) => {
          const was = before[i] ?? null;
          const now = { ...NOTHING, ...was, ...said };
          return { kind, name, now, isNew: was === null, same: sameStatement(was ?? NOTHING, now) };
        });
        const added = changes.filter(({ isNew }) => isNew);
        const changed = changes.filter(({ isNew, same }) => !isNew && !same);
        const wanted = apply && problems.length === 0;
        if (wanted) {
          // A name with nothing said of it is still a row of the file: it goes in as seen once.
          const entries = [...added, ...changed].map(({ kind, name, now }) => ({
            kind,
            name,
            ...now,
          }));
          await stateEntities(client, entries, { by: actor, at, keepEmpty: true });
          await checkRoom(client);
          await recordAudit(client, {
            actor,
            action: 'entity.import',
            ip: clientIp(req),
            details: { added: added.length, changed: changed.length, rows: rows.length },
          });
        }
        return {
          added: added.length,
          changed: changed.length,
          same: rows.length - added.length - changed.length,
          wrong: problems.length,
          problems: problems.slice(0, MAX_INVENTORY_PROBLEMS),
          applied: wanted,
        };
      });
      res.json(result);
    },
  );

  return router;
}

async function checkRoom(client: PoolClient): Promise<void> {
  if ((await countStated(client)) <= MAX_STATED_ENTITIES) return;
  throw new HttpError(409, `The inventory can say something of ${MAX_STATED_ENTITIES} names`);
}

/**
 * Hosts, users and addresses with their points of risk, and what an analyst says of each one
 * (S28, ARCHITECTURE §7.2 and §9).
 */
export function createEntitiesRouter({
  pool,
  countries = NO_COUNTRIES,
  indicators,
}: Pick<AppDeps, 'pool' | 'countries' | 'indicators'>): Router {
  const router = Router();
  const facts = (address: string) => addressFacts(address, countries);

  /** The name in the path. An address is written in only one way. */
  function nameOf(params: unknown): EntityName {
    const { kind, name } = validate(entityParamsSchema, params, 'path');
    return { kind, name: kind === 'address' ? (normalizeIp(name) ?? name) : name };
  }

  async function read(client: PoolClient | typeof pool, name: EntityName): Promise<Entity> {
    const [entity] = await findEntities(client, new Date(), [name], facts);
    if (entity === undefined) throw new Error('an entity that was asked for is not there');
    return entity;
  }

  router.get('/entities', allow('viewer'), async (req, res) => {
    const query = validate(entitiesQuerySchema, req.query, 'query');
    const response: EntityList = {
      ...(await listEntities(pool, new Date(), query, facts)),
      countries: query.kind === 'address' ? countries.source() : null,
    };
    res.json(response);
  });

  router.get('/entities/:kind/:name', allow('viewer'), async (req, res) => {
    const name = nameOf(req.params);
    const now = new Date();
    const isAddress = name.kind === 'address';
    const value: EventValue = { kind: 'address', value: name.name, field: 'source.ip' };
    const [entity, reasons, alerts, threats] = await Promise.all([
      read(pool, name),
      riskReasons(pool, now, name),
      alertsOfEntity(pool, now, name),
      isAddress ? indicators?.known([value]) : undefined,
    ]);
    const response: EntityDetail = {
      entity,
      reasons,
      alerts,
      countries: entity.address?.country ? countries.source() : null,
      threats: threats ?? [],
    };
    res.json(response);
  });

  router.patch('/entities/:kind/:name', allow('analyst'), async (req, res) => {
    const name = nameOf(req.params);
    const patch = validate(entityPatchBodySchema, req.body, 'body');
    if (name.kind === 'user' && isSharedAccount(name.name)) {
      throw new HttpError(400, 'Invalid path', [
        { path: 'name', message: 'every machine has this account: say it of the host' },
      ]);
    }
    const actor = authOf(res).session.account.username;
    const entity = await withTransaction(pool, async (client) => {
      const [before] = await readStatements(client, [name]);
      const said = {
        ...NOTHING,
        ...before,
        ...(patch.importance !== undefined && { importance: patch.importance }),
        ...(patch.owner !== undefined && { owner: patch.owner }),
        ...(patch.note !== undefined && { note: patch.note }),
      };
      if (sameStatement(before ?? NOTHING, said)) return read(client, name);
      await stateEntities(client, [{ ...name, ...said }], { by: actor, at: new Date() });
      if (!saysNothing(said)) await checkRoom(client);
      await recordAudit(client, {
        actor,
        action: 'entity.update',
        target: name.name,
        ip: clientIp(req),
        details: { kind: name.kind, ...patch },
      });
      return read(client, name);
    });
    res.json(entity);
  });

  return router;
}
