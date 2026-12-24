import {
  MAX_INDICATORS,
  MAX_INDICATOR_LISTS,
  MAX_LIST_FILE_BYTES,
  indicatorFileQuerySchema,
  indicatorListCreateBodySchema,
  indicatorListParamsSchema,
  indicatorListPatchBodySchema,
  indicatorsQuerySchema,
  type IndicatorFileResult,
  type IndicatorList,
  type IndicatorLists,
  type IndicatorPage,
} from '@centinela/shared';
import { Router, type Request } from 'express';
import { recordAudit } from '../auth/audit.js';
import { authOf } from '../auth/guard.js';
import {
  bringIndicators,
  createIndicatorList,
  deleteIndicatorList,
  listIndicatorLists,
  listIndicators,
  lockIndicatorList,
  readIndicatorList,
  updateIndicatorList,
  type Brought,
} from '../db/indicators.js';
import { withTransaction } from '../db/sql.js';
import type { AppDeps } from '../deps.js';
import { HttpError } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { ListReader, MAX_LIST_LINE, type ListEntry } from '../indicators/read-list.js';
import { readLines } from '../ingest/lines.js';
import { clientIp } from '../security/client-ip.js';

const NOT_FOUND = 'There is no such list';
const TAKEN = 'Another list has that name';
/** The kinds of body that a list can come in. What it is, its lines say. */
const TEXT = ['text/plain', 'text/csv', 'application/octet-stream'];

/** Undoes what was written to know what it would do. */
class OnlyLooking extends Error {
  constructor(readonly brought: Brought) {
    super('only looking');
  }
}

/** What is sent, refused as soon as it is longer than it can be. */
async function* limited(req: Request): AsyncGenerator<Buffer> {
  let bytes = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    bytes += chunk.byteLength;
    if (bytes > MAX_LIST_FILE_BYTES) throw new HttpError(413, 'The file is too long');
    yield chunk;
  }
}

async function* entriesOf(req: Request, reader: ListReader): AsyncGenerator<ListEntry> {
  for await (const line of readLines(limited(req), MAX_LIST_LINE)) yield* reader.read(line);
}

/** Lists of threat indicators (S27, ARCHITECTURE §5.13 and §9). */
export function createIndicatorsRouter({
  pool,
  indicators,
}: Pick<AppDeps, 'pool' | 'indicators'>): Router {
  const router = Router();
  const changed = () => indicators?.changed() ?? Promise.resolve();

  const found = (list: IndicatorList | undefined): IndicatorList => {
    if (list === undefined) throw new HttpError(404, NOT_FOUND);
    return list;
  };

  router.get('/indicators/lists', async (_req, res) => {
    const response: IndicatorLists = { items: await listIndicatorLists(pool, new Date()) };
    res.json(response);
  });

  router.post('/indicators/lists', async (req, res) => {
    const draft = validate(indicatorListCreateBodySchema, req.body, 'body');
    const actor = authOf(res).session.username;
    const at = new Date();
    const list = await withTransaction(pool, async (client) => {
      const made = await createIndicatorList(client, draft, actor, at);
      if (made === 'taken') throw new HttpError(409, TAKEN);
      if (made === 'full') throw new HttpError(409, `There can be ${MAX_INDICATOR_LISTS} lists`);
      const { id } = made;
      await recordAudit(client, {
        actor,
        action: 'indicators.create',
        target: draft.name,
        ip: clientIp(req),
        details: { id, origin: draft.origin, days: draft.days },
      });
      return found(await readIndicatorList(client, id, at));
    });
    res.status(201).json(list);
  });

  router.patch('/indicators/lists/:id', async (req, res) => {
    const { id } = validate(indicatorListParamsSchema, req.params, 'path');
    const patch = validate(indicatorListPatchBodySchema, req.body, 'body');
    const actor = authOf(res).session.username;
    const now = new Date();
    const list = await withTransaction(pool, async (client) => {
      const before = found(await lockIndicatorList(client, id, now));
      const { name, origin, terms, days, enabled } = before;
      const said = Object.fromEntries(
        Object.entries(patch).filter(([, value]) => value !== undefined),
      );
      const next = { name, origin, terms, days, enabled, ...said };
      if ((await updateIndicatorList(client, id, next)) === 'taken') {
        throw new HttpError(409, TAKEN);
      }
      await recordAudit(client, {
        actor,
        action: 'indicators.update',
        target: before.name,
        ip: clientIp(req),
        details: { id, ...said },
      });
      return found(await readIndicatorList(client, id, now));
    });
    await changed();
    res.json(list);
  });

  router.delete('/indicators/lists/:id', async (req, res) => {
    const { id } = validate(indicatorListParamsSchema, req.params, 'path');
    const actor = authOf(res).session.username;
    await withTransaction(pool, async (client) => {
      const { name, counts } = found(await lockIndicatorList(client, id, new Date()));
      await deleteIndicatorList(client, id);
      await recordAudit(client, {
        actor,
        action: 'indicators.delete',
        target: name,
        ip: clientIp(req),
        details: { id, indicators: counts.address + counts.domain + counts.file },
      });
    });
    await changed();
    res.status(204).end();
  });

  router.post('/indicators/lists/:id/file', async (req, res) => {
    const { id } = validate(indicatorListParamsSchema, req.params, 'path');
    const { mode, apply } = validate(indicatorFileQuerySchema, req.query, 'query');
    if (!req.is(TEXT)) throw new HttpError(415, 'A list is sent as text');
    const actor = authOf(res).session.username;
    const at = new Date();
    const reader = new ListReader(at);
    let brought: Brought;
    try {
      brought = await withTransaction(pool, async (client) => {
        const { name } = found(await lockIndicatorList(client, id, at));
        const entries = entriesOf(req, reader);
        const result = await bringIndicators(client, id, entries, { mode, by: actor, at });
        if (result === 'full') {
          throw new HttpError(409, `All of the lists together can have ${MAX_INDICATORS}`);
        }
        const some = result.found.address + result.found.domain + result.found.file > 0;
        // A file without anything in it is one that did not arrive whole, or another file.
        if (apply === 'false' || !some) throw new OnlyLooking(result);
        const { added, removed } = result;
        await recordAudit(client, {
          actor,
          action: 'indicators.import',
          target: name,
          ip: clientIp(req),
          details: { id, mode, added, removed, ...result.found },
        });
        return result;
      });
    } catch (err) {
      if (!(err instanceof OnlyLooking)) throw err;
      const response: IndicatorFileResult = {
        ...err.brought,
        problems: reader.problems(),
        applied: false,
      };
      res.json(response);
      return;
    }
    await changed();
    const response: IndicatorFileResult = {
      ...brought,
      problems: reader.problems(),
      applied: true,
    };
    res.json(response);
  });

  router.get('/indicators/lists/:id/indicators', async (req, res) => {
    const { id } = validate(indicatorListParamsSchema, req.params, 'path');
    const query = validate(indicatorsQuerySchema, req.query, 'query');
    found(await readIndicatorList(pool, id, new Date()));
    const response: IndicatorPage = await listIndicators(pool, id, query);
    res.json(response);
  });

  return router;
}
