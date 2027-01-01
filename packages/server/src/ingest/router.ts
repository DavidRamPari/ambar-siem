/**
 * Ingest endpoints (ARCHITECTURE §9):
 *
 * - `POST /api/ingest`: for agents, scripts and the syslog collector. Bearer token
 *   (`INGEST_TOKEN` or `SYSLOG_TOKEN`, compared in constant time, or an active token created
 *   in the dashboard), body `text/plain` lines or
 *   `application/x-ndjson`, optionally `Content-Encoding: gzip`. None is refused for being long:
 *   what does not fit is counted (`body.ts`, S69).
 *   `ack=stored` answers once the events are stored and leaves their evaluation to the
 *   reorder buffer (ARCHITECTURE §6.2). A scoped token sends only its sources and hosts.
 * - `POST /api/ingest/upload`: file upload from the dashboard, same pipeline, at most 5 MB,
 *   behind the dashboard session and its CSRF token (S6), in every environment.
 * - `POST /api/ingest/recognize`: the first lines of a file, for the dashboard to say which log
 *   it is before it is uploaded. Nothing is stored (S72).
 *
 * `/api/ingest` checks, in order: the client address's budget for requests without a
 * valid token (429) → credentials (401) → the token's own budget (429) → query (400) →
 * content type and encoding (415) → the token's scope (403) → room in the disk (503) and what
 * the token brought today (429) → requests in progress (503) → body → pipeline. Everything
 * before the body answers without reading it. Budgets come from the configuration
 * (`RATE_LIMIT_*_PER_MINUTE`, `INGEST_MAX_PENDING`, `INGEST_MAX_PENDING_PER_TOKEN`,
 * `DISK_RESERVE_GB`, `INGEST_TOKEN_GB_PER_DAY`). The pipeline can still say that nothing of that
 * log is read now (503, S90).
 */
import {
  ingestQuerySchema,
  recognizeQuerySchema,
  uploadQuerySchema,
  type IngestQuery,
  type UploadQuery,
} from '@centinela/shared';
import express, {
  Router,
  type ErrorRequestHandler,
  type Request,
  type RequestHandler,
  type Response,
} from 'express';
import { recordAudit } from '../auth/audit.js';
import { withTransaction } from '../db/sql.js';
import { authOf, originOf } from '../auth/guard.js';
import type { Auth } from '../auth/index.js';
import type { IngestCredential } from '../auth/ingest-tokens.js';
import { allow } from '../auth/roles.js';
import type { AppDeps } from '../deps.js';
import { DEVICE_KEY, ENV_TOKEN } from '../health/room.js';
import { HttpError, problem, sendProblem } from '../http/problem.js';
import { validate } from '../http/validate.js';
import { createParserRegistry, parserInputOf } from '../parsers/index.js';
import {
  LogClosedError,
  StreamLimitError,
  type Guard,
  type IngestSummary,
  type StreamKind,
} from '../pipeline/types.js';
import { MAX_REJECTION_SAMPLES } from '../pipeline/orchestrator.js';
import { createRateLimiter, createWindowCounter, sendRateLimited } from '../security/rate-limit.js';
import { credentialOf, requireBearerToken } from './auth.js';
import {
  DeliveryReader,
  MAX_DELIVERY,
  decodeBody,
  linesOf,
  mergeRejections,
  type BodyFormat,
  type DecodedBody,
} from './body.js';
import { allSent, readText } from './read-text.js';
import { recognizeLog } from './recognize.js';
import { allowsHost, allowsSource } from './scope.js';

/** Of a file that somebody uploads: the dashboard sends a longer one in pieces (S72). */
export const UPLOAD_BODY_LIMIT = '5mb';
/** Of the first lines of one, to say which log it is. */
const RECOGNIZE_BODY_LIMIT = '256kb';
/** Whoever takes the logs of a machine has a hundred files, and to look at one costs little. */
const RECOGNIZED_PER_UPLOAD = 5;
/**
 * How much of a delivery is read, to get past a line that has no end and go on with the next one.
 * Any user of a Linux machine writes entries of tens of megabytes in its journal, and as JSON each
 * of their characters can take six.
 */
export const MAX_DELIVERY_READ = 256 * 1024 * 1024;
/**
 * What all the deliveries in progress hold together, and the ones of a token. One of the longest
 * always fits when there is no other, so whoever is told to wait does not wait for ever.
 */
export const MAX_HELD = 4 * MAX_DELIVERY;
export const MAX_HELD_PER_TOKEN = 2 * MAX_DELIVERY;

const CONTENT_TYPES: Record<string, BodyFormat> = {
  'text/plain': 'text',
  'application/x-ndjson': 'ndjson',
};

const RATE_LIMITED = 'Too many ingest requests; slow down and retry later';
const BUSY = 'Centinela is behind; retry after the time in Retry-After';
const TOKEN_BUSY =
  'This token already has as many requests in progress as it may; retry after the time in Retry-After';
const DISK_FULL =
  'There is no room left in the disk for events; retry after the time in Retry-After';
const TOKEN_SPENT =
  'This token brought all that it can in a day; retry after the time in Retry-After';
/** What a busy server asks a shipper to wait; one batch takes about a second or less. */
export const BUSY_RETRY_AFTER_SECONDS = 5;
/** Room takes somebody, or the next days that are removed. */
export const FULL_RETRY_AFTER_SECONDS = 60;
/** A log can be closed for an hour, and a new version of Ámbar opens it before that. */
export const CLOSED_RETRY_AFTER_SECONDS = 300;
const ENCODINGS = new Set(['identity', 'gzip']);

interface IngestLocals {
  /** An upload has `since` and no `ack`. */
  query: UploadQuery & Partial<Pick<IngestQuery, 'ack'>>;
  format: BodyFormat;
  gzip: boolean;
}

/** What a request brought: its lines, and how long it was once inflated. */
interface Brought {
  body: DecodedBody;
  bytes: number;
}

/** Validates `source`, `host` and `tz` (400), the content type and its encoding (415). */
const checkRequest =
  (schema: typeof ingestQuerySchema | typeof uploadQuerySchema): RequestHandler =>
  (req, res, next) => {
    const query = validate(schema, req.query, 'query');
    const mediaType = (req.get('content-type') ?? '').split(';')[0]?.trim().toLowerCase() ?? '';
    const format = CONTENT_TYPES[mediaType];
    if (format === undefined) {
      throw new HttpError(415, 'Send the lines as text/plain or application/x-ndjson');
    }
    const encoding = (req.get('content-encoding') ?? 'identity').trim().toLowerCase();
    if (!ENCODINGS.has(encoding)) {
      throw new HttpError(415, 'Send the body uncompressed or with Content-Encoding: gzip');
    }
    const locals: IngestLocals = { query, format, gzip: encoding === 'gzip' };
    res.locals.ingest = locals;
    next();
  };

/** A scoped token sends only its source types and hosts (403, before the body is read). */
const checkScope: RequestHandler = (_req, res, next) => {
  const credential = credentialOf(res.locals);
  const { query } = res.locals.ingest as IngestLocals;
  if (credential !== undefined && !allowsSource(credential, query.source)) {
    throw new HttpError(403, 'This token may not send events of this source');
  }
  if (credential !== undefined && !allowsHost(credential, query.host)) {
    throw new HttpError(403, 'This token may not send events for this host');
  }
  next();
};

/** A request's place among those in progress (`limitInProgress`). */
interface InProgressPlace {
  /** It holds so much more of its body. Throws the answer when there is no room for that. */
  grow(cost: number): void;
  /** Keep the place until `work` settles, even if the client leaves meanwhile. */
  hold<T>(work: Promise<T>): Promise<T>;
  /** Give the place back; only the first call counts. */
  release(): void;
}

function placeOf(locals: Record<string, unknown>): InProgressPlace | undefined {
  return locals.inProgressPlace as InProgressPlace | undefined;
}

/**
 * The key of a request's budgets: the stored token's id, or one key for `INGEST_TOKEN`. The
 * collector has one for each device, so that a firewall that writes without end does not use what
 * is of another (S65). A host that is of no device has the key of nobody, and is refused after.
 */
function budgetKey({ query }: Request, locals: Record<string, unknown>): string {
  const credential = credentialOf(locals);
  if (credential?.collector !== true) return credential?.id ?? ENV_TOKEN;
  const host = typeof query.host === 'string' ? query.host : '';
  return `${DEVICE_KEY}${allowsHost(credential, host) ? host.toLowerCase() : ''}`;
}

/** Who delivers: the collector has a kind of its own (ARCHITECTURE §8.1, S65). */
const kindOf = (kind: StreamKind, credential: IngestCredential | undefined): StreamKind =>
  credential?.collector === true ? 'collector' : kind;

/**
 * At most `max` requests past the checks at once: reading their body, waiting for the
 * pipeline (it runs one batch at a time) or being processed. The next is answered `503`
 * with `Retry-After` before its body is read, so a shipper backs off instead of piling up.
 *
 * One token holds at most `perToken` of those places; its next request is answered `429`
 * with `Retry-After` (S11-09). Otherwise a token holder that writes its bodies slowly could
 * keep every place for minutes and stop every other shipper (S11-R05).
 *
 * What they hold in memory has a bound too, for all and for each token, and whoever goes past it
 * gets the same two answers (S69): a delivery can be long, and all of them at once cannot.
 *
 * A place is given back when the server is done with the request, not when its client
 * goes away (S11-R01): a request whose client left still holds its body and its turn in the
 * pipeline's queue until its pipeline call settles. The response's `close` event cannot
 * tell either: it never fires for a client that left while its token was checked, nor for
 * a pipelined request whose connection closed before its turn to answer. So `take` gives
 * the place to the request, `hold` keeps it while the pipeline works, `giveBack` (the
 * route's error handler) returns it when the request fails before the pipeline, and a
 * body that never arrived whole returns it when the request closes.
 */
function limitInProgress(
  max: number,
  perToken: number,
  toldToWait: () => void,
): { take: RequestHandler; giveBack: ErrorRequestHandler } {
  const all = { places: 0, held: 0 };
  const byToken = new Map<string, { places: number; held: number }>();
  // A full server is busy for everyone (503); a token past its share while there is room
  // is told that it is the one sending too much (429).
  const wait = (full: boolean): HttpError => {
    toldToWait();
    return new HttpError(full ? 503 : 429, full ? BUSY : TOKEN_BUSY, undefined, {
      'Retry-After': String(BUSY_RETRY_AFTER_SECONDS),
    });
  };
  const take: RequestHandler = (req, res, next) => {
    // The client left while its token was checked: nothing to read and nobody to answer.
    if (req.socket.destroyed) return;
    const key = budgetKey(req, res.locals);
    const own = byToken.get(key) ?? { places: 0, held: 0 };
    if (all.places >= max || own.places >= perToken) throw wait(all.places >= max);
    byToken.set(key, own);
    all.places += 1;
    own.places += 1;
    let held = 0;
    let released = false;
    let holding = false;
    // The body never arrived whole (the client left or timed out). The body parser may
    // then never finish: an inflating gzip stream is not ended when its request is aborted.
    const onClose = () => {
      if (!req.complete && !holding) release();
    };
    const release = () => {
      if (released) return;
      released = true;
      all.places -= 1;
      own.places -= 1;
      all.held -= held;
      own.held -= held;
      if (own.places === 0) byToken.delete(key);
      req.off('close', onClose);
    };
    req.once('close', onClose);
    const place: InProgressPlace = {
      grow(cost) {
        if (released) return;
        const full = all.held + cost > MAX_HELD;
        if (full || own.held + cost > MAX_HELD_PER_TOKEN) throw wait(full);
        held += cost;
        all.held += cost;
        own.held += cost;
      },
      async hold<T>(work: Promise<T>): Promise<T> {
        holding = true;
        try {
          return await work;
        } finally {
          release();
        }
      },
      release,
    };
    res.locals.inProgressPlace = place;
    next();
  };
  // An error before the pipeline (a body that is not what it says) ends the request's work.
  const giveBack: ErrorRequestHandler = (err: unknown, _req, res, next) => {
    placeOf(res.locals)?.release();
    next(err);
  };
  return { take, giveBack };
}

/** The lines of a delivery, taken as they come. */
const takeDelivery: RequestHandler = async (req, res, next) => {
  const { query, format, gzip } = res.locals.ingest as IngestLocals;
  const place = placeOf(res.locals);
  const reader = new DeliveryReader(format, parserInputOf(query.source), (cost) =>
    place?.grow(cost),
  );
  const { bytes, whole } = await readText(req, { gzip, maxBytes: MAX_DELIVERY_READ }, (text) =>
    reader.push(text),
  );
  res.locals.brought = { body: reader.end(whole), bytes } satisfies Brought;
  next();
};

/**
 * The lines of a file that somebody uploads. `Content-Encoding: gzip` is inflated as it is read,
 * and the limit applies to what it inflates to: whoever uploads is there to be told that the file
 * is too long, and has the command line for it.
 */
const takeUpload: RequestHandler[] = [
  express.text({ type: Object.keys(CONTENT_TYPES), limit: UPLOAD_BODY_LIMIT, inflate: true }),
  (req, res, next) => {
    const { query, format } = res.locals.ingest as IngestLocals;
    const text: unknown = req.body;
    const body = decodeBody(
      typeof text === 'string' ? text : '',
      format,
      parserInputOf(query.source),
    );
    res.locals.brought = { body, bytes: 0 } satisfies Brought;
    next();
  },
];

/** Which log the first lines of a file are of. */
function recognize(guard: Guard | undefined): RequestHandler[] {
  const parsers = createParserRegistry();
  return [
    express.text({ type: 'text/plain', limit: RECOGNIZE_BODY_LIMIT }),
    (req, res) => {
      const { name } = validate(recognizeQuerySchema, req.query, 'query');
      if (req.is('text/plain') === false) throw new HttpError(415, 'Send the lines as text/plain');
      const text: unknown = req.body;
      const lines = typeof text === 'string' ? text : '';
      res.json(recognizeLog(parsers, lines, { name, at: new Date(), guard }));
    },
  ];
}

/**
 * Nothing of that log is read now (S74). Its lines are not refused: some of them can say what was
 * done just before the ones that left the server stuck, so whoever sends keeps them all (S90).
 */
function closedAnswer({ until }: LogClosedError): HttpError {
  const left = Math.max(1, Math.ceil((until.getTime() - Date.now()) / 1000));
  return new HttpError(
    503,
    `Lines of this log left the server stuck, and nothing of it is read until ${until.toISOString()}; retry after the time in Retry-After`,
    [{ path: 'log-closed', message: until.toISOString() }],
    { 'Retry-After': String(Math.min(left, CLOSED_RETRY_AFTER_SECONDS)) },
  );
}

/**
 * A delivery of a log that is closed is told so here, before any of it is read and without one of
 * the places or of the requests a minute that its token has (after-0.4.4 review, R05). Whoever
 * sends that log asks again and again until it opens, with the token of its machine, and the other
 * logs of that machine have the same token: they were the ones told to wait. The pipeline says it
 * too, for a connector and for a file that somebody uploads.
 */
const closedFirst =
  (guard: Guard | undefined): RequestHandler =>
  (_req, res, next) => {
    const { source, host } = (res.locals.ingest as IngestLocals).query;
    const until = guard?.closedUntil(source, host);
    if (until !== undefined) throw closedAnswer(new LogClosedError(until));
    next();
  };

/** What is done before any of the `lines` is stored. */
type BeforeIngest = (req: Request, res: Response, lines: number) => Promise<void>;

/**
 * `kind` says who delivers (ARCHITECTURE §8.1). Uploads always answer with final counts;
 * a shipper may ask for `ack=stored`.
 */
function runPipeline(deps: AppDeps, kind: StreamKind, before?: BeforeIngest): RequestHandler {
  // Apart, so that the lines are let go before the rest of a long delivery is waited for.
  const store = async (req: Request, res: Response): Promise<IngestSummary> => {
    const { query } = res.locals.ingest as IngestLocals;
    const { body: decoded, bytes } = res.locals.brought as Brought;
    res.locals.brought = undefined;
    const credential = credentialOf(res.locals);
    // A line that could not be decoded is an empty one here.
    const written = decoded.lines.filter((line) => line.trim() !== '').length;
    await before?.(req, res, written + linesOf(decoded.rejections));
    const work = deps.pipeline.ingest(decoded.lines, {
      source: query.source,
      host: query.host,
      timezone: query.tz,
      receivedAt: new Date(),
      stream: { kind: kindOf(kind, credential), tokenId: credential?.id ?? null },
      ack: query.ack ?? 'evaluated',
      ...(kind === 'upload' && { once: { since: query.since ?? null } }),
      undecoded: decoded.rejections,
      ...(decoded.files === undefined ? {} : { files: decoded.files }),
      // A line that names its own host is held to the token's hosts too (S10-07).
      ...(credential !== undefined && credential.hosts.length > 0
        ? { acceptsHost: (host: string) => allowsHost(credential, host) }
        : {}),
    });
    // The place among requests in progress is kept until the pipeline is done (S11-R01).
    const place = placeOf(res.locals);
    let summary: IngestSummary;
    try {
      summary = await (place === undefined ? work : place.hold(work));
    } catch (err) {
      if (err instanceof StreamLimitError) throw new HttpError(403, err.message);
      if (err instanceof LogClosedError) throw closedAnswer(err);
      throw err;
    }
    if (kind === 'token') deps.room.add(budgetKey(req, res.locals), bytes);
    return mergeRejections(summary, decoded.rejections, MAX_REJECTION_SAMPLES);
  };
  return async (req, res) => {
    const summary = await store(req, res);
    await allSent(req);
    res.json(summary);
  };
}

/**
 * Uploads are analyst actions: who sent what. It is written before the first line is stored,
 * because they are stored in several transactions and one that ends halfway has to be there too.
 */
function auditUpload(deps: AppDeps): BeforeIngest {
  return async (req, res, lines) => {
    const { source, host } = (res.locals.ingest as IngestLocals).query;
    await withTransaction(deps.pool, (client) =>
      recordAudit(client, {
        actor: authOf(res).session.account.username,
        action: 'ingest.upload',
        origin: originOf(req, res),
        details: { source, host, lines },
      }),
    );
  };
}

/**
 * No event is taken when only the room that is not for them is left in the disk (S41), nor of a
 * token that brought all it can today. Whoever sends keeps what it has and asks again.
 */
function needsRoom({ room }: Pick<AppDeps, 'room'>, kind: StreamKind): RequestHandler {
  return async (req, res, next) => {
    if (await room.isFull()) {
      res.set('Retry-After', String(FULL_RETRY_AFTER_SECONDS));
      sendProblem(res, problem(503, DISK_FULL));
      return;
    }
    const wait = kind === 'token' ? room.wait(budgetKey(req, res.locals)) : 0;
    if (wait > 0) {
      sendRateLimited(res, wait, TOKEN_SPENT);
      return;
    }
    next();
  };
}

export function createIngestRouter(
  deps: AppDeps,
  auth: Pick<Auth, 'verifyIngestToken' | 'requireSession' | 'requireCsrf'>,
): Router {
  const { rateLimits, ingest } = deps.config;
  // Requests without a valid token, per client address; authenticated ones, per token.
  const failures = createWindowCounter(rateLimits.auth);
  const perToken = createWindowCounter(rateLimits.ingest);
  const limitPerToken: RequestHandler = (req, res, next) => {
    const wait = perToken.wait(budgetKey(req, res.locals));
    if (wait > 0) {
      deps.health.toldToWait();
      sendRateLimited(res, wait, RATE_LIMITED);
      return;
    }
    next();
  };
  /** One more of the requests of its minute, once it is not of a log that is closed. */
  const countPerToken: RequestHandler = (req, res, next) => {
    perToken.add(budgetKey(req, res.locals));
    next();
  };
  const inProgress = limitInProgress(ingest.maxPending, ingest.maxPendingPerToken, () =>
    deps.health.toldToWait(),
  );
  const router = Router();
  router.post(
    '/ingest',
    requireBearerToken(auth.verifyIngestToken, failures),
    limitPerToken,
    checkRequest(ingestQuerySchema),
    checkScope,
    closedFirst(deps.pipeline.components.guard),
    countPerToken,
    needsRoom(deps, 'token'),
    inProgress.take,
    takeDelivery,
    runPipeline(deps, 'token'),
    inProgress.giveBack,
  );
  router.post(
    '/ingest/upload',
    createRateLimiter(rateLimits.upload, RATE_LIMITED),
    auth.requireSession(),
    auth.requireCsrf,
    allow('analyst'),
    checkRequest(uploadQuerySchema),
    needsRoom(deps, 'upload'),
    ...takeUpload,
    runPipeline(deps, 'upload', auditUpload(deps)),
  );
  router.post(
    '/ingest/recognize',
    createRateLimiter(
      { ...rateLimits.upload, limit: RECOGNIZED_PER_UPLOAD * rateLimits.upload.limit },
      RATE_LIMITED,
    ),
    auth.requireSession(),
    auth.requireCsrf,
    allow('analyst'),
    ...recognize(deps.pipeline.components.guard),
  );
  return router;
}
