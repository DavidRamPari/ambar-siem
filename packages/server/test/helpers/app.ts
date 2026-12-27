import { join } from 'node:path';
import express, { type Express } from 'express';
import type { Pool } from 'pg';
import type { DestinationStream } from 'pino';
import { createApp } from '../../src/app.js';
import type { ProviderSettings } from '../../src/auth/provider-settings.js';
import { loadConfig, type Config } from '../../src/config.js';
import { createConnectors } from '../../src/connectors/index.js';
import type { Countries } from '../../src/context/countries.js';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { noteUnread } from '../../src/db/unread-lines.js';
import type { Fetch } from '../../src/connectors/http.js';
import type { SearchLimits } from '../../src/db/search-reader.js';
import type { AppDeps } from '../../src/deps.js';
import { routesOf } from '../../src/auth/roles.js';
import { createDetector } from '../../src/detection/index.js';
import { createEventArchive } from '../../src/archive/index.js';
import { createCollectorHeard } from '../../src/health/collector.js';
import { createHealth, type HealthOptions } from '../../src/health/index.js';
import { createRoom, type RoomOptions } from '../../src/health/room.js';
import { createHunts } from '../../src/hunts.js';
import { createIndicatorRunner, createIndicators } from '../../src/indicators/index.js';
import { createLogger } from '../../src/logger.js';
import { DeliveryFailure } from '../../src/notify/failure.js';
import { createNotifier, type NotifierOptions } from '../../src/notify/index.js';
import { createUnreadLines } from '../../src/pipeline/unread.js';
import { createPipeline, type PipelineOptions } from '../../src/pipeline/index.js';
import { createRuleCatalog } from '../../src/pipeline/rule-catalog.js';
import { repoRoot } from '../../src/paths.js';
import { createSseHub, type SseHubOptions } from '../../src/realtime/hub.js';
import { createRecords, type RecordsOptions } from '../../src/records/index.js';
import { sealRecordsOf } from '../../src/records/links.js';
import { createResponder, type ResponderOptions } from '../../src/response/index.js';
import { HOST_COOKIES, LOCAL_COOKIES, readCookie } from '../../src/security/cookies.js';
import { createSummaries } from '../../src/summary/index.js';
import { TEST_PASSWORD_HASH, TEST_USERNAME, createSignedInSession, type SignedIn } from './auth.js';
import { holdToReference } from './reference.js';

export interface TestAppOptions {
  pool: Pool;
  env?: Record<string, string>;
  pipeline?: PipelineOptions;
  hub?: SseHubOptions;
  /**
   * Default true: every request is sent as the signed-in admin (a real session row, its
   * cookies and the CSRF header), unless the test sets its own `Cookie` header. Pass false
   * to send requests exactly as written, e.g. to test authentication itself.
   */
  signedIn?: boolean;
  /**
   * The network connectors use (S17). By default every request fails at once, so no test
   * ever reaches Microsoft.
   */
  connectorFetch?: Fetch;
  /** The clock connectors read (S17). */
  connectorNow?: () => Date;
  /** The network and the clock of the notifications (S34); by default every request fails. */
  notifier?: Pick<NotifierOptions, 'fetch' | 'mail' | 'now'>;
  /** The network and the clock of the actions (S36); by default every request fails. */
  responder?: Pick<ResponderOptions, 'fetch' | 'now'>;
  /** Where the server logs, to read what it wrote; by default the configured level, stdout. */
  logStream?: DestinationStream;
  /** What searches may take of the database (S20). */
  searchLimits?: SearchLimits;
  /** In which country an address is (S28); by default nobody knows. */
  countries?: Countries;
  /** The clock that says who has sent something lately (S29). */
  coverageNow?: () => Date;
  /** The clock of whoever looks at the records (S41). */
  records?: Pick<RecordsOptions, 'now'>;
  /** The clock and the disk of the server itself (S46); by default a disk with room. */
  health?: Pick<HealthOptions, 'now' | 'readDisk'>;
  /** The limits of what arrives (S41); by default there is room in the disk. */
  room?: Partial<RoomOptions>;
  /** What the environment does not take of a provider that is on this machine (S40). */
  provider?: Partial<ProviderSettings>;
  /** The network of the AI that writes summaries (S37); by default every request fails. */
  summaryFetch?: Fetch;
}

/** Not the disk of whoever runs the tests, which can be nearly full. */
const ROOMY = { free: 80e9, total: 100e9 };

/** The default network of connectors in tests: none. */
export const noNetwork: Fetch = () => Promise.reject(new Error('tests never reach the network'));

/**
 * Express app with a silent logger and test configuration, wired like `src/index.ts`: one
 * detector shared by the pipeline and the rules API, and the SSE hub as the publisher.
 */
export function createTestApp(options: TestAppOptions) {
  const said = loadConfig({
    NODE_ENV: 'test',
    LOG_LEVEL: 'silent',
    ADMIN_USERNAME: TEST_USERNAME,
    ADMIN_PASSWORD_HASH: TEST_PASSWORD_HASH,
    ...options.env,
  });
  const config: Config = {
    ...said,
    provider: said.provider && { ...said.provider, ...options.provider },
  };
  sealRecordsOf(options.pool, config.sessionSecret);
  const detector = createDetector({ rulesDir: join(repoRoot, 'rules') });
  const rules = createRuleCatalog({
    engine: detector,
    pool: options.pool,
    ...(options.coverageNow === undefined ? {} : { now: options.coverageNow }),
  });
  const hub = createSseHub(options.hub);
  const logger = createLogger(config, options.logStream);
  const indicators = createIndicators({ pool: options.pool });
  const unread = createUnreadLines({
    write: (notes) => noteUnread(options.pool, notes),
    log: logger,
  });
  const pipeline = createPipeline({
    pool: options.pool,
    unread,
    detector,
    rules,
    publisher: hub,
    indicators,
    ...options.pipeline,
  });
  const lookBack = createIndicatorRunner({
    pool: options.pool,
    indicators,
    rules,
    settled: () => pipeline.checkpoint(),
    sink: createPgAlertSink(options.pool),
    publisher: hub,
    log: logger,
  });
  const archive = createEventArchive({ pool: options.pool, dir: config.archiveDir, log: logger });
  const connectors = createConnectors({
    pool: options.pool,
    pipeline,
    secretKey: config.connectors.secretKey,
    fetch: options.connectorFetch ?? noNetwork,
    log: logger,
    ...(options.connectorNow === undefined ? {} : { now: options.connectorNow }),
  });
  const records = createRecords({ pool: options.pool, log: logger, ...options.records });
  const room = createRoom({
    path: config.databaseDisk,
    ...config.room,
    readDisk: () => Promise.resolve(null),
    ...options.room,
  });
  const collector = createCollectorHeard({ on: config.syslog.token !== null });
  const deps: AppDeps = {
    config,
    logger,
    pool: options.pool,
    records,
    room,
    collector,
    health: createHealth({
      pool: options.pool,
      pipeline,
      rules,
      archive,
      connectors,
      records,
      room,
      collector,
      reserveBytes: config.room.reserveBytes,
      retention: config.retention,
      reorderWindowMs: config.detection.reorderWindowMs,
      diskPath: config.databaseDisk,
      log: logger,
      readDisk: () => Promise.resolve(ROOMY),
      ...options.health,
    }),
    notifier: createNotifier({
      pool: options.pool,
      sessionSecret: config.sessionSecret,
      log: logger,
      fetch: noNetwork,
      mail: () => Promise.reject(new DeliveryFailure('unreachable')),
      ...options.notifier,
    }),
    responder: createResponder({
      pool: options.pool,
      hub,
      sessionSecret: config.sessionSecret,
      log: logger,
      fetch: noNetwork,
      ...options.responder,
    }),
    pipeline,
    unread,
    rules,
    hunts: createHunts({
      pool: options.pool,
      ruleSet: () => detector.ruleSet,
      exceptionsOf: (id) => rules.exceptionsOf(id),
      log: logger,
    }),
    archive,
    hub,
    connectors,
    ...(config.summaries === null
      ? {}
      : {
          summaries: createSummaries(config.summaries, {
            fetch: options.summaryFetch ?? noNetwork,
          }),
        }),
    ...(options.countries === undefined ? {} : { countries: options.countries }),
    indicators: {
      changed: () => lookBack.changed(),
      known: (values) => indicators.known(values),
    },
    ...(options.searchLimits === undefined ? {} : { searchLimits: options.searchLimits }),
  };
  const server = createApp(deps);
  const app = holdToReference(server);
  return {
    app: options.signedIn === false ? app : signedInApp(app, config, options.pool),
    /** Every route that it has, and the role that each one needs. */
    routes: () => routesOf(server.router),
    deps,
    /** What looks for new indicators among the stored events (S27), to wait for it. */
    lookBack,
  };
}

/** Wraps `app` so requests without a session cookie carry the test admin's session. */
function signedInApp(app: Express, config: Config, pool: Pool): Express {
  let session: Promise<SignedIn> | undefined;
  const outer = express();
  outer.disable('x-powered-by');
  outer.use((req, _res, next) => {
    const sent = req.headers.cookie;
    if (
      readCookie(sent, HOST_COOKIES.session) !== undefined ||
      readCookie(sent, LOCAL_COOKIES.session) !== undefined
    ) {
      next();
      return;
    }
    session ??= createSignedInSession(config, pool);
    session.then(
      ({ cookie, csrf }) => {
        req.headers.cookie = req.headers.cookie ? `${req.headers.cookie}; ${cookie}` : cookie;
        req.headers['x-csrf-token'] ??= csrf;
        next();
      },
      (err: unknown) => next(err),
    );
  });
  outer.use(app);
  return outer;
}
