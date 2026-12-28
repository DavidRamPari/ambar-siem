/** Server entry point: configuration, database pool, pipeline, HTTP server, signals. */
import { createApp } from './app.js';
import { createEventArchive } from './archive/index.js';
import { configurationAccountWriter } from './auth/index.js';
import { isDevPassword } from './auth/password.js';
import { ConfigError, DEV_ADMIN_PASSWORD, loadConfig, type Config } from './config.js';
import { createConnectors } from './connectors/index.js';
import { loadContentPack } from './content/pack.js';
import { createCountries } from './context/countries.js';
import { createPgAlertSink } from './db/alert-sink.js';
import { createEntityDirectory } from './db/entity-directory.js';
import { createEventDays } from './db/event-days.js';
import { createPool } from './db/pool.js';
import { noteUnread } from './db/unread-lines.js';
import { createDetector } from './detection/index.js';
import { loadDotEnv } from './env.js';
import { createFailureLog } from './failure-log.js';
import { createCollectorHeard } from './health/collector.js';
import { createHealth } from './health/index.js';
import { createRounds } from './health/rounds.js';
import { createRoom } from './health/room.js';
import { createHunts } from './hunts.js';
import { createIndicatorRunner, createIndicators } from './indicators/index.js';
import { createLogger } from './logger.js';
import { MONITOR_GRACE_MS, createMonitorRunner } from './monitors/index.js';
import { BACKGROUND_WORK_FAILED, createPipeline } from './pipeline/index.js';
import { createRuleCatalog } from './pipeline/rule-catalog.js';
import { createUnreadLines } from './pipeline/unread.js';
import { createNotifier } from './notify/index.js';
import { createSseHub } from './realtime/hub.js';
import { createRecords } from './records/index.js';
import { sealRecordsOf } from './records/links.js';
import { changeSecrets, secretsBeforeOf } from './security/change-secrets.js';
import { createResponder } from './response/index.js';
import { createRetentionRunner } from './retention.js';
import { createShutdown } from './shutdown.js';
import { createSummaries } from './summary/index.js';
import { version } from './version.js';
import { createWatch } from './watch/index.js';

function readConfig(): Config {
  try {
    loadDotEnv();
    return loadConfig();
  } catch (err) {
    console.error(err instanceof ConfigError ? err.message : err);
    process.exit(1);
  }
}

/** Less than this is a clock being adjusted, not one that is wrong. */
const CLOCK_BEHIND_WARNING_MS = 60_000;

const config = readConfig();
const logger = createLogger(config);

// The configuration refuses the development hash itself; this also catches the development
// password hashed again with another salt (checking a password needs async argon2).
if (config.isProduction && config.admin && (await isDevPassword(config.admin.passwordHash))) {
  console.error(
    'Invalid configuration:\n  - ADMIN_PASSWORD_HASH: must not hash the development password in production',
  );
  process.exit(1);
}
if (config.admin?.usingDevPassword) {
  logger.warn(
    { username: config.admin.username, password: DEV_ADMIN_PASSWORD },
    'development sign-in in use; set ADMIN_PASSWORD_HASH (npm run hash-password) outside local development',
  );
}
const pool = createPool(config.databaseUrl, logger);
sealRecordsOf(pool, config.sessionSecret);
// Another SESSION_SECRET or CONNECTOR_SECRET_KEY (docs/SECURITY.md): before anything reads what
// the ones before them sealed. It waits for the database, which nothing else does.
await changeSecrets(pool, config, logger);
const detector = createDetector({ rulesDir: config.rulesDir });
const rules = createRuleCatalog({ engine: detector, pool, log: logger });
const hub = createSseHub({ logger });
// The tables of the days events belong to (ARCHITECTURE §8.5), for whoever stores events.
const eventDays = createEventDays(pool, {
  retentionDays: config.retention.days,
  onError: (err, day) =>
    logger.warn({ err, day }, 'could not make the table of a day; its events are stored apart'),
});
// The hosts and users that appear in what arrives (ARCHITECTURE §8.11).
const directory = createEntityDirectory(pool, {
  onFull: (host) =>
    logger.warn({ host }, 'too many different names; the inventory takes no more new ones from it'),
});
// The lists that events are compared with (ARCHITECTURE §5.13).
const indicators = createIndicators({
  pool,
  onError: (err) => logger.error({ err }, BACKGROUND_WORK_FAILED.indicators),
});
// The lines that are no event (ARCHITECTURE §8.24): some of them, for somebody to look at.
const unread = createUnreadLines({ write: (notes) => noteUnread(pool, notes), log: logger });
// Somebody who looks at whether the server goes on (ARCHITECTURE §7.9), from another thread.
const watch = createWatch({
  pool,
  databaseUrl: config.databaseUrl,
  version,
  stuckAfterSeconds: config.stuckAfterSeconds,
  log: logger,
});
if (config.stuckAfterSeconds > 0) watch.start();
const pipeline = createPipeline({
  pool,
  directory,
  unread,
  guard: watch,
  prepare: () => watch.ready(),
  indicators,
  detector,
  rules,
  publisher: hub,
  checkpoint: true,
  reorder: {
    windowMs: config.detection.reorderWindowMs,
    idleMs: config.detection.reorderIdleMs,
    maxEvents: config.detection.reorderMaxEvents,
  },
  maxFutureSkewMs: config.detection.maxFutureSkewMs,
  eventDays,
  onBackgroundError: (err, work) => logger.error({ err, work }, BACKGROUND_WORK_FAILED[work]),
  // The alerts are held and written with the next write (S12-R08); dropped ones are lost.
  onAlertWriteError: ({ error, held, dropped }) =>
    logger.error({ err: error, held, dropped }, 'writing alerts failed'),
  // Their lines were rejected and the rest of the batch stored (S16-R09). The error names
  // the index or the constraint that refused them: a parser lets through what it should cut.
  onEventWriteError: ({ error, refused }) =>
    logger.warn({ err: error, refused: refused.length }, 'the database refused events'),
});
// Connectors (S17): sources Centinela polls itself, such as Microsoft 365. Without
// CONNECTOR_SECRET_KEY none runs and none can be added; `start` says why, as an error in
// production when connectors exist.
// What keeps the disk from filling with events (ARCHITECTURE §7.7).
const room = createRoom({ path: config.databaseDisk, ...config.room });
const connectors = createConnectors({
  pool,
  pipeline,
  eventDays,
  secretKey: config.connectors.secretKey,
  isFull: () => room.isFull(),
  log: logger,
  isProduction: config.isProduction,
});
// Rules over the stored events (ARCHITECTURE §5.7), when somebody asks.
const hunts = createHunts({
  pool,
  ruleSet: () => detector.ruleSet,
  exceptionsOf: (id) => rules.exceptionsOf(id),
  log: logger,
});
hunts.recover().catch((err: unknown) => logger.warn({ err }, 'hunts left halfway not ended yet'));
// The days that left the database (ARCHITECTURE §8.8), and the way back.
const archive = createEventArchive({ pool, dir: config.archiveDir, log: logger });
const alertSink = createPgAlertSink(pool);
const indicatorRunner = createIndicatorRunner({
  pool,
  indicators,
  rules,
  settled: () => pipeline.checkpoint(),
  sink: alertSink,
  publisher: hub,
  log: logger,
});
const countries = createCountries(config.countryDatabase, {
  onError: (err) => logger.warn({ err }, 'the database of countries cannot be read'),
});
// What is done again and again, to say when it stops (ARCHITECTURE §7.7).
const rounds = createRounds();
// Who is told about new alerts and cases (ARCHITECTURE §7.4).
const notifier = createNotifier({
  pool,
  sessionSecret: config.sessionSecret,
  log: logger,
  onRound: () => rounds.done('notices'),
});
// What people approve in the cases (ARCHITECTURE §7.6).
const responder = createResponder({
  pool,
  hub,
  sessionSecret: config.sessionSecret,
  log: logger,
  onRound: () => rounds.done('actions'),
});
// Whether what was done is still as it was written (ARCHITECTURE §8.19).
const records = createRecords({ pool, log: logger });
records.start();
// How the server itself is (ARCHITECTURE §7.7), written down each minute.
const collector = createCollectorHeard({ on: config.syslog.token !== null });
const health = createHealth({
  pool,
  pipeline,
  rules,
  archive,
  connectors,
  records,
  room,
  collector,
  reserveBytes: config.room.reserveBytes,
  secretsBefore: secretsBeforeOf(config),
  rounds,
  certificate: config.certificate,
  retention: config.retention,
  reorderWindowMs: config.detection.reorderWindowMs,
  diskPath: config.databaseDisk,
  log: logger,
});
const app = createApp({
  config,
  logger,
  pool,
  notifier,
  responder,
  // Without a service in the configuration there is nobody to ask (ARCHITECTURE §7.8).
  ...(config.summaries === null ? {} : { summaries: createSummaries(config.summaries) }),
  health,
  records,
  room,
  collector,
  pipeline,
  rules,
  hunts,
  archive,
  hub,
  connectors,
  countries,
  unread,
  indicators: {
    changed: () => indicatorRunner.changed(),
    known: (values) => indicators.known(values),
  },
});

// Compile the rules and load their persisted flags now rather than on the first request.
rules.ready().then(
  () => logger.info({ rules: rules.list().length }, 'rules loaded'),
  (err: unknown) => logger.warn({ err }, 'rule flags not loaded yet; retrying on first use'),
);

// Correlation windows and buffered events of the last run (ARCHITECTURE §6.3). `ingest`
// waits for this, so a request that arrives first is not evaluated against empty state.
pipeline.restore().then(
  (summary) => {
    logger.info(summary, 'detector state restored');
    if ((summary.clockBehindMs ?? 0) > CLOCK_BEHIND_WARNING_MS) {
      logger.warn(
        { behindSeconds: Math.round((summary.clockBehindMs ?? 0) / 1000) },
        "this machine's clock is behind the newest stored event; check that it is synchronized",
      );
    }
  },
  (err: unknown) => logger.warn({ err }, 'detector state not restored yet; retrying on first use'),
);
const checkpoints = createFailureLog(logger, 'checkpoint failed');
const checkpointTimer = setInterval(() => {
  void checkpoints(pipeline.checkpoint());
}, config.detection.checkpointMs);
checkpointTimer.unref();

// Monitors (ARCHITECTURE §7.1): checks on Centinela's own inputs, such as a host that
// stopped sending, which raise `system` alerts on the wall clock, once a minute. They wait
// before they raise anything, so hosts can deliver what they kept while Centinela was down.
const monitors = createMonitorRunner({
  pool,
  sink: alertSink,
  publisher: hub,
  archive,
  onError: (err) => logger.error({ err }, 'monitor run failed; monitors wait again'),
  onRound: () => rounds.done('monitors'),
  onGap: (gapMs) =>
    logger.warn(
      { gapSeconds: Math.round(gapMs / 1000), waitMinutes: MONITOR_GRACE_MS / 60_000 },
      'monitors did not run for a while (suspended machine or clock change); they wait again',
    ),
});
rounds.begin('monitors');
monitors.start();
logger.info(
  { waitMinutes: MONITOR_GRACE_MS / 60_000 },
  'monitors started; they raise alerts after the wait',
);
await connectors.start();
indicatorRunner.start();
rounds.begin('notices');
notifier.start();
rounds.begin('actions');
responder.start();
health.start();
unread.start();

// The days `events` is divided into (ARCHITECTURE §8.5): made before they begin and removed
// past the retention, never in the first ten minutes.
const retention = createRetentionRunner({
  pool,
  policy: config.retention,
  archive,
  log: logger,
});
archive
  .start()
  .catch((err: unknown) => logger.warn({ err }, 'the archive is not ready yet; it goes on later'));
retention.start();
logger.info({ ...config.retention, archive: config.archiveDir }, 'retention of events');

// Content-pack playbooks (optional): read once now, served from memory.
const content = loadContentPack(config.contentDir);
logger.info({ playbooks: content.size, skipped: content.errors.length }, 'content pack loaded');

// The account of ADMIN_USERNAME (S32), with the password that it has now. Whoever signs in
// waits for it too, so the server starts without a database as it always did.
await configurationAccountWriter(config, pool)().catch((err: unknown) => {
  if (err instanceof ConfigError) {
    console.error(err.message);
    process.exit(1);
  }
  logger.warn({ err }, 'the account of the configuration is not ready yet; retrying on first use');
});

const server = app.listen(config.port, (err?: Error) => {
  if (err) {
    logger.fatal({ err }, 'could not start the HTTP server');
    process.exit(1);
  }
  logger.info({ port: config.port, env: config.nodeEnv, version }, 'centinela server listening');
});

const shutdown = createShutdown({
  server,
  pool,
  logger,
  // A clean stop saves the detector exactly as it is: nothing is evaluated early, and the
  // next start continues from here.
  beforeClose: async () => {
    clearInterval(checkpointTimer);
    await connectors.stop();
    await hunts.close();
    await indicatorRunner.stop();
    await monitors.stop();
    await notifier.stop();
    await responder.stop();
    await watch.stop();
    await health.stop();
    await records.stop();
    await retention.stop();
    await archive.stop();
    pipeline.stop();
    await unread.stop();
    if (await pipeline.checkpoint()) logger.info('detector state saved');
  },
});
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => {
    // Live streams never end on their own; close them so the server can drain.
    hub.close();
    shutdown(signal).then(
      () => process.exit(0),
      (err: unknown) => {
        logger.error({ err }, 'shutdown failed');
        process.exit(1);
      },
    );
  });
}
