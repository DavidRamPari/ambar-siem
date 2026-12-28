#!/usr/bin/env node
/**
 * `centinela-collector --config collector.yml`: run the syslog collector until SIGTERM or
 * SIGINT. The path can also come from `COLLECTOR_CONFIG`; the token from `COLLECTOR_TOKEN`
 * or the file `server.token_file` names.
 *
 * `centinela-collector --managed`: the one of an installation (S65), which asks the server which
 * devices there are. What it needs comes from the environment (`managed.ts`).
 */
import { createCollector } from './collector.js';
import { ConfigError, loadConfig } from './config.js';
import { createLogger, type Logger, type LogLevel } from './log.js';
import { createManagedCollector, dockerAddress, managedEnvSchema } from './managed.js';

const LEVELS: readonly LogLevel[] = ['debug', 'info', 'warn', 'error'];

function configPath(argv: readonly string[]): string {
  const index = argv.indexOf('--config');
  if (index !== -1 && argv[index + 1] !== undefined) return argv[index + 1] ?? '';
  return process.env.COLLECTOR_CONFIG ?? 'collector.yml';
}

/** What starts and stops. */
interface Runs {
  start(): Promise<void>;
  stop(): Promise<void>;
}

function fromEnvironment(log: Logger): Runs {
  const parsed = managedEnvSchema.safeParse(process.env);
  if (!parsed.success) {
    throw new ConfigError(
      parsed.error.issues.map(({ path, message }) => `${path.join('.')}: ${message}`).join('; '),
    );
  }
  const env = parsed.data;
  const collector = createManagedCollector({
    server: env.COLLECTOR_SERVER,
    token: env.COLLECTOR_TOKEN,
    spool: env.COLLECTOR_SPOOL,
    port: env.COLLECTOR_PORT,
    dockerAddress: dockerAddress(),
    log,
  });
  return { start: () => collector.start(), stop: () => collector.stop() };
}

function fromFile(path: string, log: Logger): Runs {
  const collector = createCollector(loadConfig(path), { log });
  return { start: () => collector.start(), stop: () => collector.stop() };
}

async function main(): Promise<void> {
  const requested = process.env.COLLECTOR_LOG_LEVEL ?? 'info';
  const level = LEVELS.find((candidate) => candidate === requested) ?? 'info';
  const log = createLogger(level);
  const args = process.argv.slice(2);
  const managed = args.includes('--managed');
  const from = managed ? 'the environment' : configPath(args);
  let running: Runs;
  try {
    running = managed ? fromEnvironment(log) : fromFile(from, log);
    await running.start();
  } catch (err) {
    log.error(err instanceof ConfigError ? err.message : 'could not start the collector', {
      config: from,
      ...(err instanceof ConfigError ? {} : { error: String(err) }),
    });
    process.exitCode = 1;
    return;
  }
  let stopping = false;
  const stop = (signal: string) => {
    if (stopping) return;
    stopping = true;
    log.info('stopping', { signal });
    running.stop().then(
      () => process.exit(0),
      (err: unknown) => {
        log.error('error while stopping', { error: String(err) });
        process.exit(1);
      },
    );
  };
  process.on('SIGTERM', () => stop('SIGTERM'));
  process.on('SIGINT', () => stop('SIGINT'));
}

void main();
