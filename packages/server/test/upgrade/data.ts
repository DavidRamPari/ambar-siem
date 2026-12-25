/**
 * What `npm run upgrade:data` writes when a version is published and the upgrade test reads
 * from then on (docs/RELEASING.md). Each version has a folder, with its database and what its
 * API said of it.
 */
import type { SourceType } from '@centinela/shared';

/** From the root of the repository; the folders in it have the names of the versions. */
export const UPGRADE_FOLDER = 'packages/server/test/upgrade';
/** The database, as the statements that make it again. */
export const DATABASE_FILE = 'database.sql';
/** `Answers`: a line with what the installation has, and one for each question. */
export const ANSWERS_FILE = 'answers.ndjson';
/** The files of the days that had left the database. */
export const ARCHIVE_FOLDER = 'archive';

/**
 * The database of a version, and the one of the test. Of two that are as many the first one is the
 * one that the language of the database puts first, so that has to be the same in every machine.
 */
export const newDatabase = (name: string): string =>
  `CREATE DATABASE ${name} TEMPLATE template0 LC_COLLATE 'C'`;

/** The settings of the installation. Its secrets are of no other. */
export const UPGRADE_ENV = {
  SESSION_SECRET: 'the-session-secret-of-the-upgrade-test',
  CONNECTOR_SECRET_KEY: Buffer.alloc(32, 'upgrade-test').toString('base64'),
};
/** Said some time after the installation, so there is a day that is older. */
export const RETENTION = { EVENT_RETENTION_DAYS: '20' };

/** Lines that a machine sends at once. */
export interface Delivery {
  host: string;
  source: SourceType;
  lines: string[];
}

export interface Answers {
  /** The settings that the version has, by their names. */
  settings: string[];
  /** The one that its machines send with. */
  token: string;
  /** When it was asked: some answers say how long ago something was. */
  at: string;
  /** What arrives after the upgrade: the rest of an attack that had begun. */
  later: Delivery[];
  /** The rule that needs both parts of it. */
  laterRule: string;
  /** Since 0.3, a day that left the database, and what its API said of it before. */
  left?: { day: string; get: string; said: unknown };
  /** What its API was asked, in the order in which it was, and what it said. */
  questions: { get: string; said: unknown }[];
}

/** Whether a version is another one or comes after it. Both are three numbers. */
export function isAtLeast(version: string, other: string): boolean {
  const parts = (text: string) => text.split('.').map(Number);
  const [mine, its] = [parts(version), parts(other)];
  const first = [0, 1, 2].find((i) => mine[i] !== its[i]);
  return first === undefined || (mine[first] ?? 0) > (its[first] ?? 0);
}
