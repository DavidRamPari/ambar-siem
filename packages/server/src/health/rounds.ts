/**
 * What the server does by itself again and again (S58, ARCHITECTURE §7.7): it looks at how it is,
 * its monitors look at the hosts, it sends the notices and does the actions that somebody approved.
 * Each of them waits for the database or for another machine, and does not begin a round while the
 * one before goes on. So one that never comes back stops them all, and nothing fails: from outside
 * it looks like a day in which nothing happens.
 */
import type { ServerWork } from '@centinela/shared';

/** All of them have a round each minute or more often. */
export const STOPPED_AFTER_MS = 5 * 60_000;

export interface Rounds {
  /** It is done again and again from now on. */
  begin(work: ServerWork): void;
  /** A round ended as it has to. */
  done(work: ServerWork): void;
  /** Those that have not ended a round for too long, and when they last did. */
  stopped(at: Date): { work: ServerWork; since: Date }[];
}

export function createRounds(now: () => Date = () => new Date()): Rounds {
  const last = new Map<ServerWork, Date>();
  return {
    begin(work) {
      last.set(work, now());
    },
    done(work) {
      if (last.has(work)) last.set(work, now());
    },
    stopped: (at) =>
      [...last].flatMap(([work, since]) =>
        at.getTime() - since.getTime() > STOPPED_AFTER_MS ? [{ work, since }] : [],
      ),
  };
}
