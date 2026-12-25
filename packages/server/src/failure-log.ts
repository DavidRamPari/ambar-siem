/**
 * For work that repeats by itself every few seconds (S46): the log says when it begins to fail and
 * when it works again. Said each time, a database that is down for an hour would leave thousands of
 * lines, and hide the one that says why.
 */
export function createFailureLog(
  log: Record<'error' | 'info', (context: object, message: string) => void>,
  fails: string,
): (round: Promise<unknown>) => Promise<void> {
  let failing = false;
  /** Waits for one round. It never rejects. */
  return async (round) => {
    try {
      await round;
      if (failing) log.info({ after: fails }, 'it works again');
      failing = false;
    } catch (err) {
      if (!failing) log.error({ err }, fails);
      failing = true;
    }
  };
}
