/**
 * Whether a match goes with an alert that is open (ARCHITECTURE §7): it happened no more than
 * fifteen minutes after the last of the alert, or before the first of it. Both sinks ask here.
 *
 * Until S80 only what came after was asked, so what an old log says went to the alert of today
 * for the same address: it had begun last month then, and there was none to see in the days of
 * the log. It is still so for what is looked for in what was stored, which goes from today to the
 * past: that is one alert, and it says when it began (S27).
 */
import { ALERT_SUPPRESSION_WINDOW_MS, type Alert } from '@centinela/shared';
import type { AlertCandidate } from './types.js';

type Run = Pick<Alert, 'firstSeen' | 'lastSeen'>;

export function isSameRun(
  alert: Run,
  match: Pick<AlertCandidate, 'firstSeen' | 'lastSeen' | 'lookedBack'>,
): boolean {
  const after = Date.parse(match.firstSeen) - Date.parse(alert.lastSeen);
  const before = Date.parse(alert.firstSeen) - Date.parse(match.lastSeen);
  return (
    after <= ALERT_SUPPRESSION_WINDOW_MS &&
    (before <= ALERT_SUPPRESSION_WINDOW_MS || match.lookedBack === true)
  );
}

/** Of several, the one that was seen last. The same one for the same alerts, whatever their order. */
export function lastSeenOf<T>(items: readonly T[], alertOf: (item: T) => Alert): T | undefined {
  const rank = (item: T) => {
    const { lastSeen, id } = alertOf(item);
    return { time: Date.parse(lastSeen), id };
  };
  return items.reduce<T | undefined>((best, item) => {
    if (best === undefined) return item;
    const [a, b] = [rank(best), rank(item)];
    return b.time > a.time || (b.time === a.time && b.id > a.id) ? item : best;
  }, undefined);
}
