import { MAX_CASE_TITLE_LENGTH, type Alert, type CasePerson } from '@centinela/shared';
import { levelWeight } from '../../lib/levels';

export const casePath = (id: string): string => `/cases/${id}`;

/** What somebody is called: by their name, if it was written. */
export const personName = ({ name, username }: CasePerson): string =>
  name === '' ? username : name;

/** A title to begin with: the highest of the alerts, and the host if all are of the same one. */
export function titleFor(
  alerts: readonly Alert[],
  titleOf: (alert: Alert) => string = ({ ruleTitle }) => ruleTitle,
): string {
  const [first] = alerts.toSorted((a, b) => levelWeight(b.level) - levelWeight(a.level));
  if (first === undefined) return '';
  const sameHost = first.host !== null && alerts.every(({ host }) => host === first.host);
  const title = sameHost ? `${titleOf(first)} (${first.host})` : titleOf(first);
  return title.replace(/[\p{Cc}\p{Cf}]+/gu, ' ').slice(0, MAX_CASE_TITLE_LENGTH);
}
