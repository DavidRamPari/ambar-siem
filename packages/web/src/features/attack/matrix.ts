import type { AttackResponse } from '@centinela/shared';
import type { TFunction } from 'i18next';
import type { Formatters } from '../../lib/format';

/** What the cells count: alerts in the range, or the rules that can see a technique today. */
export type Mode = 'alerts' | 'coverage';
export type Tactic = AttackResponse['tactics'][number];
export type Technique = Tactic['techniques'][number];

/** What gives a cell its colour. A rule without logs to look at (S29) sees nothing. */
export function valueOf(mode: Mode, technique: Technique): number {
  return mode === 'alerts' ? technique.alerts : technique.rules - technique.waiting;
}

/** Whether there is something to say of a technique: one whose rules all wait has it. */
export function isActive(mode: Mode, technique: Technique): boolean {
  return (mode === 'alerts' ? technique.alerts : technique.rules) > 0;
}

/** It has rules, and none of them has anything to look at today: this would not be seen. */
export const isBlind = ({ rules, waiting }: Technique): boolean => rules > 0 && waiting >= rules;

/** Rules that wait for logs are part of the count, which then says how many of how many. */
export const hasWaiting = (mode: Mode, { waiting }: Technique) =>
  mode === 'coverage' && waiting > 0;

/** "3 alerts", "12 rules", or "2 of 12 rules" when the others wait for logs. */
export function countText(
  t: TFunction,
  format: Pick<Formatters, 'number'>,
  mode: Mode,
  technique: Technique,
): string {
  const { alerts, rules, waiting } = technique;
  if (mode === 'alerts') {
    return t('attack.alertsCount', { count: alerts, value: format.number(alerts) });
  }
  return waiting === 0
    ? t('attack.rulesCount', { count: rules, value: format.number(rules) })
    : t('attack.rulesReady', {
        count: rules,
        value: format.number(rules - waiting),
        total: format.number(rules),
      });
}

/** The translation key of a tactic's "n of m techniques with alerts/rules". */
export function activeKey(mode: Mode): 'attack.activeAlerts' | 'attack.activeRules' {
  return mode === 'alerts' ? 'attack.activeAlerts' : 'attack.activeRules';
}
