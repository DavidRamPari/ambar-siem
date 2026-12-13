import type { AttackResponse } from '@centinela/shared';

/** What the cells count: alerts in the range, or the rules that cover a technique. */
export type Mode = 'alerts' | 'coverage';
export type Tactic = AttackResponse['tactics'][number];
export type Technique = Tactic['techniques'][number];

/** The translation key of a cell's count ("3 alerts", "1 rule"). */
export function countKey(mode: Mode): 'attack.alertsCount' | 'attack.rulesCount' {
  return mode === 'alerts' ? 'attack.alertsCount' : 'attack.rulesCount';
}

/** The translation key of a tactic's "n of m techniques with alerts/rules". */
export function activeKey(mode: Mode): 'attack.activeAlerts' | 'attack.activeRules' {
  return mode === 'alerts' ? 'attack.activeAlerts' : 'attack.activeRules';
}
