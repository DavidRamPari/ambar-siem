/**
 * `centinela-notices-stuck` (S34, ARCHITECTURE §7.1): one alert when a destination has got
 * nothing for an hour because it cannot. Whoever trusts that they will be told does not look at
 * the dashboard, so a destination that fails in silence is an attack that nobody sees. The
 * alert is told to the other destinations, like any other.
 *
 * It lasts as long as the problem does: another one is raised only when it begins again.
 */
import type { MonitorMeta } from '@centinela/shared';
import type { AlertCandidate } from '../pipeline/types.js';
import { monitorRuleInfo } from './rule-info.js';

/** How long a destination has to be failing. */
export const NOTICES_STUCK_MS = 60 * 60_000;

export const NOTICES_STUCK: MonitorMeta = {
  id: 'centinela-notices-stuck',
  level: 'high',
  title: {
    en: 'Notifications are not going out',
    es: 'Las notificaciones no están saliendo',
  },
  description: {
    en: 'For more than an hour Ámbar has not been able to tell one of its destinations about new alerts. Somebody may have changed a password, a token or an address, or the service may be down. What is waiting goes out when it works again. The Notifications page says which destination it is and why it fails.',
    es: 'Desde hace más de una hora Ámbar no puede avisar de las alertas nuevas a uno de sus destinos. Alguien pudo cambiar una contraseña, un token o una dirección, o el servicio puede estar caído. Lo que espera sale cuando vuelve a funcionar. La página Notificaciones dice qué destino es y por qué falla.',
  },
  // It is about Ámbar and not about what somebody did.
  techniques: [],
  tactics: [],
};

const dedupKeyOf = (destinationId: string) => `${NOTICES_STUCK.id}|${destinationId}`;

/**
 * A candidate for each destination that has been failing for an hour. `lastRaised` is when an
 * alert last said so of each one: a problem that began before has its alert.
 */
export function noticesStuckCandidates(
  failing: readonly { id: string; since: Date }[],
  lastRaised: ReadonlyMap<string, Date>,
  now: Date,
): AlertCandidate[] {
  return failing.flatMap(({ id, since }) => {
    if (now.getTime() - since.getTime() < NOTICES_STUCK_MS) return [];
    const raised = lastRaised.get(dedupKeyOf(id));
    if (raised !== undefined && raised >= since) return [];
    return [
      {
        rule: monitorRuleInfo(NOTICES_STUCK),
        dedupKey: dedupKeyOf(id),
        groupKey: null,
        eventIds: [],
        firstSeen: since.toISOString(),
        lastSeen: now.toISOString(),
        host: null,
        entities: { ips: [], users: [], hosts: [] },
      },
    ];
  });
}
