/**
 * `centinela-archive-stuck` (S22, ARCHITECTURE §7.1): one alert when the archive has not
 * worked for an hour. What it cannot write stays in the database, which grows until its disk
 * is full, and then no event is stored: an attacker who can stop the archive has a way to
 * stop everything, and so does a disk that nobody mounted again.
 *
 * A file server that restarts is back long before an hour. An alert lasts as long as the
 * problem does: another one is raised only when it begins again.
 */
import type { MonitorMeta } from '@centinela/shared';
import type { AlertCandidate } from '../pipeline/types.js';
import { monitorRuleInfo } from './rule-info.js';

/** How long the archive has to be without working. */
export const ARCHIVE_STUCK_MS = 60 * 60_000;

export const ARCHIVE_STUCK: MonitorMeta = {
  id: 'centinela-archive-stuck',
  level: 'medium',
  title: {
    en: 'The archive of events is not working',
    es: 'El archivo de eventos no funciona',
  },
  description: {
    en: 'For more than an hour Ámbar has not been able to write the days of events that should leave its database, so they stay in it and it grows. If its disk fills, no more events are stored. The disk of the archive may be full or not mounted, or the server may have lost its permissions on the folder. The Events page says which of them it is, and the log of the server says more.',
    es: 'Desde hace más de una hora Ámbar no puede escribir los días de eventos que deberían salir de su base de datos, así que se quedan ahí y la base crece. Si su disco se llena, ya no se guarda ningún evento. El disco del archivo puede estar lleno o sin montar, o el servidor pudo perder los permisos sobre la carpeta. La página de Eventos dice cuál es el caso, y el registro del servidor dice más.',
  },
  // It is about Ámbar and not about what somebody did.
  techniques: [],
  tactics: [],
};

/**
 * The candidate, if there is one, for an archive that has not worked since `since`.
 * `lastRaised` is when an alert last said so: a problem that began before has its alert.
 */
export function archiveStuckCandidates(
  since: Date | null,
  lastRaised: Date | undefined,
  now: Date,
): AlertCandidate[] {
  if (since === null || now.getTime() - since.getTime() < ARCHIVE_STUCK_MS) return [];
  if (lastRaised !== undefined && lastRaised >= since) return [];
  return [
    {
      rule: monitorRuleInfo(ARCHIVE_STUCK),
      dedupKey: ARCHIVE_STUCK.id,
      groupKey: null,
      eventIds: [],
      firstSeen: since.toISOString(),
      lastSeen: now.toISOString(),
      host: null,
      entities: { ips: [], users: [], hosts: [] },
    },
  ];
}
