/**
 * Twelve monitors about Ámbar itself (S46, S45, S41, S58, S65, S74, ARCHITECTURE §7.1): somebody
 * changed the audit log by hand, something left it stuck, its disk is full or about to be, a token brought all it can in a day, more
 * arrives than it can take, nobody takes what the devices send by syslog, most of what a host
 * sends is lost, what a host sends says another hour, a connector cannot read, its certificate
 * ends, and there is no good copy of the database.
 * What each one looks at is written down each minute with its sample (health/signs.ts), so when it began
 * is known also after the server starts again, and there is one alert for each time that it
 * happens.
 */
import type { MonitorMeta } from '@centinela/shared';
import { loadAttackIndexSync } from '@centinela/shared/node';
import {
  CERTIFICATE_SIGN,
  COLLECTOR_SIGN,
  CONNECTORS_SIGN,
  COPIES_SIGN,
  DISK_FULL_SIGN,
  DISK_LOW_SIGN,
  INGEST_BUSY_SIGN,
  LATE_SIGN,
  readSign,
  RECORDS_SIGN,
  SET_ASIDE_SIGN,
  TOKEN_SPENT_SIGN,
  UNREAD_SIGN,
} from '../health/signs.js';
import type { SignSince } from '../health/store.js';
import type { AlertCandidate } from '../pipeline/types.js';
import { monitorRuleInfo } from './rule-info.js';

const MINUTE_MS = 60_000;
// They are about Ámbar and not about what somebody did.
const NO_ATTACK = { techniques: [], tactics: [] };

const TAMPERING = ['T1565.001', 'T1070'];

export const RECORDS_CHANGED: MonitorMeta = {
  id: 'centinela-records-changed',
  level: 'critical',
  title: {
    en: 'Somebody changed the audit log of Ámbar',
    es: 'Alguien cambió el registro de auditoría de Ámbar',
  },
  description: {
    en: 'Entries of the audit log, or of the history of the cases, are not as Ámbar wrote them: they say something else, they are gone, or Ámbar did not write them. Nobody can do that from the dashboard, only with access to the database. The Audit log page says which ones. Take a copy of the database before anything else, and compare it with an older one: it still has what those entries said.',
    es: 'Hay entradas del registro de auditoría, o del historial de los casos, que no están como Ámbar las escribió: dicen otra cosa, ya no están o Ámbar no las escribió. Desde el panel nadie puede hacer eso, solo con acceso a la base de datos. La página del registro de auditoría dice cuáles son. Antes de nada guarda una copia de la base de datos y compárala con una más antigua, que todavía tiene lo que decían esas entradas.',
  },
  techniques: TAMPERING,
  tactics: loadAttackIndexSync().tacticsFor(TAMPERING),
};

export const SET_ASIDE: MonitorMeta = {
  id: 'centinela-set-aside',
  level: 'high',
  title: {
    en: 'Something left Ámbar stuck, and it was set aside',
    es: 'Algo dejó a Ámbar sin responder, y lo apartó',
  },
  description: {
    en: 'Ámbar spent a long time on one line of this log, or on one event, and did nothing else meanwhile. It started again by itself and does not touch that one any more: no rule has looked at it. Those who send kept the rest and sent it afterwards. Whoever writes in that log may have wanted this, so look at what came from there in those minutes. With three in an hour, nothing of that log is read until the hour ends. Whoever sends it keeps it and brings it then, so what happened there meanwhile is seen late. It is also a fault of Ámbar, so tell whoever makes it.',
    es: 'Ámbar pasó mucho tiempo en una sola línea de este log, o en un solo evento, y mientras tanto no hizo nada más. Volvió a arrancar solo y ya no toca eso: ninguna regla lo ha mirado. Los que envían guardaron lo demás y lo enviaron después. Puede que quien escribe en ese log quisiera esto, así que mira qué llegó de ahí en esos minutos. Con tres en una hora, no se lee nada de ese log hasta que la hora termine. Quien lo envía lo guarda y lo trae después, así que lo que pase ahí mientras tanto se ve tarde. También es una falla de Ámbar, así que avísale a quien lo hace.',
  },
  ...NO_ATTACK,
};

export const DISK_FULL: MonitorMeta = {
  id: 'centinela-disk-full',
  level: 'critical',
  title: {
    en: 'Ámbar takes no more events, because its disk is full',
    es: 'Ámbar ya no recibe eventos, porque su disco está lleno',
  },
  description: {
    en: 'All that is left in the disk is the room that Ámbar keeps so that the database does not stop. Nobody sees what happens in the hosts until there is more. Those who send keep what they have and try again, for as long as they have room for it. Keep fewer days of events, or give it a bigger disk. If it filled in hours, the Hosts page says who sent so much, and it can be somebody who wanted this.',
    es: 'En el disco solo queda el espacio que Ámbar guarda para que la base de datos no se detenga. Hasta que haya más, nadie ve lo que pasa en los hosts. Los que envían guardan lo que tienen y vuelven a intentarlo, mientras les quepa. Guarda menos días de eventos o usa un disco más grande. Si se llenó en horas, la página Hosts dice quién envió tanto, y puede ser alguien que quería esto.',
  },
  ...NO_ATTACK,
};

export const TOKEN_SPENT: MonitorMeta = {
  id: 'centinela-token-spent',
  level: 'high',
  title: {
    en: 'A token brought all the events that it can in a day',
    es: 'Un token trajo todos los eventos que puede en un día',
  },
  description: {
    en: 'Ámbar takes nothing more from that token until the day ends, in UTC, so that one machine does not use the room of all the others. What it sends now is not seen by any rule. Somebody may be filling the disk on purpose, or hiding something at the end of so much noise: look at what that machine sent. If it is what it always sends, INGEST_TOKEN_GB_PER_DAY gives each token more.',
    es: 'Ámbar no recibe nada más de ese token hasta que termine el día, en UTC, para que una máquina no use el espacio de todas las demás. Lo que envía ahora no lo ve ninguna regla. Puede que alguien esté llenando el disco a propósito, o que esconda algo al final de tanto ruido: mira qué envió esa máquina. Si es lo que envía siempre, INGEST_TOKEN_GB_PER_DAY le da más a cada token.',
  },
  ...NO_ATTACK,
};

export const DISK_LOW: MonitorMeta = {
  id: 'centinela-disk-low',
  level: 'high',
  title: {
    en: 'The disk of Ámbar is about to fill',
    es: 'El disco de Ámbar está por llenarse',
  },
  description: {
    en: 'There is little room left in the disk, or what there is will not last a week if the database goes on growing as it did in the last seven days. When it is full no more events are stored and no alert is raised. The Health page says how much is left and how fast it goes. Keep fewer days of events, put the archive in another disk, or give it a bigger one.',
    es: 'Queda poco espacio en el disco, o el que hay no alcanza para una semana si la base de datos sigue creciendo como en los últimos siete días. Cuando se llena ya no se guarda ningún evento ni sale ninguna alerta. La página Estado dice cuánto queda y a qué ritmo se va. Guarda menos días de eventos, pon el archivo en otro disco o usa uno más grande.',
  },
  ...NO_ATTACK,
};

export const INGEST_BUSY: MonitorMeta = {
  id: 'centinela-ingest-busy',
  level: 'medium',
  title: {
    en: 'More events arrive than Ámbar can take',
    es: 'Llegan más eventos de los que Ámbar puede recibir',
  },
  description: {
    en: 'For an hour Ámbar has been telling those who send to wait. They keep what they could not send, so the alerts come late, and what they do not have room to keep is lost. One host may be sending much more than usual, which can also be somebody who wants to hide among the noise. The Hosts page says how much each one sends. If it is all of them, Ámbar needs a faster machine, or higher limits for each token.',
    es: 'Desde hace una hora Ámbar les dice a los que envían que esperen. Guardan lo que no pudieron enviar, así que las alertas llegan tarde, y lo que no les cabe se pierde. Puede que un host envíe mucho más de lo normal, y también eso puede ser alguien que quiere esconderse entre el ruido. La página Hosts dice cuánto envía cada uno. Si son todos, Ámbar necesita una máquina más rápida, o límites más altos por token.',
  },
  ...NO_ATTACK,
};

export const COLLECTOR_AWAY: MonitorMeta = {
  id: 'centinela-collector-away',
  level: 'high',
  title: {
    en: 'Nobody takes what the firewalls send',
    es: 'Nadie recibe lo que envían los firewalls',
  },
  description: {
    en: 'The syslog collector has not asked the server anything for some minutes. What firewalls and other devices send over UDP is lost, and over TCP it waits in them for as long as they have room, so no rule sees who tries to come in. Its container may have stopped, or somebody may have stopped it. On the server, ./deploy/ambar check says how it is, and ./deploy/ambar compose logs syslog what happened to it.',
    es: 'El recolector de syslog no le pregunta nada al servidor desde hace unos minutos. Lo que los firewalls y otros equipos envían por UDP se pierde, y por TCP espera en ellos mientras les quepa, así que ninguna regla ve quién intenta entrar. Puede que su contenedor se haya detenido, o que alguien lo haya detenido. En el servidor, ./deploy/ambar check dice cómo está, y ./deploy/ambar compose logs syslog qué le pasó.',
  },
  ...NO_ATTACK,
};

export const LINES_UNREAD: MonitorMeta = {
  id: 'centinela-lines-unread',
  level: 'medium',
  title: {
    en: 'Most of what a host sends cannot be read',
    es: 'No se puede leer la mayoría de lo que envía un host',
  },
  description: {
    en: 'This host sends, but Ámbar cannot make events of more than half of its lines, so no rule sees them. The format of its log may have changed with an update, its clock may be wrong, or its token may not be for that host. The Health page says which log it is and why its lines are refused.',
    es: 'Este host envía, pero Ámbar no puede sacar eventos de más de la mitad de sus líneas, así que ninguna regla las ve. El formato de su log pudo cambiar con una actualización, su reloj puede estar mal o su token puede no ser para ese host. La página Estado dice qué log es y por qué se rechazan sus líneas.',
  },
  ...NO_ATTACK,
};

export const HOST_LATE: MonitorMeta = {
  id: 'centinela-host-late',
  level: 'medium',
  title: {
    en: 'The events of a host say another hour',
    es: 'Los eventos de un host dicen otra hora',
  },
  description: {
    en: 'For an hour the events of this host have come with an hour that is far from the one at which they arrive. If it is sending what it kept while it had no network, it will catch up by itself. If the difference is always the same, its clock or its time zone is wrong: its events appear where nobody looks for them, and the rules that put together what several machines say do not match. The Health page says by how much.',
    es: 'Desde hace una hora los eventos de este host llegan con una hora muy distinta de la que es cuando llegan. Si está enviando lo que guardó mientras no tenía red, se pondrá al día solo. Si la diferencia es siempre la misma, su reloj o su zona horaria están mal: sus eventos aparecen donde nadie los busca, y las reglas que juntan lo que dicen varias máquinas no coinciden. La página Estado dice cuánta es.',
  },
  ...NO_ATTACK,
};

export const COPIES_FAILING: MonitorMeta = {
  id: 'centinela-copies-failing',
  level: 'medium',
  title: {
    en: 'There is no good copy of the last day',
    es: 'No hay una copia buena del último día',
  },
  description: {
    en: 'The last copy of the database was not taken, or it was taken and could not be brought back. Nothing is lost yet, but if this machine breaks, what arrived since the last good copy goes with it. The Health page says what went wrong and when the last good one was.',
    es: 'La última copia de la base de datos no se tomó, o se tomó y no se pudo traer de vuelta. Todavía no se perdió nada, pero si esta máquina se rompe, se va con ella lo que llegó desde la última copia buena. La página Estado dice qué salió mal y de cuándo es la última buena.',
  },
  ...NO_ATTACK,
};

export const CERTIFICATE_ENDING: MonitorMeta = {
  id: 'centinela-certificate-ending',
  level: 'high',
  title: {
    en: 'The certificate of Ámbar is about to end',
    es: 'El certificado de Ámbar está por vencer',
  },
  description: {
    en: 'When it ends, every host stops sending, because it no longer trusts who receives, and browsers warn whoever opens the dashboard. If your organization gave the certificate, put the new one in deploy/certificate and run ./deploy/ambar apply. The other ones renew by themselves long before, so something is stopping it: the log of the proxy says what (./deploy/ambar compose logs proxy). The Health page says when it ends.',
    es: 'Cuando venza, todos los hosts dejarán de enviar, porque ya no confiarán en quien recibe, y el navegador advertirá a quien abra el panel. Si el certificado lo dio tu organización, pon el nuevo en deploy/certificate y ejecuta ./deploy/ambar apply. Los demás se renuevan solos mucho antes, así que algo lo impide: el registro del proxy dice qué (./deploy/ambar compose logs proxy). La página Estado dice cuándo vence.',
  },
  ...NO_ATTACK,
};

export const CONNECTORS_FAILING: MonitorMeta = {
  id: 'centinela-connectors-failing',
  level: 'medium',
  title: {
    en: 'A connector cannot read',
    es: 'Un conector no puede leer',
  },
  description: {
    en: 'For half an hour a connector has not been able to bring the events of its service, so no rule sees what happens there. Its secret may have ended, somebody may have taken its permissions away, which is also what an intruder with an administrator account would do, or the service may be down. When it works again it goes on from where it was, for as long as the service keeps what happened. The Connectors page says what the service answers.',
    es: 'Desde hace media hora un conector no puede traer los eventos de su servicio, así que ninguna regla ve lo que pasa ahí. Puede que su secreto haya vencido, que alguien le haya quitado los permisos, que es también lo que haría un intruso con una cuenta de administrador, o que el servicio esté caído. Cuando vuelva a funcionar seguirá desde donde estaba, mientras el servicio conserve lo que pasó. La página Conectores dice qué responde el servicio.',
  },
  ...NO_ATTACK,
};

/**
 * The monitor of each sign, and how many minutes it has to last: what passes by itself is not worth
 * an alert.
 */
const MONITOR_OF: ReadonlyMap<string, { meta: MonitorMeta; minutes: number }> = new Map([
  [RECORDS_SIGN, { meta: RECORDS_CHANGED, minutes: 0 }],
  [SET_ASIDE_SIGN, { meta: SET_ASIDE, minutes: 0 }],
  [DISK_FULL_SIGN, { meta: DISK_FULL, minutes: 0 }],
  [DISK_LOW_SIGN, { meta: DISK_LOW, minutes: 10 }],
  [TOKEN_SPENT_SIGN, { meta: TOKEN_SPENT, minutes: 0 }],
  [INGEST_BUSY_SIGN, { meta: INGEST_BUSY, minutes: 60 }],
  // The sign itself waits three minutes.
  [COLLECTOR_SIGN, { meta: COLLECTOR_AWAY, minutes: 5 }],
  [UNREAD_SIGN, { meta: LINES_UNREAD, minutes: 30 }],
  [LATE_SIGN, { meta: HOST_LATE, minutes: 60 }],
  // The sign itself waits ten minutes.
  [CONNECTORS_SIGN, { meta: CONNECTORS_FAILING, minutes: 20 }],
  [CERTIFICATE_SIGN, { meta: CERTIFICATE_ENDING, minutes: 20 }],
  [COPIES_SIGN, { meta: COPIES_FAILING, minutes: 60 }],
]);

/** What nobody would take for the server having been off: it is told also while the rest waits. */
export const isToldAtOnce = ({ sign }: Pick<SignSince, 'sign'>): boolean =>
  MONITOR_OF.get(readSign(sign).name)?.minutes === 0;

export const OWN_SIGNS: readonly MonitorMeta[] = [...MONITOR_OF.values()].map(({ meta }) => meta);

/**
 * A candidate for each sign that has lasted long enough and has no alert yet. `lastRaised` is when
 * an alert last said so of each dedup key: what began before has its alert.
 */
export function ownSignCandidates(
  signs: readonly SignSince[],
  lastRaised: ReadonlyMap<string, Date>,
  now: Date,
): AlertCandidate[] {
  return signs.flatMap(({ sign, since }) => {
    const { name, log } = readSign(sign);
    const monitor = MONITOR_OF.get(name);
    if (monitor === undefined) return [];
    if (now.getTime() - since.getTime() < monitor.minutes * MINUTE_MS) return [];
    const { meta } = monitor;
    const host = log?.host ?? null;
    const dedupKey = log === null ? meta.id : `${meta.id}|${log.source}|${log.host}`;
    const raised = lastRaised.get(dedupKey);
    if (raised !== undefined && raised >= since) return [];
    return [
      {
        rule: monitorRuleInfo(meta),
        dedupKey,
        groupKey: host,
        eventIds: [],
        firstSeen: since.toISOString(),
        lastSeen: now.toISOString(),
        host,
        entities: { ips: [], users: [], hosts: host === null ? [] : [host] },
      },
    ];
  });
}
