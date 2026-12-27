/**
 * Centinela's monitors as the server describes them in an alert's detail (S14,
 * `packages/server/src/monitors`). The mock keeps a copy; the server is the source.
 */
import type { MonitorMeta } from '@centinela/shared';

export const MOCK_MONITORS: readonly MonitorMeta[] = [
  {
    id: 'centinela-host-silent',
    level: 'medium',
    title: { en: 'A host stopped sending events', es: 'Un host dejó de enviar eventos' },
    description: {
      en: 'Ámbar has received nothing from this host for longer than its limit. The machine may be off or disconnected, or someone may have stopped or reconfigured its log shipper to hide what they do. Check that the host is up and its shipper running; if the silence is expected (a laptop that comes and goes), set the host to have no limit. If the machine is not coming back, retire it on the page of the hosts.',
      es: 'Ámbar no ha recibido nada de este host durante más tiempo que su límite. La máquina puede estar apagada o desconectada, o alguien pudo detener o cambiar su agente de envío de logs para ocultar lo que hace. Revisa que el host esté encendido y su agente funcionando; si el silencio es normal (una laptop que va y viene), quítale el límite al host. Si la máquina ya no va a volver, dala de baja en la página de los hosts.',
    },
    techniques: ['T1685'],
    tactics: ['defense-impairment'],
  },
  {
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
    techniques: [],
    tactics: [],
  },
];

export function mockMonitor(id: string): MonitorMeta | null {
  return MOCK_MONITORS.find((monitor) => monitor.id === id) ?? null;
}
