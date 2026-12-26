/**
 * What the people of the invented company wrote, in the two languages (docs/decisions/S51.md). The
 * data of the demo are those of the tests, where each text is in one language: here it is said in
 * the one that the visitor reads. What the visitor writes stays as they wrote it, and so does what
 * is in one language in Ámbar too, such as the titles of the rules and the messages that went out.
 */
import type { Language } from '../i18n';

export const SAID: readonly (readonly [en: string, es: string])[] = [
  // Cases, their tasks and what somebody asked for.
  ['Something is trying every page of web-02', 'Algo está probando todas las páginas de web-02'],
  [
    'It is our own scanner, which runs once a month. Next time there will be an exception for its address.',
    'Es nuestro propio escáner, que corre una vez al mes. La próxima vez habrá una excepción para su dirección.',
  ],
  ['Somebody got into bastion-01 as deploy', 'Alguien entró a bastion-01 como deploy'],
  [
    'I called whoever uses deploy: it was not them.\nThe account is closed, its keys are changed, and the disk of the machine is being copied.',
    'Llamé a quien usa deploy: no fue él.\nLa cuenta está cerrada, sus claves están cambiadas y se está copiando el disco del equipo.',
  ],
  [
    'The same address is on web-01 now. I am looking at what it left there.',
    'La misma dirección está ahora en web-01. Estoy viendo qué dejó ahí.',
  ],
  [
    'Change the keys of deploy on every server that has them',
    'Cambiar las claves de deploy en todos los servidores que las tienen',
  ],
  [
    'It had one on six servers. All of them are new.',
    'Tenía una en seis servidores. Todas son nuevas.',
  ],
  [
    'Look for the same address in the other servers, a week back',
    'Buscar la misma dirección en los otros servidores, una semana atrás',
  ],
  [
    'It guessed the password of deploy, and hours later it came back through the web.',
    'Adivinó la contraseña de deploy, y horas después volvió por la web.',
  ],
  // Actions and places to tell.
  ['Block an address', 'Bloquear una dirección'],
  [
    'The firewall drops what comes from it for a day, and then lets it in again.',
    'El firewall descarta lo que viene de ella por un día, y después la deja entrar otra vez.',
  ],
  ['Disable a user', 'Cerrar la cuenta de un usuario'],
  [
    'Closes the account in the directory and ends its sessions. Undo it there.',
    'Cierra la cuenta en el directorio y termina sus sesiones. Se deshace ahí.',
  ],
  ['Security channel', 'Canal de seguridad'],
  ['On call', 'De guardia'],
  ['IT manager', 'Jefa de sistemas'],
  // Notes of the alerts.
  [
    'Asked the intern team lead to confirm.',
    'Le pedí a quien está a cargo de los practicantes que lo confirme.',
  ],
  ['Password typo during maintenance.', 'Contraseña mal escrita durante el mantenimiento.'],
  [
    'Internal QA test of the search template.',
    'Prueba interna de calidad de la plantilla de búsqueda.',
  ],
  ['Blocked 192.0.2.66 at the firewall.', 'Se bloqueó 192.0.2.66 en el firewall.'],
  [
    'Quarterly internal vulnerability scan.',
    'Escaneo interno de vulnerabilidades de cada trimestre.',
  ],
  // Exceptions, the inventory, the hosts, the lists and the searches.
  [
    'Vulnerability scanner of the office: it runs every Monday.',
    'Escáner de vulnerabilidades de la oficina: corre cada lunes.',
  ],
  [
    'Practice of systems administration, until the term ends.',
    'Prácticas de administración de sistemas, hasta que acabe el ciclo.',
  ],
  ['The databases are being moved.', 'Mudanza de las bases de datos.'],
  ['Customers and sales', 'Clientes y ventas'],
  ['Systems', 'Sistemas'],
  ['Standby database', 'Base de datos de respaldo'],
  ['Comes and goes', 'Va y viene'],
  ['Bots that try passwords', 'Bots que prueban contraseñas'],
  ['Scanner', 'Escáner'],
  ['List of last year', 'Lista del año pasado'],
  ['From a forum', 'De un foro'],
  ['Failed sign-ins', 'Inicios de sesión fallidos'],
  ['Web errors without the health check', 'Errores web sin la comprobación de estado'],
  ['Contractor', 'Contratista'],
  // One’s own account.
  ['Office laptop', 'Laptop de la oficina'],
];

const IN: Record<Language, ReadonlyMap<string, string>> = {
  en: new Map(SAID.map(([en, es]) => [es, en])),
  es: new Map(SAID),
};

/** A copy of `value`, an answer of the API, with those texts in `language`. */
export function sayIn(language: Language, value: unknown): unknown {
  if (typeof value === 'string') return IN[language].get(value) ?? value;
  if (Array.isArray(value)) return value.map((item: unknown) => sayIn(language, item));
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(
    Object.entries(value).map(([key, item]) => [key, sayIn(language, item)]),
  );
}
