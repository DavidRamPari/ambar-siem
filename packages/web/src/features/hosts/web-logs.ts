/**
 * What makes a server write the log of its requests (S68), for the ones that do not until they
 * are told: with these, it is where `WEB_LOG_PATHS` looks for it.
 */
import type { WebLogSource } from '@centinela/shared';

export const WEB_LOG_CONFIG: Readonly<Partial<Record<WebLogSource, string>>> = {
  caddy_access: ['log {', '\toutput file /var/log/caddy/access.log', '}'].join('\n'),
  // As JSON it says which site was asked for, and it leaves out the headers that nobody names.
  traefik_access: [
    'accessLog:',
    '  filePath: /var/log/traefik/access.log',
    '  format: json',
    '  fields:',
    '    headers:',
    '      names:',
    '        User-Agent: keep',
    '        Referer: keep',
  ].join('\n'),
};
