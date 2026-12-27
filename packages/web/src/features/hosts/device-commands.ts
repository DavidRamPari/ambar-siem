/**
 * What is written in a device so that it sends its messages (S65). Ámbar shows it and somebody
 * types it there: nothing of Ámbar's enters a device.
 */

/** Where the collector of the installation listens, as the device reaches it. */
export interface SyslogTarget {
  server: string;
  port: number;
}

/** The dashboard is opened with the name of the same machine that takes the messages. */
export const ownServer = (): string => window.location.hostname.replace(/^\[|\]$/g, '');

/** What starts the collector, in the folder of Ámbar on its server. */
export const SYSLOG_ON = 'sudo ./deploy/ambar syslog on';
/** What says why it does not work. */
export const SYSLOG_CHECK = 'sudo ./deploy/ambar check\nsudo ./deploy/ambar compose logs syslog';

/**
 * For the console of a FortiGate. `reliable` is TCP, each message with its length before it.
 * With `source-ip` it sends from the address that was added, whichever of its interfaces it uses.
 */
export function fortigateCommands({ server, port }: SyslogTarget, address: string): string {
  return [
    'config log syslogd setting',
    '    set status enable',
    `    set server "${server}"`,
    '    set mode reliable',
    `    set port ${port}`,
    `    set source-ip "${address}"`,
    '    set format default',
    'end',
  ].join('\n');
}

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/;

/**
 * For the terminal of a MikroTik, in the words that RouterOS 6 and 7 share. Before 7.18 it only
 * sends over UDP, and `remote` takes an address, so a name is looked up when it is pasted. The
 * format is the one that comes: it is the only one that has the topics in every version. The rule
 * of `info` goes last, or adding the others would be the first thing that it sends.
 */
export function mikrotikCommands({ server, port }: SyslogTarget, address: string): string {
  const remote = IPV4.test(server) || server.includes(':') ? server : `[:resolve "${server}"]`;
  return [
    `/system logging action add name=ambar target=remote remote=${remote} remote-port=${port} src-address=${address}`,
    ...['critical', 'error', 'warning', 'info'].map(
      (topic) => `/system logging add action=ambar topics=${topic}`,
    ),
  ].join('\n');
}

export const RSYSLOG_FILE = '/etc/rsyslog.d/90-ambar.conf';

/** What makes each of them stop sending (S67), for whoever retires one. */
export const FORTIGATE_REMOVAL = [
  'config log syslogd setting',
  '    set status disable',
  'end',
].join('\n');
export const MIKROTIK_REMOVAL = [
  '/system logging remove [find action=ambar]',
  '/system logging action remove [find name=ambar]',
].join('\n');
export const RSYSLOG_REMOVAL = `sudo rm ${RSYSLOG_FILE}\nsudo systemctl restart rsyslog`;

/** For a Linux with rsyslog: over TCP, and what does not get there waits in its memory. */
export function rsyslogConfiguration({ server, port }: SyslogTarget): string {
  return [
    '*.* action(type="omfwd"',
    `    target="${server}" port="${port}"`,
    '    protocol="tcp" TCP_Framing="octet-counted"',
    '    template="RSYSLOG_SyslogProtocol23Format"',
    '    queue.type="LinkedList"',
    '    queue.size="10000"',
    '    action.resumeRetryCount="-1")',
  ].join('\n');
}
