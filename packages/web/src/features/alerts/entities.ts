import type { Alert, NormalizedEvent } from '@centinela/shared';

/**
 * A user as an analyst expects to read it: Windows accounts as `DOMAIN\name` from the
 * Sysmon parser's `user.domain` field (S5), everything else as the bare name.
 */
export function displayUser(event: Pick<NormalizedEvent, 'user' | 'fields'>): string | undefined {
  if (!event.user) return undefined;
  const domain = event.fields['user.domain'];
  return typeof domain === 'string' && domain !== '' ? `${domain}\\${event.user}` : event.user;
}

/** `user → DOMAIN\user` for the users seen in a set of events. */
export function userDomains(events: readonly NormalizedEvent[]): Map<string, string> {
  const names = new Map<string, string>();
  for (const event of events) {
    const shown = displayUser(event);
    if (event.user && shown && !names.has(event.user)) names.set(event.user, shown);
  }
  return names;
}

/** The entity that best identifies who or what is behind an alert: a user, else an IP. */
export function primaryEntity(alert: Pick<Alert, 'entities'>): string | undefined {
  return alert.entities.users[0] ?? alert.entities.ips[0];
}

/** What an address is in the events of an alert, when it is not where they came from (S54). */
export type AddressRole = { kind: 'destination'; port: string | null } | { kind: 'command' };

/** The fields with what somebody ran, where an alert finds addresses too. */
const COMMANDS = ['CommandLine', 'ScriptBlockText'] as const;

/** Where a machine of ours connected to says more than what a command names. */
export function addressRole(
  address: string,
  events: readonly NormalizedEvent[],
): AddressRole | undefined {
  const to = events.find(
    ({ fields, srcIp }) => fields['destination.ip'] === address && srcIp !== address,
  );
  if (to) {
    const port = to.fields['destination.port'];
    return { kind: 'destination', port: port === undefined ? null : String(port) };
  }
  const named = ({ fields }: NormalizedEvent) =>
    COMMANDS.some((field) => {
      const text = fields[field];
      return typeof text === 'string' && text.includes(address);
    });
  return events.some(named) ? { kind: 'command' } : undefined;
}
