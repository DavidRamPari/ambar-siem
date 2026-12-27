import { THREAT_FIELDS } from '@centinela/shared';

/**
 * A search for the events that have something of a list. One that has something of several says
 * the names of all of them, with a comma between (S27), and a name can be the end of another.
 */
export function eventsOfList(name: string): string {
  const quoted = (text: string) => `"${text.replaceAll('"', '""')}"`;
  const ways = [
    quoted(name),
    `${quoted(`${name}, `)}*`,
    `*${quoted(`, ${name}`)}`,
    `*${quoted(`, ${name}, `)}*`,
  ];
  return `${THREAT_FIELDS.list}:(${ways.join(' or ')})`;
}
