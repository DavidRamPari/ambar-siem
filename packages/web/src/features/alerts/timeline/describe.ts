/**
 * What happened, in words: "46 failed sign-ins from 203.0.113.77 as deploy", "bash connected to
 * 203.0.113.120, port 4444, as inventario" (S7b, S54). The names come from the logs, so they are
 * cut and rendered as text, and nothing in them is looked for with a regular expression.
 */
import type { Alert, NormalizedEvent } from '@centinela/shared';
import type { TFunction } from 'i18next';
import { useTranslation } from 'react-i18next';
import { displayUser } from '../entities';
import { kindsOf, whatKey } from './group';

/** Longer than any name that a person gave. */
const MAX_NAME = 80;

/** What a machine did because another one asked, so its address is worth saying. */
const ASKED_OF_IT: ReadonlySet<string> = new Set(['kerberos_service_ticket', 'config_change']);

function named(event: NormalizedEvent, field: string): string | undefined {
  const value = event.fields[field];
  if (typeof value === 'number') return String(value);
  if (typeof value !== 'string' || value.trim() === '' || value === '-') return undefined;
  return value.length > MAX_NAME ? `${value.slice(0, MAX_NAME)}…` : value;
}

/** The last part of a path of Windows or of Linux. */
const baseName = (path: string): string =>
  path.slice(1 + Math.max(path.lastIndexOf('\\'), path.lastIndexOf('/')));

/** What one event did, by its own names; undefined when it does not have them. */
function said(t: TFunction, event: NormalizedEvent): string | undefined {
  const by = named(event, 'process.name');
  switch (event.action) {
    case 'process_start': {
      const parent = named(event, 'process.parent.name');
      if (by === undefined) return undefined;
      return parent === undefined
        ? t('timeline.said.startedAlone', { program: by })
        : t('timeline.said.started', { by: parent, program: by });
    }
    case 'network_connection': {
      const address = named(event, 'destination.ip');
      const port = named(event, 'destination.port');
      if (by === undefined || address === undefined) return undefined;
      return port === undefined
        ? t('timeline.said.connectedAnywhere', { by, address })
        : t('timeline.said.connected', { by, address, port });
    }
    case 'file_create': {
      const path = event.fields['file.path'];
      if (by === undefined || typeof path !== 'string' || path === '') return undefined;
      const file = baseName(path) || path;
      return t('timeline.said.created', { by, file: file.slice(0, MAX_NAME) });
    }
    case 'dns_query': {
      const name = named(event, 'dns.question.name');
      return by === undefined || name === undefined
        ? undefined
        : t('timeline.said.asked', { by, name });
    }
    case 'kerberos_service_ticket': {
      const service = named(event, 'ServiceName');
      return service === undefined ? undefined : t('timeline.said.ticket', { service });
    }
    case 'config_change': {
      // A MikroTik says it in a sentence of its own.
      const change = named(event, 'mikrotik.change');
      if (change !== undefined) return t('timeline.said.routerChanged', { change });
      // Where in the configuration, and which of the things that are there.
      const path = named(event, 'cfgpath');
      const object = named(event, 'cfgobj');
      if (path === undefined) return undefined;
      if (object === undefined) return t('timeline.said.configured', { path });
      const how = named(event, 'action')?.toLowerCase();
      if (how === 'add') return t('timeline.said.configAdded', { path, object });
      if (how === 'delete') return t('timeline.said.configDeleted', { path, object });
      return t('timeline.said.configEdited', { path, object });
    }
    default:
      return undefined;
  }
}

/** By its kind; what has none is a line that some program wrote, and its name is what there is. */
function whatOf(
  t: TFunction,
  events: readonly NormalizedEvent[],
  first: NormalizedEvent,
  count: number,
): string {
  const key = whatKey(first);
  const program = named(first, 'process.name');
  if (key === 'other' && program !== undefined) {
    const same = events.every((event) => named(event, 'process.name') === program);
    if (same) return t('timeline.messagesOf', { count, program });
  }
  return t(`timeline.what.${key}`, { count, action: first.action });
}

/** One event, or some that read the same; `count` when there were more than the ones here. */
function describe(t: TFunction, events: readonly NormalizedEvent[], count: number): string {
  const first = events[0];
  if (!first) return '';
  const own = count === 1 ? said(t, first) : undefined;
  const what = own ?? whatOf(t, events, first, count);
  const users = [...new Set(events.map(displayUser).filter((user) => user !== undefined))];
  const user =
    users.length === 1
      ? t('timeline.forUser', { user: users[0] })
      : users.length > 1
        ? t('timeline.forUsers', { count: users.length })
        : '';
  // A sentence with the names of the event says where it went, and it was the machine itself. Only
  // a domain controller and a firewall say what another one asked of them.
  const itself = own !== undefined && !ASKED_OF_IT.has(first.action);
  const from = first.srcIp && !itself ? t('timeline.fromIp', { ip: first.srcIp }) : '';
  return [what, from, user].filter(Boolean).join(own?.includes(',') ? ', ' : ' ');
}

export function useDescribe() {
  const { t } = useTranslation();
  return (events: readonly NormalizedEvent[]) => describe(t, events, events.length);
}

/**
 * An alert in a few lines, from its events: what there was most of, what came last, and what went
 * well among what did not. A guess that worked after forty that did not is the last two; the one
 * address that the web server answered among the ones that it refused is only the last, and it is
 * what whoever reads only this has to know (S92).
 */
export function useStory() {
  const { t } = useTranslation();
  return (
    { count, ruleType }: Pick<Alert, 'count' | 'ruleType'>,
    events: readonly NormalizedEvent[],
  ): string[] => {
    const kinds = kindsOf(events);
    const last = kinds.at(-1);
    if (last === undefined) return [];
    const most = kinds.reduce((a, b) => (b.events.length > a.events.length ? b : a));
    const failed = most.events[0]?.outcome === 'failure';
    const told = kinds.filter(
      (kind) => kind === most || kind === last || (failed && kind.events[0]?.outcome === 'success'),
    );
    // A rule that counts alerts with the events that are enough for it, and whatever comes after
    // those is not in the alert. And an alert keeps a hundred of its events.
    const partly = ruleType === 'correlation' || events.length < count;
    const lines = told.map((kind) => {
      const { events: some } = kind;
      if (some.length === 1) return describe(t, some, 1);
      // With one kind alone, the alert counted all of it.
      const many = kinds.length === 1 ? Math.max(count, some.length) : some.length;
      const what = describe(t, some, many);
      const all = !partly || (kinds.length === 1 && ruleType !== 'correlation');
      return all || kind !== most ? what : t('timeline.atLeast', { what });
    });
    return [...new Set(lines)];
  };
}
