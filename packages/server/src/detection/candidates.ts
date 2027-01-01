/**
 * Alert candidates (ARCHITECTURE §2.3, §7). Dedup keys:
 *
 * - correlations: `ruleId|groupKey`;
 * - single-event rules: `ruleId|host|entity`, where the entity is the first present of
 *   `source.ip`, `user.name` and `Image`, otherwise empty. An account that Windows makes for one
 *   session goes without the number of the session (S82), or each one would be another alert. One
 *   that somebody made and called like those has its own alerts (`sessionOf`). For the rules
 *   about threat indicators it is what the list has (S27): the same address is one alert,
 *   whoever asked.
 *
 * A key that is too long for the index of the table has the digest of the whole (`dedupKeyOf`).
 *
 * Suppression (folding a candidate into an open alert with the same key) is the sink's job.
 */
import { createHash } from 'node:crypto';
import { THREAT_FIELDS, THREAT_INDICATOR_CATEGORY, type NormalizedEvent } from '@centinela/shared';
import { networkOf } from '../context/addresses.js';
import { sessionOf } from '../context/seen.js';
import { normalizeIp, truncate } from '../parsers/common.js';
import type { AlertCandidate } from '../pipeline/types.js';
import type { CorrelationFiring, EventRef } from './correlation/state.js';
import { MAX_MATCH_LENGTH, type EventView } from './event-view.js';
import type { CompiledSigmaRule } from './types.js';

export const DEDUP_ENTITY_FIELDS = ['source.ip', 'user.name', 'Image'] as const;

/**
 * The longest that a dedup key is as it is. Its index refuses more than 2,704 bytes, and an alert
 * that PostgreSQL refuses is lost. The path of a program can be far longer, and so can a field that
 * a rule of the dashboard groups by, and whoever is watched writes both (S69). This is 2,400 bytes
 * at most.
 */
export const MAX_KEY_LENGTH = 800;

/** A longer key ends in the digest of the whole, so two that begin the same are still two. */
export function dedupKeyOf(text: string): string {
  if (text.length <= MAX_KEY_LENGTH) return text;
  const digest = `…${createHash('sha256').update(text).digest('hex')}`;
  return truncate(text, MAX_KEY_LENGTH - digest.length) + digest;
}

/** The fields with what somebody ran. */
const COMMANDS = ['CommandLine', 'ScriptBlockText'] as const;
/** Of one event. A command that names more has a list, and not whom it talks to. */
const MAX_OUTSIDE = 5;
/** Not part of a longer number, of a version such as `v1.2.3.4` nor of a name. */
const FOUR_PARTS = /(?<![\w.-])(?:\d{1,3}\.){3}\d{1,3}(?![\w-]|\.\d)/g;

const isOutside = (address: string): boolean => {
  const network = networkOf(address);
  return network === 'public' || network === 'documentation';
};

/**
 * The addresses of others that an event goes to (S54): the one that a machine of ours connects to,
 * and those that a command names. In a reverse shell the attacker is there, and `source.ip` is the
 * machine that was attacked. Who comes from outside goes to an address of ours, so that one is not
 * of others, whatever it looks like.
 */
export function outsideOf(event: Pick<NormalizedEvent, 'fields' | 'srcIp'>): string[] {
  const found: string[] = [];
  const add = (address: string | undefined) => {
    if (address === undefined || address === event.srcIp || found.length >= MAX_OUTSIDE) return;
    if (isOutside(address) && !found.includes(address)) found.push(address);
  };
  const to = event.fields['destination.ip'];
  if (typeof to === 'string' && (event.srcIp === undefined || !isOutside(event.srcIp))) add(to);
  for (const field of COMMANDS) {
    const text = event.fields[field];
    if (typeof text !== 'string') continue;
    for (const [address] of text.slice(0, MAX_MATCH_LENGTH).matchAll(FOUR_PARTS)) {
      if (found.length >= MAX_OUTSIDE) break;
      add(normalizeIp(address));
    }
  }
  return found;
}

/**
 * `time` is the detection time (ARCHITECTURE §6.2) and `ts` its ISO form: the event's own
 * `ts` unless the pipeline clamped a timestamp from the future.
 */
export function eventRef(event: NormalizedEvent, time: number, ts: string = event.ts): EventRef {
  const outside = outsideOf(event);
  return {
    id: event.id,
    ts,
    time,
    host: event.host,
    ...(event.srcIp !== undefined && { ip: event.srcIp }),
    ...(outside.length > 0 && { outside }),
    ...(event.user !== undefined && { user: event.user }),
  };
}

function pushUnique(list: string[], value: string | undefined): void {
  if (value !== undefined && !list.includes(value)) list.push(value);
}

/**
 * The addresses of others go first: they say who it was. An alert has as many events as names of a
 * kind it holds, so the lists are short here, and it is the sink that chooses (S55).
 */
export function entitiesOf(events: readonly EventRef[]): AlertCandidate['entities'] {
  const entities: AlertCandidate['entities'] = { ips: [], users: [], hosts: [] };
  for (const event of events) {
    for (const address of event.outside ?? []) pushUnique(entities.ips, address);
    pushUnique(entities.ips, event.ip);
    pushUnique(entities.users, event.user);
    pushUnique(entities.hosts, event.host);
  }
  return entities;
}

/** Whom the alerts of a rule are gathered by: the same in all the sessions of an account. */
function gatheredBy(field: string, value: string, event: NormalizedEvent): string {
  const session = field === 'user.name' ? sessionOf(event, value) : undefined;
  return session === undefined ? value : `${session.before}#${session.after}`;
}

export function sigmaCandidate(
  rule: CompiledSigmaRule,
  event: NormalizedEvent,
  view: EventView,
  ref: EventRef,
): AlertCandidate {
  let entity = '';
  const aboutIndicators = rule.logsource.category?.toLowerCase() === THREAT_INDICATOR_CATEGORY;
  for (const field of aboutIndicators ? [THREAT_FIELDS.value] : DEDUP_ENTITY_FIELDS) {
    const value = view.text(field);
    if (value !== undefined) {
      entity = gatheredBy(field, value, event);
      break;
    }
  }
  return {
    rule: rule.info,
    dedupKey: dedupKeyOf(`${rule.meta.id}|${event.host}|${entity}`),
    groupKey: null,
    eventIds: [event.id],
    firstSeen: ref.ts,
    lastSeen: ref.ts,
    host: event.host,
    entities: entitiesOf([ref]),
  };
}

export function correlationCandidate(firing: CorrelationFiring): AlertCandidate {
  const { rule, events, groupKey } = firing;
  const hosts = new Set(events.map((e) => e.host));
  const [onlyHost] = hosts;
  const last = events.at(-1);
  /** What matched is that nothing came after it. */
  const silence = last !== undefined && firing.time > last.time;
  const end = new Date(firing.time).toISOString();
  return {
    rule: rule.info,
    dedupKey: dedupKeyOf(`${rule.meta.id}|${groupKey ?? ''}`),
    groupKey,
    eventIds: events.map((e) => e.id),
    firstSeen: events[0]?.ts ?? end,
    lastSeen: silence ? end : (last?.ts ?? end),
    ...(silence && { silentSince: last.ts }),
    host: firing.groupValues.get('host.name') ?? (hosts.size === 1 ? (onlyHost ?? null) : null),
    entities: entitiesOf(events),
  };
}
