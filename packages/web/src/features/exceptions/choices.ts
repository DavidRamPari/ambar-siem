/**
 * What an exception can ask for (S26): what the event of an alert says or, for a correlation,
 * what its events have in common. The things that tell something normal from an attack come
 * first and have a name; the rest of the event is there too, with the names of its fields.
 */
import {
  MAX_EXCEPTION_VALUE_LENGTH,
  exceptionValueProblem,
  sessionAccount,
  type AlertDetailResponse,
  type ExceptionCondition,
  type ExceptionKind,
  type NoiseRule,
  type NormalizedEvent,
} from '@centinela/shared';

/** What a field is, for whoever does not know its name. The first that an event has is shown. */
const KNOWN = [
  ['host', ['host.name', 'Computer']],
  ['user', ['user.name', 'User', 'TargetUserName']],
  ['ip', ['source.ip', 'IpAddress']],
  ['program', ['Image', 'process.executable', 'NewProcessName']],
  // In the logs of Linux and of a web server it is who wrote the line, and not what somebody ran.
  ['writer', ['process.name']],
  ['command', ['CommandLine', 'process.command_line', 'sudo.command']],
  ['parent', ['ParentImage', 'process.parent.executable', 'ParentProcessName']],
  ['parentCommand', ['ParentCommandLine', 'process.parent.command_line']],
  ['threat', ['ThreatName', 'virus']],
  ['file', ['TargetFilename', 'file.path', 'filename']],
  ['registry', ['TargetObject']],
  ['service', ['ServiceName', 'TaskName']],
  ['domain', ['QueryName', 'qname', 'hostname']],
  ['destination', ['DestinationIp', 'destination.ip']],
  ['url', ['url.path', 'url.original', 'cs-uri-stem', 'url']],
  ['agent', ['user_agent.original', 'cs-user-agent', 'agent']],
] as const;
export type KnownField = (typeof KNOWN)[number][0];

/**
 * What somebody who attacks writes as they please, in a request or in what they run. Alone, it
 * lets in whoever writes the same.
 */
const WRITTEN_BY_ANYBODY: ReadonlySet<string> = new Set([
  'url.path',
  'url.original',
  'url.query',
  'cs-uri-stem',
  'cs-uri-query',
  'user_agent.original',
  'cs-user-agent',
  'http.request.referrer',
  'cs-referer',
  // As a FortiGate calls them.
  'url',
  'agent',
  'referralurl',
  'commandline',
  'process.command_line',
  'parentcommandline',
  'process.parent.command_line',
  'sudo.command',
  'scriptblocktext',
  'message',
]);
export const isWrittenByAnybody = (field: string): boolean =>
  WRITTEN_BY_ANYBODY.has(field.trim().toLowerCase());

export interface Choice {
  field: string;
  /** What the event says. */
  value: string;
  /** What the field is; undefined for one that only has its name. */
  known: KnownField | undefined;
}

export interface Choices {
  first: Choice[];
  /** The other fields of the event, by name. */
  others: Choice[];
}

/** As the event has it, spaces around it too: an exception compares all of it. */
const textOf = (value: NormalizedEvent['fields'][string] | undefined): string | undefined => {
  if (value === undefined || value === null) return undefined;
  const text = String(value);
  return ['', '-'].includes(text.trim()) ? undefined : text;
};

function ofEvent({ fields, host, user, srcIp }: NormalizedEvent): Choices {
  const all: NormalizedEvent['fields'] = {
    'host.name': host,
    ...(user !== undefined && { 'user.name': user }),
    ...(srcIp !== undefined && { 'source.ip': srcIp }),
    ...fields,
  };
  const first: Choice[] = [];
  const seen = new Set<string>();
  const seenAs = new Set<KnownField>();
  for (const [known, names] of KNOWN) {
    const field = names.find((name) => textOf(all[name]) !== undefined);
    if (field === undefined || (known === 'writer' && seenAs.has('program'))) continue;
    seenAs.add(known);
    first.push({ field, value: textOf(all[field]) ?? '', known });
    seen.add(field);
  }
  const others = Object.entries(all).flatMap(([field, value]): Choice[] => {
    const text = textOf(value);
    return seen.has(field) || text === undefined ? [] : [{ field, value: text, known: undefined }];
  });
  return { first, others: others.sort((a, b) => a.field.localeCompare(b.field)) };
}

/** A name for what the events of a correlation have in common, when it is one of the known. */
const knownAs = (field: string): KnownField | undefined =>
  KNOWN.find(([, names]) => names.some((name) => name.toLowerCase() === field.toLowerCase()))?.[0];

export function choicesOf({ why, events }: AlertDetailResponse): Choices {
  if (why?.type === 'correlation') {
    const first = why.same.map(({ field, value }) => ({
      field,
      value: value ?? '',
      known: knownAs(field),
    }));
    return { first, others: [] };
  }
  // The event that the reasons are about or, without them, the newest.
  const event = events.find(({ id }) => id === why?.eventId) ?? events.at(-1);
  return event === undefined ? { first: [], others: [] } : ofEvent(event);
}

/** What repeats in most of the alerts of a rule, as it is asked for: whoever comes from there meant it. */
export const draftsOfRepeated = (
  { first }: Choices,
  often: NoiseRule['often'],
): Map<string, Draft> =>
  new Map(
    often.flatMap(({ what, value }): Array<[string, Draft]> => {
      const field = first.find(({ known }) => known === what)?.field;
      return field === undefined ? [] : [[field, { field, kind: 'is', value }]];
    }),
  );

/** The comparisons that make sense for a value: a network only for an address. */
export function kindsFor(value: string): ExceptionKind[] {
  const text: ExceptionKind[] = ['is', 'starts', 'ends', 'contains'];
  return exceptionValueProblem('network', value) === undefined
    ? ['is', 'network', ...text.slice(1)]
    : text;
}

/** A condition that somebody is writing. */
export interface Draft {
  field: string;
  kind: ExceptionKind;
  value: string;
}

/** How much of a value that is too long to be asked for whole is asked for. */
const BEGINNING = 200;

/**
 * An account that Windows makes for one session has another number in the next one, so it is asked
 * for by the part that stays (S82), with the domain before it when the field has both.
 */
function ofAnySession({ field, value }: Choice): Draft | undefined {
  const cut = value.lastIndexOf('\\') + 1;
  const session = sessionAccount(value.slice(cut));
  if (session === undefined) return undefined;
  return session.after === ''
    ? { field, kind: 'starts', value: value.slice(0, cut) + session.before }
    : { field, kind: 'ends', value: session.after };
}

export const draftOf = (choice: Choice): Draft => {
  const { field, value } = choice;
  if (value.length > MAX_EXCEPTION_VALUE_LENGTH) {
    return { field, kind: 'starts', value: value.slice(0, BEGINNING) };
  }
  const ofSessions = choice.known === 'user' ? ofAnySession(choice) : undefined;
  return ofSessions ?? { field, kind: 'is', value };
};

export const conditionOf = ({ field, kind, value }: Draft): ExceptionCondition => ({
  field: field.trim(),
  kind,
  values: [value],
});

/** Whether it can be asked for as it is written. */
export const isWhole = ({ field, kind, value }: Draft): boolean =>
  field.trim() !== '' && value !== '' && exceptionValueProblem(kind, value) === undefined;
