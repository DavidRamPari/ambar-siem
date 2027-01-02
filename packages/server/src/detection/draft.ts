/**
 * The text that somebody begins a rule with (S30, ARCHITECTURE §5.12): an example, an event that
 * is there, or a rule that has to be a bit different. The first two have no title, so they cannot
 * be kept until somebody says what they detect.
 */
import type { FieldValue, LANGUAGES, LogSource, NormalizedEvent } from '@centinela/shared';
import { isMap, isScalar, isSeq, parseDocument, type Pair, type YAMLMap } from 'yaml';
import { fieldsFor } from './check.js';
import { asciiLower } from './event-view.js';
import type { RuleRecord, RuleSet } from './rules/ruleset.js';
import { RULE_YAML, repeatedKeys } from './rules/yaml.js';
import { writeLiteral } from './sigma/pattern.js';

export interface DraftOptions {
  /** For the new rule. */
  readonly id: string;
  readonly author: string;
  /** `2026-12-23`. */
  readonly today: string;
  readonly language: (typeof LANGUAGES)[number];
}

const WORDS = {
  en: {
    title: 'Say in a few words what it detects',
    description: 'What it looks for and why it matters',
    tags: 'The techniques of ATT&CK, if you know them: attack.t1059.001',
    logsource: 'The logs it looks at',
    detection: 'What the event has to say: everything in a selection, at the same time.',
    less: 'Take out what does not matter: with all of it, only an event like this one matches.',
    parts: 'The beginning or a part: field|startswith, field|contains. One or another: a list.',
    falsepositives: 'When it can be something normal',
    copy: 'copy',
  },
  es: {
    title: 'Di en pocas palabras qué detecta',
    description: 'Qué busca y por qué importa',
    tags: 'Las técnicas de ATT&CK, si las sabes: attack.t1059.001',
    logsource: 'Los logs que mira',
    detection: 'Qué tiene que decir el evento: todo lo de una selección, a la vez.',
    less: 'Quita lo que no importe: con todo, solo coincide un evento como este.',
    parts: 'El comienzo o una parte: campo|startswith, campo|contains. Uno u otro: una lista.',
    falsepositives: 'Cuándo puede ser algo normal',
    copy: 'copia',
  },
} as const;

/** How many fields of an event a draft asks for: enough to be about something. */
const MAX_FIELDS = 3;
/** Of a longer value, the beginning: the rest is what changes from one time to the next. */
const MAX_VALUE_LENGTH = 200;

/** Those that have the whole path of a program, of which the folder says less than the name. */
const PROGRAMS: ReadonlySet<string> = new Set([
  'image',
  'parentimage',
  'imageloaded',
  'sourceimage',
  'targetimage',
]);
/** What somebody writes in many ways, of which a part is what matters. */
const COMMANDS: ReadonlySet<string> = new Set([
  'commandline',
  'parentcommandline',
  'scriptblocktext',
]);
/** The ones that have the account, which is half of what most rules of one's own are about. */
const ACCOUNTS: ReadonlySet<string> = new Set([
  'user.name',
  'user',
  'targetusername',
  'subjectusername',
  'userid',
]);
/** How it ended, and not what was done: the same visit is another day a 200 and not a 404. */
const ANSWERS: ReadonlySet<string> = new Set([
  'sc-status',
  'cs-method',
  'sc-bytes',
  'http.response.status_code',
  'http.request.method',
]);
/** What only says which event it is, or which machine. */
const SAYS_NOTHING: ReadonlySet<string> = new Set(['', '-', 'n/a', 'null']);

/** A text that YAML reads as it is, whatever it has. */
export function quoted(text: string): string {
  // What cannot be in single quotes: line breaks and other control characters.
  if (/\p{Cc}|\u2028|\u2029|\ufeff/u.test(text)) return JSON.stringify(text);
  return `'${text.replaceAll("'", "''")}'`;
}

const PLAIN = /^[a-z][a-z0-9_-]*$/i;
const valueOf = (text: string): string => (PLAIN.test(text) ? text : quoted(text));

interface Item {
  readonly key: string;
  readonly value: string;
}

/** What to ask of a field for the event to match. */
function itemFor(field: string, value: string | number | boolean): Item {
  if (typeof value !== 'string') return { key: field, value: String(value) };
  const name = asciiLower(field);
  const slash = Math.max(value.lastIndexOf('\\'), value.lastIndexOf('/'));
  if (PROGRAMS.has(name) && slash !== -1 && slash < value.length - 1) {
    return { key: `${field}|endswith`, value: quoted(writeLiteral(value.slice(slash))) };
  }
  if (value.length > MAX_VALUE_LENGTH) {
    const part = [...value.slice(0, MAX_VALUE_LENGTH)];
    // Not half of a character that takes two.
    if (/[\ud800-\udbff]$/.test(part.at(-1) ?? '')) part.pop();
    return { key: `${field}|startswith`, value: quoted(writeLiteral(part.join(''))) };
  }
  const key = COMMANDS.has(name) ? `${field}|contains` : field;
  return { key, value: quoted(writeLiteral(value)) };
}

const isSaid = (value: FieldValue | undefined): value is string | number | boolean =>
  value !== undefined && value !== null && !SAYS_NOTHING.has(String(value).trim().toLowerCase());

/** The most precise of what an event is for the rules. */
function logsourceOf({ logsources }: NormalizedEvent): LogSource {
  return logsources.find(({ category }) => category !== undefined) ?? logsources[0] ?? {};
}

/** What the event says in the fields that more rules of its logs ask for. */
function itemsFor(event: NormalizedEvent, logsource: LogSource, ruleSet: RuleSet): Item[] {
  const byName = new Map(
    Object.entries(event.fields).map(([key, value]) => [asciiLower(key), value]),
  );
  const said = fieldsFor(ruleSet, logsource).flatMap((field) => {
    const name = asciiLower(field);
    const value = byName.get(name);
    return isSaid(value) ? [{ name, value, item: itemFor(field, value) }] : [];
  });
  // Who did it goes first. And a rule that asks for the answer too does not see the visit of the
  // day that the address is there (S92).
  const who = [...byName.keys()].find(
    (name) => ACCOUNTS.has(name) && byName.get(name) === event.user,
  );
  const field = Object.keys(event.fields).find((key) => asciiLower(key) === who);
  const account = field === undefined ? [] : [itemFor(field, event.user ?? '')];
  const rest = said.filter(({ name }) => name !== who);
  const deeds = rest.filter(({ name }) => !ANSWERS.has(name));
  const more = deeds.length > 0 || account.length > 0 ? deeds : rest;
  const known = [...account, ...more.map(({ item }) => item)];
  if (known.length > 0) return known.slice(0, MAX_FIELDS);
  return Object.entries(event.fields)
    .flatMap(([field, value]) => (isSaid(value) ? [itemFor(field, value)] : []))
    .slice(0, MAX_FIELDS);
}

const COMMENT = '    # ';

function compose(
  { id, author, today, language }: DraftOptions,
  logsource: LogSource,
  items: readonly Item[],
  tags: readonly string[] = [],
): string {
  const words = WORDS[language];
  const from = Object.entries(logsource).map(([key, value]) => `    ${key}: ${valueOf(value)}`);
  return [
    `# ${words.title}`,
    // With its space, so that it can be written right after it.
    'title: ',
    `id: ${id}`,
    'status: experimental',
    // What to write is said beside it, not in it: a hint that nobody changes would be kept.
    `# ${words.description}`,
    'description: ',
    `author: ${valueOf(author)}`,
    `date: ${today}`,
    'tags:',
    `${COMMENT}${words.tags}`,
    ...tags.map((tag) => `    - ${tag}`),
    'logsource:',
    `${COMMENT}${words.logsource}`,
    ...from,
    'detection:',
    ...[words.detection, words.less, words.parts].map((hint) => `${COMMENT}${hint}`),
    '    selection:',
    ...items.map(
      ({ key, value }) => `        ${PLAIN_KEY.test(key) ? key : quoted(key)}: ${value}`,
    ),
    '    condition: selection',
    'falsepositives:',
    `${COMMENT}${words.falsepositives}`,
    'level: medium',
    '',
  ].join('\n');
}

/** The names of fields that need no quotes: `Image|endswith`, `event.action`, `cs-method`. */
const PLAIN_KEY = /^[a-z][a-z0-9_.-]*(?:\|[a-z0-9]+)*$/i;

/** PowerShell with an encoded command: a rule that somebody understands, to write over it. */
export function exampleDraft(options: DraftOptions): string {
  return compose(
    options,
    { product: 'windows', category: 'process_creation' },
    [
      { key: 'Image|endswith', value: quoted('\\powershell.exe') },
      { key: 'CommandLine|contains', value: quoted(' -enc') },
    ],
    ['attack.execution', 'attack.t1059.001'],
  );
}

/** One that matches this event, and others that say the same in what most rules look at. */
export function draftFromEvent(
  event: NormalizedEvent,
  ruleSet: RuleSet,
  options: DraftOptions,
): string {
  const logsource = logsourceOf(event);
  return compose(options, logsource, itemsFor(event, logsource, ruleSet));
}

// ---- a rule to change ------------------------------------------------------------------------

const keyOf = ({ key }: Pair): string => (isScalar(key) ? String(key.value) : '');

/**
 * The same rule with another id, that says where it comes from. What SigmaHQ's licence asks to
 * keep is there from the beginning (DRL 1.1): who wrote it, where it is and the licence itself.
 * Null when its text cannot be written again, as those with several rules in one file.
 */
export function draftFromRule(
  { meta, source }: RuleRecord,
  { id, author, today, language }: DraftOptions,
): string | null {
  const document = repeatedKeys(parseDocument(source, RULE_YAML));
  if (document.errors.length > 0 || !isMap(document.contents)) return null;
  const map = document.contents as YAMLMap;
  const sigmahq = meta.origin === 'sigmahq';

  /** After another key, for one that was not there. */
  const put = (key: string, value: unknown, after: string): void => {
    if (map.has(key)) {
      map.set(key, document.createNode(value));
      return;
    }
    const at = map.items.findIndex((pair) => keyOf(pair) === after);
    map.items.splice(at + 1, 0, document.createPair(key, value));
  };
  const addTo = (key: string, value: unknown, first: boolean, after: string): void => {
    const list = map.get(key);
    if (!isSeq(list)) put(key, [value], after);
    else if (first) list.items.unshift(document.createNode(value));
    else list.add(document.createNode(value));
  };

  put('title', `${meta.title} (${WORDS[language].copy})`, '');
  put('id', id, 'title');
  // Others refer to it by its name, and mean the first one.
  map.delete('name');
  addTo('related', { id: meta.id, type: 'derived' }, true, 'id');
  put('status', 'experimental', 'related');
  const written = meta.author === null ? author : `${meta.author}, ${author}`;
  put('author', written, 'description');
  if (sigmahq) {
    put('license', 'DRL-1.1', 'status');
    if (meta.url !== null) addTo('references', meta.url, false, 'license');
  }
  put('date', today, 'author');
  map.delete('modified');
  return document.toString({ indent: 4, lineWidth: 0, singleQuote: true });
}
