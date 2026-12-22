/**
 * The value of an event's field, in SQL (S20, ARCHITECTURE §8.7). An event is stored without
 * the names whose value another one gives (`event-fields.ts`), so asking for `process.name`
 * is asking for it where it is stored and, where it is not, for what its rule makes of
 * `Image`. The search gives for every event what `unpackFields` gives in memory.
 */
import { SOURCE_TYPES, type SourceType } from '@centinela/shared';
import { RULES, storedName, type Derivation, type Rule, type Rules } from './event-fields.js';
import type { SqlParams } from './sql.js';

/** How a name comes from another in an event of one of these sources, stored with a version. */
export interface FieldOrigin {
  readonly version: number;
  readonly sources: readonly SourceType[];
  readonly derivation: Derivation;
  /** A field, by the name it is stored under, or a column when it begins with `@`. */
  readonly from: string;
  /** Also a stored name. */
  readonly onlyWith: string | undefined;
}

/** The versions there are, the newest first: it is the one most events have. */
const versions = Object.entries(RULES)
  .map(([version, rules]): readonly [number, Rules] => [Number(version), rules])
  .reverse();

/** The names a field is stored under, by version, where it is not its own. */
const otherNames = (name: string) =>
  versions
    .map(([version]) => ({ version, stored: storedName(name, version) }))
    .filter(({ stored }) => stored !== name);

/** Every name a field can be stored under. */
export const storedNames = (name: string): string[] => [
  name,
  ...otherNames(name).flatMap(({ stored }) => stored ?? []),
];

/** Every way `name` can be left out of what is stored. */
export function originsOf(name: string): FieldOrigin[] {
  return versions.flatMap(([version, rules]) => {
    const bySame = new Map<string, { rule: Rule; sources: SourceType[] }>();
    for (const source of SOURCE_TYPES) {
      const rule = rules[source].find(([made]) => made === name);
      if (rule === undefined) continue;
      const key = rule.join('\n');
      const same = bySame.get(key);
      if (same) same.sources.push(source);
      else bySame.set(key, { rule, sources: [source] });
    }
    return [...bySame.values()].map(({ rule, sources }) => {
      const [, derivation, from, onlyWith] = rule;
      const stored = (field: string) => storedName(field, version) ?? field;
      return {
        version,
        sources,
        derivation,
        from: stored(from),
        onlyWith: onlyWith === undefined ? undefined : stored(onlyWith),
      };
    });
  });
}

/** Text of this file and of `event-fields.ts`, never what somebody typed. */
const literal = (text: string): string => `'${text.replaceAll("'", "''")}'`;

const COLUMNS: Readonly<Record<string, string>> = {
  '@host': 'e.host',
  '@action': 'e.action',
  '@outcome': 'e.outcome',
  '@category': 'e.category',
  '@user': 'e.user_name',
  '@srcPort': 'e.src_port::text',
  '@srcIp': 'CASE WHEN family(e.src_ip) = 4 THEN host(e.src_ip) END',
};

/** What a rule makes of the name it comes from; null where it makes nothing. */
function derived({ derivation, from }: FieldOrigin): string {
  if (from.startsWith('@')) {
    const column = COLUMNS[from];
    if (column === undefined) throw new Error(`no column ${from}`);
    return column;
  }
  const text = `e.fields->>${literal(from)}`;
  const type = `jsonb_typeof(e.fields->${literal(from)})`;
  // Whole numbers a JavaScript number holds exactly: the ones `derive` turns into text.
  const whole = `${type} = 'number' AND (${text})::numeric = trunc((${text})::numeric)
      AND abs((${text})::numeric) <= ${Number.MAX_SAFE_INTEGER}`;
  switch (derivation) {
    case 'same':
      return text;
    case 'text':
      return `CASE WHEN ${whole} THEN ${text} END`;
    case 'number':
      return `CASE WHEN ${type} = 'string' AND ${text} ~ '^(0|[1-9][0-9]{0,14})$' THEN ${text}
      WHEN ${whole} THEN ${text} END`;
    case 'lower':
      // Case does not count in a search, so the text is as good as it is.
      return `CASE WHEN ${type} = 'string' AND ${text} !~ '[^\\x01-\\x7f]' THEN ${text} END`;
    case 'base':
      return `CASE WHEN ${type} = 'string' THEN regexp_replace(${text}, '^.*[/\\\\]', '') END`;
  }
}

/** The value of a field as text; null when the event does not have it. `e` is the event. */
export function fieldValueSql(name: string, params: SqlParams): string {
  const asked = `${params.add(name)}::text`;
  const origins = originsOf(name);
  const others = otherNames(name).map(
    ({ version, stored }) =>
      `WHEN ${version} THEN ${stored === undefined ? 'NULL' : literal(stored)}`,
  );
  const key =
    others.length === 0 ? asked : `(CASE e.fields_version ${others.join(' ')} ELSE ${asked} END)`;
  if (origins.length === 0) return `(e.fields->>${key})`;
  const cases = origins.map((origin) => {
    const conditions = [`e.fields_version = ${origin.version}`];
    if (origin.sources.length < SOURCE_TYPES.length) {
      conditions.push(`e.source IN (${origin.sources.map(literal).join(', ')})`);
    }
    if (origin.onlyWith !== undefined) conditions.push(`e.fields ? ${literal(origin.onlyWith)}`);
    return `WHEN ${conditions.join(' AND ')} THEN ${derived(origin)}`;
  });
  return `(CASE WHEN e.fields ? ${key} THEN e.fields->>${key}
    WHEN ${asked} = ANY (e.fields_absent) THEN NULL
    ${cases.join('\n    ')} END)`;
}
