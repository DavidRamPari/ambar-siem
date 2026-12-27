/**
 * MSW handlers for the rules that are written in the dashboard (S30), used in tests and with
 * VITE_USE_MOCKS=true. The text is read line by line, with neither YAML nor the engine: what the
 * mock says of a simple rule is what the server says, and of any other it says less.
 */
import {
  LEVELS,
  changedRuleBodySchema,
  levelSchema,
  newRuleBodySchema,
  ruleCheckBodySchema,
  ruleDraftQuerySchema,
  ruleIdParamsSchema,
  ruleTryBodySchema,
  techniquesFromTags,
  type NormalizedEvent,
  type OwnRuleInfo,
  type RuleCheck,
  type RuleMeta,
  type RuleProblem,
  type RuleRefusal,
  type RuleTry,
  type RuleVersion,
  type TriedEvent,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import { randomUuid } from '../../../lib/uuid';
import { compareRules, type MockDb } from '../../../mocks/fixtures/build';
import { jsonBody, problem, queryObject, validationProblem } from '../../../mocks/respond';
import { mockWaits } from '../../attack/mocks';
import { audit, mockActor } from '../../auth/mocks';

/** Every text that each rule has had, the newest first. */
const versions = new Map<string, RuleVersion[]>();

export function resetOwnRulesMock(): void {
  versions.clear();
}

/** Who wrote a rule here; null for those of the repository. */
export function mockOwnInfo(id: string): OwnRuleInfo | null {
  const texts = versions.get(id);
  const [last] = texts ?? [];
  const first = texts?.at(-1);
  if (last === undefined || first === undefined || last.source === null) return null;
  return {
    version: last.version,
    createdBy: first.writtenBy,
    createdAt: first.writtenAt,
    changedBy: last.writtenBy,
    changedAt: last.writtenAt,
  };
}

// ---- reading a text ----------------------------------------------------------------------------

const TOP = /^([a-z_-]+):\s*(.*)$/i;
const KEYS: ReadonlySet<string> = new Set([
  ...['title', 'id', 'name', 'related', 'status', 'description', 'references', 'author', 'date'],
  ...['modified', 'tags', 'logsource', 'detection', 'correlation', 'falsepositives', 'level'],
  'license',
]);

const unquoted = (text: string) => text.trim().replace(/^(['"])(.*)\1$/, '$2');

interface Asked {
  key: string;
  values: string[];
}

interface ReadRule {
  /** The keys at the beginning of a line, with what is said after them and where. */
  tops: Map<string, { value: string; line: number }>;
  /** The indented lines under each of them. */
  under: Map<string, Array<{ text: string; line: number }>>;
  selections: Map<string, Asked[]>;
  condition: { text: string; line: number } | null;
}

function readText(source: string): ReadRule {
  const read: ReadRule = {
    tops: new Map(),
    under: new Map(),
    selections: new Map(),
    condition: null,
  };
  let top = '';
  for (const [index, text] of source.split('\n').entries()) {
    const line = index + 1;
    if (/^\s*(#.*)?$/.test(text)) continue;
    const [, key, value = ''] = TOP.exec(text) ?? [];
    if (key === undefined) {
      read.under.set(top, [...(read.under.get(top) ?? []), { text, line }]);
      continue;
    }
    top = key;
    read.tops.set(key, { value: unquoted(value), line });
  }
  let asked: Asked[] = [];
  for (const { text, line } of read.under.get('detection') ?? []) {
    const [, key = '', value = ''] = /^\s*([^:]+?):(?:\s+(.*))?$/.exec(text) ?? [];
    if (/^\s*- /.test(text)) asked.at(-1)?.values.push(unquoted(text.replace(/^\s*- /, '')));
    else if (key === 'condition') read.condition = { text: value, line };
    else if (/^\s{4}\S/.test(text)) read.selections.set(key, (asked = []));
    else asked.push({ key, values: value === '' ? [] : [unquoted(value)] });
  }
  return read;
}

const wordsOf = (condition: string) =>
  condition.split(/[\s()]+/).filter((word) => !/^(and|or|not|of|them|all|\d*)$/i.test(word));

function problemsOf(read: ReadRule, id: string | undefined, rules: readonly RuleMeta[]) {
  const problems: RuleProblem[] = [];
  const add = (
    severity: RuleProblem['severity'],
    code: RuleProblem['code'],
    about: Partial<RuleProblem> = {},
  ) => problems.push({ severity, code, detail: null, suggestion: null, line: null, ...about });
  const { tops, selections, condition } = read;
  for (const [key, { line }] of tops) {
    if (!KEYS.has(key)) add('warning', 'key', { detail: key, line });
  }
  const correlation = tops.has('correlation');
  const needed = correlation ? [] : ['logsource', 'detection'];
  for (const key of ['title', 'id', ...needed, 'level']) {
    const top = tops.get(key);
    const said = top !== undefined && (top.value !== '' || read.under.has(key));
    if (!said) add('error', 'missing', { detail: key, line: top?.line ?? null });
  }
  const level = tops.get('level');
  if (level?.value && !levelSchema.safeParse(level.value).success) {
    const suggestion = LEVELS.find((one) => one[0] === level.value[0]) ?? null;
    add('error', 'level', { detail: level.value, suggestion, line: level.line });
  }
  const written = tops.get('id');
  if (written?.value) {
    const { value: detail, line } = written;
    const taken = rules.find((rule) => rule.id === detail && rule.id !== id);
    if (id !== undefined && detail !== id) add('error', 'id-changed', { detail: id, line });
    else if (taken) add('error', 'id-taken', { detail: taken.title, line });
  }
  if (!correlation && tops.has('detection')) {
    if (condition === null) add('error', 'missing', { detail: 'condition' });
    for (const name of wordsOf(condition?.text ?? '')) {
      if (name.includes('*') || selections.has(name)) continue;
      add('error', 'condition-name', { detail: name, line: condition?.line ?? null });
    }
  }
  return problems.sort((a, b) => (a.line ?? Infinity) - (b.line ?? Infinity));
}

function metaOf(read: ReadRule, { attack }: MockDb): RuleMeta {
  const said = (key: string) => read.tops.get(key)?.value || null;
  const list = (key: string) =>
    (read.under.get(key) ?? []).map(({ text }) => unquoted(text.replace(/^\s*- /, '')));
  const logsource = Object.fromEntries(
    (read.under.get('logsource') ?? []).map(({ text }) =>
      text.split(':').map((part) => part.trim()),
    ),
  ) as NonNullable<RuleMeta['logsource']>;
  const techniques = techniquesFromTags(list('tags'));
  const id = said('id') ?? '';
  const copied = list('references').find((url) => url.startsWith('https://github.com/SigmaHQ/'));
  return {
    id,
    name: said('name'),
    title: said('title') ?? '',
    description: said('description'),
    type: read.tops.has('correlation') ? 'correlation' : 'sigma',
    level: levelSchema.catch('medium').parse(said('level')),
    status: 'experimental',
    author: said('author'),
    references: list('references'),
    date: said('date'),
    modified: said('modified'),
    tags: list('tags'),
    techniques,
    tactics: attack.tacticsFor(techniques),
    logsource: read.tops.has('correlation') ? null : logsource,
    falsepositives: list('falsepositives'),
    origin: 'own',
    path: `rules/own/${id}.yml`,
    url: copied ?? null,
    license: copied === undefined ? null : 'DRL-1.1',
    supported: true,
    unsupportedReason: null,
    buildingBlock: false,
    enabled: false,
  };
}

const ofItsLogs = (rule: Pick<RuleMeta, 'logsource'>, event: NormalizedEvent) =>
  event.logsources.some((log) =>
    (['product', 'category', 'service'] as const).every(
      (key) => rule.logsource?.[key] === undefined || rule.logsource[key] === log[key],
    ),
  );

export function mockCheck(db: MockDb, source: string, id?: string): RuleCheck {
  const read = readText(source);
  const problems = problemsOf(read, id, db.rules);
  const meta = metaOf(read, db);
  const last = db.events.filter((event) => ofItsLogs(meta, event)).slice(0, 50);
  const names = new Set(last.flatMap(({ fields }) => Object.keys(fields)));
  const waits = mockWaits(meta) || (meta.type === 'sigma' && last.length === 0);
  const seen = (read.under.get('correlation') ?? []).map(({ text }) =>
    unquoted(text.replace(/^\s*- /, '')),
  );
  const { product } = meta.logsource ?? {};
  const feed = product === 'windows' ? 'windows_sysmon' : 'linux_logs';
  return {
    problems,
    rule: problems.some(({ severity }) => severity === 'error') ? null : meta,
    logs: meta.type === 'sigma' ? { arrive: !waits, feeds: waits ? [feed] : [] } : null,
    silences: db.rules
      .filter((rule) => seen.includes(rule.id) || (rule.name && seen.includes(rule.name)))
      .map(({ id: ruleId, title }) => ({ id: ruleId, title })),
    fields: [...names].sort(),
  };
}

// ---- trying it ---------------------------------------------------------------------------------

function meets(value: string, { key, values }: Asked): boolean {
  const said = value.toLowerCase();
  return values.some((one) => {
    const wanted = one.toLowerCase();
    if (key.includes('|contains')) return said.includes(wanted);
    if (key.includes('|startswith')) return said.startsWith(wanted);
    if (key.includes('|endswith')) return said.endsWith(wanted);
    return said === wanted;
  });
}

function tryOn(read: ReadRule, rule: RuleMeta, event: NormalizedEvent): TriedEvent {
  const byName = new Map(
    Object.entries(event.fields).map(([name, value]) => [name.toLowerCase(), String(value)]),
  );
  const parts = [...read.selections].map(([name, asked]) => {
    const items = asked.map((one) => {
      const said = byName.get((one.key.split('|')[0] ?? '').toLowerCase()) ?? null;
      return { key: one.key, matched: said !== null && meets(said, one), said };
    });
    const leavesOut = new RegExp(`\\bnot\\s+(\\d+ of )?${name}\\b`).test(
      read.condition?.text ?? '',
    );
    return { name, matched: items.every(({ matched }) => matched), leavesOut, items };
  });
  const otherLogs = !ofItsLogs(rule, event);
  const matched = !otherLogs && parts.every((part) => part.matched !== part.leavesOut);
  return { event, matched, otherLogs, parts: otherLogs ? [] : parts };
}

function tryRecent(db: MockDb, read: ReadRule, rule: RuleMeta): RuleTry {
  const tried = db.events
    .map((event) => tryOn(read, rule, event))
    .filter(({ otherLogs }) => !otherLogs);
  const found = tried.filter(({ matched }) => matched);
  const near = ({ parts }: TriedEvent) =>
    parts.flatMap(({ items }) => items).filter(({ matched }) => matched).length;
  const [closest] = tried.toSorted((a, b) => near(b) - near(a));
  const nothing = closest === undefined ? [] : [closest];
  return {
    hours: 168,
    matched: found.length,
    times: found.slice(0, 5).map(({ event }) => event.ts),
    examples: found.length > 0 ? found.slice(0, 5) : nothing,
  };
}

// ---- the drafts --------------------------------------------------------------------------------

const EXAMPLE = {
  en: ['Say in a few words what it detects', 'What it looks for and why it matters'],
  es: ['Di en pocas palabras qué detecta', 'Qué busca y por qué importa'],
} as const;

function draftOf(
  language: 'en' | 'es',
  logsource: object = { product: 'linux', service: 'sshd' },
  asked: ReadonlyArray<readonly [string, unknown]> = [['event.outcome', 'failure']],
): string {
  const [title, description] = EXAMPLE[language];
  return [
    `# ${title}`,
    'title: ',
    `id: ${randomUuid()}`,
    'status: experimental',
    `# ${description}`,
    'description: ',
    `author: ${mockActor()}`,
    `date: ${new Date().toISOString().slice(0, 10)}`,
    'logsource:',
    ...Object.entries(logsource).map(([key, value]) => `    ${key}: ${String(value)}`),
    'detection:',
    '    selection:',
    ...asked.map(([field, value]) => `        ${field}: '${String(value).replaceAll("'", "''")}'`),
    '    condition: selection',
    'level: medium',
    '',
  ].join('\n');
}

/** Another rule, with an id of its own and the one that it comes from. */
const copyOf = (source: string, { id, title, url }: RuleMeta) =>
  source
    .replace(/^title:.*$/m, `title: ${title} (copy)`)
    .replace(/^id:.*$/m, `id: ${randomUuid()}\nrelated:\n    - id: ${id}\n      type: derived`)
    .replace(
      /^references:$/m,
      url === null ? 'references:' : `license: DRL-1.1\nreferences:\n    - ${url}`,
    );

// ---- the requests ------------------------------------------------------------------------------

const refuse = (why: RuleRefusal, about: string[]) =>
  problem(
    409,
    'Conflict',
    'The rule was not changed',
    about.map((message) => ({ path: why, message })),
  );

/** Keeps a text as the one that a rule has now. */
function keep(db: MockDb, source: string, writtenBy: string, writtenAt: string): RuleMeta {
  const next = metaOf(readText(source), db);
  const texts = versions.get(next.id) ?? [];
  const before = db.rules.find(({ id }) => id === next.id);
  const rule = { ...next, enabled: before?.enabled ?? false };
  db.rules = [...db.rules.filter(({ id }) => id !== rule.id), rule].sort(compareRules);
  db.ruleSources.set(rule.id, source);
  const version = (texts[0]?.version ?? 0) + 1;
  versions.set(rule.id, [{ version, source, writtenBy, writtenAt }, ...texts]);
  return rule;
}

/** A rule that was already there (for tests and for the demo). */
export function addMockOwnRule(
  db: MockDb,
  source: string,
  { by = mockActor(), at = new Date().toISOString() }: { by?: string; at?: string } = {},
): RuleMeta {
  return keep(db, source, by, at);
}

export function createOwnRulesHandlers(getDb: () => MockDb) {
  /** The rules that were written here and look at this one. */
  const lookingAt = ({ id, name }: RuleMeta) => {
    const db = getDb();
    return db.rules
      .filter((rule) => rule.origin === 'own' && rule.type === 'correlation' && rule.id !== id)
      .filter((rule) => {
        const text = db.ruleSources.get(rule.id) ?? '';
        return text.includes(id) || (name !== null && text.includes(name));
      })
      .map(({ title }) => title);
  };
  const errorsOf = ({ problems }: RuleCheck) =>
    problems
      .filter(({ severity }) => severity === 'error')
      .map(({ code, detail }) => ({ path: 'source', message: `${code} (${detail ?? ''})` }));
  /** Answers for a rule that can be changed here, or why this one cannot. */
  function withOwn(params: unknown, answer: (rule: RuleMeta, info: OwnRuleInfo) => Response) {
    const parsed = ruleIdParamsSchema.safeParse(params);
    if (!parsed.success) return validationProblem(parsed.error);
    const rule = getDb().rules.find(({ id }) => id === parsed.data.id);
    if (!rule) return problem(404, 'Not Found', 'Rule not found');
    const info = mockOwnInfo(rule.id);
    return info === null ? refuse('not-own', ['not one of the dashboard']) : answer(rule, info);
  }
  const record = (action: 'rule.create' | 'rule.edit' | 'rule.delete', rule: RuleMeta) =>
    audit({ actor: mockActor(), action, target: rule.id, details: { title: rule.title } });

  return [
    http.get('/api/rules/new', ({ request }) => {
      const query = ruleDraftQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const { from, event: eventId, language } = query.data;
      const db = getDb();
      if (from !== undefined) {
        const rule = db.rules.find(({ id }) => id === from);
        const source = db.ruleSources.get(from);
        if (!rule || source === undefined) return problem(404, 'Not Found', 'Rule not found');
        return HttpResponse.json({ source: copyOf(source, rule) });
      }
      if (eventId === undefined) return HttpResponse.json({ source: draftOf(language) });
      const event = db.events.find(({ id }) => id === eventId);
      if (!event) return problem(404, 'Not Found', 'Event not found');
      const said = Object.entries(event.fields).filter(([, value]) => value !== null);
      return HttpResponse.json({
        source: draftOf(language, event.logsources[0], said.slice(0, 3)),
      });
    }),

    http.post('/api/rules/check', async ({ request }) => {
      const body = ruleCheckBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      return HttpResponse.json(mockCheck(getDb(), body.data.source, body.data.id));
    }),

    http.post('/api/rules/try', async ({ request }) => {
      const body = ruleTryBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const db = getDb();
      const { source, id, with: asked } = body.data;
      const errors = errorsOf(mockCheck(db, source, id));
      // One that has no title yet can be tried.
      if (errors.some(({ message }) => message !== 'missing (title)')) {
        return problem(400, 'Bad Request', 'The rule cannot run', errors);
      }
      const read = readText(source);
      const rule = metaOf(read, db);
      if (asked.kind === 'recent') return HttpResponse.json(tryRecent(db, read, rule));
      if (asked.kind === 'line') {
        // The mock reads no line, and says it as the server does of one of another log.
        const reason = 'not a syslog line';
        return problem(400, 'Bad Request', 'The line cannot be read', [
          { path: 'with.text', message: reason },
        ]);
      }
      const event = db.events.find((one) => one.id === asked.id);
      if (!event) return problem(404, 'Not Found', 'Event not found');
      const tried = tryOn(read, rule, event);
      const matched = tried.matched ? 1 : 0;
      return HttpResponse.json({ hours: null, matched, times: [], examples: [tried] });
    }),

    http.post('/api/rules', async ({ request }) => {
      const body = newRuleBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const errors = errorsOf(mockCheck(getDb(), body.data.source));
      if (errors.length > 0) return problem(400, 'Bad Request', 'The rule cannot run', errors);
      const rule = addMockOwnRule(getDb(), body.data.source);
      record('rule.create', rule);
      return HttpResponse.json(rule, { status: 201 });
    }),

    http.put('/api/rules/:id', async ({ params, request }) => {
      const body = changedRuleBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { source, version } = body.data;
      return withOwn(params, (rule, info) => {
        if (info.version !== version) return refuse('changed', ['somebody changed it']);
        const errors = errorsOf(mockCheck(getDb(), source, rule.id));
        if (errors.length > 0) return problem(400, 'Bad Request', 'The rule cannot run', errors);
        if (source === getDb().ruleSources.get(rule.id)) return HttpResponse.json(rule);
        const changed = addMockOwnRule(getDb(), source);
        record('rule.edit', changed);
        return HttpResponse.json(changed);
      });
    }),

    http.delete('/api/rules/:id', ({ params }) =>
      withOwn(params, (rule, info) => {
        const titles = lookingAt(rule);
        if (titles.length > 0) return refuse('breaks', titles);
        const db = getDb();
        db.rules = db.rules.filter(({ id }) => id !== rule.id);
        db.ruleSources.delete(rule.id);
        const writtenAt = new Date().toISOString();
        const gone = { version: info.version + 1, source: null, writtenBy: mockActor() };
        versions.set(rule.id, [{ ...gone, writtenAt }, ...(versions.get(rule.id) ?? [])]);
        record('rule.delete', rule);
        return new HttpResponse(null, { status: 204 });
      }),
    ),

    http.get('/api/rules/:id/versions', ({ params }) =>
      withOwn(params, (rule) => HttpResponse.json({ items: versions.get(rule.id) ?? [] })),
    ),
  ];
}
