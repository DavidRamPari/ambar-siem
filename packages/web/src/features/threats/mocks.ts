/**
 * MSW handlers for the lists of threat indicators (S27), used in tests and with
 * VITE_USE_MOCKS=true. There are three to begin with: one that works, one that is past its date
 * and one that has too much of what is normal. A file is read as the server does, more or less.
 */
import {
  indicatorFileQuerySchema,
  indicatorListCreateBodySchema,
  indicatorListPatchBodySchema,
  indicatorsQuerySchema,
  THREAT_FIELDS,
  uuidParamsSchema,
  type EventValues,
  type Indicator,
  type IndicatorFileResult,
  type IndicatorKind,
  type IndicatorList,
  type IndicatorProblem,
  type IndicatorProblemCode,
  type KnownThreat,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import { withMarkup } from '../../mocks/fixtures/build';
import { jsonBody, problem, queryObject, validationProblem } from '../../mocks/respond';
import { audit, MOCK_USERNAME, mockActor } from '../auth/mocks';
import { eventsOfList } from './found';

const DAY_MS = 24 * 60 * 60 * 1000;
const iso = (days: number) => new Date(Date.now() + days * DAY_MS).toISOString();
const idOf = (n: number) => `01a1c0de-0000-7000-8000-${n.toString(16).padStart(12, '0')}`;

interface Mock {
  list: IndicatorList;
  has: Indicator[];
}

let lists: Mock[] | undefined;
let nextId = 10;

const indicator = (kind: IndicatorKind, value: string, note: string | null = null): Indicator => ({
  kind,
  value,
  note,
  link: note === null ? null : `https://lists.example/${encodeURIComponent(value)}`,
  addedAt: iso(-3),
  expiresAt: null,
});

function countsOf(has: readonly Indicator[]): IndicatorList['counts'] {
  const of = (kind: IndicatorKind) => has.filter((one) => one.kind === kind).length;
  return { address: of('address'), domain: of('domain'), file: of('file'), expired: 0 };
}

const listOf = (n: number, name: string, has: Indicator[], over: Partial<IndicatorList>): Mock => ({
  has,
  list: {
    id: idOf(n),
    name,
    origin: null,
    terms: null,
    enabled: true,
    days: null,
    goodUntil: null,
    counts: countsOf(has),
    createdBy: MOCK_USERNAME,
    createdAt: iso(-40),
    broughtBy: MOCK_USERNAME,
    broughtAt: iso(-3),
    matches: 0,
    lastMatchAt: null,
    lookBack: {
      state: 'done',
      from: iso(-30),
      to: iso(-3),
      doneFrom: iso(-30),
      events: 41_212,
      found: 0,
    },
    ...over,
  },
});

const first = (): Mock[] => [
  listOf(
    1,
    'Bots que prueban contraseñas',
    [
      indicator('address', '203.0.113.0/24', withMarkup('Botnet Sirena', '<b>vieja</b>')),
      indicator('address', '198.51.100.77', 'Escáner'),
      indicator('domain', 'pagos-seguros.example', 'Phishing'),
      indicator('file', '44d88612fea8a8f36de82e1278abb02f'),
    ],
    {
      origin: 'https://lists.example/bots',
      terms: 'CC0',
      days: 7,
      goodUntil: iso(4),
      matches: 212,
      lastMatchAt: iso(-0.01),
    },
  ),
  listOf(2, 'Lista del año pasado', [indicator('domain', 'viejo.example')], {
    days: 30,
    broughtAt: iso(-50),
    goodUntil: iso(-20),
  }),
  listOf(3, 'De un foro', [indicator('address', '192.0.2.10')], {
    matches: 10_000,
    lastMatchAt: iso(-0.5),
    lookBack: {
      state: 'too-many',
      from: iso(-30),
      to: iso(-1),
      doneFrom: iso(-2),
      events: 90_111,
      found: 10_000,
    },
  }),
];

const all = (): Mock[] => (lists ??= first());

export function resetThreatsMock(): void {
  lists = undefined;
  nextId = 10;
}

/** Whether an address is in a network of the mock, which are all of the size of a /24. */
const isUnder = (address: string, value: string): boolean =>
  value.endsWith('.0/24') && address.startsWith(value.slice(0, -4));

/** What the lists that are on say of some addresses. */
export function mockThreats(addresses: readonly string[]): KnownThreat[] {
  return [...new Set(addresses)].flatMap((seen) =>
    all()
      .filter(({ list }) => list.enabled && (list.goodUntil ?? iso(1)) > iso(0))
      .flatMap(({ list: { id, name }, has }) =>
        has
          .filter(
            ({ kind, value }) => kind === 'address' && (value === seen || isUnder(seen, value)),
          )
          .map((one) => ({ ...one, seen, list: { id, name } })),
      ),
  );
}

function readFile(text: string): { has: Indicator[]; problems: IndicatorProblem[] } {
  const has = new Map<string, Indicator>();
  const problems = new Map<IndicatorProblemCode, IndicatorProblem>();
  text.split('\n').forEach((raw, i) => {
    const [value = '', ...rest] = raw.trim().split(/[\s,;]+/);
    if (value === '' || value.startsWith('#')) return;
    const kind: IndicatorKind | undefined = /^[0-9a-f]{32}(?:[0-9a-f]{8}|[0-9a-f]{32})?$/i.test(
      value,
    )
      ? 'file'
      : /^\d+\.\d+\.\d+\.\d+(?:\/\d+)?$/.test(value)
        ? 'address'
        : /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i.test(value)
          ? 'domain'
          : undefined;
    const code: IndicatorProblemCode | undefined = value.includes('://')
      ? 'url'
      : kind === undefined
        ? 'unknown'
        : /^(?:10|127|192\.168)\./.test(value)
          ? 'not-public'
          : /\/[0-7]$/.test(value)
            ? 'wide'
            : undefined;
    if (kind !== undefined && code === undefined) {
      has.set(`${kind} ${value}`, indicator(kind, value.toLowerCase(), rest.join(' ') || null));
      return;
    }
    const found = problems.get(code ?? 'unknown') ?? {
      code: code ?? 'unknown',
      lines: 0,
      examples: [],
    };
    found.lines += 1;
    if (found.examples.length < 5) found.examples.push({ line: i + 1, value });
    problems.set(found.code, found);
  });
  return { has: [...has.values()], problems: [...problems.values()] };
}

export function createThreatsHandlers() {
  const find = (params: unknown) => {
    const parsed = uuidParamsSchema.safeParse(params);
    return parsed.success ? all().find(({ list }) => list.id === parsed.data.id) : undefined;
  };
  const notFound = () => problem(404, 'There is no such list');
  const isTaken = (name: string, but?: Mock) =>
    all().some((one) => one !== but && one.list.name.toLowerCase() === name.toLowerCase());

  return [
    // The events of the mock do not say what the lists found in them. This is what they would.
    http.get('/api/events/values', ({ request }) => {
      const asked = new URL(request.url).searchParams;
      if (asked.get('fields') !== THREAT_FIELDS.value) return undefined;
      const one = all().find(({ list }) => asked.get('q') === eventsOfList(list.name));
      let left = one?.list.matches ?? 0;
      const values = (one?.has ?? []).slice(0, 3).flatMap(({ value }, at, { length }) => {
        const events = at === length - 1 ? left : Math.ceil(left * 0.9);
        left -= events;
        return events === 0 ? [] : [{ value, events }];
      });
      return HttpResponse.json({
        events: one?.list.matches ?? 0,
        complete: true,
        fields: [
          {
            field: THREAT_FIELDS.value,
            events: one?.list.matches ?? 0,
            different: values.length,
            values,
          },
        ],
      } satisfies EventValues);
    }),

    http.get('/api/indicators/lists', () =>
      HttpResponse.json({
        items: all()
          .map(({ list }) => list)
          .sort((a, b) => a.name.localeCompare(b.name)),
      }),
    ),

    http.post('/api/indicators/lists', async ({ request }) => {
      const body = indicatorListCreateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      if (isTaken(body.data.name)) return problem(409, 'Another list has that name');
      nextId += 1;
      const made = listOf(nextId, body.data.name, [], {
        ...body.data,
        createdAt: iso(0),
        broughtAt: iso(0),
        lookBack: null,
      });
      all().push(made);
      audit({
        actor: mockActor(),
        action: 'indicators.create',
        target: made.list.name,
        details: { id: made.list.id },
      });
      return HttpResponse.json(made.list, { status: 201 });
    }),

    http.patch('/api/indicators/lists/:id', async ({ params, request }) => {
      const mock = find(params);
      if (mock === undefined) return notFound();
      const body = indicatorListPatchBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      if (body.data.name !== undefined && isTaken(body.data.name, mock)) {
        return problem(409, 'Another list has that name');
      }
      const said = Object.fromEntries(
        Object.entries(body.data).filter(([, value]) => value !== undefined),
      );
      mock.list = { ...mock.list, ...said };
      audit({
        actor: mockActor(),
        action: 'indicators.update',
        target: mock.list.name,
        details: { id: mock.list.id, ...said },
      });
      return HttpResponse.json(mock.list);
    }),

    http.delete('/api/indicators/lists/:id', ({ params }) => {
      const mock = find(params);
      if (mock === undefined) return notFound();
      lists = all().filter((one) => one !== mock);
      audit({
        actor: mockActor(),
        action: 'indicators.delete',
        target: mock.list.name,
        details: { id: mock.list.id },
      });
      return new HttpResponse(null, { status: 204 });
    }),

    http.post('/api/indicators/lists/:id/file', async ({ params, request }) => {
      const mock = find(params);
      if (mock === undefined) return notFound();
      const query = indicatorFileQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const { has, problems } = readFile(await request.text());
      const before = new Set(mock.has.map(({ kind, value }) => `${kind} ${value}`));
      const now = new Set(has.map(({ kind, value }) => `${kind} ${value}`));
      const kept =
        query.data.mode === 'add'
          ? mock.has.filter(({ kind, value }) => !now.has(`${kind} ${value}`))
          : [];
      const { expired: _, ...found } = countsOf(has);
      const applied = query.data.apply === 'true' && has.length > 0;
      const result: IndicatorFileResult = {
        found,
        added: [...now].filter((name) => !before.has(name)).length,
        removed:
          query.data.mode === 'add' ? 0 : [...before].filter((name) => !now.has(name)).length,
        problems,
        applied,
      };
      if (applied) {
        mock.has = [...kept, ...has];
        mock.list = {
          ...mock.list,
          counts: countsOf(mock.has),
          broughtAt: iso(0),
          goodUntil: mock.list.days === null ? null : iso(mock.list.days),
          lookBack: {
            state: 'done',
            from: iso(-30),
            to: iso(0),
            doneFrom: iso(-30),
            events: 41_212,
            found: 0,
          },
        };
        audit({
          actor: mockActor(),
          action: 'indicators.import',
          target: mock.list.name,
          details: { id: mock.list.id, added: result.added },
        });
      }
      return HttpResponse.json(result);
    }),

    http.get('/api/indicators/lists/:id/indicators', ({ params, request }) => {
      const mock = find(params);
      if (mock === undefined) return notFound();
      const query = indicatorsQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const { q = '', kind, offset, limit } = query.data;
      const wanted = mock.has.filter(
        (one) => one.value.startsWith(q.toLowerCase()) && (kind === undefined || one.kind === kind),
      );
      return HttpResponse.json({
        items: wanted.slice(offset, offset + limit),
        total: wanted.length,
      });
    }),
  ];
}
