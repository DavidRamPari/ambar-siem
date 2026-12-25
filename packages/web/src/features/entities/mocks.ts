/**
 * MSW handlers for hosts, users and addresses (S28), used in tests and with
 * VITE_USE_MOCKS=true. The points are worked out from the alerts of the mock database as the
 * server does (`db/entities.ts`), so closing an alert here takes them away too. Reading a file
 * is a small part of what the server does: cells without quotes, divided by commas or `;`.
 */
import {
  MAX_ENTITY_ALERTS,
  RISK_AGES,
  RISK_IMPORTANCE,
  RISK_POINTS,
  entitiesQuerySchema,
  entityParamsSchema,
  entityPatchBodySchema,
  inventoryBodySchema,
  isSharedAccount,
  riskLevel,
  type AddressFacts,
  type Alert,
  type CountrySource,
  type Entity,
  type EntityDetail,
  type EntityKind,
  type EntityList,
  type Importance,
  type InventoryProblem,
  type InventoryResult,
  type NormalizedEvent,
  type RiskReason,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import { HOSTILE, withMarkup, type MockDb } from '../../mocks/fixtures/build';
import { jsonBody, problem, queryObject, validationProblem } from '../../mocks/respond';
import { audit, mockActor } from '../auth/mocks';
import { mockThreats } from '../threats/mocks';

const DAY_MS = 24 * 60 * 60 * 1000;

interface Said {
  name: string;
  importance: Importance;
  owner: string | null;
  note: string | null;
}

/** What an analyst has already said in the mock company. The note is hostile on purpose. */
const initial = (): Map<string, Said> =>
  new Map<string, Said>([
    [
      'host db-01',
      {
        name: 'db-01',
        importance: 'critical',
        owner: 'Lucía Rojas',
        note: withMarkup('Clientes y ventas', HOSTILE.img),
      },
    ],
    ['host web-02', { name: 'web-02', importance: 'low', owner: null, note: null }],
    ['user deploy', { name: 'deploy', importance: 'high', owner: 'Sistemas', note: null }],
  ]);
let said = initial();

export function resetEntitiesMock(): void {
  said = initial();
}

/** Nobody's data: these addresses are in no country. */
export const MOCK_COUNTRIES: CountrySource = { name: 'Ámbar (demo)', url: null, builtAt: null };
const COUNTRIES: ReadonlyArray<readonly [prefix: string, country: string]> = [
  ['203.0.113.', 'NL'],
  ['198.51.100.', 'DE'],
  ['192.0.2.', 'US'],
];

function facts(address: string): AddressFacts {
  const country = COUNTRIES.find(([prefix]) => address.startsWith(prefix))?.[1] ?? null;
  if (country !== null) return { network: 'public', country };
  return { network: /^(?:10|192\.168)\./.test(address) ? 'private' : 'public', country: null };
}

const idOf = (kind: EntityKind, name: string) => `${kind} ${name.toLowerCase()}`;

/** Everybody that an alert names, but for the accounts that every machine has. */
function namesIn({ host, entities }: Alert): Array<{ kind: EntityKind; name: string }> {
  const hosts = host === null ? entities.hosts : [host, ...entities.hosts];
  return [
    ...hosts.map((name) => ({ kind: 'host' as const, name })),
    ...entities.users
      .filter((name) => !isSharedAccount(name))
      .map((name) => ({ kind: 'user' as const, name })),
    ...entities.ips.map((name) => ({ kind: 'address' as const, name })),
  ];
}

/** From when an alert counts: the last that it saw, or when it was raised if that is later. */
const countedFrom = ({ lastSeen, createdAt }: Alert): number =>
  Math.max(Date.parse(lastSeen), Date.parse(createdAt));

const shareOf = (alert: Alert, now: number): number =>
  RISK_AGES.find(({ days }) => now - countedFrom(alert) <= days * DAY_MS)?.share ?? 0;

/** Its open alerts of the last month, the newest first. */
function openAlerts(db: MockDb, kind: EntityKind, name: string, now: number): Alert[] {
  const id = idOf(kind, name);
  return db.alerts.filter(
    (alert) =>
      alert.status !== 'closed' &&
      shareOf(alert, now) > 0 &&
      namesIn(alert).some((other) => idOf(other.kind, other.name) === id),
  );
}

function reasonsOf(alerts: readonly Alert[], now: number): RiskReason[] {
  const byRule = new Map<string, RiskReason>();
  for (const alert of alerts) {
    const points = RISK_POINTS[alert.level] * shareOf(alert, now);
    const before = byRule.get(alert.ruleId);
    const heavier = before === undefined || points > before.points;
    byRule.set(alert.ruleId, {
      ruleId: alert.ruleId,
      ruleTitle: heavier ? alert.ruleTitle : before.ruleTitle,
      level: heavier ? alert.level : before.level,
      points: heavier ? points : before.points,
      alerts: (before?.alerts ?? 0) + 1,
      lastSeen: before && before.lastSeen > alert.lastSeen ? before.lastSeen : alert.lastSeen,
    });
  }
  return [...byRule.values()].sort((a, b) => b.points - a.points);
}

/** An account that did something, which is more than somebody who tried its name. */
const gotIn = ({ outcome, source }: NormalizedEvent): boolean =>
  outcome === 'success' && source !== 'nginx_access';

/** When something of it arrived, or an account got in. */
function seenIn(
  db: MockDb,
  kind: EntityKind,
  name: string,
): { first: string; last: string } | null {
  const id = idOf(kind, name);
  const times = db.events
    .filter((event) =>
      kind === 'host'
        ? idOf('host', event.host) === id
        : kind === 'user' &&
          event.user !== undefined &&
          gotIn(event) &&
          idOf('user', event.user) === id,
    )
    .map((event) => event.ts)
    .sort();
  const [first, last] = [times[0], times.at(-1)];
  return first === undefined || last === undefined ? null : { first, last };
}

export function mockEntity(db: MockDb, kind: EntityKind, name: string, now = Date.now()): Entity {
  const alerts = openAlerts(db, kind, name, now);
  const reasons = reasonsOf(alerts, now);
  const stated = said.get(idOf(kind, name));
  const seen = seenIn(db, kind, name);
  const importance = stated?.importance ?? 'normal';
  const sum = reasons.reduce((total, { points }) => total + points, 0);
  const points = Math.round(sum * RISK_IMPORTANCE[importance]);
  return {
    kind,
    name: stated?.name ?? name,
    importance,
    owner: stated?.owner ?? null,
    note: stated?.note ?? null,
    stated: stated !== undefined,
    knownSince: seen?.first ?? null,
    lastSeenAt: seen?.last ?? null,
    isNew: name === 'backup2',
    points,
    risk: riskLevel(points),
    openAlerts: alerts.length,
    lastAlertAt:
      alerts
        .map(({ lastSeen }) => lastSeen)
        .sort()
        .at(-1) ?? null,
    topRule: reasons[0]?.ruleTitle ?? null,
    address: kind === 'address' ? facts(name) : null,
  };
}

/** Whoever an alert names, for its page. */
export function mockAbout(
  db: MockDb,
  alert: Alert,
): Pick<EntityDetail, 'countries'> & { about: Entity[] } {
  const names = new Map(namesIn(alert).map((item) => [idOf(item.kind, item.name), item]));
  const about = [...names.values()].map(({ kind, name }) => mockEntity(db, kind, name));
  const placed = about.some(({ address }) => address?.country);
  return { about, countries: placed ? MOCK_COUNTRIES : null };
}

/** All of a kind: whoever was seen, was named in an alert or has something said of it. */
function everyone(db: MockDb, kind: EntityKind): Entity[] {
  const names = new Map<string, string>();
  const add = (name: string) => {
    if (!names.has(name.toLowerCase())) names.set(name.toLowerCase(), name);
  };
  for (const [id, { name }] of said) if (id.startsWith(`${kind} `)) add(name);
  for (const event of db.events) {
    if (kind === 'host') add(event.host);
    if (kind === 'user' && event.user && gotIn(event)) add(event.user);
  }
  for (const alert of db.alerts) {
    for (const other of namesIn(alert)) {
      if (other.kind === kind && kind !== 'user') add(other.name);
    }
  }
  return [...names.values()]
    .filter((name) => kind !== 'user' || !isSharedAccount(name))
    .map((name) => mockEntity(db, kind, name))
    .sort((a, b) => b.points - a.points || a.name.localeCompare(b.name));
}

const WORDS: Readonly<Record<string, EntityKind | Importance>> = {
  equipo: 'host',
  usuario: 'user',
  direccion: 'address',
  baja: 'low',
  alta: 'high',
  critica: 'critical',
};
const plain = (text: string) =>
  text
    .trim()
    .toLowerCase()
    .normalize('NFD')
    .replace(/\p{Mn}/gu, '');
const meaning = (text: string) => WORDS[plain(text)] ?? plain(text);

function readFile(text: string) {
  const separator = text.split('\n', 1)[0]?.includes(';') ? ';' : ',';
  const [titles = [], ...rows] = text.split(/\r?\n/).map((line) => line.split(separator));
  const problems: InventoryProblem[] = [];
  const found: Array<Said & { kind: EntityKind }> = [];
  if (!/^(?:kind|tipo)$/.test(plain(titles[0] ?? ''))) {
    problems.push({ line: 1, code: 'no-titles', value: titles.join(', ').slice(0, 80) });
    return { found, problems };
  }
  rows.forEach((cells, index) => {
    if (cells.every((cell) => cell.trim() === '')) return;
    const [kind = '', name = '', importance = '', owner = '', note = ''] = cells;
    const line = index + 2;
    const meant = meaning(kind);
    const matters = importance.trim() === '' ? 'normal' : meaning(importance);
    if (meant !== 'host' && meant !== 'user' && meant !== 'address') {
      problems.push({ line, code: 'kind', value: kind });
    } else if (!(matters in RISK_IMPORTANCE)) {
      problems.push({ line, code: 'importance', value: importance });
    } else {
      found.push({
        kind: meant,
        name: name.trim(),
        importance: matters as Importance,
        owner: owner.trim() || null,
        note: note.trim() || null,
      });
    }
  });
  return { found, problems };
}

export function createEntitiesHandlers(getDb: () => MockDb) {
  return [
    http.get('/api/entities', ({ request }) => {
      const query = entitiesQuerySchema.safeParse(queryObject(request));
      if (!query.success) return validationProblem(query.error);
      const { kind, q, show, offset, limit } = query.data;
      const db = getDb();
      const all = {
        host: everyone(db, 'host'),
        user: everyone(db, 'user'),
        address: everyone(db, 'address'),
      };
      const wanted = all[kind].filter(
        ({ points, name, owner, note }) =>
          (show === 'all' || points > 0) &&
          (!q || `${name} ${owner ?? ''} ${note ?? ''}`.toLowerCase().includes(q.toLowerCase())),
      );
      const atRisk = (of: EntityKind) => all[of].filter(({ points }) => points > 0).length;
      const response: EntityList = {
        items: wanted.slice(offset, offset + limit),
        total: wanted.length,
        atRisk: { host: atRisk('host'), user: atRisk('user'), address: atRisk('address') },
        full: null,
        countries: kind === 'address' ? MOCK_COUNTRIES : null,
      };
      return HttpResponse.json(response);
    }),

    http.get('/api/entities/:kind/:name', ({ params }) => {
      const parsed = entityParamsSchema.safeParse(params);
      if (!parsed.success) return validationProblem(parsed.error);
      const { kind, name } = parsed.data;
      const now = Date.now();
      const alerts = openAlerts(getDb(), kind, name, now);
      const entity = mockEntity(getDb(), kind, name, now);
      const response: EntityDetail = {
        entity,
        reasons: reasonsOf(alerts, now),
        alerts: alerts.slice(0, MAX_ENTITY_ALERTS),
        countries: entity.address?.country ? MOCK_COUNTRIES : null,
        threats: kind === 'address' ? mockThreats([name]) : [],
      };
      return HttpResponse.json(response);
    }),

    http.patch('/api/entities/:kind/:name', async ({ params, request }) => {
      const parsed = entityParamsSchema.safeParse(params);
      if (!parsed.success) return validationProblem(parsed.error);
      const body = entityPatchBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { kind, name } = parsed.data;
      if (kind === 'user' && isSharedAccount(name)) return problem(400, 'Invalid path');
      const id = idOf(kind, name);
      const before = said.get(id) ?? { name, importance: 'normal', owner: null, note: null };
      const {
        importance = before.importance,
        owner = before.owner,
        note = before.note,
      } = body.data;
      if (importance === 'normal' && owner === null && note === null) said.delete(id);
      else said.set(id, { name: before.name, importance, owner, note });
      audit({
        actor: mockActor(),
        action: 'entity.update',
        target: name,
        details: { kind, importance, owner, note },
      });
      return HttpResponse.json(mockEntity(getDb(), kind, name));
    }),

    http.get('/api/inventory', () => {
      const rows = [...said].map(([id, { name, importance, owner, note }]) =>
        [id.split(' ', 1)[0], name, importance, owner ?? '', note ?? ''].join(','),
      );
      return new HttpResponse(['kind,name,importance,owner,note', ...rows, ''].join('\r\n'), {
        headers: { 'Content-Type': 'text/csv; charset=utf-8' },
      });
    }),

    http.post('/api/inventory', async ({ request }) => {
      const body = inventoryBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return validationProblem(body.error);
      const { found, problems } = readFile(body.data.text);
      const was = found.map(({ kind, name }) => said.get(idOf(kind, name)));
      const same = found.filter((row, i) => {
        const before = was[i];
        return (
          before?.importance === row.importance &&
          before.owner === row.owner &&
          before.note === row.note
        );
      }).length;
      const added = was.filter((before) => before === undefined).length;
      const applied = body.data.apply && problems.length === 0;
      if (applied) {
        for (const { kind, ...row } of found) said.set(idOf(kind, row.name), row);
        audit({
          actor: mockActor(),
          action: 'entity.import',
          target: null,
          details: { added, changed: found.length - added - same, rows: found.length },
        });
      }
      const result: InventoryResult = {
        added,
        changed: found.length - added - same,
        same,
        wrong: problems.length,
        problems,
        applied,
      };
      return HttpResponse.json(result);
    }),
  ];
}
