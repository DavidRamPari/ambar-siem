/**
 * MSW handlers for the hosts page (S14), used in tests and with VITE_USE_MOCKS=true.
 * Bodies are validated with the shared schemas, as the server does. Adding a host creates
 * a token through the auth mock, so the Security page lists it, and answers with a
 * shortened configuration: the real one is made by the server (`shippers/fluent-bit.ts`).
 * The devices that send syslog (S65) are here too, with a collector that works.
 */
import {
  DEFAULT_SILENT_AFTER_SECONDS,
  deviceCreateBodySchema,
  devicePatchBodySchema,
  hostCreateBodySchema,
  hostNameSchema,
  hostPatchBodySchema,
  SHIPPER_FILE,
  type Device,
  type DeviceCreateBody,
  type DeviceList,
  type HostCreated,
  type HostRetired,
  type HostSummary,
  type SourceType,
  type UnreadLines,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import { HOSTILE, SILENT_HOST, SILENT_HOST_MINUTES, withMarkup } from '../../mocks/fixtures/build';
import {
  addMockToken,
  audit,
  mockActor,
  mockSignedIn,
  revokeMockTokens,
  revokeMockTokensOf,
} from '../auth/mocks';

const MINUTE = 60_000;

function host(overrides: Partial<HostSummary> & { name: string }): HostSummary {
  return {
    sources: [],
    awaited: [],
    firstSeenAt: null,
    lastSeenAt: null,
    lastEventAt: null,
    lagSeconds: null,
    eventsLast24h: 0,
    linesRejected: 0,
    lastRejectedAt: null,
    silentAfterSeconds: DEFAULT_SILENT_AFTER_SECONDS,
    note: null,
    declared: false,
    retiredAt: null,
    retiredBy: null,
    status: 'ok',
    ...overrides,
  };
}

function initialHosts(now = Date.now()): HostSummary[] {
  const at = (minutesAgo: number) => new Date(now - minutesAgo * MINUTE).toISOString();
  return [
    host({
      name: 'bastion-01',
      sources: ['linux_auth'],
      firstSeenAt: at(9 * 24 * 60),
      lastSeenAt: at(1),
      lastEventAt: at(1.05),
      lagSeconds: 3,
      eventsLast24h: 1210,
      linesRejected: 41,
      lastRejectedAt: at(35),
    }),
    // Silent for longer than its limit: the system alert of the alerts fixtures is its own.
    host({
      name: SILENT_HOST,
      sources: ['linux_auth'],
      firstSeenAt: at(30 * 24 * 60),
      lastSeenAt: at(SILENT_HOST_MINUTES),
      lastEventAt: at(SILENT_HOST_MINUTES + 1),
      lagSeconds: 60,
      declared: true,
      // Analysts type notes; they render as text like log content.
      note: withMarkup('Standby database', HOSTILE.script),
      status: 'silent',
    }),
    host({
      name: 'laptop-07',
      sources: ['windows_event'],
      firstSeenAt: at(20 * 24 * 60),
      lastSeenAt: at(3 * 24 * 60),
      lastEventAt: at(3 * 24 * 60 + 2),
      lagSeconds: 120,
      silentAfterSeconds: null,
      declared: true,
      note: 'Comes and goes',
    }),
    host({ name: 'new-host-01', declared: true, status: 'waiting' }),
    host({
      name: 'web-01',
      sources: ['linux_auth', 'nginx_access'],
      firstSeenAt: at(9 * 24 * 60),
      lastSeenAt: at(2),
      lastEventAt: at(2.2),
      lagSeconds: 12,
      eventsLast24h: 8450,
      silentAfterSeconds: 3600,
      declared: true,
    }),
    host({
      name: 'WS-0187',
      sources: ['windows_event'],
      firstSeenAt: at(6 * 24 * 60),
      lastSeenAt: at(6),
      lastEventAt: at(6.5),
      lagSeconds: 30,
      eventsLast24h: 412,
      linesRejected: 3,
      lastRejectedAt: at(5 * 24 * 60),
    }),
  ];
}

/** What they sent that nobody could read (S59): the output of a program, and what is not whole. */
function initialUnread(now = Date.now()): Readonly<Record<string, UnreadLines['items']>> {
  const at = (minutesAgo: number) => new Date(now - minutesAgo * MINUTE).toISOString();
  const lines = (minutesAgo: number, ...texts: string[]) =>
    texts.map((text) => ({ at: at(minutesAgo), text, cut: false }));
  return {
    'bastion-01': [
      {
        source: 'linux_auth',
        reason: 'not a syslog line',
        lines: 41,
        firstAt: at(3 * 24 * 60),
        lastAt: at(35),
        samples: [
          ...lines(
            3 * 24 * 60,
            'Traceback (most recent call last):',
            '  File "/usr/local/bin/keys-sync", line 88, in <module>',
            '    main()',
          ),
          ...lines(35, '    raise ConnectionError(err, request=request)', ''),
          // Whoever can write in the log writes what they want in it.
          ...lines(35, withMarkup('requests.exceptions.ConnectionError:', HOSTILE.script)),
        ],
      },
    ],
    'WS-0187': [
      {
        source: 'windows_event',
        reason: 'not a Windows event (EventID missing or invalid)',
        lines: 3,
        firstAt: at(5 * 24 * 60 + 2),
        lastAt: at(5 * 24 * 60),
        samples: [
          ...lines(5 * 24 * 60 + 2, '{"Channel":"Security","Computer":"WS-0187","Message":""}'),
          ...lines(5 * 24 * 60, '{"Channel":"System","Computer":"WS-0187"}'),
          {
            at: at(5 * 24 * 60),
            text: `{"Channel":"Application","Computer":"WS-0187","Message":"${'0'.repeat(900)}`,
            cut: true,
          },
        ],
      },
    ],
  };
}

/** What a device sends, and nothing that is installed in a machine does. */
const BY_SYSLOG: readonly SourceType[] = ['syslog', 'fortigate', 'mikrotik'];

let hosts = initialHosts();
let unread = initialUnread();
let authority: HostCreated['authority'] = null;
let devices: Device[] = [];
type Collector = Omit<DeviceList['collector'], 'lastSeenAt'>;
const WORKING: Collector = { on: true, working: true, port: 514, refused: [], unheard: [] };
let collector = WORKING;

export function resetHostsMock(): void {
  hosts = initialHosts();
  unread = initialUnread();
  authority = null;
  devices = [];
  collector = WORKING;
  others = [];
}

/** Tests: the collector of the installation is off, does not answer or hears somebody else. */
export function mockCollector(change: Partial<Collector>): void {
  collector = { ...collector, ...change };
}

/** The devices that the mock lists now (tests read it). */
export function mockDevices(): readonly Device[] {
  return devices;
}

/** A device that was added, and that has sent something already when `events` says how much. */
export function addMockDevice(body: DeviceCreateBody, events = 0): Device {
  const { name, kind } = body;
  const device = { ...body, createdAt: new Date().toISOString(), createdBy: mockActor() };
  devices.push(device);
  let of = hosts.find((one) => one.name === name);
  if (!of) {
    of = host({ name, declared: true, status: 'waiting' });
    hosts.push(of);
  }
  if (of.status === 'retired') Object.assign(of, back);
  if (events > 0) {
    const now = new Date().toISOString();
    Object.assign(of, {
      status: 'ok',
      sources: [kind === 'fortigate' || kind === 'mikrotik' ? kind : 'syslog'],
      firstSeenAt: now,
      lastSeenAt: now,
      lastEventAt: now,
      eventsLast24h: events,
    } satisfies Partial<HostSummary>);
  }
  return device;
}

/** What could still send in the name of a host that is retired: tests say what. */
let others: HostRetired['stillAllowed'] = [];
export function mockStillAllowed(them: HostRetired['stillAllowed']): void {
  others = them;
}

/** It is not going to send any more (S67). */
function retire(host: HostSummary): void {
  Object.assign(host, {
    declared: true,
    status: 'retired',
    retiredAt: new Date().toISOString(),
    retiredBy: mockActor(),
  } satisfies Partial<HostSummary>);
}

/** Somebody adds one that there was: until it sends, it is waited for. */
const back = { retiredAt: null, retiredBy: null, status: 'waiting' } as const;

/** The hosts the mock lists now (tests read it). */
export function mockHosts(): readonly HostSummary[] {
  return hosts;
}

function problem(status: number, title: string, detail: string) {
  return HttpResponse.json(
    { type: 'about:blank', title, status, detail },
    { status, headers: { 'Content-Type': 'application/problem+json' } },
  );
}

/** A change that another device does not let, by what of it is taken. */
function taken(path: 'name' | 'address') {
  return HttpResponse.json(
    {
      type: 'about:blank',
      title: 'Conflict',
      status: 409,
      detail: 'Another device has it',
      errors: [{ path, message: 'is taken' }],
    },
    { status: 409, headers: { 'Content-Type': 'application/problem+json' } },
  );
}

async function jsonBody(request: Request): Promise<unknown> {
  try {
    return (await request.json()) as unknown;
  } catch {
    return undefined;
  }
}

/** Tests: a server whose certificate nobody else signed (S43). */
export function mockOwnAuthority(own: HostCreated['authority']): void {
  authority = own;
}

function mockConfig(created: Pick<HostCreated, 'host' | 'token' | 'secret'>): string {
  return [
    `# What ${created.host.name} sends, and the key with which it does: only administrators should read it.`,
    'pipeline:',
    '  outputs:',
    ...created.token.sources.map((source) =>
      [
        '    - name: http',
        `      uri: "/api/ingest?source=${source}&host=${created.host.name}&ack=stored"`,
        `      header: "Authorization Bearer ${created.secret}"`,
      ].join('\n'),
    ),
    '',
  ].join('\n');
}

export function createHostsHandlers() {
  return [
    http.get('/api/hosts', () =>
      mockSignedIn()
        ? HttpResponse.json({ items: [...hosts].sort((a, b) => a.name.localeCompare(b.name)) })
        : problem(401, 'Unauthorized', 'Sign in to continue'),
    ),

    http.get('/api/hosts/:name/unread', ({ params }) =>
      mockSignedIn()
        ? HttpResponse.json({ items: unread[String(params.name)] ?? [] })
        : problem(401, 'Unauthorized', 'Sign in to continue'),
    ),

    http.patch('/api/hosts/:name', async ({ params, request }) => {
      if (!mockSignedIn()) return problem(401, 'Unauthorized', 'Sign in to continue');
      const name = hostNameSchema.safeParse(params.name);
      const body = hostPatchBodySchema.safeParse(await jsonBody(request));
      if (!name.success || !body.success) return problem(400, 'Bad Request', 'Invalid body');
      const found = hosts.find((h) => h.name === name.data);
      if (!found) return problem(404, 'Not Found', 'Host not found');
      if (body.data.silentAfterSeconds !== undefined) {
        found.silentAfterSeconds = body.data.silentAfterSeconds;
      }
      if (body.data.note !== undefined) found.note = body.data.note;
      found.declared = true;
      audit({
        actor: mockActor(),
        action: 'host.update',
        target: found.name,
        details: { ...body.data },
      });
      return HttpResponse.json(found);
    }),

    http.delete('/api/hosts/:name', ({ params }) => {
      if (!mockSignedIn()) return problem(401, 'Unauthorized', 'Sign in to continue');
      const index = hosts.findIndex(({ name }) => name === params.name);
      const [found] = hosts.slice(index, index + 1);
      if (index === -1 || !found) return problem(404, 'Not Found', 'Host not found');
      if (found.lastSeenAt !== null) {
        return problem(409, 'Conflict', 'It has sent something, so it stays');
      }
      hosts.splice(index, 1);
      devices = devices.filter((device) => device.name !== found.name);
      revokeMockTokens(`host ${found.name}`.slice(0, 100));
      audit({ actor: mockActor(), action: 'host.delete', target: found.name, details: {} });
      return new HttpResponse(null, { status: 204 });
    }),

    http.post('/api/hosts/:name/retire', ({ params }) => {
      if (!mockSignedIn()) return problem(401, 'Unauthorized', 'Sign in to continue');
      const found = hosts.find(({ name }) => name === params.name);
      if (!found) return problem(404, 'Not Found', 'Host not found');
      if (found.lastSeenAt === null) {
        return problem(409, 'Conflict', 'It has never sent anything, so it can be taken out');
      }
      const revoked = revokeMockTokensOf(found.name.toLowerCase());
      devices = devices.filter((device) => device.name !== found.name);
      retire(found);
      audit({
        actor: mockActor(),
        action: 'host.retire',
        target: found.name,
        details: { revoked },
      });
      const answer: HostRetired = { host: found, revoked, stillAllowed: others };
      return HttpResponse.json(answer);
    }),

    http.post('/api/hosts', async ({ request }) => {
      if (!mockSignedIn()) return problem(401, 'Unauthorized', 'Sign in to continue');
      const body = hostCreateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return problem(400, 'Bad Request', 'Invalid body');
      const { name, system, sources, again } = body.data;
      if (again) revokeMockTokens(`host ${name}`.slice(0, 100));
      let added = hosts.find((h) => h.name === name);
      if (!added) {
        added = host({ name, declared: true, status: 'waiting' });
        hosts.push(added);
      }
      if (added.status === 'retired') Object.assign(added, back);
      const { token, secret } = addMockToken({
        label: `host ${name}`.slice(0, 100),
        sources,
        // Its exact name, lower-cased, and no other (S14-R08).
        hosts: [name.replace(/[A-Z]+/g, (run) => run.toLowerCase())],
      });
      audit({
        actor: mockActor(),
        action: 'host.create',
        target: name,
        details: { system, sources, token: token.id },
      });
      const partial = { host: added, token, secret };
      const created: HostCreated = {
        ...partial,
        config: { filename: SHIPPER_FILE, text: mockConfig(partial) },
        authority,
      };
      return HttpResponse.json(created, { status: 201 });
    }),

    http.get('/api/devices', () => {
      if (!mockSignedIn()) return problem(401, 'Unauthorized', 'Sign in to continue');
      const answer: DeviceList = {
        items: devices.toSorted((a, b) => a.name.localeCompare(b.name)),
        collector: {
          ...collector,
          lastSeenAt: collector.working ? new Date(Date.now() - 4_000).toISOString() : null,
          refused: collector.refused.filter(
            ({ address }) => !devices.some((device) => device.address === address),
          ),
        },
      };
      return HttpResponse.json(answer);
    }),

    http.post('/api/devices', async ({ request }) => {
      if (!mockSignedIn()) return problem(401, 'Unauthorized', 'Sign in to continue');
      const body = deviceCreateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return problem(400, 'Bad Request', 'Invalid body');
      const { name, address, kind, timezone } = body.data;
      if (devices.some((device) => device.name.toLowerCase() === name.toLowerCase())) {
        return taken('name');
      }
      if (devices.some((device) => device.address === address)) return taken('address');
      const device = addMockDevice(body.data);
      audit({
        actor: mockActor(),
        action: 'device.create',
        target: name,
        details: { address, kind, timezone },
      });
      return HttpResponse.json(device, { status: 201 });
    }),

    http.patch('/api/devices/:name', async ({ params, request }) => {
      if (!mockSignedIn()) return problem(401, 'Unauthorized', 'Sign in to continue');
      const body = devicePatchBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return problem(400, 'Bad Request', 'Invalid body');
      const found = devices.find(({ name }) => name === params.name);
      if (!found) return problem(404, 'Not Found', 'Device not found');
      const { address, kind, timezone } = body.data;
      if (devices.some((device) => device !== found && device.address === address)) {
        return taken('address');
      }
      const changed: Device = {
        ...found,
        address: address ?? found.address,
        kind: kind ?? found.kind,
        timezone: timezone ?? found.timezone,
      };
      devices = devices.map((device) => (device === found ? changed : device));
      audit({
        actor: mockActor(),
        action: 'device.update',
        target: found.name,
        details: { ...body.data },
      });
      return HttpResponse.json(changed);
    }),

    http.delete('/api/devices/:name', ({ params }) => {
      if (!mockSignedIn()) return problem(401, 'Unauthorized', 'Sign in to continue');
      const found = devices.find(({ name }) => name === params.name);
      if (!found) return problem(404, 'Not Found', 'Device not found');
      devices = devices.filter((device) => device !== found);
      const sent = hosts.find(({ name }) => name === found.name);
      if (sent?.lastSeenAt === null) hosts = hosts.filter((one) => one !== sent);
      // One that has Fluent Bit too goes on.
      else if (sent?.sources.every((source) => BY_SYSLOG.includes(source))) retire(sent);
      audit({
        actor: mockActor(),
        action: 'device.delete',
        target: found.name,
        details: { address: found.address, kind: found.kind },
      });
      return new HttpResponse(null, { status: 204 });
    }),
  ];
}
