/**
 * Fields stored once each (S19b) under the codes of their names (S20b, ARCHITECTURE §8.6).
 * What matters is that an event reads back as it was parsed, whatever its fields hold:
 * checked on every kind of log in the repository, through PostgreSQL, and on events made of
 * values chosen to confuse the rules.
 */
import {
  SOURCE_TYPES,
  type FieldValue,
  type NormalizedEvent,
  type SourceType,
} from '@centinela/shared';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { NAMES, packFields, RULES, storedName, unpackFields } from '../../src/db/event-fields.js';
import { getEvent, listEvents } from '../../src/db/events-read.js';
import { createEventStore } from '../../src/db/events-write.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { confusingEvents, corpus } from './event-corpus.js';

/** What comes back of an event's fields after the trip through JSON the database makes. */
function roundTrip(event: NormalizedEvent): Record<string, FieldValue> {
  const { fields, absent, version } = packFields(event);
  const stored = JSON.parse(JSON.stringify(fields)) as Record<string, FieldValue>;
  return unpackFields(event.source, event, stored, version, absent);
}

describe('the rules', () => {
  it.each(SOURCE_TYPES)('%s: no name comes from one that is left out, or twice', (source) => {
    for (const rules of Object.values(RULES)) {
      const names = rules[source].map(([name]) => name);
      expect(new Set(names).size).toBe(names.length);
      // Names an event does not have go to the database as an array that needs no quotes.
      expect(names.filter((name) => !/^[\w.-]+$/.test(name))).toEqual([]);
      const needed = rules[source].flatMap(([, , from, onlyWith]) => [from, onlyWith ?? '@']);
      expect(names.filter((name) => needed.includes(name))).toEqual([]);
    }
  });
});

describe('the codes', () => {
  it('are one for each name, the shortest for the names there are most of', () => {
    expect(new Set(NAMES).size).toBe(NAMES.length);
    expect(NAMES.map((name) => storedName(name, 2)?.length)).toEqual(
      NAMES.map((_, place) => (place < 16 ? 2 : place < 256 ? 3 : 4)),
    );
    expect(storedName('cs-method', 1)).toBe('cs-method');
    expect(storedName('a field of its own', 2)).toBe('a field of its own');
  });

  it('cover nearly every name of the logs there were', () => {
    // The names of a FortiGate's web and DNS filters and antivirus are for a next version, and so
    // are the ones of a MikroTik, and which site was asked for.
    for (const [source, all] of corpus({ mapped: false })) {
      if (['mikrotik', 'caddy_access', 'traefik_access'].includes(source)) continue;
      const names = all.flatMap((event) => Object.keys(packFields(event).fields));
      const coded = names.filter((name) => name.startsWith('~')).length;
      expect(coded / names.length, source).toBeGreaterThan(0.85);
    }
  });

  it('are not confused with a name that looks like one', () => {
    const [event] = corpus().get('nginx_access') ?? [];
    if (!event) throw new Error('no events');
    const odd = { ...event, fields: { ...event.fields, '~1': 'POST', '~': 'x' } };
    expect(packFields(event).version).toBe(2);
    expect(packFields(odd)).toMatchObject({ version: 1, fields: { '~1': 'POST', '~': 'x' } });
    expect(roundTrip(odd)).toEqual(odd.fields);
  });
});

describe('every kind of log', () => {
  const events = corpus();
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it.each(SOURCE_TYPES)('%s: comes back as it was parsed', (source) => {
    const ofSource = events.get(source) ?? [];
    expect(ofSource.length).toBeGreaterThan(0);
    for (const event of ofSource) expect(roundTrip(event)).toEqual(event.fields);
  });

  it('comes back from PostgreSQL too, from the list and on its own', async () => {
    // A few of each action of each source.
    const chosen = [...events.values()].flatMap((all) => {
      const taken = new Map<string, number>();
      return all.filter(({ action }) => {
        taken.set(action, (taken.get(action) ?? 0) + 1);
        return (taken.get(action) ?? 0) <= 5;
      });
    });
    expect(chosen.length).toBeGreaterThan(200);
    await createEventStore(db.pool).insertMany(chosen);
    const everything = { from: new Date('1990-01-01T00:00:00Z'), to: new Date('2030-01-01') };
    const page = await listEvents(db.pool, { ...everything, limit: chosen.length + 1 });
    const byId = new Map(page.items.map((event) => [event.id, event]));
    expect(byId.size).toBe(chosen.length);
    for (const event of chosen) expect(byId.get(event.id)).toEqual(event);
    const one = chosen[0];
    if (one) expect(await getEvent(db.pool, one.id)).toEqual(one);
  });

  it('takes much less in the logs there are most of', () => {
    const sizes = (source: SourceType) => {
      const all = events.get(source) ?? [];
      const bytes = (of: (event: NormalizedEvent) => unknown) =>
        all.reduce((sum, event) => sum + JSON.stringify(of(event)).length, 0);
      return bytes((event) => packFields(event).fields) / bytes((event) => event.fields);
    };
    expect(sizes('nginx_access')).toBeLessThan(0.45);
    expect(sizes('linux_auth')).toBeLessThan(0.5);
  });

  it('writes down few names that an event does not have', () => {
    for (const [source, all] of events) {
      if (all.length < 100) continue;
      const absent = all.filter((event) => packFields(event).absent !== null).length;
      // Sysmon for Linux writes `-` for a parent that it does not know, and the names that say
      // the same in ECS are not there: one in five events of the demo's journal (S15b).
      expect(absent / all.length, source).toBeLessThan(source === 'journald' ? 0.25 : 0.1);
    }
  });
});

describe('fields made to confuse the rules', () => {
  it('come back all the same: 60,000 events of every source', () => {
    let absences = 0;
    for (const event of confusingEvents(60_000)) {
      if (packFields(event).absent !== null) absences += 1;
      const back = roundTrip(event);
      expect(Object.entries(back).sort()).toEqual(Object.entries(event.fields).sort());
    }
    expect(absences).toBeGreaterThan(1000);
  });
});

describe('events already stored', () => {
  /** As version 1 wrote it. If this fails, the change needs a version of its own. */
  const STORED = {
    source: 'windows_event' as const,
    columns: {
      host: 'pc-07',
      action: 'network_connection',
      outcome: 'success' as const,
      category: 'network' as const,
      user: 'ana',
      srcIp: '10.20.0.50',
      srcPort: 51514,
    },
    fields: {
      EventID: 3,
      Channel: 'Microsoft-Windows-Sysmon/Operational',
      Provider_Name: 'Microsoft-Windows-Sysmon',
      Image: 'C:\\Program Files\\App\\app.exe',
      ProcessId: '4242',
      User: 'ANDES\\ana',
      Protocol: 'TCP',
      Initiated: 'true',
      SourcePort: '51514',
      DestinationIp: '198.51.100.20',
      DestinationPort: '443',
    },
    absent: ['winlog.channel'],
  };

  /** The fields of the same event as version 2 writes them. */
  const CODED = {
    '~b': 3,
    '~f': 'Microsoft-Windows-Sysmon/Operational',
    '~10': 'Microsoft-Windows-Sysmon',
    '~d': 'C:\\Program Files\\App\\app.exe',
    '~c': '4242',
    '~15': 'ANDES\\ana',
    '~30': 'TCP',
    '~31': 'true',
    '~35': '51514',
    '~38': '198.51.100.20',
    '~3a': '443',
  };

  it.each([
    [1, STORED.fields],
    [2, CODED],
  ])('with version %i are read with the rules they were stored with', (version, stored) => {
    const { source, columns, fields, absent } = STORED;
    expect(unpackFields(source, columns, stored, version, absent)).toEqual({
      ...fields,
      'host.name': 'pc-07',
      'event.action': 'network_connection',
      'event.outcome': 'success',
      'event.category': 'network',
      'user.name': 'ana',
      'source.ip': '10.20.0.50',
      'source.port': 51514,
      Computer: 'pc-07',
      SourceIp: '10.20.0.50',
      'event.code': '3',
      'event.provider': 'Microsoft-Windows-Sysmon',
      'process.executable': 'C:\\Program Files\\App\\app.exe',
      'process.name': 'app.exe',
      'process.pid': 4242,
      'destination.ip': '198.51.100.20',
      'destination.port': 443,
      'network.transport': 'tcp',
    });
  });

  it('of a version this one does not know are not guessed at', () => {
    const { source, columns, fields } = STORED;
    expect(() => unpackFields(source, columns, fields, 3, null)).toThrow(/version 3/);
  });
});
