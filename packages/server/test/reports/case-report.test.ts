/** What a report says of the alerts of a case, before it reads their events (S35). */
import type { Alert } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { detectionsOf, namedBy, shownOf } from '../../src/reports/case-report.js';

let made = 0;
function alert(overrides: Partial<Alert> = {}): Alert {
  made += 1;
  const at = '2026-12-14T10:00:00.000Z';
  return {
    id: `00000000-0000-4000-8000-${String(made).padStart(12, '0')}`,
    ruleId: 'a',
    ruleTitle: 'Rule A',
    ruleType: 'sigma',
    level: 'medium',
    status: 'new',
    resolution: null,
    note: null,
    dedupKey: `key ${made}`,
    groupKey: null,
    host: 'web-01',
    techniques: ['T1110'],
    tactics: ['credential-access'],
    entities: { hosts: ['web-01'], users: [], ips: [] },
    firstSeen: at,
    lastSeen: at,
    matchedAt: at,
    count: 1,
    author: 'Somebody',
    ruleUrl: null,
    license: 'MIT',
    createdAt: at,
    updatedAt: at,
    ...overrides,
  };
}

describe('detectionsOf', () => {
  it('puts the alerts of a rule together', () => {
    const [found, ...others] = detectionsOf([
      alert({
        firstSeen: '2026-12-14T10:05:00.000Z',
        lastSeen: '2026-12-14T10:06:00.000Z',
        count: 3,
      }),
      alert({
        firstSeen: '2026-12-14T10:01:00.000Z',
        lastSeen: '2026-12-14T11:00:00.000Z',
        count: 40,
        level: 'high',
        host: 'web-02',
        techniques: ['T1110', 'T1078'],
      }),
      alert({
        firstSeen: '2026-12-14T10:07:00.000Z',
        lastSeen: '2026-12-14T10:07:00.000Z',
        host: null,
      }),
    ]);
    expect(others).toEqual([]);
    expect(found).toMatchObject({
      ruleId: 'a',
      level: 'high',
      alerts: 3,
      matches: 44,
      firstSeen: '2026-12-14T10:01:00.000Z',
      lastSeen: '2026-12-14T11:00:00.000Z',
      hosts: ['web-01', 'web-02'],
      techniques: ['T1110', 'T1078'],
    });
  });

  it('has the most severe first, and then the first to happen', () => {
    const at = (hour: number) => `2026-12-14T${String(hour).padStart(2, '0')}:00:00.000Z`;
    const found = detectionsOf([
      alert({ ruleId: 'late', level: 'high', firstSeen: at(12) }),
      alert({ ruleId: 'low', level: 'low', firstSeen: at(1) }),
      alert({ ruleId: 'early', level: 'high', firstSeen: at(9) }),
      alert({ ruleId: 'worst', level: 'critical', firstSeen: at(20) }),
      alert({ ruleId: 'nothing', level: 'informational', firstSeen: at(1) }),
    ]);
    expect(found.map(({ ruleId }) => ruleId)).toEqual(['worst', 'early', 'late', 'low', 'nothing']);
  });

  it('calls a rule as its last alert does', () => {
    const [found] = detectionsOf([
      alert({ ruleTitle: 'New name', author: 'New author', createdAt: '2026-12-15T00:00:00.000Z' }),
      alert({ ruleTitle: 'Old name', author: 'Old author' }),
    ]);
    expect(found).toMatchObject({ title: 'New name', author: 'New author' });
  });
});

describe('namedBy', () => {
  it('counts the alerts that name each one, and leaves out the accounts that are nobody', () => {
    const names = namedBy([
      alert({ entities: { hosts: ['web-01'], users: ['ana', 'root'], ips: ['203.0.113.9'] } }),
      alert({ host: 'WEB-01', entities: { hosts: [], users: ['Ana'], ips: [] } }),
      alert({ host: null, entities: { hosts: ['db-01'], users: ['SYSTEM', 'luis'], ips: [] } }),
    ]);
    expect(names).toEqual([
      { kind: 'host', name: 'web-01', alerts: 2 },
      { kind: 'user', name: 'ana', alerts: 2 },
      { kind: 'address', name: '203.0.113.9', alerts: 1 },
      { kind: 'host', name: 'db-01', alerts: 1 },
      { kind: 'user', name: 'luis', alerts: 1 },
    ]);
  });
});

describe('shownOf', () => {
  const kept = (count: number, rules = ['a']) =>
    Array.from({ length: count }, (_, i) => ({ id: `${i}`, ts: new Date(i), rules }));
  const ids = (count: number) => shownOf(kept(count), 'a').map(({ id }) => id);

  it('are the first two and the last one, each of them once', () => {
    expect(ids(0)).toEqual([]);
    expect(ids(1)).toEqual(['0']);
    expect(ids(2)).toEqual(['0', '1']);
    expect(ids(3)).toEqual(['0', '1', '2']);
    expect(ids(40)).toEqual(['0', '1', '39']);
  });

  it('are those of the rule', () => {
    const events = [...kept(1, ['b']), { id: 'both', ts: new Date(9), rules: ['a', 'b'] }];
    expect(shownOf(events, 'a').map(({ id }) => id)).toEqual(['both']);
    expect(shownOf(events, 'c')).toEqual([]);
  });
});
