/**
 * A rule for a web server finds over what is stored what it found live, however the request was
 * written (S75-06, and the before-next review).
 *
 * What a rule looks at is read from the address when it looks, and PostgreSQL leaves out the
 * events that cannot matter by what they say as they are stored. So a way of reading that the
 * rules have and the search for candidates does not would be an alert that is there live and is
 * not found again: these are the ways of `web-rules.test.ts`, as Caddy writes them.
 */
import { join } from 'node:path';
import type { NormalizedEvent } from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createEventDays } from '../../src/db/event-days.js';
import { createEventStore } from '../../src/db/events-write.js';
import { readWanted } from '../../src/db/hunt-events.js';
import { createEngine } from '../../src/detection/engine.js';
import { planHunt } from '../../src/detection/hunt.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const START_MS = Date.parse('2026-12-27T00:00:00Z');
const NOW_MS = START_MS + 24 * 60 * 60 * 1000;
const ruleSet = loadRuleSet(join(repoRoot, 'rules'));
const TARGETS: Array<[string, string]> = [
  ['GET', '/p?id=1%20UNION%20SELECT%201'],
  ['GET', '/p?id=1+UNION+SELECT+1'],
  ['GET', '/p?id=1%09union%0aselect%0d1'],
  ['GET', '/p?id=1/**/UNION/**/SELECT/**/1'],
  ['GET', '/p?id=1/*x*/UNION/*!50000SELECT*/1'],
  ['GET', '/p?id=1%20%55NION%20%53ELECT%201'],
  ['GET', '/p?id=1%2520UNION%2520SELECT%25201'],
  ['GET', '/p?id=1%23x%0aUNION%23x%0aSELECT%23x%0a1'],
  ['GET', '/p?id=1--%0aUNION--%0aSELECT--%0a1'],
  ['GET', '/p?id=1%09UNION--%20two%20words%0aSELECT%091'],
  ['GET', '/p?id=1%20UNION/*a/*b*/c*/SELECT%201'],
  ['GET', '/p?x=/*&id=1%09UNION%09SELECT%091'],
  ['GET', '/p?id=1%09UNION/*&cat=*/SELECT%091--%20'],
  ['GET', '/p/1/**/UNION/**/SELECT/**/1'],
  ['GET', '/p?id=1%20order%09by%091'],
  ['GET', '/lee.php?file=../../../etc/passwd'],
  ['GET', '/lee.php?file=..//..//..//etc//passwd'],
  ['GET', '/lee.php?file=.././.././../etc/passwd'],
  ['GET', '/lee.php?file=../a/../../b/../../etc/passwd'],
  ['GET', '/lee.php?file=..%2f%2f..%2f.%2f..%2fetc%2fpasswd'],
  ['GET', '/%63gi-bin/.%2e/.%2e/etc/passwd'],
  ['GET', '/cgi-bin//.%2e/./.%2e/etc/passwd'],
  ['POST', '/mgmt/tm/util/bash?x=1'],
  ['POST', '/ui/vropspluginui/rest/services/uploadova?x=1'],
  ['GET', '/vpn/../vpns/cfg/smb.conf?x=1'],
  ['GET', `/p?pad=${'A'.repeat(9000)}&id=1%09UNION%09SELECT%091`],
];

describe('a web rule over the stored events', () => {
  let db: TestDatabase;
  let events: NormalizedEvent[] = [];
  const live = new Map<string, string[]>();
  beforeAll(async () => {
    db = await createTestDatabase();
    const parser = createParserRegistry().get('caddy_access');
    events = TARGETS.map(([method, target], n) => {
      const line = JSON.stringify({
        level: 'info',
        ts: (START_MS + 3600_000 + n * 1000) / 1000,
        logger: 'http.log.access',
        msg: 'handled request',
        request: {
          remote_ip: '203.0.113.7',
          remote_port: '4431',
          client_ip: '203.0.113.7',
          proto: 'HTTP/1.1',
          method,
          host: 'tienda.example',
          uri: target,
          headers: { 'User-Agent': ['Mozilla/5.0'] },
        },
        bytes_read: 0,
        user_id: '',
        duration: 0.001,
        size: 512,
        status: 200,
        resp_headers: {},
      });
      const parsed = parser?.parse(line, {
        source: 'caddy_access',
        host: 'web-01',
        receivedAt: new Date(NOW_MS),
        timezone: 'UTC',
      });
      if (!parsed?.ok) throw new Error(parsed?.reason ?? 'no parser');
      return { ...parsed.event, id: uuidv7(), ingestedAt: new Date(NOW_MS).toISOString() };
    });
    const days = createEventDays(db.pool, { now: () => NOW_MS });
    expect(await createEventStore(db.pool, days).insertMany(events)).toBeUndefined();
    await db.pool.query('ANALYZE events');
    const engine = createEngine(ruleSet);
    for (const event of events) {
      for (const { rule, eventIds } of engine.process(event)) {
        live.set(rule.id, [...(live.get(rule.id) ?? []), ...eventIds]);
      }
    }
  });
  afterAll(() => db.cleanup());

  it('finds what it found live', { timeout: 120_000 }, async () => {
    const missed: string[] = [];
    for (const [ruleId, ids] of live) {
      const plan = planHunt(ruleSet, ruleId);
      if (!plan) throw new Error(`no plan for ${ruleId}`);
      const found = new Set<string>();
      await readWanted(
        db.pool,
        plan.wanted,
        { fromMs: START_MS, toMs: NOW_MS },
        new AbortController().signal,
        (page) => {
          for (const event of page) {
            for (const { rule, eventIds } of plan.engine.process(event)) {
              if (rule.id === ruleId) eventIds.forEach((id) => found.add(id));
            }
          }
        },
        () => undefined,
      );
      for (const id of ids) {
        const target = TARGETS[events.findIndex((event) => event.id === id)]?.[1] ?? id;
        if (!found.has(id)) missed.push(`${ruleSet.rule(ruleId)?.meta.title}: ${target}`);
      }
    }
    expect(missed).toEqual([]);
    // Every request raised something live, so every one was looked for.
    const seen = new Set([...live.values()].flat());
    expect(events.filter(({ id }) => !seen.has(id))).toEqual([]);
    expect(live.size).toBeGreaterThan(5);
  });
});
