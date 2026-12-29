/**
 * `m365-attacks.ndjson` (S88): 64 records of four tenants of Microsoft 365 that Splunk's team
 * attacked for the tests of its own rules, and published. What they raise is in
 * `test/detection/real-programs.test.ts`. Here, that each is read whole and that the file holds
 * only placeholders, since the sanitizer does not know an audit record.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { attackRecords, events } from './m365-records.js';

describe('what tenants wrote while somebody attacked them', () => {
  it('is read whole: who, from where, and how it ended', () => {
    const read = events(attackRecords());
    expect(read).toHaveLength(64);
    const signIns = read.filter(({ fields }) => /^UserLog/.test(String(fields['Operation'])));
    expect(signIns).toHaveLength(54);
    for (const { user, srcIp, outcome, fields } of signIns) {
      expect(user).toMatch(/^user\d\d@example\.onmicrosoft\.com$/);
      expect(srcIp).toMatch(/^203\.0\.113\.[1-3]$/);
      expect(outcome).toBe(fields['Operation'] === 'UserLoggedIn' ? 'success' : 'failure');
    }
  });

  it('is in the order it happened', () => {
    const times = attackRecords().map((record) => String(record['CreationTime']));
    expect(times).toEqual([...times].sort());
  });
});

describe('the recorded file holds only placeholders', () => {
  const text = readFileSync(new URL('./m365-attacks.ndjson', import.meta.url), 'utf8');
  const found = (pattern: RegExp) => [...new Set([...text.matchAll(pattern)].map((m) => m[0]))];

  /** Ids that are the same in every tenant: applications of Microsoft's, and roles. */
  const MICROSOFT = [
    '00000002-0000-0000-c000-000000000000',
    '00000003-0000-0000-c000-000000000000',
    '00000006-0000-0ff1-ce00-000000000000',
    '29232cdf-9323-42fd-ade2-1d097af3e4de',
    '62e90394-69f5-4237-9190-012177145e10',
    '75941009-915a-4869-abe7-691bff18279e',
    'f28a1f50-f6e7-4571-818b-6a12f2af6b6c',
  ];

  it('ids: the placeholders of the tests, or ids of Microsoft itself', () => {
    const ids = found(/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/gi).map((id) =>
      id.toLowerCase(),
    );
    const others = ids.filter((id) => !/^00000000-0000-4000-8000-0{8}[0-9a-f]{4}$/.test(id));
    expect(others.sort()).toEqual(MICROSOFT);
    expect(found(/(?<![0-9a-z])[0-9a-f]{32}(?![0-9a-z])/gi)).toEqual([]);
    expect(found(/S-1-5-21-[\d-]+/g)).toEqual([]);
    for (const id of found(/(?<![0-9A-Za-z])100[0-9A-F]{13}(?![0-9A-Za-z])/g)) {
      expect(id).toMatch(/^1003000000000\d{3}$/);
    }
  });

  it('addresses: the ones of the documentation', () => {
    expect(found(/(?<![\d./])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/g).sort()).toEqual([
      '203.0.113.1',
      '203.0.113.2',
      '203.0.113.3',
      '203.0.113.4',
    ]);
    expect(found(/(?<![0-9a-z:])(?:[0-9a-f]{1,4}:){3,}[0-9a-f:]+/gi)).toEqual([]);
  });

  it('names: example domains and numbered people', () => {
    for (const address of found(/[\w.+-]+@[\w.-]+/g)) {
      expect(address).toMatch(
        /^(?:(?:user\d\d|1003000000000\d{3})@example\.onmicrosoft\.com|outside\d\d@example\.net)$/,
      );
    }
    expect(found(/[\w-]+\.onmicrosoft\.com/g)).toEqual(['example.onmicrosoft.com']);
    for (const server of found(/"OriginatingServer":"\w+/g)) expect(server).toMatch(/SERVER0\d$/);
  });
});
