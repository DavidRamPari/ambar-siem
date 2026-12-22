/**
 * Records a real tenant sent (S17-T01): a Microsoft 365 trial the connector read in
 * December 2026, 32 of them anonymized in `m365-recorded.ndjson`. What the parser makes of
 * each, that an ordinary sign-in with a second factor and ordinary mail raise nothing, what
 * the recorded second-factor steps showed (S17-T02, S17-T03), and that the file holds only
 * placeholders.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { normalizedEventSchema, type NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createDetector, loadRuleSet } from '../../src/detection/index.js';
import { m365AuditParser } from '../../src/parsers/m365/index.js';
import { repoRoot } from '../../src/paths.js';
import {
  CLIENT_ID,
  TENANT_ID,
  envelope,
  recordedRecords,
  type AuditRecordJson,
} from './m365-records.js';

const rulesDir = join(repoRoot, 'rules');
const nameOf = new Map(
  loadRuleSet(rulesDir).rules.map(({ meta }) => [meta.id, meta.name ?? meta.id]),
);
const RECEIVED_AT = new Date('2026-12-16T12:00:00Z');
const ACCOUNT = 'ana@example.onmicrosoft.com';
/** The object id of that account: `UserKey` of its sign-ins and of its second-factor steps. */
const ACCOUNT_ID = '00000000-0000-4000-8000-0000000000c1';
const EXCHANGE = 'nt service\\msexchangeadminapinetcore (microsoft.exchange.adminapi.netcore)';

function events(records: readonly AuditRecordJson[]): NormalizedEvent[] {
  return records.map((record, i) => {
    const parsed = m365AuditParser.parse(envelope(record), {
      source: 'm365_audit',
      host: 'm365-andes',
      receivedAt: RECEIVED_AT,
      timezone: 'America/Lima',
    });
    if (!parsed.ok) throw new Error(`record ${i} rejected: ${parsed.reason}`);
    return normalizedEventSchema.parse({
      ...parsed.event,
      id: `01930f6e-8a4b-7c2d-9e1f-${i.toString(16).padStart(12, '0')}`,
      ingestedAt: RECEIVED_AT.toISOString(),
    });
  });
}

/** Names of the rules that alert on the records, in order. */
function alerting(records: readonly AuditRecordJson[]): string[] {
  const detector = createDetector({ rulesDir });
  const parsed = events(records);
  const candidates = parsed.flatMap((event) => detector.process(event));
  const last = parsed[parsed.length - 1];
  if (last) candidates.push(...detector.flush(new Date(last.ts)));
  return candidates.map((c) => nameOf.get(c.rule.id) ?? c.rule.id);
}

/** The recorded step of a second factor that was not given, as Entra ID writes it. */
function failedSecondFactor(): AuditRecordJson {
  const record = recordedRecords().find(
    (r) => r['Operation'] === 'UserLoginFailed' && r['UserType'] === 4,
  );
  if (!record) throw new Error('no failed second-factor step was recorded');
  return record;
}

/** That step `count` times, twenty seconds apart, each of the account `accountOf` says. */
function failedSecondFactors(count: number, accountOf: (i: number) => string): AuditRecordJson[] {
  const start = Date.parse('2026-12-07T15:00:00Z');
  return Array.from({ length: count }, (_, i) => ({
    ...failedSecondFactor(),
    Id: `00000000-0000-4000-9000-${i.toString(16).padStart(12, '0')}`,
    CreationTime: new Date(start + i * 20_000).toISOString().slice(0, 19),
    UserKey: accountOf(i),
    Actor: [{ ID: accountOf(i), Type: 0 }],
  }));
}

describe('records a Microsoft 365 trial tenant sent', () => {
  it('are all read, each as what it is', () => {
    const read = events(recordedRecords()).map((event) => [
      event.fields['Operation'],
      event.category,
      event.action,
      event.outcome,
      event.user,
      event.srcIp,
    ]);
    const other = ['other', 'other'];
    const signin = ['authentication', 'm365_signin'];
    const changed = ['iam', 'm365_user_changed', 'success'];
    const app = (id: string) => `serviceprincipal_00000000-0000-4000-8000-0000000${id}`;
    expect(read).toEqual([
      ['New-Mailbox', ...other, 'success', EXCHANGE, '2001:db8::1'],
      ['Set-Mailbox', 'configuration', 'm365_mailbox_changed', 'success', EXCHANGE, '2001:db8::2'],
      ['Set-Mailbox', 'configuration', 'm365_mailbox_changed', 'success', EXCHANGE, '2001:db8::2'],
      ['Set-UnifiedGroup', ...other, 'success', EXCHANGE, '2001:db8::5'],
      ['Add service principal.', ...other, 'success', 'certificate', undefined],
      ['Add service principal.', ...other, 'failure', 'certificate', undefined],
      ['Update service principal.', ...other, 'success', app('000b8'), undefined],
      ['MailItemsAccessed', ...other, 'success', ACCOUNT, '2001:db8::1d'],
      ['Update user.', ...changed, app('000c4'), undefined],
      ['ModifyFolderPermissions', ...other, 'success', ACCOUNT, '::1'],
      ['MailItemsAccessed', ...other, 'success', ACCOUNT, '2001:db8::1e'],
      ['MailItemsAccessed', ...other, 'success', ACCOUNT, '2001:db8::1f'],
      // The right password, and a second factor still to be given.
      ['UserLoginFailed', ...signin, 'failure', ACCOUNT, '2001:db8::21'],
      ['Update user.', ...changed, app('000c4'), undefined],
      ['UserLoggedIn', ...signin, 'success', ACCOUNT, '2001:db8::21'],
      ['UserLoggedIn', ...signin, 'success', ACCOUNT, '2001:db8::21'],
      // A step of the second factor names no account, only its object id.
      ['UserLoggedIn', ...signin, 'success', ACCOUNT_ID, '2001:db8::22'],
      ['UserLoggedIn', ...signin, 'success', ACCOUNT, '2001:db8::22'],
      ['UserLoggedIn', ...signin, 'success', ACCOUNT, '2001:db8::22'],
      ['Send', ...other, 'success', ACCOUNT, '2001:db8::22'],
      ['Create', ...other, 'success', ACCOUNT, '2001:db8::21'],
      ['UserLoginFailed', ...signin, 'failure', ACCOUNT_ID, '2001:db8::21'],
      ['UserLoggedIn', ...signin, 'success', ACCOUNT, '2001:db8::21'],
      ['UserLoggedIn', ...signin, 'success', ACCOUNT, '2001:db8::21'],
      ['MailItemsAccessed', ...other, 'success', ACCOUNT, '2001:db8::21'],
      ['Update user.', ...changed, app('00144'), undefined],
      ['Update user.', ...changed, app('00148'), undefined],
      ['Set-TransportConfig', ...other, 'success', EXCHANGE, '::1'],
      ['Install-AdminAuditLogConfig', ...other, 'success', EXCHANGE, '::1'],
      ['Set-MailboxPlan', ...other, 'success', EXCHANGE, '::1'],
      ['Add-MailboxPermission', ...other, 'success', EXCHANGE, '::1'],
      ['Set-AdminAuditLogConfig', ...other, 'success', EXCHANGE, '::1'],
    ]);
  });

  it('raise nothing: signing in with a second factor and using mail are ordinary', () => {
    expect(alerting(recordedRecords())).toEqual([]);
  });

  it('name the account a change was made to, and the method that changed', () => {
    const changes = events(recordedRecords()).filter((e) => e.action === 'm365_user_changed');
    expect(changes.map((event) => event.fields['user.target.name'])).toEqual(
      changes.map(() => ACCOUNT),
    );
    const names = changes.flatMap((event) => Object.keys(event.fields));
    expect(names).toContain('ModifiedProperties.StrongAuthenticationPhoneAppDetail.NewValue');
    expect(names).toContain('ModifiedProperties.SearchableDeviceKey.NewValue');
  });
});

describe('a step of a second factor, which Microsoft writes without a user (S17-T02)', () => {
  it('belongs to the account whose object id it carries, as that account signs in', () => {
    const steps = events(recordedRecords().filter((r) => r['UserId'] === 'Not Available'));
    expect(steps.map((event) => event.user)).toEqual([ACCOUNT_ID, ACCOUNT_ID]);
    expect(steps.map((event) => event.fields['user.name'])).toEqual([ACCOUNT_ID, ACCOUNT_ID]);
    // What Microsoft wrote stays in the record's own field.
    expect(steps.map((event) => event.fields['UserId'])).toEqual([
      'Not Available',
      'Not Available',
    ]);
    const own = events(recordedRecords()).filter(
      (event) => event.action === 'm365_signin' && event.user === ACCOUNT,
    );
    expect(new Set(own.map((event) => event.fields['UserKey']))).toEqual(new Set([ACCOUNT_ID]));
  });

  it('ten accounts that each miss one are not one account under attack', () => {
    const accountOf = (i: number) => `00000000-0000-4000-a000-${String(i).padStart(12, '0')}`;
    const missed = failedSecondFactors(10, accountOf);
    expect(alerting(missed)).toEqual([]);
    // Nor is the next person who does give theirs an attacker who got in.
    const given = recordedRecords().find(
      (r) => r['Operation'] === 'UserLoggedIn' && r['UserType'] === 4,
    );
    const next = { ...given, UserKey: accountOf(10), CreationTime: '2026-12-07T15:05:00' };
    expect(alerting([...missed, next])).toEqual([]);
  });

  it('ten missed by one account are, as when someone keeps asking its owner to approve', () => {
    expect(alerting(failedSecondFactors(10, () => ACCOUNT_ID))).toEqual([
      'centinela-m365-bruteforce',
    ]);
    expect(alerting(failedSecondFactors(9, () => ACCOUNT_ID))).toEqual([]);
  });

  it('is nobody when the record carries no object id either', () => {
    for (const key of ['Not Available', '', '00000000-0000-0000-0000-000000000000']) {
      const [event] = events([{ ...failedSecondFactor(), UserKey: key }]);
      expect(event?.user, key).toBeUndefined();
      expect(event?.fields['user.name'], key).toBeUndefined();
    }
    const accountOf = () => 'Not Available';
    expect(alerting(failedSecondFactors(10, accountOf))).toEqual([]);
  });

  it('keeps one spelling of the object id', () => {
    const [event] = events([{ ...failedSecondFactor(), UserKey: ACCOUNT_ID.toUpperCase() }]);
    expect(event?.user).toBe(ACCOUNT_ID);
  });
});

describe('the error number of a sign-in (S17-T03)', () => {
  const signins = () => recordedRecords().filter((r) => r['RecordType'] === 15);

  it('comes as ErrorNumber in every sign-in recorded, never as ErrorCode', () => {
    expect(signins()).toHaveLength(9);
    for (const record of signins()) {
      expect(record).toHaveProperty('ErrorNumber');
      expect(record).not.toHaveProperty('ErrorCode');
    }
  });

  it('decides the outcome when nothing else says that the sign-in failed', () => {
    const completed = signins().find((r) => r['Operation'] === 'UserLoggedIn');
    const outcomeOf = (change: AuditRecordJson) =>
      events([{ ...completed, ...change }])[0]?.outcome;
    expect(outcomeOf({})).toBe('success');
    expect(outcomeOf({ ErrorNumber: '50126' })).toBe('failure');
    expect(outcomeOf({ ErrorNumber: 50126 })).toBe('failure');
    // The name Microsoft's schema gives it still counts, whatever the other one says.
    expect(outcomeOf({ ErrorCode: '50126' })).toBe('failure');
    expect(outcomeOf({ ErrorNumber: undefined, ErrorCode: '0' })).toBe('success');
  });
});

describe('the recorded file holds only placeholders', () => {
  const text = readFileSync(new URL('./m365-recorded.ndjson', import.meta.url), 'utf8');
  const found = (pattern: RegExp) => [...new Set([...text.matchAll(pattern)].map((m) => m[0]))];

  /** Ids that are the same in every tenant: applications of Microsoft's, its own tenant. */
  const MICROSOFT = new Set([
    '00000000-0000-0000-0000-000000000000',
    '00000002-0000-0ff1-ce00-000000000000',
    '066f5d6b-de87-abbc-71e6-a681d09a3d11',
    '1690c5aa-925a-4d0e-836b-722c795bd0d0',
    '2e9eacb9-0c35-4b51-626d-53d5d84d3e43',
    '33b68b23-a6c2-4684-99a0-fa3832792226',
    '6dec647e-42c4-45a6-8f13-e8250d34e033',
    '766ef332-38e5-4cb4-920c-baa478e39fd9',
    '774a8455-3122-4fd5-90f1-c4d1a062ad91',
    '9199bf20-a13f-4107-85dc-02114787ef48',
    'c999ed3e-27ae-4cb3-b3a2-46b056af63d3',
    'f8cdef31-a31e-4b4a-93e4-5f571e91255a',
  ]);

  it('ids: the placeholders of the tests, or ids of Microsoft itself', () => {
    const ids = found(/[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}/gi).map((id) =>
      id.toLowerCase(),
    );
    expect(ids).toContain(TENANT_ID);
    expect(ids).not.toContain(CLIENT_ID);
    for (const id of ids) {
      if (!MICROSOFT.has(id)) expect(id).toMatch(/^00000000-0000-4000-8000-0{8}[0-9a-f]{4}$/);
    }
    expect(ids.filter((id) => MICROSOFT.has(id)).sort()).toEqual([...MICROSOFT].sort());
    // Ids written another way: 32 hexadecimal digits, a passport id, a SID.
    for (const id of found(/(?<![0-9a-z])[0-9a-f]{32}(?![0-9a-z])/gi)) {
      expect(id).toMatch(/^0{31}[0-9a-f]$/);
    }
    expect(found(/(?<![0-9A-Za-z])100[0-9A-F]{13}(?![0-9A-Za-z])/g)).toEqual(['1003200000000001']);
    expect(found(/S-1-5-21-[\d-]+/g)).toEqual(['S-1-5-21-1000000000-1000000000-1000000001-1001']);
  });

  it('addresses: documentation or loopback', () => {
    const versions = /(?<![\d./])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/g;
    expect(found(versions)).toEqual([]);
    const addresses = events(recordedRecords()).flatMap((e) => (e.srcIp ? [e.srcIp] : []));
    for (const address of addresses) expect(address).toMatch(/^(?:2001:db8::[0-9a-f]{1,2}|::1)$/);
    for (const address of found(/(?<![0-9a-z:])(?:[0-9a-f]{1,4}:){3,}[0-9a-f:]+/gi)) {
      expect(address).toMatch(/^2001:db8:/);
    }
    expect(
      found(/(?<![0-9a-z:])2[0-9a-f]{3}:[0-9a-f:]+/gi).every((a) => a.startsWith('2001:db8::')),
    ).toBe(true);
  });

  it('names: example domains, numbered people, subjects, messages and devices', () => {
    for (const address of found(/[\w.+-]+@[\w.-]+/g)) {
      expect(address).toMatch(
        /^(?:ana@example\.onmicrosoft\.com|user\d\d@example\.onmicrosoft\.com|person\d\d@example\.net|message\d\d@mail\.example\.com)$/,
      );
    }
    expect(found(/[\w-]+\.onmicrosoft\.com/g)).toEqual(['example.onmicrosoft.com']);
    for (const subject of found(/"Subject":"[^"]*"/g)) expect(subject).toMatch(/:"Subject \d\d"$/);
    for (const device of found(/DeviceName\\": \\"[^"\\]*/g))
      expect(device).toMatch(/"Phone \d\d$/);
    for (const server of found(/"OriginatingServer":"\w+/g)) expect(server).toMatch(/SERVER01$/);
  });

  it('mailbox ids, tokens and keys: padding and a number', () => {
    const PADDED = /^(?:RgAAAA|LgAAAA)?A+\d{4}={0,2}$/;
    const ID = /^00000000-0000-4000-8000-[0-9a-f]{12}$/;
    const valuesOf = (pattern: RegExp) => [...text.matchAll(pattern)].map((m) => m[1] ?? '');
    const mailbox = valuesOf(/"(?:Id|ImmutableId)":"([^"]*)"/g).filter((id) => !ID.test(id));
    const tokens = valuesOf(/"UniqueTokenId":"([^"]*)"/g).filter((id) => !ID.test(id));
    const phone = valuesOf(/Device(?:Token|Tag)\\": \\"([^"\\]*)/g);
    const passkey = valuesOf(/KeyIdentifier=([^,]*)/g);
    for (const values of [mailbox, tokens, phone, passkey]) {
      expect(values.length).toBeGreaterThan(0);
      for (const value of values) expect(value).toMatch(PADDED);
    }
  });
});
