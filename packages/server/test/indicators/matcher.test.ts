/** What an event says when it has something of a list (S27, ARCHITECTURE §5.13). */
import { THREAT_FIELDS, type NormalizedEvent } from '@centinela/shared';
import { describe, expect, it, vi } from 'vitest';
import { IndicatorFilter } from '../../src/indicators/filter.js';
import { createIndicatorMatcher, type ListedValue } from '../../src/indicators/matcher.js';
import { valuesOf } from '../../src/indicators/values.js';

const TS = '2026-12-24T12:00:00.000Z';
let made = 0;

const event = (over: Partial<NormalizedEvent> = {}): NormalizedEvent => {
  made += 1;
  return {
    id: `0197a000-0000-7000-8000-${String(made).padStart(12, '0')}`,
    ts: TS,
    ingestedAt: TS,
    source: 'sysmon',
    host: 'ws-01',
    logsources: [{ product: 'windows', category: 'process_creation' }],
    category: 'process',
    action: 'process_start',
    outcome: 'success',
    message: 'a line',
    ...over,
    fields: { ...over.fields },
  };
};

const HASH = 'ab'.repeat(32);
const LISTED: ListedValue[] = [
  { kind: 'address', value: '81.2.69.0/24', list: 'Networks' },
  { kind: 'address', value: '81.2.69.142', list: 'Bots' },
  { kind: 'address', value: '81.2.69.142', list: 'Another' },
  { kind: 'domain', value: 'evil.example', list: 'Names' },
  { kind: 'file', value: HASH, list: 'Files' },
];

/** A matcher with these lists, that counts how many times they are asked. */
function matcherWith(listed: readonly ListedValue[] = LISTED) {
  const read = vi.fn((values: readonly { kind: string; value: string }[]) =>
    Promise.resolve(
      listed.filter((one) =>
        values.some(({ kind, value }) => kind === one.kind && value === one.value),
      ),
    ),
  );
  const count = vi.fn(() => Promise.resolve());
  const onError = vi.fn();
  const matcher = createIndicatorMatcher({ read, count, onError });
  const filter = new IndicatorFilter();
  for (const one of LISTED) filter.add(one);
  matcher.use(filter);
  return { matcher, read, count, onError };
}

const said = ({ fields }: NormalizedEvent) =>
  Object.values(THREAT_FIELDS).map((field) => fields[field]);

describe('an event', () => {
  it('that has nothing of a list is as it was, and nobody is asked', async () => {
    const { matcher, read, count } = matcherWith();
    const one = event({ srcIp: '93.184.216.34' });
    const before = structuredClone(one);
    await matcher.complete([one]);
    expect(one).toEqual(before);
    expect(read).not.toHaveBeenCalled();
    expect(count).not.toHaveBeenCalled();
  });

  it('says what it has, where, and in which lists', async () => {
    const { matcher, count } = matcherWith();
    const one = event({ srcIp: '81.2.69.142' });
    await matcher.complete([one]);
    // The address itself says more than its network.
    expect(said(one)).toEqual(['81.2.69.142', 'address', 'Another, Bots', 'source.ip']);
    expect(one.logsources).toContainEqual({ category: 'threat_indicator' });
    expect(count).toHaveBeenCalledWith([
      { list: 'Another', times: 1, last: TS },
      { list: 'Bots', times: 1, last: TS },
    ]);
  });

  it('says the network when it is what the list has', async () => {
    const { matcher } = matcherWith();
    const one = event({ fields: { 'destination.ip': '81.2.69.7' }, srcIp: '10.0.0.5' });
    await matcher.complete([one]);
    expect(said(one)).toEqual(['81.2.69.0/24', 'address', 'Networks', 'destination.ip']);
  });

  it('says first what matters most: a file, a name, where it goes and who asked', async () => {
    const { matcher } = matcherWith();
    const all = {
      Hashes: `MD5=${'cd'.repeat(16)},SHA256=${HASH.toUpperCase()},IMPHASH=${'0'.repeat(32)}`,
      'dns.question.name': 'www.Evil.example',
      'destination.ip': '81.2.69.7',
    };
    const [file, name, address] = [
      event({ fields: all, srcIp: '81.2.69.142' }),
      event({ fields: { ...all, Hashes: '-' }, srcIp: '81.2.69.142' }),
      event({ fields: { 'destination.ip': '81.2.69.7' }, srcIp: '81.2.69.142' }),
    ];
    await matcher.complete([file, name, address]);
    expect(said(file)).toEqual([HASH, 'file', 'Files', 'Hashes']);
    expect(said(name)).toEqual(['evil.example', 'domain', 'Names', 'dns.question.name']);
    expect(said(address)).toEqual(['81.2.69.0/24', 'address', 'Networks', 'destination.ip']);
  });

  it('reads what a name led to', () => {
    const results = 'type:  5 cdn.evil.example;::ffff:81.2.69.142;2a02:6b8::1;-;';
    const one = event({ fields: { 'dns.question.name': 'good.example', QueryResults: results } });
    expect(valuesOf(one)).toEqual([
      { kind: 'domain', value: 'good.example', field: 'dns.question.name' },
      { kind: 'domain', value: 'cdn.evil.example', field: 'QueryResults' },
      { kind: 'address', value: '81.2.69.142', field: 'QueryResults' },
      { kind: 'address', value: '2a02:6b8::1', field: 'QueryResults' },
    ]);
  });

  it('has the hashes of its file, and not the one of what the program imports', () => {
    const [md5, sha256, imports] = ['ab'.repeat(16), 'cd'.repeat(32), 'ef'.repeat(16)];
    const Hashes = `MD5=${md5.toUpperCase()},SHA256=${sha256},IMPHASH=${imports}`;
    expect(valuesOf(event({ fields: { Hashes } }))).toEqual([
      { kind: 'file', value: md5, field: 'Hashes' },
      { kind: 'file', value: sha256, field: 'Hashes' },
    ]);
    // What the antivirus of a FortiGate says has no name before it.
    expect(valuesOf(event({ fields: { analyticscksum: sha256 } }))).toEqual([
      { kind: 'file', value: sha256, field: 'analyticscksum' },
    ]);
  });

  it('cannot say of itself that it is in a list', async () => {
    const { matcher } = matcherWith();
    const one = event({ fields: { [THREAT_FIELDS.value]: 'x', [THREAT_FIELDS.list]: 'Mine' } });
    await matcher.complete([one]);
    expect(said(one)).toEqual([undefined, undefined, undefined, undefined]);
  });
});

describe('the lists', () => {
  it('are asked once for a whole batch', async () => {
    const { matcher, read, count } = matcherWith();
    const batch = Array.from({ length: 500 }, () => event({ srcIp: '81.2.69.142' }));
    await matcher.complete(batch);
    expect(read).toHaveBeenCalledTimes(1);
    expect(count).toHaveBeenCalledTimes(1);
    expect(batch.every(({ fields }) => fields[THREAT_FIELDS.list] === 'Another, Bots')).toBe(true);
  });

  it('decide: one whose date has passed, or that is off, is as if it were not there', async () => {
    const { matcher } = matcherWith(LISTED.filter(({ list }) => list === 'Networks'));
    const one = event({ srcIp: '81.2.69.142' });
    await matcher.complete([one]);
    expect(said(one)).toEqual(['81.2.69.0/24', 'address', 'Networks', 'source.ip']);
    const { matcher: none } = matcherWith([]);
    const other = event({ srcIp: '81.2.69.142' });
    await none.complete([other]);
    expect(said(other)).toEqual([undefined, undefined, undefined, undefined]);
    expect(other.logsources).toHaveLength(1);
  });

  it('that cannot be asked do not hide what an event has', async () => {
    const { matcher, read, onError } = matcherWith();
    read.mockRejectedValueOnce(new Error('no database'));
    const one = event({ srcIp: '81.2.69.142' });
    await matcher.complete([one]);
    expect(said(one)).toEqual(['81.2.69.142', 'address', undefined, 'source.ip']);
    expect(one.logsources).toContainEqual({ category: 'threat_indicator' });
    expect(onError).toHaveBeenCalledTimes(1);
  });

  it('that cannot be counted change nothing of what an event says', async () => {
    const { matcher, count, onError } = matcherWith();
    count.mockRejectedValueOnce(new Error('no database'));
    const one = event({ srcIp: '81.2.69.142' });
    await matcher.complete([one]);
    expect(said(one)).toEqual(['81.2.69.142', 'address', 'Another, Bots', 'source.ip']);
    expect(onError).toHaveBeenCalledTimes(1);
  });
});
