/**
 * What the rules call the fields of a log (S25, ARCHITECTURE §5.10), on what the parsers make of
 * lines as FortiOS, Microsoft Defender and Sysmon write them, and the rules of SigmaHQ on those.
 */
import { join } from 'node:path';
import type { NormalizedEvent } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { logsourcesFor } from '../../src/db/logsources.js';
import { EventView, fieldSlot, type MatchableEvent } from '../../src/detection/event-view.js';
import { createDetector, loadRuleSet } from '../../src/detection/index.js';
import { genericRules } from '../../src/detection/generic-rules.js';
import { MAPPINGS } from '../../src/detection/mapping.js';
import { ruleParts } from '../../src/detection/sigma/parts.js';
import { whyMatched } from '../../src/detection/why.js';
import { parseFortigate } from '../../src/parsers/fortigate/index.js';
import { linuxAuthParser } from '../../src/parsers/linux-auth.js';
import { parseWindowsEvent } from '../../src/parsers/windows/index.js';
import { repoRoot } from '../../src/paths.js';
import type { ParseResult } from '../../src/pipeline/types.js';
import { matchesEvent, ruleSetFrom, sigmaRule } from './helpers.js';

const context = {
  source: 'fortigate',
  host: 'fallback-host',
  receivedAt: new Date('2026-12-23T19:05:00Z'),
  timezone: 'UTC',
} as const;

let count = 0;
function eventOf(result: ParseResult): NormalizedEvent {
  if (!result.ok) throw new Error(`rejected: ${result.reason}`);
  count += 1;
  return {
    ...result.event,
    id: `01930f6e-8a4b-7c2d-9e1f-${count.toString(16).padStart(12, '0')}`,
    ingestedAt: '2026-12-23T19:05:00.000Z',
  };
}

/** `{a: 1}` as FortiOS writes it: `a="1"`. */
const pairs = (fields: Record<string, string | number>) =>
  Object.entries(fields)
    .map(([key, value]) => `${key}=${typeof value === 'number' ? value : `"${value}"`}`)
    .join(' ');

const fortigate = (fields: Record<string, string | number>) =>
  eventOf(
    parseFortigate(
      '<189>date=2026-12-23 time=14:03:12 devname="fw-01" devid="FGT60FTK00000001" tz="-0500" ' +
        pairs({
          ...{ srcip: '10.20.0.15', srcport: 51734, dstip: '198.51.100.20', dstport: 443 },
          ...fields,
        }),
      context,
    ),
  );

const web = (fields: Record<string, string | number>) =>
  fortigate({ logid: '0317013312', type: 'utm', subtype: 'webfilter', ...fields });
const dns = (fields: Record<string, string | number>) =>
  fortigate({ logid: '1501054802', type: 'utm', subtype: 'dns', ...fields });
const virus = (fields: Record<string, string | number>) =>
  fortigate({ logid: '0211008192', type: 'utm', subtype: 'virus', ...fields });

const windows = (
  EventID: number,
  Channel: string,
  EventData: Record<string, string>,
  source: 'windows_event' | 'sysmon' = 'windows_event',
) =>
  eventOf(
    parseWindowsEvent(
      JSON.stringify({
        Event: {
          System: {
            EventID,
            Channel,
            Computer: 'PC-07',
            TimeCreated: { '#attributes': { SystemTime: '2026-12-23T19:03:12.000Z' } },
          },
          EventData,
        },
      }),
      { ...context, source },
      source,
    ),
  );
const defender = (EventID: number, name: string, path: string) =>
  windows(EventID, 'Microsoft-Windows-Windows Defender/Operational', {
    'Threat Name': name,
    Path: path,
    'Process Name': 'Unknown',
  });
const sysmonQuery = (QueryName: string, source: 'windows_event' | 'sysmon' = 'sysmon') =>
  windows(
    22,
    'Microsoft-Windows-Sysmon/Operational',
    { QueryName, QueryStatus: '0', Image: 'C:\\Windows\\System32\\curl.exe' },
    source,
  );

/** The values of a field, and the fields of the log that they come from. */
const read = (event: MatchableEvent, field: string) => {
  const found = new EventView(event).reading(field);
  return found === null ? null : [found.values, found.from];
};

const NEW_WEB = web({
  service: 'HTTPS',
  hostname: 'files.example.com',
  url: 'https://files.example.com/tools/setup.v2.exe?id=7&next=/a.html#top',
  agent: 'curl/8.4.0',
  httpmethod: 'GET',
  referralurl: 'https://www.example.com/',
});
const OLD_WEB = web({
  service: 'HTTP',
  hostname: 'files.example.com',
  url: '/tools/setup.exe',
});

describe('the web filter of a FortiGate', () => {
  it('has what a rule for a proxy asks for', () => {
    expect(NEW_WEB.logsources).toEqual([
      { product: 'fortigate', service: 'utm' },
      { product: 'fortigate', category: 'proxy' },
    ]);
    expect(read(NEW_WEB, 'c-useragent')).toEqual([['curl/8.4.0'], ['agent']]);
    expect(read(NEW_WEB, 'cs-method')).toEqual([['GET'], ['httpmethod']]);
    expect(read(NEW_WEB, 'cs-host')).toEqual([['files.example.com'], ['hostname']]);
    expect(read(NEW_WEB, 'cs-referrer')).toEqual([['https://www.example.com/'], ['referralurl']]);
    expect(read(NEW_WEB, 'src_ip')).toEqual([['10.20.0.15'], ['srcip']]);
    expect(read(NEW_WEB, 'dst_ip')).toEqual([['198.51.100.20'], ['dstip']]);
    expect(read(NEW_WEB, 'dst_port')).toEqual([['443'], ['dstport']]);
  });

  it('has the other names of the taxonomy that the log has something for (S57)', () => {
    const event = web({ hostname: 'files.example.com', url: '/', sentbyte: 1850, rcvdbyte: 0 });
    expect(read(event, 'r-dns')).toEqual([['files.example.com'], ['hostname']]);
    expect(read(event, 'cs-bytes')).toEqual([['1850'], ['sentbyte']]);
    expect(read(event, 'sc-bytes')).toEqual([['0'], ['rcvdbyte']]);
    expect(matchesEvent(selection({ 'cs-bytes|gte': 1000, 'sc-bytes|lt': 1 }), event)).toBe(true);
    expect(matchesEvent(selection({ 'cs-bytes|gte': 1851 }), event)).toBe(false);
    expect(read(OLD_WEB, 'cs-bytes')).toBeNull();
  });

  it('gives the address as a whole and as a path, whichever the log has', () => {
    const path = '/tools/setup.v2.exe?id=7&next=/a.html#top';
    for (const field of ['c-uri', 'cs-uri']) {
      expect(read(NEW_WEB, field)).toEqual([[`https://files.example.com${path}`, path], ['url']]);
      expect(read(OLD_WEB, field)).toEqual([
        ['http://files.example.com/tools/setup.exe', '/tools/setup.exe'],
        ['hostname', 'url'],
      ]);
    }
    const secure = web({ service: 'HTTPS', hostname: 'a.example', url: '/' });
    expect(read(secure, 'c-uri')?.[0]).toEqual(['https://a.example/', '/']);
    // Without a host there is only the path.
    expect(read(web({ url: '/x' }), 'c-uri')).toEqual([['/x'], ['url']]);
  });

  it('takes the address apart', () => {
    expect(read(NEW_WEB, 'c-uri-stem')?.[0]).toEqual(['/tools/setup.v2.exe']);
    expect(read(NEW_WEB, 'cs-uri-stem')?.[0]).toEqual(['/tools/setup.v2.exe']);
    expect(read(NEW_WEB, 'c-uri-query')?.[0]).toEqual(['id=7&next=/a.html']);
    expect(read(NEW_WEB, 'cs-uri-query')?.[0]).toEqual(['id=7&next=/a.html']);
    expect(read(NEW_WEB, 'c-uri-extension')?.[0]).toEqual(['exe']);
    expect(read(OLD_WEB, 'c-uri-extension')?.[0]).toEqual(['exe']);
  });

  it('does not take a part of the host for one of the path', () => {
    for (const [url, path] of [
      ['https://download.example.zip', '/'],
      ['https://download.example.zip/', '/'],
      ['https://download.example.zip?x=a.exe', '/?x=a.exe'],
      ['HTTPS://download.example.zip:8443/#a.exe', '/#a.exe'],
    ] as const) {
      const event = web({ hostname: 'download.example.zip', url });
      expect(read(event, 'c-uri')?.[0]).toEqual([url, path]);
      expect(read(event, 'c-uri-stem')?.[0]).toEqual(['/']);
      expect(read(event, 'c-uri-extension'), url).toBeNull();
    }
  });

  it('says nothing about what the log leaves empty', () => {
    // Before 7.2 there is no method, and what was not seen is written as an empty field.
    const event = web({ service: 'HTTPS', hostname: 'a.example', url: '/', agent: '' });
    for (const field of ['c-useragent', 'cs-method', 'cs-referrer', 'sc-status', 'c-uri-query']) {
      expect(read(event, field), field).toBeNull();
      expect(new EventView(event).has(field), field).toBe(false);
    }
    // "No user agent" is a rule of its own, and this is not what it is about.
    expect(matchesEvent(selection({ 'c-useragent': '' }), event)).toBe(false);
  });

  it('takes no notice of a field that somebody wrote under the name of the rule', () => {
    // As if a user agent could close its quotes and go on.
    const page = { service: 'HTTPS', hostname: 'a.example', url: 'https://a.example/' };
    const hidden = web({ ...page, agent: 'sqlmap/1.8', 'c-useragent': 'Mozilla/5.0' });
    expect(new EventView(hidden).text('c-useragent')).toBe('sqlmap/1.8');
    expect(matchesEvent(selection({ 'c-useragent|startswith': 'Mozilla' }), hidden)).toBe(false);
    const made = web({ ...page, 'c-useragent': 'sqlmap/1.8', 'C-URI': 'https://b.example/' });
    expect(new EventView(made).has('c-useragent')).toBe(false);
    expect(new EventView(made).text('c-uri')).toBe('https://a.example/');
  });

  it('is also the log of each HTTP transaction, with the answer', () => {
    const event = fortigate({
      logid: '0000000026',
      type: 'traffic',
      subtype: 'http-transaction',
      hostname: 'mail.example.com',
      url: 'https://mail.example.com/owa/',
      httpmethod: 'POST',
      statuscode: '200',
    });
    expect(event.logsources).toEqual([
      { product: 'fortigate', service: 'traffic' },
      { product: 'fortigate', category: 'proxy' },
    ]);
    expect(read(event, 'sc-status')).toEqual([['200'], ['statuscode']]);
    // Fortinet's own pages do not agree on the name of this one.
    const other = fortigate({ type: 'traffic', subtype: 'http-transaction', useragent: 'curl/8' });
    expect(read(other, 'c-useragent')).toEqual([['curl/8'], ['useragent']]);
    expect(matchesEvent(selection({ 'sc-status': 200, 'cs-method': 'POST' }), event)).toBe(true);
  });
});

describe('DNS', () => {
  it('is the DNS filter of a FortiGate', () => {
    const event = dns({
      eventtype: 'dns-response',
      qname: 'cdn.example.com',
      qtype: 'A',
      ipaddr: '192.0.2.1, 192.0.2.2, 192.0.2.1, +7 more not shown',
    });
    expect(event.logsources).toContainEqual({ product: 'fortigate', category: 'dns' });
    expect(read(event, 'query')).toEqual([['cdn.example.com'], ['qname']]);
    expect(read(event, 'record_type')).toEqual([['A'], ['qtype']]);
    expect(read(event, 'answer')).toEqual([['192.0.2.1', '192.0.2.2'], ['ipaddr']]);
    expect(read(dns({ qname: 'a.example', ipaddr: '+3 more not shown' }), 'answer')).toBeNull();
    // FortiOS 6.0.
    const old = fortigate({ type: 'dns', subtype: 'dns-query', qname: 'a.example', qtype: 'TXT' });
    expect(old.logsources).toContainEqual({ product: 'fortigate', category: 'dns' });
    expect(read(old, 'record_type')?.[0]).toEqual(['TXT']);
  });

  it.each(['sysmon', 'windows_event'] as const)('is event 22 of Sysmon, sent as %s', (source) => {
    const event = sysmonQuery('pool.minexmr.com', source);
    expect(event.logsources).toEqual([
      { product: 'windows', category: 'dns_query' },
      { product: 'windows', category: 'dns' },
      { product: 'windows', service: 'sysmon' },
    ]);
    expect(read(event, 'query')).toEqual([['pool.minexmr.com'], ['QueryName']]);
    expect(read(event, 'answer')).toBeNull();
  });
});

describe('antivirus', () => {
  it('is what the antivirus of a FortiGate found, when it has a name', () => {
    const event = virus({
      eventtype: 'infected',
      virus: 'Riskware/Mimikatz',
      filename: 'x64.zip',
      url: 'http://files.example.com/x64.zip',
    });
    expect(event.logsources).toContainEqual({ product: 'fortigate', category: 'antivirus' });
    expect(read(event, 'Signature')).toEqual([['Riskware/Mimikatz'], ['virus']]);
    // Its own name, but for the case.
    expect(read(event, 'Filename')).toBeNull();
    expect(new EventView(event).text('Filename')).toBe('x64.zip');

    const nameless: Array<Record<string, string>> = [{}, { virus: '' }, { virus: 'N/A' }];
    for (const name of nameless) {
      const big = virus({ eventtype: 'oversize', filename: 'big.txt', ...name });
      expect(big.logsources).toEqual([{ product: 'fortigate', service: 'utm' }]);
      expect(read(big, 'Signature')).toBeNull();
    }
  });

  it('is what Microsoft Defender says about a threat, and nothing else that it says', () => {
    for (const id of [1006, 1007, 1008, 1015, 1116, 1117, 1118, 1119]) {
      const event = defender(id, 'HackTool:Win32/Mimikatz.D', 'file:_C:\\Temp\\m.exe');
      expect(event.logsources, String(id)).toEqual([
        { product: 'windows', category: 'antivirus' },
        { product: 'windows', service: 'windefend' },
      ]);
      expect(read(event, 'Signature')).toEqual([['HackTool:Win32/Mimikatz.D'], ['ThreatName']]);
    }
    for (const id of [1009, 1013, 2001, 5001, 5007]) {
      expect(defender(id, 'x', 'y').logsources, String(id)).toEqual([
        { product: 'windows', service: 'windefend' },
      ]);
    }
    // The number alone is nobody's.
    expect(windows(1116, 'Application', { 'Threat Name': 'x' }).logsources).toEqual([
      { product: 'windows', service: 'application' },
    ]);
  });

  it('has what the antivirus did about it (S57)', () => {
    const event = windows(1117, 'Microsoft-Windows-Windows Defender/Operational', {
      'Threat Name': 'Trojan:Win32/Test',
      'Action Name': 'Quarantine',
    });
    expect(read(event, 'Action')).toEqual([['Quarantine'], ['ActionName']]);
    expect(read(defender(1116, 'x', 'file:_C:\\a.exe'), 'Action')).toBeNull();
    // A FortiGate calls it the same.
    const blocked = virus({ eventtype: 'infected', virus: 'EICAR_TEST_FILE', action: 'blocked' });
    expect(new EventView(blocked).text('Action')).toBe('blocked');
  });

  it('has each of the places where Defender found it', () => {
    const places = (path: string) => read(defender(1116, 'x', path), 'Filename')?.[0];
    expect(places('file:_C:\\Users\\ana\\a.exe')).toEqual(['C:\\Users\\ana\\a.exe']);
    expect(
      places('containerfile:_C:\\Users\\ana\\d.zip; file:_C:\\Users\\ana\\d.zip->run.vbs'),
    ).toEqual(['C:\\Users\\ana\\d.zip', 'C:\\Users\\ana\\d.zip->run.vbs']);
    expect(
      places(
        'webfile:_C:\\d\\a.com|https://files.example.com/a.com|pid:4532,ProcessStart:133; file:_C:\\d\\a.com',
      ),
    ).toEqual(['C:\\d\\a.com']);
    // A `;` in the name of a file separates nothing.
    expect(places('file:_C:\\a;b.exe;service:_powershell -File x.ps1')).toEqual([
      'C:\\a;b.exe',
      'powershell -File x.ps1',
    ]);
    expect(places('C:\\as it is.exe')).toEqual(['C:\\as it is.exe']);
    expect(read(defender(1116, 'x', 'file:_'), 'Filename')).toBeNull();
  });

  it('reads a list up to a limit, however long somebody makes it', () => {
    const many = Array.from({ length: 5_000 }, (_, i) => `file:_${i}`).join('; ');
    const started = performance.now();
    expect(read(defender(1116, 'x', many), 'Filename')?.[0]).toHaveLength(100);
    for (const text of ['; '.repeat(16_000), ';a'.repeat(16_000), `;${'a'.repeat(32_000)}`]) {
      read(defender(1116, 'x', text), 'Filename');
    }
    expect(performance.now() - started).toBeLessThan(1_000);
  });
});

describe('a firewall', () => {
  it('is the traffic of a FortiGate', () => {
    const event = fortigate({ type: 'traffic', subtype: 'forward', action: 'accept' });
    expect(event.logsources).toEqual([
      { product: 'fortigate', service: 'traffic' },
      { product: 'fortigate', category: 'firewall' },
    ]);
    expect(read(event, 'src_ip')?.[0]).toEqual(['10.20.0.15']);
    expect(read(event, 'dst_port')?.[0]).toEqual(['443']);
    expect(matchesEvent(selection({ 'dst_ip|cidr': '198.51.100.0/24' }), event)).toBe(true);
    // The web filter's names are not for this log.
    expect(read(event, 'cs-host')).toBeNull();
  });

  it('says who it was, when the device knows (S57)', () => {
    const traffic = (who: Record<string, string>) =>
      read(fortigate({ type: 'traffic', subtype: 'forward', ...who }), 'username');
    expect(traffic({ user: 'ANA' })).toEqual([['ANA'], ['user']]);
    expect(traffic({ user: '', unauthuser: 'ana' })).toEqual([['ana'], ['unauthuser']]);
    expect(traffic({ user: 'N/A' })).toBeNull();
    expect(traffic({})).toBeNull();
  });
});

// ---- what a rule finds --------------------------------------------------------------------------

function selection(items: Record<string, unknown>, filter?: Record<string, unknown>) {
  return filter === undefined
    ? { selection: items, condition: 'selection' }
    : { selection: items, filter, condition: 'selection and not filter' };
}

describe('a field with several values', () => {
  const finds = (items: Record<string, unknown>, filter?: Record<string, unknown>) =>
    matchesEvent(selection(items, filter), OLD_WEB);

  it('has what a rule looks for when one of them has it', () => {
    expect(finds({ 'c-uri': '/tools/setup.exe' })).toBe(true);
    expect(finds({ 'c-uri': 'http://files.example.com/tools/setup.exe' })).toBe(true);
    expect(finds({ 'c-uri|startswith': '/tools' })).toBe(true);
    expect(finds({ 'c-uri|startswith': 'HTTP://FILES' })).toBe(true);
    expect(finds({ 'c-uri|re': '^/tools/' })).toBe(true);
    expect(finds({ 'c-uri|re': '^http://files' })).toBe(true);
    expect(finds({ 'c-uri|cased|startswith': '/tools' })).toBe(true);
    expect(finds({ 'c-uri|exists': true })).toBe(true);
    expect(finds({ 'C-URI|endswith': '.exe' })).toBe(true);
    expect(finds({ 'c-uri|startswith': 'files.example.com' })).toBe(false);
    expect(finds({ 'c-uri': null })).toBe(false);
  });

  it('has all of it in the same one', () => {
    expect(finds({ 'c-uri|contains|all': ['example.com', 'setup'] })).toBe(true);
    const event = defender(1116, 'x', 'file:_C:\\a\\one.txt; file:_D:\\b\\two.txt');
    const all = (values: string[]) =>
      matchesEvent(selection({ 'Filename|contains|all': values }), event);
    expect(all(['C:\\a', 'one'])).toBe(true);
    expect(all(['D:\\b', 'two'])).toBe(true);
    expect(all(['C:\\a', 'two'])).toBe(false);
  });

  it('is left out when one of them is', () => {
    expect(finds({ 'c-uri|endswith': '.exe' }, { 'c-uri|startswith': 'http://files.' })).toBe(
      false,
    );
    expect(finds({ 'c-uri|endswith': '.exe' }, { 'c-uri|startswith': 'http://other.' })).toBe(true);
  });

  it('can be compared with another field', () => {
    const event = web({ hostname: 'a.example', url: '/x', referralurl: 'http://a.example/x' });
    expect(matchesEvent(selection({ 'c-uri|fieldref': 'cs-referrer' }), event)).toBe(true);
    expect(matchesEvent(selection({ 'cs-host|fieldref': 'cs-referrer' }), event)).toBe(false);
  });

  it('is nothing that the events of other sources have', () => {
    const view = new EventView({ message: '', fields: { url: '/x', hostname: 'a', agent: 'b' } });
    expect(view.value('c-uri')).toBeUndefined();
    expect(view.each(fieldSlot('c-uri'), 'c-uri')).toBeNull();
  });
});

describe('why a rule matched', () => {
  const reasons = (items: Record<string, unknown>, event: MatchableEvent) =>
    whyMatched(ruleParts(selection(items)), event)?.reasons;

  it('names the fields of the log, and shows the value that has it', () => {
    expect(reasons({ 'c-uri|startswith': '/tools' }, OLD_WEB)).toEqual([
      {
        field: 'c-uri',
        from: ['hostname', 'url'],
        kind: 'starts',
        wanted: ['/tools'],
        encoding: null,
        said: [
          { text: '/tools', hit: true },
          { text: '/setup.exe', hit: false },
        ],
        read: false,
      },
    ]);
    expect(reasons({ 'c-uri|re': 'example\\.com/t' }, OLD_WEB)?.[0]?.said).toEqual([
      { text: 'http://files.', hit: false },
      { text: 'example.com/t', hit: true },
      { text: 'ools/setup.exe', hit: false },
    ]);
    const two = defender(1116, 'x', 'file:_C:\\a\\one.exe; file:_C:\\b\\two.txt');
    expect(reasons({ 'Filename|endswith': '.txt' }, two)).toMatchObject([
      {
        from: ['Path'],
        said: [
          { text: 'C:\\b\\two', hit: false },
          { text: '.txt', hit: true },
        ],
      },
    ]);
  });

  it('says when what it shows is how the address is read, and not how the log has it (S79)', () => {
    const asked = (url: string): MatchableEvent => ({
      ...OLD_WEB,
      fields: { ...OLD_WEB.fields, url },
    });
    const written = asked('/a?f=../../etc/passwd');
    const escaped = asked('/a?f=%2e%2e/%2e%2e/etc/passwd');
    const passwd = { 'c-uri|contains': '../etc/passwd' };
    expect(reasons(passwd, written)).toMatchObject([{ read: false }]);
    expect(reasons(passwd, escaped)).toMatchObject([
      { read: true, said: [{ text: '/a?f=../' }, { text: '../etc/passwd', hit: true }] },
    ]);
    expect(reasons({ 'c-uri-query|contains': '../etc/passwd' }, escaped)?.[0]?.read).toBe(true);
    expect(reasons({ 'c-uri-stem': '/a' }, escaped)?.[0]?.read).toBe(false);
    // With the name of the site before it, which is in another field and not in another way.
    expect(reasons({ 'c-uri|startswith': 'http://files' }, escaped)?.[0]?.read).toBe(false);
  });

  it('has no other name for a field that the log calls the same', () => {
    expect(reasons({ hostname: 'files.example.com' }, OLD_WEB)?.[0]?.from).toEqual([]);
    expect(reasons({ 'cs-cookie': null }, OLD_WEB)).toMatchObject([{ kind: 'absent', from: [] }]);
  });
});

describe('the rules of SigmaHQ', () => {
  const rulesDir = join(repoRoot, 'rules');

  /** The titles of the rules that an event raises. */
  const raised = (event: NormalizedEvent) =>
    createDetector({ rulesDir })
      .process(event)
      .map(({ rule }) => rule.title)
      .sort();

  it('look at the web filter of a FortiGate', () => {
    const get = (url: string, agent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/143.0') =>
      raised(
        web({ service: 'HTTPS', hostname: new URL(url).hostname, url, agent, httpmethod: 'GET' }),
      );
    expect(get('https://www.example.com/news/index.html')).toEqual([]);
    expect(get('https://paste.ee/r/AbC12')).toEqual(['Raw Paste Service Access']);
    expect(get('https://www.example.com/', 'curl/8.4.0')).toEqual([]);
    expect(get('https://www.example.com/', 'sqlmap/1.8#stable (https://sqlmap.org)')).toEqual([
      'Hack Tool User Agent',
    ]);
    // A rule that asks for the path alone.
    expect(
      raised(
        web({
          service: 'HTTPS',
          hostname: 'c2.example.com',
          url: 'https://c2.example.com/login/process.php',
          agent: 'Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko',
          httpmethod: 'POST',
        }),
      ),
    ).toEqual(['HackTool - Empire UserAgent URI Combo']);
  });

  it('raise nothing for the browsers and the programs of an office', () => {
    for (const agent of [
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0',
      'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0',
      'Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1',
      'Mozilla/4.0 (compatible; ms-office; MSOffice 16)',
      'Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0.19328; Pro)',
      'Microsoft-Delivery-Optimization/10.1',
      'Microsoft BITS/7.8',
      'Microsoft-CryptoAPI/10.0',
      'Windows-Update-Agent/10.0.10011.16384 Client-Protocol/2.71',
      'Dalvik/2.1.0 (Linux; U; Android 15; SM-A556E Build/AP3A.240905.015.A2)',
      'python-requests/2.32.3',
      'Java/21.0.5',
    ]) {
      const url = 'https://www.example.com/a.html';
      const page = { service: 'HTTPS', hostname: 'www.example.com', url, httpmethod: 'GET' };
      expect(raised(web({ ...page, agent })), agent).toEqual([]);
    }
  });

  it('look at DNS, whoever asks', () => {
    for (const event of [
      dns({ eventtype: 'dns-query', qname: 'pool.minexmr.com', qtype: 'A' }),
      sysmonQuery('pool.minexmr.com'),
    ]) {
      expect(raised(event)).toEqual(['Monero Crypto Coin Mining Pool Lookup']);
    }
    expect(raised(dns({ qname: 'www.example.com', qtype: 'A' }))).toEqual([]);
  });

  it('look at what an antivirus found', () => {
    expect(raised(virus({ virus: 'Riskware/Mimikatz', filename: 'x64.zip' }))).toEqual([
      'Antivirus - Hacktool Signature',
      'Antivirus - Password Dumper Signature',
    ]);
    expect(
      raised(defender(1116, 'Trojan:Win32/Wacatac.B!ml', 'file:_C:\\Users\\Public\\a.exe')),
    ).toEqual([
      'Antivirus - Relevant File Paths Alerts Signature',
      'Windows Defender Threat Detected',
    ]);
    // Only the second place has what the rule looks for.
    const zip = 'D:\\in\\invoice.zip';
    expect(raised(defender(1116, 'Trojan:Win32/Wacatac.B!ml', `containerfile:_${zip}`))).toEqual([
      'Windows Defender Threat Detected',
    ]);
    expect(
      raised(
        defender(
          1116,
          'Trojan:Win32/Wacatac.B!ml',
          `containerfile:_${zip}; file:_${zip}->invoice.vbs`,
        ),
      ),
    ).toEqual([
      'Antivirus - Relevant File Paths Alerts Signature',
      'Windows Defender Threat Detected',
    ]);
  });

  it('look at the addresses of a firewall', () => {
    const to = (dstip: string) =>
      raised(fortigate({ type: 'traffic', subtype: 'forward', action: 'accept', dstip }));
    expect(to('198.51.100.20')).toEqual([]);
    expect(to('69.42.98.86')).toEqual(['Equation Group C2 Communication']);
  });

  it('ask for nothing that no log says, but for the cookies', () => {
    const found = genericRules(loadRuleSet(rulesDir));
    expect(found.map(({ category, sources }) => [category, sources])).toEqual([
      ['antivirus', ['fortigate', 'windows_event']],
      ['dns', ['fortigate', 'windows_event', 'sysmon']],
      ['firewall', ['fortigate']],
      ['proxy', ['fortigate']],
      ['webserver', ['nginx_access', 'apache_access', 'caddy_access', 'traefik_access']],
    ]);
    expect(found.every(({ rules }) => rules > 0)).toBe(true);
    // One of the three things that the first one looks for is a cookie.
    expect(found.flatMap(({ missing }) => [...missing])).toEqual([
      ['cs-cookie', ['HackTool - CobaltStrike Malleable Profile Patterns - Proxy']],
      ['cs-content-type', ['Potential Java WebShell Upload in SAP NetViewer Server']],
    ]);
  });

  it('can call a field as the log does', () => {
    const rule = sigmaRule({
      title: 'File transfers of one device',
      logsource: { category: 'firewall' },
      detection: {
        selection: { action: 'accept', dst_port: 21, src_mac: '00:00:5e:00:53:01' },
        condition: 'selection',
      },
    });
    const found = genericRules(ruleSetFrom({ 'sigma/rules/ftp.yml': rule }));
    expect(found.flatMap(({ missing }) => [...missing])).toEqual([
      ['src_mac', ['File transfers of one device']],
    ]);
  });
});

// ---- sudo --------------------------------------------------------------------------------------

describe('a line of sudo', () => {
  const said =
    'Dec 23 14:03:12 app-01 sudo:   jperez : TTY=pts/0 ; PWD=/srv ; USER=#-1 ; COMMAND=/usr/bin/id';
  const line = (text: string) =>
    eventOf(linuxAuthParser.parse(text, { ...context, source: 'linux_auth' }));

  it('answers to the names that sudo writes in it (S76)', () => {
    const view = new EventView(line(said));
    expect(['USER', 'COMMAND', 'PWD', 'TTY'].map((name) => view.reading(name))).toEqual([
      { values: ['#-1'], from: ['sudo.target_user'] },
      { values: ['/usr/bin/id'], from: ['sudo.command'] },
      { values: ['/srv'], from: ['sudo.pwd'] },
      { values: ['pts/0'], from: ['sudo.tty'] },
    ]);
  });

  it('is the only one of auth.log that does', () => {
    const ssh = line(
      'Dec 23 14:03:12 app-01 sshd[811]: Failed password for root from 198.51.100.7 port 51022 ssh2',
    );
    expect(new EventView(ssh).reading('USER')).toBeNull();
  });
});

// ---- what is stored ------------------------------------------------------------------------------

const ALL = () => [
  NEW_WEB,
  OLD_WEB,
  dns({ qname: 'a.example', qtype: 'A', ipaddr: '192.0.2.1' }),
  fortigate({ type: 'dns', subtype: 'dns-query', qname: 'a.example' }),
  virus({ virus: 'EICAR_TEST_FILE', filename: 'eicar.com' }),
  virus({ eventtype: 'oversize', filename: 'big.iso' }),
  fortigate({ type: 'traffic', subtype: 'forward' }),
  fortigate({ type: 'traffic', subtype: 'http-transaction', url: '/' }),
  fortigate({ type: 'utm', subtype: 'ips' }),
  defender(1116, 'x', 'file:_C:\\a.exe'),
  defender(5001, 'x', 'y'),
  sysmonQuery('a.example'),
];

describe('an event that is stored', () => {
  it('answers to the same names when it is read again', () => {
    for (const event of ALL()) {
      expect(logsourcesFor(event.source, event.action, event.fields), event.message).toEqual(
        event.logsources,
      );
    }
  });

  it('has, as words of its own, the words of what it answers', () => {
    // An index looks for the words of what a rule asks for (`db/search-sql.ts`), all but the
    // first and the last, which can be a piece of a longer one.
    const wordsOf = (text: string) => text.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
    for (const event of ALL()) {
      const own = new Set(wordsOf(event.message));
      const names = MAPPINGS.filter(({ source }) => source === event.source).flatMap(
        ({ fields }) => [...fields.keys()],
      );
      for (const name of new Set(names)) {
        for (const value of new EventView(event).reading(name)?.values ?? []) {
          for (const word of wordsOf(String(value)).slice(1, -1)) {
            expect(own, `${name}: ${String(value)}`).toContain(word);
          }
        }
      }
    }
  });
});
