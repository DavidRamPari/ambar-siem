/**
 * What the programs themselves write (promises review). The lines of `test/parsers/recorded/`
 * that this file reads were written on 28 December 2026 by OpenSSH 9.6p1, sudo 1.9.15p5,
 * useradd, usermod and gpasswd 4.13, cron 3.0pl1 and rsyslog 8.2312 as Ubuntu 24.04 has them,
 * and by nginx 1.24.0, Apache 2.4.58, Caddy 2.10.2 and Traefik 3.8.3 in front of a site, while
 * somebody did to that machine what each rule of Ámbar looks for, and then what an office does
 * on an ordinary day (`scripts/captures/README.md` says how). No line of them was written by
 * us, so a rule that is raised here has been seen with the program that it is about. The same
 * holds for the 32 records that a tenant of Microsoft 365 sent to the lab (S17), for the events
 * that SigmaHQ recorded from a Windows for the samples of its rules, for the ones that a Windows
 * Server 2025 of the lab sent (S82), and for the ones that somebody else recorded and published
 * of a Windows that was given wrong passwords by SSH (S83), of a domain that was attacked (S85)
 * and of tenants of Microsoft 365, a FortiGate and two MikroTik (S88), which are read too.
 * `docs/PROOF.md` names these tests, and its table of rules has to agree with `SEEN`
 * (`test/samples/seen-rules.ts`), which `test/proof.test.ts` holds it to.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Alert, IndicatorKind, NormalizedEvent, SourceType } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createDetector, engineOf, loadRuleSet } from '../../src/detection/index.js';
import { readRegressionSamples } from '../../src/detection/regression.js';
import { IndicatorFilter } from '../../src/indicators/filter.js';
import { createIndicatorMatcher } from '../../src/indicators/matcher.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import { createMemoryAlertSink } from '../../src/pipeline/memory-sink.js';
import { attackRecords, envelope, recordedRecords } from '../connectors/m365-records.js';
import {
  AUTH,
  FORTIGATE_VPN,
  KERBEROS_MANY,
  KERBEROS_ONE,
  LOCAL_GROUPS,
  MIKROTIK,
  REMOTE_DESKTOP,
  SEEN,
  SIGMAHQ_SAMPLES,
  TENANT,
  TENANTS_ATTACKED,
  WEB_SERVERS,
  WINDOWS_SSH,
  WINDOWS_TRIED,
  WINDOWS_TRIED_SSH,
} from '../samples/seen-rules.js';

const RECORDED = join(import.meta.dirname, '../parsers/recorded');
const RULES_DIR = join(repoRoot, 'rules');
/** Ámbar got them some minutes after they were written. */
const RECEIVED_AT = new Date('2026-12-28T06:00:00Z');

/** The lines of a file, as whoever sends them has them. */
function linesOf(file: string): string[] {
  switch (file) {
    case TENANT:
      return recordedRecords().map((record) => envelope(record));
    case TENANTS_ATTACKED:
      return attackRecords().map((record) => envelope(record));
    case SIGMAHQ_SAMPLES:
      return readRegressionSamples(RULES_DIR).map((sample) => JSON.stringify(sample.object));
    default: {
      const path = file === WINDOWS_SSH ? join(repoRoot, file) : join(RECORDED, file);
      return readFileSync(path, 'utf8').trimEnd().split('\n');
    }
  }
}

/** A file as `npm run ingest` takes it: every line an event, in the order of their times. */
function eventsOf(file: string, source: SourceType): NormalizedEvent[] {
  const parser = createParserRegistry().get(source);
  if (!parser) throw new Error(`no parser for ${source}`);
  const lines = linesOf(file);
  const events = lines.map((line, i) => {
    const parsed = parser.parse(line, {
      source,
      host: 'host01',
      receivedAt: RECEIVED_AT,
      timezone: 'UTC',
    });
    if (!parsed.ok) throw new Error(`${file}: ${parsed.reason}: ${line.slice(0, 160)}`);
    const id = `01930f6e-8a4b-7c2d-9e1f-${i.toString(16).padStart(12, '0')}`;
    return { ...parsed.event, id, ingestedAt: RECEIVED_AT.toISOString() };
  });
  return events.sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts));
}

const fileName = (path: string) =>
  path
    .split('/')
    .pop()
    ?.replace(/\.yml$/, '') ?? path;

interface Raised {
  /** `level name`, sorted: the name of a rule of Ámbar, or the file of one of SigmaHQ. */
  alerts: string[];
  /** The alerts of one rule, by that name. */
  of: (name: string) => Alert[];
}

const raised = new Map<string, Promise<Raised>>();

/** The alerts that a file raises, with every rule and correlation, as a server would. */
function raisedBy(file: string, source: SourceType): Promise<Raised> {
  const known = raised.get(file);
  if (known) return known;
  const run = (async () => {
    const events = eventsOf(file, source);
    const detector = createDetector({ rulesDir: RULES_DIR });
    const sink = createMemoryAlertSink({ now: () => RECEIVED_AT });
    const candidates = events.flatMap((event) => detector.process(event));
    const last = events.at(-1);
    if (last) candidates.push(...detector.flush(new Date(last.ts)));
    await sink.upsert(candidates);
    const nameOf = new Map(
      detector.rules().map((rule) => [rule.id, rule.name ?? fileName(rule.path)]),
    );
    const named = sink.list().map((alert) => ({ alert, name: nameOf.get(alert.ruleId) ?? '' }));
    return {
      alerts: named.map(({ alert, name }) => `${alert.level} ${name}`).sort(),
      of: (name: string) => named.filter((one) => one.name === name).map(({ alert }) => alert),
    };
  })();
  raised.set(file, run);
  return run;
}

/**
 * How many lines of a file one of Ámbar's own rules matches, alone. A rule that a correlation
 * counts raises no alert of its own, so its alerts do not say whether it matched.
 */
function matchesOf(rule: string, file: string, source: SourceType): number {
  const engine = engineOf(loadRuleSet(RULES_DIR), (meta) => meta.name === rule);
  return eventsOf(file, source).flatMap((event) => engine.process(event)).length;
}

/** What a list of threats has of what those programs wrote, for each rule about one. */
const LISTED: Record<string, { kind: IndicatorKind; value: string }> = {
  // The address that got in after twelve wrong passwords.
  'centinela-threat-indicator-sign-in': { kind: 'address', value: '203.0.113.1' },
  // Where a script that wscript.exe ran took a file from.
  'centinela-threat-indicator-connection': { kind: 'address', value: '185.199.111.133' },
  // The name above the one that AnyDesk asked for, boot.net.anydesk.com.
  'centinela-threat-indicator-domain': { kind: 'domain', value: 'anydesk.com' },
  // A copy of NetExec, which tries passwords and runs commands on other machines.
  'centinela-threat-indicator-file': {
    kind: 'file',
    value: 'b42cb4f7c7f085403e2e4fa58df1f5e781807bc13021ea982ba0ecea3e97352f',
  },
};

/**
 * The lines of a file that raise each rule about a list of threats, when a list has one
 * thing: the events say what they have of the list before the rules look at them (S27).
 */
async function listed(
  file: string,
  source: SourceType,
  what: { kind: IndicatorKind; value: string },
) {
  const events = eventsOf(file, source);
  const entry = { ...what, list: 'Bots' };
  const matcher = createIndicatorMatcher({
    read: () => Promise.resolve([entry]),
    count: () => Promise.resolve(),
    onError: (err) => {
      throw err;
    },
  });
  const filter = new IndicatorFilter();
  filter.add(entry);
  matcher.use(filter);
  await matcher.complete(events);
  const ruleSet = loadRuleSet(RULES_DIR);
  const names = new Map(ruleSet.rules.map(({ meta }) => [meta.id, meta.name ?? meta.id]));
  const engine = engineOf(ruleSet, (meta) => meta.path.includes('/threat/'));
  const lines = new Map<string, string[]>();
  for (const event of events) {
    for (const { rule } of engine.process(event)) {
      const name = names.get(rule.id) ?? rule.id;
      lines.set(name, [...(lines.get(name) ?? []), event.message]);
    }
  }
  return lines;
}

describe('the rules of Ámbar that a real program has made fire', () => {
  const types = new Map(
    loadRuleSet(RULES_DIR).rules.map(({ meta }) => [meta.name ?? fileName(meta.path), meta.type]),
  );

  it.each(SEEN)('%s, with the lines of %s', async (rule, file, source) => {
    const what = LISTED[rule];
    if (what !== undefined) {
      expect((await listed(file, source, what)).get(rule)?.length).toBeGreaterThan(0);
    } else if (types.get(rule) === 'correlation') {
      expect((await raisedBy(file, source)).of(rule).length).toBeGreaterThan(0);
    } else {
      expect(types.get(rule)).toBe('sigma');
      expect(matchesOf(rule, file, source)).toBeGreaterThan(0);
    }
  });
});

describe('the rehearsals, as OpenSSH, sudo, useradd, usermod and gpasswd wrote them', () => {
  const rehearsal = () => raisedBy(AUTH, 'linux_auth');
  const from = (alerts: Alert[], ip: string) =>
    alerts.filter(({ entities }) => entities.ips[0] === ip);

  it('raise these alerts and no other', async () => {
    expect((await rehearsal()).alerts).toEqual([
      'critical centinela-ssh-bruteforce-success',
      'critical centinela-ssh-bruteforce-success',
      'critical centinela-ssh-password-spraying-success',
      'critical centinela-ssh-password-spraying-success',
      'critical centinela-ssh-password-spraying-success',
      'high centinela-privileged-account-created',
      'high centinela-ssh-bruteforce',
      'high centinela-ssh-bruteforce',
      'high centinela-ssh-bruteforce',
      'high centinela-ssh-password-spraying',
      'high centinela-ssh-password-spraying',
      'high centinela-ssh-password-spraying',
      'low centinela-sudo-auth-failure',
      'low centinela-user-created',
      'medium centinela-sudo-user-not-in-sudoers',
      'medium centinela-user-added-to-adm-group',
      'medium centinela-user-added-to-adm-group',
      'medium centinela-user-added-to-adm-group',
      'medium centinela-user-added-to-privileged-group',
      'medium centinela-user-added-to-privileged-group',
    ]);
  });

  // GUIDE.md, "See that it works": `ssh -o BatchMode=yes nobody$n@web-01` ten times, six
  // seconds apart, from another computer of the network. No password is asked for.
  it('ten names that the server does not have, as the guide says, are a password spraying', async () => {
    const [alert, ...others] = from(
      (await rehearsal()).of('centinela-ssh-password-spraying'),
      '10.10.0.1',
    );
    expect(others).toEqual([]);
    expect(alert?.entities.users).toHaveLength(10);
    expect(alert?.firstSeen).toBe('2026-12-28T05:11:33.621Z');
    expect(alert?.lastSeen).toBe('2026-12-28T05:12:29.365Z');
  });

  // PILOT.md, "A rehearsal": the ten names from another machine, a sign-in with an account
  // that is there, and then `sudo useradd` and `sudo usermod -aG sudo` of a new one.
  it('the rehearsal of the pilot says it with several alerts', async () => {
    const all = await rehearsal();
    expect(from(all.of('centinela-ssh-password-spraying'), '10.10.0.2')).toHaveLength(1);
    const [inside] = from(all.of('centinela-ssh-password-spraying-success'), '10.10.0.2');
    expect(inside?.level).toBe('critical');
    const [account] = all.of('centinela-privileged-account-created');
    expect(account?.entities.users).toEqual(['user12']);
    expect(all.of('centinela-user-created').map(({ entities }) => entities.users)).toEqual([
      ['user12'],
    ]);
    // All of them within the minute in which it was done.
    const made = Date.parse(account?.firstSeen ?? '');
    expect(Math.abs(Date.parse(inside?.lastSeen ?? '') - made)).toBeLessThan(1000);
  });

  it('twelve wrong passwords and then the right one are a brute force that got in', async () => {
    const all = await rehearsal();
    expect(from(all.of('centinela-ssh-bruteforce'), '203.0.113.1')).toHaveLength(1);
    const [inside] = from(all.of('centinela-ssh-bruteforce-success'), '203.0.113.1');
    expect(inside?.entities.users).toEqual(['user13']);
  });

  // S75-05: six wrong passwords of one connection are two lines with rsyslog as Ubuntu has it,
  // the second one `message repeated 5 times`. Until then these 24 raised nothing.
  it('twenty-four wrong passwords that rsyslog wrote in eight lines are a brute force', async () => {
    const lines = readFileSync(join(RECORDED, AUTH), 'utf8').split('\n');
    const folded = lines.filter((line) =>
      line.includes('message repeated 5 times: [ Failed password'),
    );
    expect(folded).toHaveLength(4);
    const [alert] = from((await rehearsal()).of('centinela-ssh-bruteforce'), '203.0.113.3');
    expect(alert?.entities.users).toEqual(['user14']);
  });

  it('sudo -l of who is not in sudoers is read as sudo writes it, without NOT in sudoers', async () => {
    const lines = readFileSync(join(RECORDED, AUTH), 'utf8').split('\n');
    expect(lines.filter((line) => line.includes('command not allowed ;'))).toHaveLength(1);
    const [alert] = (await rehearsal()).of('centinela-sudo-user-not-in-sudoers');
    expect(alert?.count).toBe(2);
  });

  // The rule says so among its false positives: `deluser USER GROUP` writes the list of those
  // who stay, which is what `adduser USER GROUP` wrote on older systems.
  it('taking somebody out of adm with deluser raises the alert of adding one, with no name', async () => {
    const lines = readFileSync(join(RECORDED, AUTH), 'utf8').split('\n');
    expect(
      lines.filter((line) => line.includes('members of group adm set by root to')),
    ).toHaveLength(1);
    const added = (await rehearsal()).of('centinela-user-added-to-adm-group');
    expect(added.filter(({ entities }) => entities.users.length === 0)).toHaveLength(1);
  });
});

describe('an ordinary day of an office, as the same programs wrote it', () => {
  // Two wrong passwords and the right one, in one connection and in three; a user name with a
  // typo; an administrator who signs in with a key and works with sudo, su and passwd; the copy
  // of each night, which cron starts and rsync does over ssh with sudo; and nmap with its
  // default scripts, run by the organization itself.
  it('raises nothing above low', async () => {
    expect((await raisedBy('ubuntu-24.04-office-auth.log', 'linux_auth')).alerts).toEqual([
      'low centinela-sudo-auth-failure',
      'low lnx_file_copy',
    ]);
  });

  // DETECTION.md: "a member of staff who mistypes a password twice and then signs in never
  // fires it".
  it('two wrong passwords and then the right one are not a brute force that got in', async () => {
    const lines = readFileSync(join(RECORDED, 'ubuntu-24.04-office-auth.log'), 'utf8').split('\n');
    expect(lines.filter((line) => line.includes('Failed password for user'))).toHaveLength(4);
    expect(lines.filter((line) => line.includes('Accepted password for user'))).toHaveLength(4);
    const all = await raisedBy('ubuntu-24.04-office-auth.log', 'linux_auth');
    expect(all.of('centinela-ssh-bruteforce-success')).toEqual([]);
    expect(all.of('centinela-ssh-password-spraying-success')).toEqual([]);
  });

  // `apt-get install logcheck` makes an account for the program and puts it in `adm`, so that it
  // reads the logs. So does the package of rsyslog with `syslog`. Until S79 that was the high
  // alert of an attacker who makes an administrator (promises review, PROMISES-R01).
  it('installing packages raises no high alert, for an account that only reads the logs', async () => {
    expect((await raisedBy('ubuntu-24.04-packages-auth.log', 'linux_auth')).alerts).toEqual([
      'low centinela-user-created',
      'low centinela-user-created',
      'low centinela-user-created',
      'low centinela-user-created',
      'medium centinela-user-added-to-adm-group',
    ]);
  });
});

// S83. Two connections of 2021, each with five wrong passwords: half of a brute force.
describe('a Windows that was given wrong passwords by SSH', () => {
  it('says so in its two logs, and raises only that somebody cleared one before', async () => {
    expect((await raisedBy(WINDOWS_TRIED, 'windows_event')).alerts).toEqual([
      'high centinela-win-audit-log-cleared',
      'high win_security_audit_log_cleared',
    ]);
    expect((await raisedBy(WINDOWS_TRIED_SSH, 'windows_event')).alerts).toEqual([]);
  });

  it('writes each password in both, in the same millisecond, and only in one who it is from', () => {
    const failed = (file: string) =>
      eventsOf(file, 'windows_event').filter(
        ({ action, outcome }) =>
          outcome === 'failure' && (action === 'windows_logon' || action === 'ssh_login'),
      );
    const [security, openssh] = [failed(WINDOWS_TRIED), failed(WINDOWS_TRIED_SSH)];
    const time = ({ ts }: NormalizedEvent) => Date.parse(ts);
    expect(security).toHaveLength(10);
    expect(openssh).toHaveLength(10);
    for (const [n, event] of security.entries()) {
      const same = openssh[n] as NormalizedEvent;
      expect(Math.abs(time(event) - time(same))).toBeLessThanOrEqual(1);
      expect([event.srcIp, same.srcIp]).toEqual([undefined, '10.10.0.1']);
    }
    // Of an account that is not there, only the log of OpenSSH says which one was tried.
    expect([security[0]?.user, openssh[0]?.user]).toEqual(['NOUSER', 'user01']);
  });
});

// S85. The first events of a domain controller that are here and were not written by us.
describe('a domain that somebody attacks', () => {
  it('fifty-four passwords for one account in seventeen seconds are a brute force', async () => {
    const all = await raisedBy(KERBEROS_ONE, 'windows_event');
    expect(all.alerts).toEqual(['high centinela-win-kerberos-bruteforce']);
    const [alert] = all.of('centinela-win-kerberos-bruteforce');
    expect(alert?.entities).toMatchObject({ users: ['user01'], ips: ['10.10.0.1'] });
  });

  // One password for fifty-one names. It was good for one of them, and another account needs none:
  // the controller gave both a ticket.
  it('one password for fifty-one names in two seconds is a spraying', async () => {
    const events = eventsOf(KERBEROS_MANY, 'windows_event').filter(
      ({ srcIp }) => srcIp === '10.10.0.1',
    );
    expect(new Set(events.map(({ user }) => user)).size).toBe(51);
    expect(events.filter(({ outcome }) => outcome === 'success')).toHaveLength(2);
    const all = await raisedBy(KERBEROS_MANY, 'windows_event');
    expect(all.alerts).toEqual(['high centinela-win-password-spraying']);
    const [alert] = all.of('centinela-win-password-spraying');
    expect(alert?.entities.ips).toEqual(['10.10.0.1']);
  });

  it('an account that is put in three local groups is told for the one of administrators', async () => {
    expect((await raisedBy(LOCAL_GROUPS, 'windows_event')).alerts).toEqual([
      'medium centinela-win-local-admin-group-member-added',
      'medium win_security_user_added_to_local_administrators',
    ]);
  });

  it('two sign-ins that Remote Desktop did not let in raise nothing', async () => {
    const events = eventsOf(REMOTE_DESKTOP, 'windows_event');
    expect(events.map(({ action, srcIp }) => `${action} ${srcIp}`)).toEqual([
      'windows_logon 10.10.0.3',
      'windows_logon 10.10.0.3',
    ]);
    expect((await raisedBy(REMOTE_DESKTOP, 'windows_event')).alerts).toEqual([]);
  });
});

// S88. The tenant of the lab has one account, and nobody has attacked it.
describe('tenants of Microsoft 365 that somebody attacks', () => {
  const attacked = () => raisedBy(TENANTS_ATTACKED, 'm365_audit');

  it('raise these alerts and no other', async () => {
    expect((await attacked()).alerts).toEqual([
      'high centinela-m365-admin-role-granted',
      'high centinela-m365-admin-role-granted',
      'high centinela-m365-bruteforce',
      'high centinela-m365-bruteforce-success',
      'high centinela-m365-mail-forwarding-external',
      'high centinela-m365-mail-forwarding-external',
      'high centinela-m365-mail-forwarding-external',
      'high centinela-m365-mfa-removed',
      'high centinela-m365-password-spraying',
      'high microsoft365_disabling_mfa',
    ]);
  });

  // Eight wrong ones and the right one, and four minutes later nine and the right one again.
  it('seventeen wrong passwords of one account in seven minutes are a brute force that got in', async () => {
    const all = await attacked();
    const [alert] = all.of('centinela-m365-bruteforce');
    expect(alert?.entities).toMatchObject({
      users: ['user01@example.onmicrosoft.com'],
      ips: ['203.0.113.1'],
    });
    const [inside] = all.of('centinela-m365-bruteforce-success');
    expect(inside?.entities.users).toEqual(['user01@example.onmicrosoft.com']);
    expect(inside?.lastSeen).toBe('2020-12-15T19:00:00.000Z');
  });

  it('one password for twenty-eight accounts in seven seconds is a spraying', async () => {
    const tried = eventsOf(TENANTS_ATTACKED, 'm365_audit').filter(
      ({ srcIp }) => srcIp === '203.0.113.3',
    );
    expect(new Set(tried.map(({ user }) => user)).size).toBe(28);
    expect(tried.every(({ outcome }) => outcome === 'failure')).toBe(true);
    const seconds = tried.map(({ ts }) => Date.parse(ts) / 1000);
    expect(Math.max(...seconds) - Math.min(...seconds)).toBe(7);
    const [alert] = (await attacked()).of('centinela-m365-password-spraying');
    expect(alert?.entities.ips).toEqual(['203.0.113.3']);
  });

  // Exchange writes the name of what was asked as whoever asked it typed it: `set-InboxRule`.
  it('mail sent on is told when it leaves the organization, and not when it stays', async () => {
    const forwards = eventsOf(TENANTS_ATTACKED, 'm365_audit').filter(
      ({ fields }) => fields['m365.forward_external'] !== undefined,
    );
    expect(
      forwards.map(({ fields }) => `${fields['Operation']} ${fields['m365.forward_external']}`),
    ).toEqual([
      'Set-Mailbox false',
      'New-InboxRule true',
      'New-InboxRule true',
      'set-InboxRule true',
      'New-InboxRule true',
    ]);
    const alerts = (await attacked()).of('centinela-m365-mail-forwarding-external');
    expect(alerts.reduce((sum, { count }) => sum + count, 0)).toBe(4);
  });
});

// S88. Nobody here has had a FortiGate or a MikroTik.
describe('a FortiGate and a MikroTik that refuse whoever tries', () => {
  // It writes `N/A` for a name that it does not have, which is no name: five of the nine have one.
  it('nine names in fourteen seconds in the VPN of a FortiGate are a spraying', async () => {
    const all = await raisedBy(FORTIGATE_VPN, 'fortigate');
    expect(all.alerts).toEqual(['high centinela-vpn-password-spraying']);
    const [alert] = all.of('centinela-vpn-password-spraying');
    expect(alert?.entities.users).toEqual([
      'sapservicecq1',
      'gxdadmin',
      'ithomas',
      'Veeam2021',
      'andrew',
    ]);
  });

  it('a MikroTik says who was refused and what its firewall wrote down', async () => {
    const events = eventsOf(MIKROTIK, 'mikrotik');
    expect(events.map(({ action, srcIp }) => `${action} ${srcIp}`)).toEqual([
      'firewall_traffic 203.0.113.1',
      'firewall_traffic 203.0.113.3',
      'admin_login 10.127.0.35',
      'firewall_traffic 2001:db8:1234::1',
      'firewall_traffic 2001:db8:1234::1',
      'firewall_traffic 192.0.2.1',
      'firewall_traffic 192.0.2.1',
    ]);
    expect((await raisedBy(MIKROTIK, 'mikrotik')).alerts).toEqual([]);
  });
});

describe.each(WEB_SERVERS)('%s, in front of a site', (server, source) => {
  const cuts = server.startsWith('caddy') || server.startsWith('traefik');

  // Sixty pages that are not there, an address of 40,000 characters and what a scanner of the
  // Internet asks for: an injection of SQL, a path out of the root, Log4Shell, a web shell.
  it('raises its alerts when it is attacked', async () => {
    expect((await raisedBy(`${server}-attacks.log`, source)).alerts).toEqual([
      'high web_cve_2021_44228_log4j',
      'high web_cve_2021_44228_log4j_fields',
      'high web_jndi_exploit',
      'high web_sql_injection_in_access_logs',
      'high web_ssti_in_access_logs',
      'high web_xss_in_access_logs',
      // nginx and Apache answer 414 to such an address and write its first 8 KB.
      ...(cuts ? ['medium centinela-web-request-cut'] : []),
      'medium centinela-web-scanning-burst',
      'medium web_path_traversal_exploitation_attempt',
      'medium web_source_code_enumeration',
      'medium web_susp_useragents',
    ]);
  });

  // Three people, a telephone, a search engine and a monitor: pages, searches with accents, a
  // sign-in that fails, an address of 1,300 characters that a provider sends back, links that
  // are broken and twenty checks of health.
  it('raises nothing when people visit the site', async () => {
    expect((await raisedBy(`${server}-visits.log`, source)).alerts).toEqual([]);
  });

  it('raises two medium alerts for nmap with its default scripts', async () => {
    expect((await raisedBy(`${server}-scanner.log`, source)).alerts).toEqual([
      'medium web_source_code_enumeration',
      'medium web_susp_useragents',
    ]);
  });

  // SigmaHQ's rule takes `=select `, `order by ` and `union select` for an injection of SQL. A
  // form sends `country=Select+a+country` when nobody chose, and people search for "how to order
  // by phone". With `+` for a space this is so since S75; with `%20` it was always so. It stays
  // (promises review, PROMISES-R02; S79): the gaps of DETECTION.md and the guide say it, with the
  // exception that ends it.
  it('raises a high alert for forms and searches that are ordinary, as DETECTION.md says', async () => {
    const lines = readFileSync(join(RECORDED, `${server}-forms.log`), 'utf8')
      .trimEnd()
      .split('\n');
    expect(lines).toHaveLength(6);
    const all = await raisedBy(`${server}-forms.log`, source);
    expect(new Set(all.alerts)).toEqual(new Set(['high web_sql_injection_in_access_logs']));
    const counted = all
      .of('web_sql_injection_in_access_logs')
      .reduce((n, { count }) => n + count, 0);
    expect(counted).toBe(6);
  });
});

// Somebody who tries by hand whether an address can be injected: what is asked for first, seven
// ways of asking, the file of a Windows and a search with a quote in it.
describe.each([
  ['nginx-1.24', 'nginx_access', String.raw`id=7\x22%20OR%20\x22a\x22=\x22a`],
  ['apache-2.4', 'apache_access', String.raw`id=7\"%20OR%20\"a\"=\"a`],
] as const)('%s, asked by curl', (server, source, quoted) => {
  it('raises the probe and the way out of a folder, as it writes a quote and a bar', async () => {
    const lines = readFileSync(join(RECORDED, `${server}-probes.log`), 'utf8');
    expect(lines).toContain(quoted);
    const all = await raisedBy(`${server}-probes.log`, source);
    expect(all.alerts).toEqual([
      'high web_sql_injection_in_access_logs',
      'medium centinela-web-sql-injection-probe',
      'medium web_path_traversal_exploitation_attempt',
    ]);
    expect(matchesOf('centinela-web-sql-injection-probe', `${server}-probes.log`, source)).toBe(7);
  });
});

describe('what a list of threats has, in what a program wrote', () => {
  // DETECTION.md, "Lists of threats": whoever gets in from an address of a list is an alert,
  // and one that only tries passwords is not, because a server on the Internet has hundreds.
  it('raises an alert for the sign-in that worked, and none for the twelve that failed', async () => {
    const lines = await listed(AUTH, 'linux_auth', { kind: 'address', value: '203.0.113.1' });
    expect([...lines.keys()]).toEqual(['centinela-threat-indicator-sign-in']);
    expect(lines.get('centinela-threat-indicator-sign-in')).toEqual([
      expect.stringContaining('Accepted password for user13 from 203.0.113.1 port 58099 ssh2'),
    ]);
  });

  // S88. Of the 457 events that SigmaHQ recorded from a Windows, the one that has it and no other.
  it.each([
    ['centinela-threat-indicator-connection', 'wscript.exe'],
    ['centinela-threat-indicator-domain', 'boot.net.anydesk.com'],
    ['centinela-threat-indicator-file', 'nxc.exe'],
  ])('raises %s with one event of Sysmon', async (rule, said) => {
    const what = LISTED[rule];
    if (what === undefined) throw new Error(rule);
    const lines = await listed(SIGMAHQ_SAMPLES, 'windows_event', what);
    expect([...lines.keys()]).toEqual([rule]);
    expect(lines.get(rule)).toEqual([expect.stringContaining(said)]);
  });
});
