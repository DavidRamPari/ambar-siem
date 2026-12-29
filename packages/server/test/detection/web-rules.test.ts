/**
 * The rules for a web server on the lines that web servers write (S75).
 *
 * Each test event of their guides is written as nginx, Apache, Caddy and Traefik would, read by the
 * parser and given to the rules. Until S75 only the event was tried, as its guide has it: 51 of the
 * 87 rules of SigmaHQ were right there and matched none of those lines, because `cs-uri-query` is
 * the whole address for most of them and it was only what comes after the `?` here.
 *
 * And each attack is asked for again in the other ways that a server answers in the same way.
 */
import { join } from 'node:path';
import {
  WEB_LOG_SOURCES,
  type MatchReason,
  type NormalizedEvent,
  type WebLogSource,
} from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createEngine } from '../../src/detection/engine.js';
import { EventView } from '../../src/detection/event-view.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { buildRulePlan, selectRules } from '../../src/detection/prefilter.js';
import type { CompiledSigmaRule } from '../../src/detection/types.js';
import { ruleParts } from '../../src/detection/sigma/parts.js';
import { whyMatched, type MatchWhy } from '../../src/detection/why.js';
import { parseRuleYaml } from '../../src/detection/rules/ruleset.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import { guideRequests, LINES, type Request } from '../samples/web-lines.js';
import { testId } from './helpers.js';

const ruleSet = loadRuleSet(join(repoRoot, 'rules'));
const parsers = createParserRegistry();
const receivedAt = new Date('2026-12-27T19:05:00Z');

function eventOf(source: WebLogSource, request: Request): NormalizedEvent {
  const line = LINES[source](request);
  const parsed = parsers.get(source)?.parse(line, {
    ...{ source, host: 'web-01', receivedAt, timezone: 'UTC' },
  });
  if (!parsed?.ok) throw new Error(`${parsed?.reason ?? 'no parser'}: ${line}`);
  return { ...parsed.event, id: testId(), ingestedAt: receivedAt.toISOString() };
}
/** Every rule that matches it, looking at them one by one. */
const matching = (event: NormalizedEvent): readonly CompiledSigmaRule[] =>
  ruleSet.router
    .route(event.logsources)
    .filter((rule) => rule.detection.matches(new EventView(event)));
/** One rule, when it matches. */
const thisOne = (ruleId: string, event: NormalizedEvent): CompiledSigmaRule | undefined =>
  ruleSet.router
    .route(event.logsources)
    .find((rule) => rule.meta.id === ruleId && rule.detection.matches(new EventView(event)));
const sees = (ruleId: string, event: NormalizedEvent): boolean =>
  thisOne(ruleId, event) !== undefined;
/** What the page of the alert says of why a rule matched an event. */
function whyOf(rule: CompiledSigmaRule | undefined, event: NormalizedEvent): MatchWhy | null {
  const parsed = parseRuleYaml(ruleSet.rule(rule?.meta.id ?? '')?.source ?? '');
  if ('error' in parsed) throw new Error(parsed.error);
  const { detection } = parsed.doc as { detection: Record<string, unknown> };
  return whyMatched(ruleParts(detection), event);
}

const guides = guideRequests();
/** What no access log has, and the rules that need it: they match none of these lines. */
const LACKING: ReadonlyArray<readonly [rule: string, logs: readonly WebLogSource[], what: string]> =
  [
    ['web_cve_2023_46747_f5_remote_code_execution.yml', WEB_LOG_SOURCES, 'the body of the request'],
    ['web_exploit_cve_2024_1212_.yml', WEB_LOG_SOURCES, 'the password that was sent'],
    [
      'web_lnx_exploit_cve_2025_31324_sap_netviewer_webshell_uploaded.yml',
      WEB_LOG_SOURCES,
      'what kind of thing was sent',
    ],
    // One of the two things that it looks for.
    ['web_cve_2021_26084_confluence_rce_exploit.yml', WEB_LOG_SOURCES, 'the body of the request'],
    // nginx and Apache do not write the site in their usual format.
    [
      'web_exploit_cve_2023_4966_citrix_sensitive_information_disclosure_exploit_attempt.yml',
      ['nginx_access', 'apache_access'],
      'the site that was asked for',
    ],
  ];

/**
 * What these guides leave out is the same attack with a `POST`, because their rule asks for a
 * `GET`. The server answers both, and here both are seen (S77).
 */
const WITH_POST = [
  'web_cve_2020_28188_terramaster_rce_exploit.yml',
  'web_cve_2021_2109_weblogic_rce_exploit.yml',
  'web_cve_2022_46169_cacti_exploitation_attempt.yml',
  'web_cve_2023_23752_joomla_exploit_attempt.yml',
  'web_cve_2023_25157_geoserver_sql_injection.yml',
  'web_cve_2023_25717_ruckus_wireless_admin_exploit_attempt.yml',
  'web_win_webshells_in_access_logs.yml',
];

describe('the rules for a web server', () => {
  it('match the lines of what they look for, in the log of each server', () => {
    const blind = new Set<string>();
    for (const { rule, ruleId, matches, request } of guides) {
      if (!matches || request === null) continue;
      for (const source of WEB_LOG_SOURCES) {
        if (!sees(ruleId, eventOf(source, request))) blind.add(`${rule}: ${source}`);
      }
    }
    expect(blind).toEqual(
      new Set(LACKING.flatMap(([rule, sources]) => sources.map((source) => `${rule}: ${source}`))),
    );
    // One of them is about the error log, which has no requests.
    const about = new Set(guides.flatMap((one) => (one.request === null ? [one.rule] : [])));
    expect([...about]).toEqual(['web_error_php_exploit_php2shell_indicators.yml']);
    expect(new Set(guides.map(({ rule }) => rule)).size).toBe(90);
  });

  it('do not match the ones that their guides leave out', () => {
    const wrong: string[] = [];
    const posted = new Set<string>();
    for (const { rule, ruleId, matches, description, request } of guides) {
      if (matches || request === null) continue;
      for (const source of WEB_LOG_SOURCES) {
        if (!sees(ruleId, eventOf(source, request))) continue;
        if (WITH_POST.includes(rule) && request.method === 'POST') posted.add(rule);
        else wrong.push(`${rule}: ${description}`);
      }
    }
    expect(wrong).toEqual([]);
    expect([...posted].sort()).toEqual(WITH_POST);
  });

  it('lose nothing to the prefilter, whichever of the values it is about', () => {
    let found = 0;
    for (const { request } of guides) {
      if (request === null) continue;
      const event = eventOf('nginx_access', request);
      const plan = buildRulePlan(ruleSet.router.route(event.logsources), ruleSet.literals);
      const view = new EventView(event);
      const kept = new Set(selectRules(plan, view, ruleSet.literals));
      for (const rule of matching(event)) {
        expect(kept, `${rule.meta.title}: ${event.message}`).toContain(rule);
        found += 1;
      }
    }
    expect(found).toBeGreaterThan(150);
  });
});

// ---- the same, written otherwise -------------------------------------------------------------------

const escaped = (text: string): string =>
  [...Buffer.from(text, 'utf8')].map((byte) => `%${byte.toString(16).padStart(2, '0')}`).join('');
/** The characters of an address, an escape being one. */
const piecesOf = (text: string): readonly string[] => text.match(/%[0-9A-Fa-f]{2}|[^]/gu) ?? [];
const isLetter = (piece: string): boolean => /^[a-z0-9]$/i.test(piece);
/** What separates the parts of a query, or is an escape already. */
const isPlainSign = (piece: string): boolean => /^[^a-z0-9%&=+]$/i.test(piece);
/** Every third of them, beginning with the first: the same ones each time. */
const everyThird = (pieces: readonly string[], change: (piece: string) => string): string => {
  let letters = 0;
  return pieces
    .map((piece) => {
      if (!isLetter(piece)) return piece;
      letters += 1;
      return letters % 3 === 1 ? change(piece) : piece;
    })
    .join('');
};

type Way = (path: string, query: string | undefined) => readonly [string, string | undefined];
const inQuery =
  (change: (query: string) => string): Way =>
  (path, query) => [path, query === undefined ? undefined : change(query)];
const inPath =
  (change: (path: string) => string): Way =>
  (path, query) => [change(path), query];

/** A request that is written in one of those ways. */
function writtenAs(way: Way, request: Request): Request {
  const at = request.target.indexOf('?');
  const [path, query] =
    at === -1
      ? way(request.target, undefined)
      : way(request.target.slice(0, at), request.target.slice(at + 1));
  return { ...request, target: query === undefined ? path : `${path}?${query}` };
}

/** The name of a way, what it does, and how many of the attacks have to be written so at least. */
const WAYS: ReadonlyArray<readonly [name: string, way: Way, least: number]> = [
  ['letters of the query as escapes', inQuery((query) => everyThird(piecesOf(query), escaped)), 10],
  ['letters of the path as escapes', inPath((path) => everyThird(piecesOf(path), escaped)), 10],
  [
    'signs of the query as escapes',
    inQuery((query) =>
      piecesOf(query)
        .map((piece) => (isPlainSign(piece) ? escaped(piece) : piece))
        .join(''),
    ),
    10,
  ],
  [
    'and those escaped again',
    inQuery((query) =>
      piecesOf(query)
        .map((piece) => (isPlainSign(piece) ? escaped(piece).replaceAll('%', '%25') : piece))
        .join(''),
    ),
    10,
  ],
  ['a + for each space', inQuery((query) => query.replaceAll('%20', '+')), 10],
  ['two bars for each one', inPath((path) => path.replaceAll('/', '//')), 10],
  ['a dot between two bars', inPath((path) => path.replaceAll('/', '/./')), 10],
  ['a folder in and out', inPath((path) => `/x/..${path}`), 10],
  // What a database takes for a space, and what the options of sqlmap write in its place
  // (space2comment, space2hash, space2dash, space2mysqldash, space2mssqlblank): R04.
  ...['%09', '%0a', '%0b', '%0c', '%a0', '%01', '/**/', '/*x*/', '%23x%0a', '%23%0a', '--x%0a'].map(
    (blank): [string, Way, number] => [
      `${blank} for each space`,
      inQuery((query) => query.replaceAll('%20', blank)),
      3,
    ],
  ),
  ['--%0a for each space', inQuery((query) => query.replaceAll('%20', '--%0a')), 3],
  [
    'a comment of a line for each space',
    inQuery((query) => query.replaceAll('%20', '--%20a%20b%0a')),
    3,
  ],
  // The way out of a folder, as PHP and Windows read it.
  ['two bars after each way out', inQuery((query) => query.replaceAll('../', '..//')), 2],
  ['a dot after each way out', inQuery((query) => query.replaceAll('../', '.././')), 2],
  [
    'a folder in and out for each way out',
    inQuery((query) => query.replaceAll('../', 'x/../../')),
    2,
  ],
  // A server answers the same when something is asked after the path: R05.
  ['a query after the path', (path, query) => [path, query ?? 'x=1'], 9],
];
/** It looks for `path:%2F`, and for no other way of writing that. */
const ONE_WAY = ['web_cve_2020_8193_8195_citrix_exploit.yml'];
/** It looks for `etc/lists/../../../../..`: the way out that it knows is the one of its exploit. */
const ONE_WAY_OUT = ['web_cve_2021_26814_wzuh_rce.yml'];

describe('an attack that is asked for in another way', () => {
  it.each(WAYS)('is seen all the same: %s', (name, way, least) => {
    const lost = new Set<string>();
    let others = 0;
    for (const { rule, ruleId, matches, request } of guides) {
      if (!matches || request === null) continue;
      if (!sees(ruleId, eventOf('nginx_access', request))) continue;
      const other = writtenAs(way, request);
      if (other.target === request.target) continue;
      others += 1;
      if (!sees(ruleId, eventOf('nginx_access', other))) lost.add(rule);
    }
    const known = name === 'a folder in and out for each way out' ? ONE_WAY_OUT : ONE_WAY;
    expect([...lost].filter((rule) => !known.includes(rule))).toEqual([]);
    expect(others).toBeGreaterThanOrEqual(least);
  });

  // `x=/*` before what is asked for took all that follows for a comment, so what was written with
  // tabs for its spaces was not read (R04). A rule that wants its parameter to be the first one or
  // the last is lost with `x=1` there too, and is not counted.
  it.each([
    ['opens a comment', 'x=/*&', ''],
    ['opens a comment, and another one closes it', 'x=/*&', '&y=*/'],
    ['is a comment of a line, and another one ends it', 'x=--%20&', '&y=%0a'],
  ])('is seen with a parameter before it that %s', (_name, before, after) => {
    const lost = new Set<string>();
    let others = 0;
    for (const { rule, ruleId, matches, request } of guides) {
      const at = request?.target.indexOf('?') ?? -1;
      if (!matches || request === null || at === -1) continue;
      const path = request.target.slice(0, at);
      const query = request.target.slice(at + 1).replaceAll('%20', '%09');
      const asked = (target: string): NormalizedEvent =>
        eventOf('nginx_access', { ...request, target });
      if (!query.includes('%09')) continue;
      if (!sees(ruleId, asked(`${path}?x=1&${query}${after === '' ? '' : '&y=1'}`))) continue;
      others += 1;
      if (!sees(ruleId, asked(`${path}?${before}${query}${after}`))) lost.add(rule);
    }
    expect([...lost]).toEqual([]);
    expect(others).toBeGreaterThan(2);
  });

  const alertsOf = (method: string, target: string, status = 200): string[] => {
    const request = { method, target, status, host: 'tienda.example' };
    const engine = createEngine(ruleSet);
    return engine.process(eventOf('nginx_access', request)).map(({ rule }) => rule.title);
  };

  // What a page gets is the same text each time: `1 UNION SELECT 1`.
  it.each([
    '/p?id=1%20UNION%20SELECT%201',
    '/p?id=1+UNION+SELECT+1',
    '/p?id=1%09union%0aselect%0d1',
    '/p?id=1/**/UNION/**/SELECT/**/1',
    '/p?id=1/*x*/UNION/*!50000SELECT*/1',
    '/p?id=1%20%55NION%20%53ELECT%201',
    '/p?id=1%2520UNION%2520SELECT%25201',
    '/p?id=1%u0020UNION%u0020SELECT%u00201',
    // Each of these got its answer from MariaDB 10.11 or PostgreSQL 16 behind nginx, Apache, Caddy
    // and Traefik, and raised nothing (before-next review, R04).
    '/p?id=1%23x%0aUNION%23x%0aSELECT%23x%0a1',
    '/p?id=1--%0aUNION--%0aSELECT--%0a1',
    '/p?id=1+UNION--+x%0aSELECT+1',
    '/p?id=1%09UNION--%20two%20words%0aSELECT%091',
    '/p?id=1%20UNION/*M!50000%20SELECT*/%201',
    '/p?id=1%20UNION/*a/*b*/c*/SELECT%201',
    '/p?x=/*&id=1%09UNION%09SELECT%091',
    '/p?id=1%09UNION/*&cat=*/SELECT%091--%20',
    '/p?id=1--%20/*%0aUNION%09SELECT%091--%20*/%0a',
    "/p?id=1%09AND%09'/*'='/*'%09UNION/*x*/SELECT%091",
    // Review of version 0.4.4, R10. The first two got their row from MariaDB 10.11 and from
    // PostgreSQL 16 behind nginx 1.24, and the others from PostgreSQL; nothing was raised.
    '/p?id=1+UNION--%0bx%0aSELECT+secret+FROM+users',
    '/p?id=1+UNION--%0c%0aSELECT+secret+FROM+users',
    '/p?id=1+UNION--+x%0dSELECT+secret+FROM+users',
    '/p?id=1+UNION--(0)%0aSELECT+secret+FROM+users',
    '/p?id=1+UNION--x+y%0aSELECT+secret+FROM+users',
    // S90. MariaDB ran the first two, both databases the third one and PostgreSQL the last one.
    '/p?id=1%09UNION%23two%20words%0aSELECT%091',
    '/p?id=1%09UNION%23%22%0aSELECT%091',
    "/p?id=1%09UNION--%20'%0aSELECT%091",
    "/p?id=1%09UNION--'%0dSELECT%091",
    // In the path, for an application that takes it from there.
    '/p/1%09UNION%09SELECT%091',
    '/p/1/**/UNION/**/SELECT/**/1',
    '/p/1%23x%0aUNION%23x%0aSELECT%23x%0a1',
    // What looks like a comment of a line and is none for MySQL or for PostgreSQL, or is a text
    // of SQL: what follows it is still read.
    '/p?id=1--(0)UNION%09SELECT%091%0a',
    '/p?id=1%20%230%20UNION%09SELECT%091%0a',
    "/p?id=1%09AND%09'--%20'='--%20'%09UNION%09SELECT%091%0a",
  ])('is an injection of SQL: %s', (target) => {
    expect(alertsOf('GET', target)).toContain('SQL Injection Strings In URI');
  });

  const PROBE = 'SQL injection probe in a web request';

  // What the same databases answered and the rule of SigmaHQ does not see (R04). The first two are
  // a text of SQL that opens a comment before a comment that has another opening in it, or before
  // one of a line that only its own reading takes for one: there the text hides what follows it.
  // The rest is not another way of writing a space but other words, which Ámbar's own rule looks
  // for (S79). It sees the first one too, for what it compares. Nothing sees the second one nor the
  // last three, which are what somebody can look for or choose in a page too, so that it is known.
  it.each([
    ["/p?id=1%09AND%09'/*'='/*'%09UNION/*a/*b*/SELECT%091", [PROBE]],
    ["/p?id=1%09AND%09name<>'%23x'%09UNION%23two%20words%0aSELECT%091", []],
    ['/p?id=1%20UNION(SELECT%201)', [PROBE]],
    ['/p?id=1%20UNION%20DISTINCT%20SELECT%201', [PROBE]],
    ['/p?id=1%20UNION%20ALL(SELECT%201)', [PROBE]],
    ['/p?id=1%20or%201', []],
    ["/p?id=1%20or%20usuario%20like%20'a%25'", []],
    ['/p?id=(select%20clave%20from%20usuarios%20limit%201)', []],
  ])('is not one for the rule of SigmaHQ: %s', (target, raised) => {
    expect(alertsOf('GET', target)).toEqual(raised);
  });

  // The forms in which three scanners, sqlmap and people ask whether they can inject. Of the 494
  // addresses with SQL in a public log of the scanners, SigmaHQ's rule saw 33 and the two see all
  // of them. Of the 383 tests that sqlmap has, it saw 72 and they see 382.
  it.each([
    "/p?id=-1;%20waitfor%20delay%20'0:0:15'%20--%20",
    '/p?id=1);DECLARE%20@x%20char(9);SET%20@x=char(48)%2bchar(58)%2bchar(48);WAITFOR%20DELAY%20@x--',
    "/p?id=1';select%20pg_sleep(6);%20--%20",
    '/p?id=(select(0)from(select(sleep(2)))v)',
    '/p?id=if(now()=sysdate(),sleep(3),0)',
    '/p?id=1%20AND%20(SELECT%207354%20FROM%20(SELECT(SLEEP(5)))abcd)',
    '/p?id=1%20AND%201=BENCHMARK(5000000,MD5(0x41))',
    "/p?id=1'||DBMS_PIPE.RECEIVE_MESSAGE(CHR(98)||CHR(98),15)||'",
    '/p?id=-1%20OR%202%2b439-439-1=0%2b0%2b0%2b1%20--%20',
    '/p?id=1%20AND%202*3*8=6*8',
    '/p?id=1%20AND%205483=5483',
    '/p?id=1)%20AND%20NOT%205483=5483%20AND%20(4821=4821',
    "/p?id=-1'%20OR%203*2<(0%2b5%2b564-564)%20--%20",
    "/p?id='%20OR%20'ns'='ns",
    '/p?id=%22%20OR%20%22a%22=%22a',
    "/p?id=1%20AND%20'NS='ss",
    "/p?id=1')%20or%20('x'='x",
    '/p?id=1%20AND%20EXTRACTVALUE(1,CONCAT(0x5c,0x71))',
    '/p?id=1%20or%201=cast(0x5f21403264%20as%20varchar(8000))',
    '/p?id=(select%20convert(int,(select%20user_name())))',
    '/p?id=1%20AND%20ROW(1,1)>(SELECT%20COUNT(*),CONCAT(CHAR(95),CHAR(33),FLOOR(RAND(0)*2))x)',
    '/p?id=1;EXEC%20master..xp_dirtree%20%27//198.51.100.23/a%27--',
    '/p?id=1%20UNION/**/ALL/**/(SELECT/**/1)%23x%0a--%20x%0aand(1=1)',
    // Two numbers inside something else
    '/p?id=1%20RLIKE%20(SELECT%20(CASE%20WHEN%20(6076=6076)%20THEN%201%20ELSE%200x28%20END))',
    '/p?id=1%20AND%20ELT(3143=3143,2026)',
    '/p?id=(6130=6130)*7306',
    '/p?id=1%20HAVING%204280=4280',
    '/p?id=1%20AND%201234%20LIKE%201234',
    // A number or a text, and what a function or another query answers
    '/p?id=1%20AND%204412=BIN_SHL(1,1)',
    "/p?id=1%20AND%20'quOW'=REGEXP_SUBSTRING(1,2)",
    '/p?id=1%20AND%209996=(SELECT%20COUNT(*)%20FROM%20usuarios)',
    // Nothing to compare, or nothing after it
    "/login?user=admin'--%20&pass=x",
    "/login?user=admin')--&pass=x",
    "/login?user=admin'%23&pass=x",
    "/p?id='%20or%201--%20",
    '/p?id=1%20or%20true',
    '/p?id=3--%20-',
    // Another query where a value goes, and another statement after the first
    '/p?id=1%20AND%20ASCII(SUBSTRING((SELECT%20clave%20FROM%20usuarios%20LIMIT%201),1,1))%3E64',
    '/p?id=1%20AND%20HEX(MID((SELECT(clave)FROM(usuarios)LIMIT%201),1,1))=61',
    '/p?id=1%20AND%20EXISTS(SELECT%201%20FROM%20usuarios)',
    "/p?id='%7C%7C(SELECT%20clave%20FROM%20usuarios)%7C%7C'",
    '/p?id=1;DROP%20TABLE%20pedidos--',
    "/p?id=1';%20INSERT%20INTO%20usuarios%20VALUES(1)--",
    '/p?id=1);UPDATE%20usuarios%20SET%20admin=1',
    '/p?id=1;SELECT%20COUNT(*)%20FROM%20GENERATE_SERIES(1,5000000)--',
    // What the database is, what it has and its files
    '/p?id=1%20AND%20MID(VERSION(),1,1)=5',
    "/p?id=1%20AND%20USER()='root'",
    '/p?id=1%20AND%20(SELECT%20name%20FROM%20sqlite_master)%20IS%20NOT%20NULL',
    "/p?id=1%20INTO%20OUTFILE%20'/var/www/a.php'",
    // In the path, and with the letters written otherwise.
    "/blog/1'%20OR%202%2b196-196-1=0%2b0%2b0%2b1%20--%20/ver",
    '/p?id=1+%41ND+%31%3D%31',
  ])('is a probe: %s', (target) => {
    expect(alertsOf('GET', target)).toContain(PROBE);
    expect(alertsOf('POST', target)).toContain(PROBE);
    // The page is not there, so nobody makes a query with it.
    expect(alertsOf('GET', target, 404)).not.toContain(PROBE);
  });

  // Review of version 0.4.4, R09. What somebody writes by hand in a form to sign in, with a space
  // before the comment. Each of the first four signed in as `admin` with no password on a careless
  // page of PHP with MariaDB 10.11 behind nginx 1.24, and so did the sixth; nothing was raised.
  // The last two are the texts of other lists than sqlmap's, with parentheses around each.
  it.each([
    "/login?user=admin'+--+&pass=x",
    "/login?user=admin'%20%23&pass=x",
    "/login?user=admin'+%23+&pass=x",
    "/login?user=admin'+--+-&pass=x",
    "/login?user=admin')%20--%20&pass=x",
    "/login?user=x'+or+('x')=('x')+--+&pass=x",
    "/login?user=x')+or+('x')=('x&pass=x",
    '/login?user=x%22))+or+((%22x%22))=((%22x&pass=x',
    // And where it is the last thing that is asked.
    "/login?pass=x&user=admin'+--",
    '/login?pass=x&user=admin%22+%23',
  ])('is a probe with a space before what leaves the rest out: %s', (target) => {
    expect(alertsOf('GET', target)).toContain(PROBE);
    expect(alertsOf('POST', target)).toContain(PROBE);
  });

  // What has the same signs and words after them, as a search has.
  it.each([
    '/buscar?q=%22rock%22+--+los+90',
    "/buscar?q='70s'+--+reissues",
    '/buscar?q=3%22+%238+wood+screws',
    "/buscar?q=20'+%234+rebar",
    "/buscar?q='word'+%23hashtag",
    "/buscar?q=it's+'--verbose'+flag",
    "/api/items?filter=(status='open')+or+('closed'=status)",
    "/api/items?filter=(name='a')+and+(('x')=(tag))",
  ])('is not a probe with words after it: %s', (target) => {
    expect(alertsOf('GET', target)).toEqual([]);
  });

  // curl sends a quote or a `\` as it is. nginx 1.24 writes `\x22` and `\x5C` for them and Apache
  // 2.4 `\"` and `\\`, both answer 200, and PHP gets what was sent (S79).
  it.each(WEB_LOG_SOURCES)('is seen when its quotes were not escaped: %s', (source) => {
    const raised = (target: string): string[] =>
      matching(eventOf(source, { method: 'GET', target, status: 200, host: 'w.example' })).map(
        ({ meta }) => meta.title,
      );
    expect(raised('/p?id="%20OR%20"a"="a')).toEqual([PROBE]);
    expect(raised('/p?q="><svg%20onload="alert(1)">')).toContain('Cross Site Scripting Strings');
    expect(raised('/p?f=..\\..\\..\\..\\windows\\win.ini')).toContain(
      'Path Traversal Exploitation Attempts',
    );
    expect(raised('/buscar?q=pantalla%2014"')).toEqual([]);
  });

  // Review of version 0.4.4, R07. Caddy and Traefik write a `\` as it came. Read as what nginx writes
  // for a byte, `\x2F\x2A` was a comment that nobody sent, which took what follows out of the only
  // reading that has a space for a tab. Through Caddy 2.6.2, MariaDB 10.11 gave the row that the
  // first of these asks for, and nothing was raised.
  it.each(WEB_LOG_SOURCES)(
    'is seen behind what only looks like what a log writes: %s',
    (source) => {
      const raised = (target: string): string[] =>
        matching(eventOf(source, { method: 'GET', target, status: 200, host: 'w.example' })).map(
          ({ meta }) => meta.title,
        );
      const SQL = 'SQL Injection Strings In URI';
      expect(raised("/p?id=1+AND+'\\x2F\\x2A'+UNION%0bSELECT+secret+FROM+users--+*/")).toContain(
        SQL,
      );
      expect(raised("/p?id=1+AND+'\\x2f\\x2a'+UNION%09ALL%09SELECT+1--+*/")).toContain(SQL);
      // The same in the path, for an application that takes what it is asked from there.
      expect(raised("/p/1%20AND%20'\\x2F\\x2A'%20UNION%0bSELECT%201%20--%20*/")).toContain(SQL);
    },
  );

  it.each([
    '/lee.php?file=../../../etc/passwd',
    '/lee.php?file=..//..//..//etc//passwd',
    '/lee.php?file=.././.././../etc/passwd',
    '/lee.php?file=../a/../../b/../../etc/passwd',
    '/lee.php?file=..%2f%2f..%2f.%2f..%2fetc%2fpasswd',
    // For an application on a Windows.
    '/lee.aspx?file=..%5c..%5c..%5c..%5cwindows%5cwin.ini',
    '/lee.aspx?file=a%5c..%5c..%5c../..%5c..%5cwindows/win.ini',
  ])('is a way out of the folder of the site: %s', (target) => {
    expect(alertsOf('GET', target)).toContain('Path Traversal Exploitation Attempts');
  });

  // CVE-2022-1388, CVE-2021-21972, CVE-2019-19781, IIS short names: each rule says how the address
  // ends, or all that it is. The server answers the same with anything asked after it (R05).
  it.each([
    ['POST', '/mgmt/tm/util/bash', 'F5 BIG-IP iControl Rest API Command Execution - Webserver'],
    ['POST', '/ui/vropspluginui/rest/services/uploadova', 'CVE-2021-21972 VSphere Exploitation'],
    ['GET', '/vpn/../vpns/cfg/smb.conf', 'Citrix Netscaler Attack CVE-2019-19781'],
  ])('is seen with a query after it: %s %s', (method, path, title) => {
    expect(alertsOf(method, path)).toContain(title);
    expect(alertsOf(method, `${path}?x=1`)).toContain(title);
    expect(alertsOf(method, `${path}?`)).toContain(title);
  });

  it('says what it is read as, and where that comes from', () => {
    const [target, status] = ['/%63gi-bin/.%2e/.%2e/etc/passwd', 200];
    const event = eventOf('nginx_access', { method: 'GET', target, status, host: 'w.example' });
    const rule = matching(event).find(({ meta }) => meta.title.startsWith('CVE-2021-41773'));
    const reason = whyOf(rule, event)?.reasons.find(({ field }) => field === 'cs-uri-query');
    expect(reason).toMatchObject({
      from: ['url.original'],
      said: [
        { text: '/cgi-bin/.%2e/', hit: true },
        { text: '.%2e/etc/passwd', hit: false },
      ],
      read: true,
    });
  });

  it('shows the line for what is in the line, and the reading alone for what is not (S79)', () => {
    const wordsOf = (target: string) => {
      const event = eventOf('nginx_access', { method: 'GET', target, status: 200, host: 'w.ex' });
      const rule = matching(event).find(({ meta }) => meta.title.startsWith('SQL Inj'));
      return {
        event,
        words: whyOf(rule, event)?.reasons.find(({ field }) => field === null),
      };
    };
    const said = (reason: MatchReason | undefined) =>
      reason?.said?.map((part) => ('text' in part ? part.text : '…')).join('');

    const plain = wordsOf('/p?id=1%20UNION%20SELECT%201');
    expect(plain.words).toMatchObject({ wanted: ['UNION%20SELECT'], read: false });
    expect(said(plain.words)).toBe(plain.event.message);

    const tabs = wordsOf('/p?id=1%09UNION%09SELECT%091');
    expect(tabs.words).toMatchObject({ wanted: ['UNION SELECT'], read: true });
    expect(said(tabs.words)).toBe('/p?id=1 UNION SELECT 1');
  });

  it('shows nothing that the log does not have without saying so (S79)', () => {
    let [written, read] = [0, 0];
    const asItIs: Way = (path, query) => [path, query];
    for (const way of [asItIs, ...WAYS.map(([, one]) => one)]) {
      for (const { ruleId, matches, request } of guides) {
        if (!matches || request === null) continue;
        const event = eventOf('nginx_access', writtenAs(way, request));
        const rule = thisOne(ruleId, event);
        if (rule === undefined) continue;
        // The two of `NOT_OF_THE_LOG` are how the address is read too.
        const { 'url.decoded': _whole, 'url.query_decoded': _asked, ...fields } = event.fields;
        const log = [event.message, ...Object.values(fields).map(String)];
        for (const reason of whyOf(rule, event)?.reasons ?? []) {
          if (reason.said === null) continue;
          const texts = reason.said.flatMap((part) => ('text' in part ? [part.text] : []));
          const whole = reason.said.length === texts.length ? [texts.join('')] : texts;
          const about = `${rule.meta.title}: ${event.message}`;
          if (reason.read) {
            // `/ui/a` is how `/x/../ui/a` is read, and it is a part of it.
            expect(log, about).not.toContain(whole.join('…'));
            read += 1;
          } else {
            for (const text of whole) {
              expect(
                log.some((one) => one.includes(text)),
                `${about}: ${text}`,
              ).toBe(true);
            }
            written += 1;
          }
        }
      }
    }
    expect(written).toBeGreaterThan(500);
    expect(read).toBeGreaterThan(500);
  });

  it.each(['POST', 'HEAD', 'OPTIONS', 'PUT', 'GE.T', 'get'])(
    'is seen with any method, for what it asks for in its address: %s (S77)',
    (method) => {
      const lost = new Set<string>();
      let others = 0;
      for (const { rule, ruleId, matches, request } of guides) {
        if (!matches || request?.method !== 'GET' || !request.target.includes('?')) continue;
        if (!sees(ruleId, eventOf('nginx_access', request))) continue;
        others += 1;
        if (!sees(ruleId, eventOf('nginx_access', { ...request, method }))) lost.add(rule);
      }
      expect([...lost]).toEqual([]);
      expect(others).toBeGreaterThan(50);
    },
  );

  it('says which method it was, and what a rule took it for (S77)', () => {
    const target = '/p.php?id=1%20UNION%20SELECT%201';
    const event = (method: string) =>
      eventOf('nginx_access', { method, target, status: 200, host: 'w.example' });
    const reasonOf = (method: string) => {
      const rule = matching(event(method)).find(({ meta }) => meta.title.startsWith('SQL Inj'));
      return whyOf(rule, event(method))?.reasons.find(({ field }) => field === 'cs-method');
    };
    const says = (text: string, hit: boolean) => ({ said: [{ text, hit }] });
    expect(reasonOf('POST')).toMatchObject({
      ...{ kind: 'counts-as', wanted: ['GET'], from: [] },
      ...says('POST', false),
    });
    expect(reasonOf('GET')).toMatchObject({ kind: 'is', wanted: ['GET'], ...says('GET', true) });
  });

  it('is not a GET for asking for nothing in its address', () => {
    const view = (method: string, target: string) =>
      new EventView(eventOf('nginx_access', { method, target, status: 200, host: 'w.example' }));
    expect(view('POST', '/login').reading('cs-method')?.values).toEqual(['POST']);
    expect(view('POST', '/login?').reading('cs-method')?.values).toEqual(['POST']);
    expect(view('POST', '/login?next=/').reading('cs-method')?.values).toEqual(['POST', 'GET']);
    expect(view('GET', '/login?next=/').reading('cs-method')?.values).toEqual(['GET']);
  });

  it('leaves alone what a site asks for each day', () => {
    for (const target of [
      ...['/', '/index.php', '/static/js/app.4f1c.js', '/img/logo%20nuevo.png'],
      ...['/buscar?q=zapatos+rojos&pagina=2', '/buscar?q=pantal%C3%B3n%20azul'],
      ...['/a//b/', '/.well-known/acme-challenge/x', '/wp-login.php', '/wp-admin/admin-ajax.php'],
      ...['/wp-json/wp/v2/posts?per_page=10', '/api/v1/orders/17?expand=lines', '/robots.txt'],
      ...['/tienda;jsessionid=1A2B?x=1', '/es/sobre-nosotros/', '/feed/?paged=2'],
      // With the signs of a comment, and with a folder in and out.
      ...['/tema?color=%23ff0000&bg=%23fff', '/buscar?q=c%2B%2B+--+tutorial', '/buscar?q=a--b'],
      ...['/buscar?q=/*+comentario+*/+css', '/cb?code=4/0AX4XfWh--abc-_def&state=xyz'],
      ...['/descargar?file=2026/12/../11/informe.pdf', '/login?next=/cuenta/../login'],
      ...['/img?src=../../static/logo.png', '/api/v1/items?$filter=price+gt+10&$orderby=name+desc'],
      // With words and signs that a probe has too (S79).
      ...['/buscar?q=pan+and+caf%C3%A9+or+t%C3%A9', '/buscar?q=time.sleep(5)+python'],
      ...['/buscar?q=how+to+sleep+(8+hours)+better', '/buscar?q=Thread.sleep(1000)'],
      ...["/buscar?q='best'+or+'worst'", "/mapa?q=O'Higgins+and+San+Mart%C3%ADn", '/calc?x=2*3=6'],
      ...['/issues/?jql=project%20%3D%2010000%20AND%20status%20%3D%20%22In%20Progress%22'],
      ...['/issues/?jql=status%20%3D%20%22Open%22%20AND%20%22Epic%20Link%22%20%3D%20%22A-1%22'],
      ...["/odata/Orders?$filter=Status%20eq%20'Open'%20and%20Total%20gt%20100"],
      ...['/odata/Orders?$filter=(Id%20eq%201%20or%20Id%20eq%202)', '/fonts/char(10).woff2'],
      ...['/grafana/api/prom/query?query=sum(rate(http_requests_total%5B5m%5D))%20by%20(job)'],
      ...['/tienda?talla=10+and+up&color=red+or+blue', '/credit-union?q=union+(all+branches)'],
      ...['/contacto?pais=(select+one)&acepta=si', '/buscar?q=%22rock%22+--+los+90'],
      ...['/api/v1/query?query=(up+==+1)+and+(node_load1+%3E+5)', '/lista?a=1;b=2;select=3'],
      ...['/buscar?q=create+table+in+word;+how+to', '/buscar?q=rooms+for+2+and+3+between+1+and+9'],
      ...['/cb?code=4/0AX4XfWh7--&scope=email', '/graphql?query=%7Bitems(first:10)%7Bid%7D%7D'],
      ...['/issues/?jql=(project=10000)+and+(status=3)', '/buscar?q=php+user()+function'],
    ]) {
      for (const method of ['GET', 'POST', 'HEAD']) {
        expect(alertsOf(method, target), `${method} ${target}`).toEqual([]);
      }
    }
  });

  // The rule of SigmaHQ says it of itself: "User searches in search boxes of the respective
  // website". Since S75 a `+` is the space that it is, so more of them are, and the before-next
  // review has how many.
  it('takes a search for the words of SQL for an injection', () => {
    for (const target of ['/buscar?q=order+by+price', '/?s=order+by+date&post_type=product']) {
      expect(alertsOf('GET', target), target).toEqual(['SQL Injection Strings In URI']);
    }
  });
});
