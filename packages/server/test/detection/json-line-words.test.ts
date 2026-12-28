/**
 * What a rule looks for in the whole line, when the line is JSON. A shipper writes an event of
 * Windows as JSON, and Caddy and Traefik write their requests so. In that line a quote is `\"`, a
 * backslash is two, a letter that is not of English is `\u00f1`, and Traefik writes `<`, `>` and
 * `&` as `\u003c`, `\u003e` and `\u0026`. A rule that names no field looked at the line as it was
 * written, so the words that have one of those were never there: the same request raised an alert
 * through nginx and none through Traefik, and three rules of SigmaHQ about Exchange could not
 * match what a shipper sends.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  MAX_MESSAGE_LENGTH,
  type NormalizedEvent,
  type SourceType,
  type WebLogSource,
} from '@centinela/shared';
import { beforeAll, describe, expect, it } from 'vitest';
import { createEngine } from '../../src/detection/engine.js';
import { withoutJsonEscapes } from '../../src/detection/event-view.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import type { IngestContext } from '../../src/pipeline/types.js';
import { matches, matchesEvent, ruleSetFrom, testId } from './helpers.js';

const registry = createParserRegistry();
const ctx: IngestContext = {
  source: 'nginx_access',
  host: 'web-01',
  receivedAt: new Date('2026-12-27T18:00:00Z'),
  timezone: 'UTC',
};

describe('a word in a line of JSON', () => {
  const words = (...keywords: string[]) => ({ keywords, condition: 'keywords' });
  /** Whether the words are in a line of that source. */
  const found = (source: SourceType, message: string, ...keywords: string[]) =>
    matchesEvent(words(...keywords), { source, message, fields: {} });
  const line = (text: string) => `{"n":1,"said":${JSON.stringify(text)}}`;

  it('is found as the line says it, and not as JSON writes it', () => {
    // A quote, a backslash, and a letter that a shipper writes by its number.
    expect(found('windows_event', line('x -Confirm "False"'), ' -Confirm "False"')).toBe(true);
    expect(found('sysmon', line('C:\\inetpub\\wwwroot'), 'C:\\\\inetpub')).toBe(true);
    expect(found('windows_event', '{"said":"la contrase\\u00f1a"}', 'contraseña')).toBe(true);
    expect(found('m365_audit', line('regla "reenviar"'), 'regla "reenviar"')).toBe(true);
    expect(found('caddy_access', line('/?a=" onload="x'), ' onload="')).toBe(true);
    // Two halves of a letter that is beyond the first 65,536.
    expect(found('windows_event', '{"said":"\\ud83d\\ude00"}', '😀')).toBe(true);
    // What Traefik does with the three that HTML has.
    expect(found('traefik_access', '{"p":"/?q=\\u003cscript\\u003e"}', '=<script>')).toBe(true);
    expect(found('traefik_access', '{"p":"/?a\\u0026b"}', 'a&b')).toBe(true);
  });

  it('is found by what the line has between its texts, as before', () => {
    const message = '{"Channel":"Security","said":"C:\\\\Windows\\\\Temp"}';
    expect(found('windows_event', message, '"Channel":"Security"')).toBe(true);
    expect(found('windows_event', message, 'C:\\\\Windows\\\\Temp')).toBe(true);
  });

  it('is not what an escaped backslash only looks like', () => {
    // The client sent the six characters `\u003c`, and JSON writes its backslash twice.
    const message = `{"p":${JSON.stringify('/?q=\\u003cscript\\u003e')}}`;
    expect(message).toContain('\\\\u003c');
    expect(found('traefik_access', message, '=<script>')).toBe(false);
    expect(found('traefik_access', message, '=\\\\u003cscript')).toBe(true);
    expect(found('caddy_access', message, '=<script>')).toBe(false);
    expect(found('caddy_access', message, '=\\\\u003cscript')).toBe(true);
  });

  it('is found as it was written too in a line of Traefik, which can be text', () => {
    // Its text begins like JSON when it trusts what somebody says of their address.
    const text =
      '{x, 203.0.113.9 - - [27/Dec/2026:15:57:57 +0000] "GET /a\\nb?q=<script> HTTP/1.1" 200 5';
    expect(found('traefik_access', text, 'a\\\\nb')).toBe(true);
    expect(found('traefik_access', text, '=<script>')).toBe(true);
    // And one that does not begin like it is as it came.
    const usual = text.slice(4);
    expect(
      found('traefik_access', usual.replace('<script>', '\\u003cscript\\u003e'), '=<script>'),
    ).toBe(false);
  });

  it('is left as it is in a line that is not JSON', () => {
    // nginx writes a quote as `\x22`, and nothing reads `\u003c` as a letter there.
    const nginx = '203.0.113.9 - - [27/Dec/2026:15:57:57 +0000] "GET /?q=\\u003cscript\\u003e"';
    expect(found('nginx_access', nginx, '=<script>')).toBe(false);
    // The message of a program is whatever it wrote, also when it begins like JSON.
    expect(found('journald', '{ copy C:\\new\\table }', 'C:\\\\new\\\\table')).toBe(true);
    expect(found('journald', '{"said":"\\u003cscript\\u003e"}', '<script>')).toBe(false);
    // An event that does not say where it comes from, as the ones of some tests.
    expect(matches(words('<script>'), { message: '{"said":"\\u003cscript\\u003e"}' })).toBe(false);
  });

  it('is found in the beginning of a line that was cut, and in its fields (S70)', () => {
    const start = '{"said":"a \\"b\\" c","more":"';
    const message = `${start}${'x'.repeat(MAX_MESSAGE_LENGTH - start.length)}`;
    expect(found('windows_event', message, 'a "b" c')).toBe(true);
    expect(
      matchesEvent(words('jndi:ldap'), {
        source: 'caddy_access',
        message,
        fields: { ua: '${jndi:ldap://x}' },
      }),
    ).toBe(true);
    // The cut fell in the middle of an escape, which is left as it came.
    const half = `${message.slice(0, -3)}\\u0`;
    expect(half).toHaveLength(MAX_MESSAGE_LENGTH);
    expect(found('windows_event', half, 'a "b" c')).toBe(true);
    expect(found('windows_event', half, 'x\\\\u0')).toBe(true);
  });

  it('reads each escape once, whatever follows it', () => {
    expect(withoutJsonEscapes('a\\"b\\\\c\\/d\\be\\ff\\ng\\rh\\ti')).toBe(
      'a"b\\c/d\be\ff\ng\rh\ti',
    );
    expect(withoutJsonEscapes('\\u0041\\u00f1\\u003C\\u003e')).toBe('Añ<>');
    expect(withoutJsonEscapes('\\\\u0041 \\\\\\u0041 \\\\\\\\n')).toBe('\\u0041 \\A \\\\n');
    // What is not an escape of JSON stays, to its last character.
    for (const same of ['', 'abc', '\\x22', '\\u12', '\\u12g4', 'a\\', '\\', '\\u', '\\U0041']) {
      expect(withoutJsonEscapes(same), same).toBe(same);
    }
    expect(withoutJsonEscapes('\\x\\"')).toBe('\\x"');
  });

  it('takes as long as the line is long', () => {
    for (const piece of ['\\"', '\\\\', '\\u003c', '\\', '\\u', '\\u00', '"', '\\\\u', '\\x']) {
      const message = `{"a":"${piece.repeat(Math.floor(1_000_000 / piece.length))}`;
      const started = performance.now();
      withoutJsonEscapes(message);
      expect(performance.now() - started, piece).toBeLessThan(5_000);
    }
  });
});

describe('the same request, as each server writes it', () => {
  const PATHS = [
    'sigma/web/webserver_generic/web_xss_in_access_logs.yml',
    'sigma/web/webserver_generic/web_ssti_in_access_logs.yml',
  ];
  const rules = ruleSetFrom(
    Object.fromEntries(
      PATHS.map((path) => [path, readFileSync(join(repoRoot, 'rules', path), 'utf8')]),
    ),
  );
  const written = (file: string): string =>
    readFileSync(new URL(`../parsers/web/written/${file}.txt`, import.meta.url), 'utf8')
      .split('\n')
      .find((line) => line.includes('alert(1)')) as string;
  /**
   * The line that each server wrote for `/?q="><script>alert(1)</script>` (S68), and the way in
   * which it wrote the quote and the `>` before the script, which are taken out here.
   */
  const LOGS: Array<[WebLogSource, string, string, string]> = [
    ['nginx_access', 'Nginx Proxy Manager', written('npm-proxy'), '\\x22>'],
    ['apache_access', 'Apache', written('apache-vhosts'), '\\">'],
    ['caddy_access', 'Caddy', written('caddy'), '\\">'],
    ['traefik_access', 'Traefik, as text', written('traefik-text'), '">'],
    ['traefik_access', 'Traefik, as JSON', written('traefik'), '\\"\\u003e'],
  ];
  const titlesFor = (source: WebLogSource, line: string): string[] => {
    const result = registry.get(source)?.parse(line, { ...ctx, source });
    if (result?.ok !== true) throw new Error(`${result?.reason}: ${line}`);
    const event: NormalizedEvent = { ...result.event, id: testId(), ingestedAt: result.event.ts };
    return createEngine(rules)
      .process(event)
      .map(({ rule }) => rule.title);
  };

  it.each(LOGS)('raises the same alert in %s: %s', (source, _name, line, before) => {
    expect(line).toContain(`q=${before}`);
    // As it came, the request has a quote between the `=` and the script, and is no XSS for the
    // rule in any of them.
    expect(titlesFor(source, line)).toEqual([]);
    const script = line.replace(`q=${before}`, 'q=');
    expect(titlesFor(source, script)).toEqual(['Cross Site Scripting Strings']);
  });

  it('has the `<` of Traefik as Traefik wrote it', () => {
    // Not a guess: this is the line of Traefik 3.8.3, and encoding/json of Go writes it so.
    expect(written('traefik')).toContain('\\u003cscript\\u003ealert(1)\\u003c/script\\u003e');
    expect(written('caddy')).toContain('<script>alert(1)</script>');
  });
});

describe('an event of Windows, as a shipper sends it', () => {
  /** The record that Fluent Bit makes of an event, which has its text in `Message`. */
  function written(channel: string, provider: string, message: string): string {
    const record = {
      ProviderName: provider,
      EventID: 1,
      Keywords: '0x80000000000000',
      TimeCreated: '2026-12-27 12:59:07 -0500',
      Channel: channel,
      Computer: 'ex-01',
      Message: message,
      EventData: { Data: message },
    };
    return JSON.stringify(record).replace(
      /[\u0080-\uffff]/g,
      (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
    );
  }
  const exchange = (message: string) =>
    written('MSExchange Management', 'MSExchange CmdletLogs', `Cmdlet suceeded. Cmdlet ${message}`);

  let titlesFor: (line: string) => string[];
  beforeAll(() => {
    const engine = createEngine(loadRuleSet(join(repoRoot, 'rules')));
    titlesFor = (line) => {
      const result = registry
        .get('windows_event')
        ?.parse(line, { ...ctx, source: 'windows_event' });
      if (result?.ok !== true) throw new Error(`${result?.reason}: ${line}`);
      return engine
        .process({ ...result.event, id: testId(), ingestedAt: result.event.ts })
        .map(({ rule }) => rule.title)
        .toSorted();
    };
  });

  it('raises what SigmaHQ has for ProxyShell, whose words have quotes and backslashes', () => {
    const certificate = 'New-ExchangeCertificate, parameters -GenerateRequest -BinaryEncoded';
    expect(
      titlesFor(exchange(`${certificate} -RequestFile C:\\inetpub\\wwwroot\\salida.txt`)),
    ).toEqual(['Certificate Request Export to Exchange Webserver']);
    expect(
      titlesFor(exchange(`${certificate} -RequestFile \\\\localhost\\C$\\salida.txt`)),
    ).toEqual(['Certificate Request Export to Exchange Webserver']);
    expect(
      titlesFor(exchange('Remove-MailboxExportRequest, parameters -Identity ana -Confirm "False"')),
    ).toEqual(['Remove Exported Mailbox from Exchange Webserver']);
    expect(
      titlesFor(
        exchange('New-MailboxExportRequest, parameters -Mailbox ana -FilePath "\\\\ex-01\\c$\\a"'),
      ),
    ).toEqual(['Mailbox Export to Exchange Webserver']);
    expect(
      titlesFor(
        exchange(
          'New-ManagementRoleAssignment, parameters -Role "Mailbox Import Export" -User ana',
        ),
      ),
    ).toEqual(['Mailbox Export to Exchange Webserver']);
    // What is not there raises nothing, with the same quotes and backslashes.
    expect(titlesFor(exchange(`${certificate} -RequestFile D:\\copias\\salida.txt`))).toEqual([]);
    expect(
      titlesFor(exchange('Remove-MailboxExportRequest, parameters -Identity ana -Confirm "True"')),
    ).toEqual([]);
  });
});
