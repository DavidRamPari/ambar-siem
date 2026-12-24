/**
 * The rules for no product, on the logs of the products that have what they ask for (S25): each
 * test event of their guides, written as a FortiGate, Microsoft Defender or Sysmon writes it and
 * read by the parser. A rule that does not say of one of them what its guide says is here, with
 * what that log does not have.
 */
import { basename, join } from 'node:path';
import type { NormalizedEvent } from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { describe, expect, it } from 'vitest';
import { EventView } from '../../src/detection/event-view.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { buildRulePlan, selectRules } from '../../src/detection/prefilter.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import { guideLogs, type GuideLog, type LogKind } from '../samples/guide-logs.js';

const WEB_FILTER: readonly LogKind[] = ['web filter', 'web filter, path only'];
const ALL_WEB: readonly LogKind[] = [...WEB_FILTER, 'HTTP transaction'];

const LACKING: ReadonlyArray<readonly [rule: string, logs: readonly LogKind[]]> = [
  // What the server answered. The log of the transaction has it.
  ['proxy_malware_ursnif_download_url.yml', WEB_FILTER],
  ['proxy_cve_2022_36804_exchange_owassrf_exploitation.yml', WEB_FILTER],
  ['proxy_cve_2022_36804_exchange_owassrf_poc_exploitation.yml', WEB_FILTER],
  ['proxy_exploit_cve_2023_22518_confluence_auth_bypass.yml', WEB_FILTER],
  ['proxy_exploit_cve_2023_43261_milesight_information_disclosure.yml', WEB_FILTER],
  [
    'proxy_exploit_cve_2023_4966_citrix_sensitive_information_disclosure_exploit_attempt.yml',
    WEB_FILTER,
  ],
  // The body of the request.
  ['proxy_cve_2023_46747_f5_remote_code_execution.yml', ALL_WEB],
  // That there was no user agent. A log without one says only that it does not know.
  ['proxy_ua_empty.yml', ALL_WEB],
  // The text of a TXT record.
  ['net_dns_susp_txt_exec_strings.yml', ['DNS filter', 'Sysmon']],
  // That a file was only sent to be looked at, which the rule knows by the words of Symantec.
  [
    'av_exploit_cve_2021_34527_print_nightmare.yml',
    ['antivirus of a FortiGate', 'Microsoft Defender'],
  ],
];

describe('the guides of the rules for no product', () => {
  const ruleSet = loadRuleSet(join(repoRoot, 'rules'));
  const parsers = createParserRegistry();
  const receivedAt = new Date('2026-12-20T19:05:00Z');

  function eventOf({ source, line }: GuideLog): NormalizedEvent {
    const parsed = parsers
      .get(source)
      ?.parse(line, { source, host: 'fw-01', receivedAt, timezone: 'UTC' });
    if (!parsed?.ok) throw new Error(parsed?.reason ?? 'no parser');
    return { ...parsed.event, id: uuidv7(), ingestedAt: receivedAt.toISOString() };
  }
  /** Every rule that matches it, looking at them one by one. */
  const matching = (event: NormalizedEvent) =>
    ruleSet.router
      .route(event.logsources)
      .filter((rule) => rule.detection.matches(new EventView(event)));

  it('say what the logs of a product give', () => {
    const logs = guideLogs();
    const wrong = logs.filter((log) => {
      const found = matching(eventOf(log)).some(({ meta }) => meta.id === log.ruleId);
      return found !== log.matches;
    });
    expect(new Set(wrong.map(({ rule, as }) => `${basename(rule)}: ${as}`))).toEqual(
      new Set(LACKING.flatMap(([rule, kinds]) => kinds.map((as) => `${rule}: ${as}`))),
    );
    // Each of the rules with a guide, in two or three logs.
    expect(new Set(logs.map(({ ruleId }) => ruleId)).size).toBeGreaterThan(70);
  });

  it('lose no rule to the prefilter, whichever of the values it is about', () => {
    let matches = 0;
    for (const log of guideLogs()) {
      const event = eventOf(log);
      const plan = buildRulePlan(ruleSet.router.route(event.logsources), ruleSet.literals);
      const taken = selectRules(plan, new EventView(event, ruleSet.memoSlots), ruleSet.literals);
      const rules = matching(event);
      expect(taken, log.line).toEqual(expect.arrayContaining(rules));
      matches += rules.length;
    }
    expect(matches).toBeGreaterThan(300);
  });
});
