/**
 * The rules of SigmaHQ for Windows and for Linux on what comes from one (S76).
 *
 * Each test event of their guides is written as Fluent Bit sends it, as a file of events has it, or
 * as a line of auth.log, an entry of the journal and what the collector hands over. The parser reads
 * it and the engine looks at it, as with any other line. Until S76 only the event was tried, as its
 * guide has it. 18 of the 2,877 rules were right there and matched none of those lines, and 15 more
 * missed some: a log that Windows calls otherwise, a file that was deleted and no copy of it kept, a
 * level or a text that no field had, what sudo calls its own parts, and the name of the program in
 * the journal. The rules for a web server are in `web-rules.test.ts`, and the ones for no product in
 * `guide-logs.test.ts`.
 */
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createEngine } from '../../src/detection/engine.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { parseRuleYaml } from '../../src/detection/rules/ruleset.js';
import { ruleParts, type RuleParts } from '../../src/detection/sigma/parts.js';
import { whyMatched } from '../../src/detection/why.js';
import { createParserRegistry } from '../../src/parsers/index.js';
import { repoRoot } from '../../src/paths.js';
import { guideEvents, type GuideEvent } from '../samples/guide-events.js';
import { testId } from './helpers.js';

const ruleSet = loadRuleSet(join(repoRoot, 'rules'));
const engine = createEngine(ruleSet);
const parsers = createParserRegistry();
const receivedAt = new Date('2026-12-28T19:05:00Z');

/** How the event of a guide came, and whether its rule raised an alert for it. */
function seen({ ruleId, lines }: GuideEvent): Array<readonly [comes: string, seen: boolean]> {
  return Object.entries(lines).map(([comes, { source, line }]) => {
    const parsed = parsers.get(source)?.parse(line, {
      ...{ source, host: 'host01', receivedAt, timezone: 'UTC' },
    });
    if (!parsed?.ok) throw new Error(`${parsed?.reason ?? 'no parser'}: ${line}`);
    const event = { ...parsed.event, id: testId(), ingestedAt: receivedAt.toISOString() };
    return [comes, engine.process(event).some(({ rule }) => rule.id === ruleId)] as const;
  });
}

/** What no event has, and the rules that ask for it: they match none of these lines. */
const LACKING: Readonly<Record<string, string>> = {
  // `Level: Error`, and Windows writes a 2.
  'win_vul_cve_2020_0688.yml': 'the level of an event by its name in English',
};

describe.each([
  { product: 'windows', rules: 2_689, lines: 20_000 },
  { product: 'linux', rules: 188, lines: 1_500 },
] as const)('the rules for $product', ({ product, rules, lines }) => {
  const guides = guideEvents(product);

  it('match what they look for, however it comes', () => {
    const blind = new Set<string>();
    for (const guide of guides) {
      if (!guide.matches) continue;
      for (const [comes, found] of seen(guide)) {
        if (!found && !(guide.rule in LACKING)) blind.add(`${guide.rule}: ${comes}`);
      }
    }
    expect([...blind]).toEqual([]);
    expect(new Set(guides.map(({ rule }) => rule)).size).toBeGreaterThanOrEqual(rules);
    const tried = guides.reduce((sum, guide) => sum + Object.keys(guide.lines).length, 0);
    expect(tried).toBeGreaterThan(lines);
  });

  it('do not match what their guides leave out', () => {
    const wrong = guides.flatMap((guide) =>
      guide.matches
        ? []
        : seen(guide).flatMap(([comes, found]) =>
            found ? [`${guide.rule}: ${comes}: ${guide.description}`] : [],
          ),
    );
    expect(wrong).toEqual([]);
  });

  // Review of version 0.4.4, R08. A rule that looks for words anywhere looks in the line as it says
  // things: an entry of the journal with its program in front, as rsyslog writes it (S76), and a
  // line of JSON without the escapes of JSON. The page of the alert showed that as the line of the
  // log, and the log has neither. S79 asked this of the rules of the web alone.
  it('show as the line of the log only what the line has', () => {
    /** The parts of the rules that look for a word anywhere, by the id of the rule. */
    const parts = new Map<string, RuleParts | null>();
    const partsOf = (ruleId: string): RuleParts | null => {
      if (!parts.has(ruleId)) {
        const parsed = parseRuleYaml(ruleSet.rule(ruleId)?.source ?? '');
        const { detection } = ('error' in parsed ? {} : parsed.doc) as {
          detection?: Record<string, unknown>;
        };
        const read = detection === undefined ? null : ruleParts(detection);
        const anywhere = read?.selections.some(({ alternatives }) =>
          alternatives.some((items) => items.some(({ field }) => field === null)),
        );
        parts.set(ruleId, anywhere === true ? read : null);
      }
      return parts.get(ruleId) ?? null;
    };
    const wrong: string[] = [];
    let [written, read] = [0, 0];
    for (const { rule, ruleId, matches, lines: ways } of guides) {
      const asked = matches ? partsOf(ruleId) : null;
      if (asked === null) continue;
      for (const [comes, { source, line }] of Object.entries(ways)) {
        const parsed = parsers.get(source)?.parse(line, {
          ...{ source, host: 'host01', receivedAt, timezone: 'UTC' },
        });
        if (!parsed?.ok) continue;
        const event = { ...parsed.event, id: testId(), ingestedAt: receivedAt.toISOString() };
        for (const reason of whyMatched(asked, event)?.reasons ?? []) {
          if (reason.field !== null || reason.said === null) continue;
          if (reason.read) read += 1;
          else written += 1;
          const texts = reason.said.flatMap((part) => ('text' in part ? [part.text] : []));
          if (!reason.read && !texts.every((text) => event.message.includes(text))) {
            wrong.push(`${rule}, ${comes}: ${texts.join('…').slice(0, 60)}`);
          }
        }
      }
    }
    expect(wrong).toEqual([]);
    // Both happen: most words are in the line as it is, and a few only in what it says.
    expect(written).toBeGreaterThan(product === 'windows' ? 20 : 100);
    expect(read).toBeGreaterThan(product === 'windows' ? 0 : 2);
  });

  it('is said when one of these does see it', () => {
    const now = guides.filter(
      (guide) => guide.matches && guide.rule in LACKING && seen(guide).some(([, found]) => found),
    );
    expect(now.map(({ rule }) => rule)).toEqual([]);
  });
});
