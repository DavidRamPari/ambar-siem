/**
 * The test events of the guides of SigmaHQ's rules, as the lines that they come in (S76). As with
 * the logs of a web server (`web-lines.ts`, S75), the engine was asked about the event of each
 * guide, with the names that its rule wants, and never whether a real one has them.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { SourceType } from '@centinela/shared';
import { failureKeys, failuresFileSchema, fixtureKey } from '../../src/content/failures.js';
import { fixtureFields } from '../../src/content/schema.js';
import { readContentDir } from '../../src/content/validate.js';
import { loadRuleSet } from '../../src/detection/index.js';
import { repoRoot } from '../../src/paths.js';
import { linuxLines } from './linux-lines.js';
import { windowsLines } from './windows-lines.js';

/** The same event, by how it came. */
export type Lines = Readonly<
  Record<string, { readonly source: SourceType; readonly line: string }>
>;
export interface GuideEvent {
  /** The file of the rule. */
  readonly rule: string;
  readonly ruleId: string;
  /** Whether the rule has to match it. */
  readonly matches: boolean;
  readonly description: string;
  readonly lines: Lines;
}

const AS_THEY_COME = { windows: windowsLines, linux: linuxLines } as const;

/**
 * Every test event of the guides of the rules for a system, but for the ones that are known to say
 * something else than their rule (`content/sigma-failures.json`).
 */
export function guideEvents(product: keyof typeof AS_THEY_COME): GuideEvent[] {
  const { rules } = loadRuleSet(join(repoRoot, 'rules'));
  const content = new Map(
    readContentDir(join(repoRoot, 'content', 'sigma')).entries.map((entry) => [
      entry.content.rule.id.toLowerCase(),
      entry.content,
    ]),
  );
  const known = failureKeys(
    failuresFileSchema.parse(
      JSON.parse(readFileSync(join(repoRoot, 'content', 'sigma-failures.json'), 'utf8')),
    ),
  );
  return rules.flatMap(({ meta: { id, path, logsource, supported } }) => {
    const fixtures = content.get(id.toLowerCase())?.fixtures;
    if (logsource?.product !== product || !supported || !fixtures) return [];
    const { category, service } = logsource;
    return (['positive', 'negative'] as const).flatMap((kind) =>
      fixtures[kind].flatMap(({ description, event }, index) => {
        if (known.has(fixtureKey(id, kind, index, event))) return [];
        const lines = AS_THEY_COME[product](fixtureFields(event), category, service);
        const rule = path.split('/').at(-1) ?? path;
        return [{ rule, ruleId: id, matches: kind === 'positive', description, lines }];
      }),
    );
  });
}
