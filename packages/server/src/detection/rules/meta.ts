/**
 * `RuleMeta` extraction (ARCHITECTURE §3.3). SigmaHQ rules carry the DRL 1.1 license and a
 * link to the rule at the vendored commit; Centinela's own rules are MIT. One that is written in
 * the dashboard has those of the rule that it began as, if it was one of SigmaHQ (S30). Tactics
 * come from the ATT&CK data, never from tactic tags alone.
 */
import {
  techniquesFromTags,
  type AttackIndex,
  type LogSource,
  type RuleMeta,
  type RuleOrigin,
} from '@centinela/shared';
import type { AlertRuleInfo } from '../../pipeline/types.js';
import { upstreamPath } from '../vendor/folders.js';
import type { RuleHeader } from './schema.js';

const SIGMA_FOLDER = 'sigma/';
/** Not one of the repository: where the rules of the dashboard would be if they were files. */
export const OWN_FOLDER = 'own/';

/** The licence of SigmaHQ's rules, as their authors and the drafts of Ámbar write it. */
const DRL = /^(?:DRL|Detection[- ]Rule[- ]License)[- ]?(?:v?1\.1)?$/i;
const SIGMAHQ_RULE = /^https:\/\/github\.com\/SigmaHQ\/sigma\/blob\/\S+\.yml$/;

export interface MetaContext {
  /** Path relative to the rules folder, with `/` separators. */
  relPath: string;
  /** SigmaHQ commit recorded in `rules/sigma/README.md`. */
  sigmaCommit: string | null;
  attack: AttackIndex;
}

export function sigmaRuleUrl(relPath: string, commit: string | null): string | null {
  if (commit === null || !relPath.startsWith(SIGMA_FOLDER)) return null;
  const path = upstreamPath(relPath.slice(SIGMA_FOLDER.length));
  return `https://github.com/SigmaHQ/sigma/blob/${commit}/${path}`;
}

function toLogsource(header: RuleHeader): LogSource | null {
  if (header.correlation !== undefined || header.logsource === undefined) return null;
  const { product, service, category } = header.logsource;
  return {
    ...(product !== undefined && { product }),
    ...(service !== undefined && { service }),
    ...(category !== undefined && { category }),
  };
}

function originOf(relPath: string): RuleOrigin {
  if (relPath.startsWith(SIGMA_FOLDER)) return 'sigmahq';
  return relPath.startsWith(OWN_FOLDER) ? 'own' : 'centinela';
}

/** What the licence of a rule asks to say with its alerts, besides its author. */
function attributionOf(
  header: RuleHeader,
  origin: RuleOrigin,
  ctx: MetaContext,
): Pick<RuleMeta, 'url' | 'license'> {
  switch (origin) {
    case 'sigmahq':
      return { url: sigmaRuleUrl(ctx.relPath, ctx.sigmaCommit), license: 'DRL-1.1' };
    case 'centinela':
      return { url: null, license: 'MIT' };
    case 'own': {
      if (!DRL.test(header.license?.trim() ?? '')) return { url: null, license: null };
      const url = header.references.find((reference) => SIGMAHQ_RULE.test(reference));
      return { url: url ?? null, license: 'DRL-1.1' };
    }
  }
}

export function buildRuleMeta(header: RuleHeader, ctx: MetaContext): RuleMeta {
  const origin = originOf(ctx.relPath);
  const techniques = techniquesFromTags(header.tags);
  return {
    id: header.id,
    name: header.name ?? null,
    title: header.title,
    description: header.description,
    type: header.correlation === undefined ? 'sigma' : 'correlation',
    level: header.level,
    status: header.status ?? null,
    author: header.author,
    references: header.references,
    date: header.date,
    modified: header.modified,
    tags: header.tags,
    techniques,
    tactics: ctx.attack.tacticsFor(techniques),
    logsource: toLogsource(header),
    falsepositives: header.falsepositives,
    origin,
    path: `rules/${ctx.relPath}`,
    ...attributionOf(header, origin, ctx),
    supported: true,
    unsupportedReason: null,
    buildingBlock: false,
    enabled: true,
  };
}

/** The rule snapshot an alert candidate carries (ARCHITECTURE §2.3). */
export function alertRuleInfo(meta: RuleMeta): AlertRuleInfo {
  return {
    id: meta.id,
    title: meta.title,
    type: meta.type,
    level: meta.level,
    techniques: [...meta.techniques],
    tactics: [...meta.tactics],
    author: meta.author,
    url: meta.url,
    license: meta.license,
  };
}
