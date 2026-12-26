/**
 * What the guides of the rules of a case say to do (S36, ARCHITECTURE §7.6). They are the
 * playbooks of S7, which AI wrote: a step is read from there when somebody chooses it, so a
 * task that says that it is of a guide says what the guide says.
 */
import {
  GUIDE_PARTS,
  type Alert,
  type CaseGuides,
  type GuidePart,
  type GuideStep,
  type PlaybookLanguage,
} from '@centinela/shared';
import { loadContentPack } from '../content/pack.js';
import type { AppDeps } from '../deps.js';
import { detectionsOf } from '../reports/case-report.js';

type GuideDeps = Pick<AppDeps, 'config'>;

/** The steps of a rule, by part; undefined for one without a guide. */
function stepsOf(
  { config }: GuideDeps,
  ruleId: string,
  lang: PlaybookLanguage,
): Record<GuidePart, readonly string[]> | undefined {
  const playbook = loadContentPack(config.contentDir).get(ruleId)?.playbooks[lang];
  return playbook && { triage: playbook.triageSteps, response: playbook.responseSteps };
}

const keyOf = ({ ruleId, part, index }: GuideStep) => `${ruleId} ${part} ${index}`;

/** The guides of the rules of these alerts, the highest rule first. */
export function guidesOf(
  deps: GuideDeps,
  alerts: readonly Alert[],
  lang: PlaybookLanguage,
  added: readonly GuideStep[],
): CaseGuides {
  const known = new Set(added.map(keyOf));
  return {
    items: detectionsOf(alerts).flatMap(({ ruleId, title, level }) => {
      const steps = stepsOf(deps, ruleId, lang);
      if (steps === undefined) return [];
      return {
        ruleId,
        title,
        level,
        steps: GUIDE_PARTS.flatMap((part) =>
          steps[part].map((text, index) => ({
            part,
            index,
            text,
            added: known.has(keyOf({ ruleId, part, index })),
          })),
        ),
      };
    }),
  };
}
