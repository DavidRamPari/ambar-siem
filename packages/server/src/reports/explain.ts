/**
 * What an alert means, for somebody who does not know its rule (S35): the summary of the playbook
 * of the rule, which AI wrote; what the company wrote of a rule of its own; or what Ámbar says of
 * one of its monitors.
 */
import { titleIn, type Explanation, type PlaybookLanguage } from '@centinela/shared';
import { loadContentPack } from '../content/pack.js';
import type { AppDeps } from '../deps.js';
import { monitorMeta } from '../monitors/index.js';

export interface Explained {
  /** In the language that was asked for, when Ámbar has it. Those of SigmaHQ are in English. */
  title: string;
  explained: Explanation | null;
}

export type Explain = (rule: { ruleId: string; title: string }) => Explained;

export function createExplain(
  { config, rules }: Pick<AppDeps, 'config' | 'rules'>,
  lang: PlaybookLanguage,
): Explain {
  return ({ ruleId, title: written }) => {
    const title = titleIn(lang, { ruleId, title: written });
    const monitor = monitorMeta(ruleId);
    if (monitor !== undefined) {
      const text = monitor.description[lang];
      return { title: monitor.title[lang], explained: { text, byAi: false } };
    }
    const summary = loadContentPack(config.contentDir).get(ruleId)?.playbooks[lang].summary;
    if (summary !== undefined) return { title, explained: { text: summary, byAi: true } };
    // The description of a rule that came with Ámbar is in English, so it is not shown as one.
    const own = rules.own(ruleId) && rules.get(ruleId)?.meta.description;
    return { title, explained: own ? { text: own, byAi: false } : null };
  };
}
