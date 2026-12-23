import type { MonitorMeta } from '@centinela/shared';
import type { AlertRuleInfo } from '../pipeline/types.js';

/** What an alert says of the monitor that raised it, in the place of a rule. */
export function monitorRuleInfo(meta: MonitorMeta): AlertRuleInfo {
  return {
    id: meta.id,
    title: meta.title.en,
    type: 'system',
    level: meta.level,
    techniques: [...meta.techniques],
    tactics: [...meta.tactics],
    author: 'Ámbar',
    url: null,
    license: 'AGPL-3.0-only',
  };
}
