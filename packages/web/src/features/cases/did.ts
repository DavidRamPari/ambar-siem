/** What somebody did in a case, in one line (S33), for its page and for its report. */
import type { CaseEntry, Resolution } from '@centinela/shared';
import type { TFunction } from 'i18next';

export function didText(
  t: TFunction,
  { by, action }: CaseEntry,
  /** How it ended, in the words of whoever reads it. */
  named: (resolution: Resolution) => string = (resolution) => t(`resolutions.${resolution}`),
): string {
  switch (action?.kind) {
    case 'opened':
      return action.alerts === 0
        ? t('cases.did.opened', { by })
        : t('cases.did.openedWith', { by, count: action.alerts });
    case 'comment':
      return t('cases.did.comment', { by });
    case 'added':
      return t('cases.did.added', { by, count: action.alerts.count });
    case 'removed':
      return t('cases.did.removed', { by, count: action.alerts.count });
    case 'owner':
      if (action.to === null) return t('cases.did.left', { by });
      return action.to === by
        ? t('cases.did.took', { by })
        : t('cases.did.gave', { by, to: action.to });
    case 'title':
      return t('cases.did.title', { by, title: action.to });
    case 'closed':
      return t('cases.did.closed', { by, resolution: named(action.resolution) });
    case 'reopened':
      return t('cases.did.reopened', { by });
    case undefined:
      return t('cases.did.unknown', { by });
  }
}
