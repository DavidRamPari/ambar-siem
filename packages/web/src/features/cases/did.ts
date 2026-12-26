/** What somebody did in a case, in one line (S33), for its page and for its report. */
import type { CaseAction, CaseEntry, CaseResolution } from '@centinela/shared';
import type { TFunction } from 'i18next';

const TASK_DID = {
  done: 'cases.did.taskDone',
  skipped: 'cases.did.taskSkipped',
  open: 'cases.did.taskOpen',
} as const;
const RUN_DID = {
  done: 'cases.did.ranDone',
  failed: 'cases.did.ranFailed',
  expired: 'cases.did.ranExpired',
} as const;

/**
 * What somebody, or an AI, wrote in it: plain text, with its line breaks. Of several tasks that
 * were added at once there is only how many: each one is said when it is done.
 */
export function writtenIn(action: CaseAction | null): string[] {
  switch (action?.kind) {
    case 'comment':
      return [action.text];
    case 'tasks':
      return action.count === 1 ? action.first : [];
    case 'task':
      return action.note === null ? [action.text] : [action.text, action.note];
    case 'asked':
      return [action.reason];
    case 'rejected':
      return action.note === null ? [] : [action.note];
    case 'summary':
      return [action.text];
    default:
      return [];
  }
}

export function didText(
  t: TFunction,
  { by, action }: CaseEntry,
  /** How it ended, in the words of whoever reads it. */
  named: (resolution: CaseResolution) => string = (resolution) => t(`resolutions.${resolution}`),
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
    case 'tasks':
      return t('cases.did.tasks', { by, count: action.count });
    case 'task':
      return t(TASK_DID[action.state], { by });
    case 'asked':
    case 'approved':
    case 'rejected':
      return t(`cases.did.${action.kind}`, {
        by,
        action: action.action,
        target: action.target.name,
      });
    case 'ran':
      return t(RUN_DID[action.state], { action: action.action, target: action.target.name });
    // Wherever it is read, it says who wrote it.
    case 'summary':
      return t('cases.did.summary', { by, model: action.model });
    case undefined:
      return t('cases.did.unknown', { by });
  }
}
