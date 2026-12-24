import { CircleAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '../../../api/client';
import { describeError } from '../../../lib/error-text';
import { refusalOf } from './hooks';

/** Why a rule could not be saved or deleted, and what to do about it. */
export function NotDone({
  title,
  error,
  gone,
}: {
  title: string;
  error: unknown;
  /** What to do when the rule is not there any more. */
  gone?: string;
}) {
  const { why, detail } = useReason(error, gone);
  return (
    <div role="alert" className="flex items-start gap-3 border-l-2 border-danger py-1 pl-4">
      <CircleAlert aria-hidden="true" className="mt-0.5 size-5 shrink-0 text-danger" />
      <div className="min-w-0 [overflow-wrap:anywhere]">
        <p className="font-semibold text-fg">{title}</p>
        <p className="max-w-prose text-fg">{why}</p>
        {detail ? <p className="text-small text-muted">{detail}</p> : null}
      </div>
    </div>
  );
}

function useReason(error: unknown, gone: string | undefined): { why: string; detail?: string } {
  const { t } = useTranslation();
  const refusal = refusalOf(error);
  if (refusal?.why === 'breaks') {
    const { titles } = refusal;
    const about = { count: titles.length, titles: titles.join(', ') };
    return { why: t('ruleEditor.refused.breaks', about) };
  }
  if (refusal !== null) return { why: t(`ruleEditor.refused.${refusal.why}`) };
  if (error instanceof ApiError) {
    // It could be saved a moment ago: another rule took its name, for example.
    if (error.status === 400) return { why: t('ruleEditor.refused.text') };
    if (error.status === 404 && gone !== undefined) return { why: gone };
  }
  const { action, detail } = describeError(t, error);
  return { why: action, detail };
}
