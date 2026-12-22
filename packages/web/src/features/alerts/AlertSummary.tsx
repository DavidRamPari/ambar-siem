/**
 * What happened, or what a rule detects, in the page's language (S50b-05).
 *
 * A rule's description says what the rule looks for, in its author's English. Its playbook
 * says it in English and in Spanish, so the playbook's words go first where there is one,
 * with a note that AI wrote them; the author's stay on the same page under their own name.
 * Without a playbook, and for the monitors, which are Ámbar's own and write in both
 * languages, the description is what there is.
 */
import type { Alert } from '@centinela/shared';
import { clsx } from 'clsx';
import { Sparkles } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { SkeletonLines } from '../../components/ui/Skeleton';
import { isLanguage } from '../../i18n';
import { PlaybookText } from './playbook/PlaybookText';
import type { PlaybookPart } from './playbook/PlaybookPanel';
import { usePlaybook } from './playbook/use-playbook';

interface LeadProps {
  /** The rule's description, or the monitor's in the page's language. */
  description: string | null;
  className?: string;
}

/** What happened: the first lines of an alert. */
export function AlertSummary({
  alert,
  ...lead
}: LeadProps & { alert: Pick<Alert, 'ruleId' | 'ruleType'> }) {
  return alert.ruleType === 'system' ? (
    <Description {...lead} />
  ) : (
    <FromPlaybook ruleId={alert.ruleId} part="summary" {...lead} />
  );
}

/** What a rule detects: the first lines of its page. */
export function RuleSummary({ ruleId, ...lead }: LeadProps & { ruleId: string }) {
  return <FromPlaybook ruleId={ruleId} part="whatItDetects" {...lead} />;
}

function Description({ description, className }: LeadProps) {
  const { t } = useTranslation();
  return (
    <p className={clsx(className, description ? 'text-fg' : 'text-muted')}>
      {description ?? t('alerts.panel.noDescription')}
    </p>
  );
}

function FromPlaybook({
  ruleId,
  part,
  description,
  className,
}: LeadProps & { ruleId: string; part: PlaybookPart }) {
  const { t, i18n } = useTranslation();
  const language = isLanguage(i18n.resolvedLanguage) ? i18n.resolvedLanguage : 'en';
  const playbook = usePlaybook(ruleId, language);
  if (playbook.isPending) return <SkeletonLines lines={2} className={className} />;
  if (!playbook.data) return <Description description={description} className={className} />;
  return (
    <>
      <p className={clsx(className, 'text-fg')}>
        <PlaybookText text={playbook.data.playbook[part]} />
      </p>
      <p className="mt-1.5 flex items-center gap-1.5 text-small text-muted">
        <Sparkles aria-hidden="true" strokeWidth={1.75} className="size-3.5 shrink-0" />
        {t('playbook.summaryNote')}
      </p>
    </>
  );
}
