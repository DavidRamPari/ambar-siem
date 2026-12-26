/**
 * What happened, or what a rule detects, in the page's language (S50b-05).
 *
 * An alert begins with what its own events say, by their names (S54): what the rule looks for is
 * the same in every alert of it. Then the rule, and on the page of the alert why it matters.
 *
 * A rule's description says what the rule looks for, in its author's English. Its playbook
 * says it in English and in Spanish, so the playbook's words go first where there is one,
 * with a note that AI wrote them; the author's stay on the same page under their own name.
 * Without a playbook, and for the monitors, which are Ámbar's own and write in both
 * languages, the description is what there is.
 */
import type { Alert, NormalizedEvent } from '@centinela/shared';
import { clsx } from 'clsx';
import { Sparkles } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { SkeletonLines } from '../../components/ui/Skeleton';
import { isLanguage } from '../../i18n';
import { PlaybookText } from './playbook/PlaybookText';
import type { PlaybookPart } from './playbook/PlaybookPanel';
import { usePlaybook } from './playbook/use-playbook';
import { useStory } from './timeline/describe';

interface LeadProps {
  /** The rule's description, or the monitor's in the page's language. */
  description: string | null;
  className?: string;
}

/** What happened: the first lines of an alert. */
export function AlertSummary({
  alert,
  events,
  ...lead
}: LeadProps & {
  alert: Pick<Alert, 'ruleId' | 'ruleType' | 'count'>;
  events: readonly NormalizedEvent[];
  /** Whether it goes on with why it matters. */
  matters?: boolean;
}) {
  const story = useStory();
  if (alert.ruleType === 'system') return <Description {...lead} />;
  const lines = story(alert, events);
  return (
    <>
      {lines.length > 0 ? (
        // Log content is attacker-controlled: plain text, never markup.
        <p className={clsx(lead.className, 'font-bold [overflow-wrap:anywhere] text-fg')}>
          {lines.map((line) => `${line}.`).join(' ')}
        </p>
      ) : null}
      <FromPlaybook ruleId={alert.ruleId} part="summary" {...lead} />
    </>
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
  matters = false,
}: LeadProps & { ruleId: string; part: PlaybookPart; matters?: boolean }) {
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
      {matters ? (
        <>
          <h3 className="mt-3 font-bold text-fg">{t('playbook.sections.whyItMatters')}</h3>
          <p className={clsx(className, 'text-fg')}>
            <PlaybookText text={playbook.data.playbook.whyItMatters} />
          </p>
        </>
      ) : null}
      <p className="mt-1.5 flex items-center gap-1.5 text-small text-muted">
        <Sparkles aria-hidden="true" strokeWidth={1.75} className="size-3.5 shrink-0" />
        {t('playbook.summaryNote')}
      </p>
    </>
  );
}
