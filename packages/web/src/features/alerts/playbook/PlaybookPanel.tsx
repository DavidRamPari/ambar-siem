import type { PlaybookResponse, RuleMeta } from '@centinela/shared';
import { BookOpen, CircleAlert, Sparkles } from 'lucide-react';
import { clsx } from 'clsx';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { ExternalLink } from '../../../components/ui/ExternalLink';
import { None } from '../../../components/ui/None';
import { LoadingRegion, SkeletonLines, SkeletonText } from '../../../components/ui/Skeleton';
import { EmptyState, ErrorState } from '../../../components/ui/States';
import { isLanguage } from '../../../i18n';
import { useFormat } from '../../../lib/format';
import { useTitles } from '../../rules/titles';
import { LicenseValue } from '../RulePanel';
import { PlaybookText } from './PlaybookText';
import { usePlaybook } from './use-playbook';

/** The parts a page can show somewhere else, so the panel does not repeat them. */
export type PlaybookPart = 'summary' | 'whatItDetects' | 'whyItMatters';

/**
 * Playbook for a rule, from the content pack (session S7), in the UI language: the triage
 * and response steps first, side by side where they fit, then what helps to judge them
 * (false positives, what the rule detects, why it matters and the reason for its level).
 * The content is AI-generated from a SigmaHQ rule, so the panel says so up front and carries
 * the rule's attribution (author, link, DRL 1.1). A rule without a playbook gets a calm
 * explanation, not an error. Everything is rendered as text.
 */
export function PlaybookPanel({
  ruleId,
  origin,
  headingLevel = 'h3',
  omit = [],
  className,
}: {
  ruleId: string;
  /** Who wrote the rule; picks the explanation when there is no playbook. */
  origin?: RuleMeta['origin'];
  /** The panel's heading level; its parts take the next one. */
  headingLevel?: 'h2' | 'h3';
  /** What the page already says above. */
  omit?: readonly PlaybookPart[];
  className?: string;
}) {
  const { t, i18n } = useTranslation();
  const language = i18n.resolvedLanguage ?? i18n.language;
  const format = useFormat();
  const query = usePlaybook(ruleId, isLanguage(language) ? language : 'en');
  const Heading = headingLevel;
  const changed = query.data?.ruleChanged ?? null;

  return (
    <section
      aria-labelledby="playbook-title"
      className={clsx('flex min-w-0 flex-col gap-4', className)}
    >
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <Heading id="playbook-title" className="text-lead font-bold text-fg">
          {t('playbook.title')}
        </Heading>
        {/* Two sentences, the first in bold (DESIGN.md voice): what made it, what to do. */}
        {query.data ? (
          <p role="note" className="flex items-baseline gap-1.5 text-small text-fg">
            <Sparkles
              aria-hidden="true"
              strokeWidth={1.75}
              className="size-3.5 shrink-0 self-center text-muted"
            />
            <span>
              <strong className="font-bold">{t('playbook.aiLabel')}</strong> {t('playbook.aiHint')}
            </span>
          </p>
        ) : null}
      </div>
      {changed !== null ? (
        <p role="note" className="flex items-start gap-2 text-small text-fg">
          <CircleAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warn" />
          {t('playbook.ruleChanged', { date: format.day(changed) })}
        </p>
      ) : null}
      {query.isPending ? (
        <PlaybookSkeleton />
      ) : query.isError ? (
        <ErrorState error={query.error} onRetry={() => query.refetch()} />
      ) : query.data === null ? (
        <div data-rule-id={ruleId}>
          <EmptyState
            compact
            icon={BookOpen}
            title={t(
              origin === 'centinela' ? 'playbook.empty.centinelaTitle' : 'playbook.empty.title',
            )}
            description={t(`playbook.empty.${origin ?? 'sigmahq'}`)}
          />
        </div>
      ) : (
        <PlaybookContent
          data={query.data}
          omit={omit}
          partHeading={headingLevel === 'h2' ? 'h3' : 'h4'}
        />
      )}
    </section>
  );
}

/** A summary paragraph and two short sections, the shape most playbooks start with. */
function PlaybookSkeleton() {
  const { t } = useTranslation();
  return (
    <LoadingRegion label={t('playbook.loading')} className="flex flex-col gap-5">
      <SkeletonLines lines={3} />
      {[0, 1].map((index) => (
        <span key={index} className="flex flex-col gap-1.5" aria-hidden="true">
          <SkeletonText className="w-1/3" />
          <SkeletonLines lines={2} />
        </span>
      ))}
    </LoadingRegion>
  );
}

function Part({
  title,
  heading: Heading,
  children,
}: {
  title: string;
  heading: 'h3' | 'h4';
  children: ReactNode;
}) {
  return (
    <section className="flex flex-col gap-1.5">
      <Heading className="font-bold text-fg">{title}</Heading>
      {children}
    </section>
  );
}

function Steps({ items, ordered }: { items: readonly string[]; ordered: boolean }) {
  if (!ordered) {
    return (
      <ul className="flex list-disc flex-col gap-1.5 pl-5 marker:text-muted">
        {items.map((item, index) => (
          // Items may repeat and the list never changes order: the position is the identity.
          <li key={index}>
            <PlaybookText text={item} />
          </li>
        ))}
      </ul>
    );
  }
  return (
    <ol className="flex flex-col gap-2">
      {items.map((item, index) => (
        <li key={index} className="grid grid-cols-[1.75rem_minmax(0,1fr)] gap-x-1">
          <span
            aria-hidden="true"
            className="grid size-[22px] place-items-center rounded-full border border-line-strong text-caption font-bold text-fg"
          >
            {index + 1}
          </span>
          <span className="pt-0.5">
            <PlaybookText text={item} />
          </span>
        </li>
      ))}
    </ol>
  );
}

function PlaybookContent({
  data,
  omit,
  partHeading,
}: {
  data: PlaybookResponse;
  omit: readonly PlaybookPart[];
  partHeading: 'h3' | 'h4';
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const { playbook, rule, generated } = data;
  const title = useTitles().ofRule({ id: data.ruleId, title: rule.title });
  /** Two columns from a panel of about 670 px: the alert's; the rule's page has a narrow one. */
  const pair = 'grid grid-cols-1 gap-x-8 gap-y-5 @3xl:grid-cols-2';
  const detects = !omit.includes('whatItDetects');
  /** On the side that keeps the two columns of a similar height. */
  const matters = omit.includes('whyItMatters') ? null : (
    <Part heading={partHeading} title={t('playbook.sections.whyItMatters')}>
      <p>
        <PlaybookText text={playbook.whyItMatters} />
      </p>
    </Part>
  );
  return (
    <div className="@container flex flex-col gap-5" lang={data.lang}>
      {omit.includes('summary') ? null : (
        <p className="max-w-prose text-fg">
          <PlaybookText text={playbook.summary} />
        </p>
      )}
      <div className={pair}>
        <Part heading={partHeading} title={t('playbook.sections.triageSteps')}>
          <Steps items={playbook.triageSteps} ordered />
        </Part>
        <Part heading={partHeading} title={t('playbook.sections.responseSteps')}>
          <Steps items={playbook.responseSteps} ordered />
        </Part>
      </div>
      <div className={clsx(pair, 'border-t border-line pt-5')}>
        <div className="flex flex-col gap-5">
          <Part heading={partHeading} title={t('playbook.sections.falsePositives')}>
            <Steps items={playbook.falsePositives} ordered={false} />
          </Part>
          {detects ? matters : null}
        </div>
        <div className="flex flex-col gap-5">
          {detects ? (
            <Part heading={partHeading} title={t('playbook.sections.whatItDetects')}>
              <p>
                <PlaybookText text={playbook.whatItDetects} />
              </p>
            </Part>
          ) : (
            matters
          )}
          <Part heading={partHeading} title={t('playbook.sections.severityRationale')}>
            <p>
              <PlaybookText text={playbook.severityRationale} />
            </p>
          </Part>
        </div>
      </div>
      <dl className="flex flex-wrap gap-x-5 gap-y-1 border-t border-line pt-3 text-small">
        <Source term={t('playbook.attribution.rule')}>
          {rule.url ? <ExternalLink href={rule.url}>{title}</ExternalLink> : title}
        </Source>
        <Source term={t('rules.fields.author')}>{rule.author ?? <None />}</Source>
        <Source term={t('rules.fields.license')}>
          <LicenseValue license={rule.license} />
        </Source>
        <Source term={t('playbook.attribution.generated')}>
          {t('playbook.attribution.generatedValue', { date: format.date(generated.at) })}
        </Source>
        <Source term={t('playbook.attribution.review')}>
          {generated.review === 'unreviewed'
            ? t('playbook.attribution.unreviewed')
            : t('playbook.attribution.reviewStatus', { status: generated.review })}
        </Source>
      </dl>
    </div>
  );
}

/** One fact about where the playbook comes from, on the lines at its foot. */
function Source({ term, children }: { term: string; children: ReactNode }) {
  return (
    <div className="flex min-w-0 flex-wrap gap-x-1.5">
      <dt className="text-muted">{term}</dt>
      <dd className="min-w-0 break-words text-fg">{children}</dd>
    </div>
  );
}
