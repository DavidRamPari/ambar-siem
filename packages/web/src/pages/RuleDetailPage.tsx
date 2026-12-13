import type { RuleMeta } from '@centinela/shared';
import { ChevronRight, CircleCheck, CircleX, Power } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router';
import { z } from 'zod';
import { ApiError } from '../api/client';
import { useRule, useUpdateRule } from '../api/hooks';
import { SeverityBadge } from '../components/ui/Badges';
import { Button } from '../components/ui/Button';
import { CopyButton } from '../components/ui/CopyButton';
import { Panel } from '../components/ui/Panel';
import { CodeBlock } from '../components/ui/CodeBlock';
import { DescriptionList } from '../components/ui/DescriptionList';
import { ExternalLink } from '../components/ui/ExternalLink';
import { PageHeader } from '../components/ui/PageHeader';
import { LoadingRegion, Skeleton, SkeletonLines, SkeletonText } from '../components/ui/Skeleton';
import { EmptyState, ErrorState, RefreshFailed } from '../components/ui/States';
import { useToasts } from '../components/ui/toast-context';
import { describeError } from '../lib/error-text';
import { useSingleFlight } from '../lib/single-flight';
import { LicenseValue } from '../features/alerts/RulePanel';
import { PlaybookPanel } from '../features/alerts/playbook/PlaybookPanel';
import { TechniqueList } from '../features/attack/TechniqueLink';
import { useDocumentTitle } from '../lib/document-title';

const ruleIdSchema = z.guid();

export default function RuleDetailPage() {
  const params = useParams();
  const id = ruleIdSchema.safeParse(params.id);
  if (!id.success) return <RuleNotFound />;
  return <RuleDetail id={id.data} />;
}

function RuleNotFound() {
  const { t } = useTranslation();
  useDocumentTitle(t('ruleDetail.notFound'));
  return (
    <section>
      <Breadcrumb />
      <EmptyState title={t('ruleDetail.notFound')} />
    </section>
  );
}

/** "Rules › the rule's title": the way back to the list, and where the page sits. */
function Breadcrumb({ current }: { current?: string }) {
  const { t } = useTranslation();
  return (
    <nav aria-label={t('common.breadcrumb')}>
      <ol className="flex min-w-0 items-center gap-1.5 text-small text-muted">
        <li className="shrink-0">
          <Link
            to="/rules"
            className="text-link underline decoration-transparent underline-offset-3 hover:decoration-link"
          >
            {t('pages.rules.title')}
          </Link>
        </li>
        {current ? (
          <li className="flex min-w-0 items-center gap-1.5">
            <ChevronRight aria-hidden="true" strokeWidth={1.8} className="size-3.5 shrink-0" />
            <span aria-current="page" className="truncate">
              {current}
            </span>
          </li>
        ) : null}
      </ol>
    </nav>
  );
}

const linkButtonClass =
  'inline-flex h-10 shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-control border border-line-strong px-3.5 font-semibold text-fg transition-colors duration-100 hover:border-line-hover hover:bg-hover active:translate-y-px active:bg-pressed';

/**
 * Rule detail (direction D): what the rule detects, the rule's attribution and its YAML on
 * the left; its state and the response guide on the right. Turning the rule on or off and
 * its alerts are the page's actions, at the top right.
 */
function RuleDetail({ id }: { id: string }) {
  const { t } = useTranslation();
  const detail = useRule(id);
  useDocumentTitle(
    detail.data?.rule.title ??
      (detail.error instanceof ApiError && detail.error.status === 404
        ? t('ruleDetail.notFound')
        : t('tabTitles.rule')),
  );
  if (detail.data === undefined) {
    if (detail.isError) {
      return (
        <section>
          <Breadcrumb />
          <div className="mt-6">
            <ErrorState error={detail.error} onRetry={() => detail.refetch()} />
          </div>
        </section>
      );
    }
    return <RuleDetailSkeleton />;
  }
  const { rule, source } = detail.data;
  return (
    <section>
      <PageHeader
        eyebrow={<Breadcrumb current={rule.title} />}
        title={rule.title}
        description={
          <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-2">
            <SeverityBadge level={rule.level} />
            <span className="text-small text-muted">
              {t(`ruleTypes.${rule.type}`)}, {t(`origins.${rule.origin}`)}
            </span>
            <SupportBadge rule={rule} />
          </span>
        }
        actions={
          <>
            <Link
              to={`/alerts?${new URLSearchParams({ ruleId: rule.id, range: '30d' }).toString()}`}
              className={linkButtonClass}
            >
              {t('ruleDetail.viewAlerts')}
            </Link>
            <EnableButton rule={rule} />
          </>
        }
      />
      {detail.isRefetchError ? (
        <RefreshFailed error={detail.error} onRetry={() => detail.refetch()} />
      ) : null}
      <div className={COLUMNS}>
        <div className="flex min-w-0 flex-col gap-4">
          <WhatItDetects rule={rule} />
          <AboutRule rule={rule} />
          <Panel title={t('ruleDetail.source')} aside={t('ruleDetail.sourceHint')}>
            <CodeBlock text={source} label={t('ruleDetail.source')} className="bg-code" />
          </Panel>
        </div>
        <div className={ASIDE}>
          <StatePanel rule={rule} />
          <div className="rounded-panel border border-line bg-raised px-4 py-4">
            <PlaybookPanel ruleId={rule.id} origin={rule.origin} />
          </div>
        </div>
      </div>
    </section>
  );
}

/** Whether the engine can run the rule, as an icon and a word. */
function SupportBadge({ rule }: { rule: RuleMeta }) {
  const { t } = useTranslation();
  return rule.supported ? (
    <span className="inline-flex items-center gap-1.5 text-small text-fg">
      <CircleCheck aria-hidden="true" strokeWidth={2} className="size-4 text-ok" />
      {t('rules.supported')}
    </span>
  ) : (
    <span className="inline-flex items-center gap-1.5 text-small text-fg">
      <CircleX aria-hidden="true" strokeWidth={2} className="size-4 text-warn" />
      {t('rules.unsupported')}
    </span>
  );
}

function WhatItDetects({ rule }: { rule: RuleMeta }) {
  const { t } = useTranslation();
  const logsource = rule.logsource
    ? Object.entries(rule.logsource)
        .map(([key, value]) => `${key}: ${value}`)
        .join(', ')
    : t('common.none');
  return (
    <Panel title={t('ruleDetail.whatItDetects')}>
      {rule.description ? <p className="mb-3 max-w-prose text-fg">{rule.description}</p> : null}
      <DescriptionList
        className={KV}
        items={[
          {
            term: t('rules.fields.logsource'),
            value: <span className="font-mono text-small">{logsource}</span>,
          },
          {
            term: t('alertDetail.attack'),
            value: <TechniqueList chips techniques={rule.techniques} tactics={rule.tactics} />,
          },
          {
            term: t('rules.fields.falsepositives'),
            value:
              rule.falsepositives.length === 0 ? (
                t('common.none')
              ) : (
                <ul className="flex list-disc flex-col gap-1 pl-4 marker:text-muted">
                  {rule.falsepositives.map((fp) => (
                    <li key={fp}>{fp}</li>
                  ))}
                </ul>
              ),
          },
          {
            term: t('rules.fields.references'),
            value:
              rule.references.length === 0 ? (
                t('common.none')
              ) : (
                <ul className="flex flex-col gap-1">
                  {rule.references.map((reference) => (
                    <li key={reference} className="break-all">
                      <ExternalLink href={reference}>{reference}</ExternalLink>
                    </li>
                  ))}
                </ul>
              ),
          },
        ]}
      />
    </Panel>
  );
}

/** Whether Ámbar runs the rule, in one sentence. */
function StatePanel({ rule }: { rule: RuleMeta }) {
  const { t } = useTranslation();
  const state = !rule.supported
    ? t('ruleDetail.stateUnsupported', { reason: rule.unsupportedReason ?? '' })
    : rule.buildingBlock
      ? t('ruleDetail.buildingBlock')
      : rule.enabled
        ? t('ruleDetail.stateEnabled')
        : t('ruleDetail.stateDisabled');
  return (
    <Panel title={t('ruleDetail.state')}>
      <p className="text-fg">{state}</p>
    </Panel>
  );
}

/** Turns the rule on or off; the list and the matrix follow. */
function EnableButton({ rule }: { rule: RuleMeta }) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const update = useUpdateRule(rule.id);
  const flight = useSingleFlight();
  return (
    <Button
      variant={rule.enabled ? 'secondary' : 'primary'}
      icon={Power}
      loading={flight.busy}
      onClick={() =>
        flight.run(() =>
          update.mutateAsync(
            { enabled: !rule.enabled },
            {
              onSuccess: (next) =>
                push({
                  title: next.enabled
                    ? t('ruleDetail.enabledToast')
                    : t('ruleDetail.disabledToast'),
                }),
              onError: (error) =>
                push({
                  tone: 'error',
                  title: t('ruleDetail.updateFailed'),
                  description: describeError(t, error).action,
                }),
            },
          ),
        )
      }
    >
      {rule.enabled ? t('ruleDetail.disable') : t('ruleDetail.enable')}
    </Button>
  );
}

/**
 * The rule itself: author, link and license (the attribution DRL 1.1 asks for), its dates
 * and the ids that name it.
 */
function AboutRule({ rule }: { rule: RuleMeta }) {
  const { t } = useTranslation();
  const dates = [rule.date, rule.modified].filter(Boolean);
  return (
    <Panel
      title={t('ruleDetail.theRule')}
      aside={
        rule.url ? (
          <ExternalLink href={rule.url}>{t('rules.viewSource')}</ExternalLink>
        ) : (
          <span>{t('rules.noLink')}</span>
        )
      }
    >
      <DescriptionList
        className={KV}
        items={[
          { term: t('rules.fields.author'), value: rule.author ?? t('common.none') },
          { term: t('rules.fields.license'), value: <LicenseValue license={rule.license} /> },
          { term: t('rules.table.status'), value: rule.status ?? t('common.none') },
          {
            term: t('rules.fields.date'),
            value:
              dates.length === 0
                ? t('common.none')
                : rule.modified && rule.date
                  ? t('ruleDetail.dates', { date: rule.date, modified: rule.modified })
                  : dates[0],
          },
          {
            term: t('rules.fields.id'),
            value: (
              <span className="flex items-center gap-0.5">
                <span className="break-all font-mono text-small">{rule.id}</span>
                <CopyButton value={rule.id} />
              </span>
            ),
          },
          {
            term: t('rules.fields.name'),
            value: (
              <span className="break-all font-mono text-small">
                {rule.name ?? t('common.none')}
              </span>
            ),
          },
          {
            term: t('rules.fields.path'),
            value: <span className="break-all font-mono text-small">{rule.path}</span>,
          },
        ]}
      />
    </Panel>
  );
}

const COLUMNS =
  'grid grid-cols-1 items-start gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(18rem,380px)]';
const ASIDE = 'flex min-w-0 flex-col gap-4';
/** The terms column of the panels' lists, as wide as the mock-up's (150 px). */
const KV = 'sm:grid-cols-[minmax(9.5rem,max-content)_1fr]';

/** The rule page before its first answer: real headings, placeholder values. */
function RuleDetailSkeleton() {
  const { t } = useTranslation();
  const terms = [
    t('rules.fields.logsource'),
    t('alertDetail.attack'),
    t('rules.fields.falsepositives'),
    t('rules.fields.references'),
  ];
  return (
    <LoadingRegion label={t('ruleDetail.loading')}>
      <PageHeader
        eyebrow={<Breadcrumb />}
        title={
          <span className="block">
            <SkeletonText className="w-[min(32rem,80%)]" />
          </span>
        }
        description={
          <span className="mt-1 flex items-center gap-x-3">
            <Skeleton className="h-5 w-20 rounded-badge" />
            <Skeleton className="h-5 w-36 rounded-badge" />
          </span>
        }
        actions={<Skeleton className="h-10 w-64 rounded-control" />}
      />
      <div className={COLUMNS}>
        <div className="flex min-w-0 flex-col gap-4">
          <Panel title={t('ruleDetail.whatItDetects')}>
            <SkeletonLines lines={1} className="mb-3 max-w-prose" />
            <DescriptionList
              className={KV}
              items={terms.map((term, index) => ({
                term,
                value: <SkeletonText className={index % 2 === 0 ? 'w-1/2' : 'w-2/3'} />,
              }))}
            />
          </Panel>
          <Panel title={t('ruleDetail.source')} aside={t('ruleDetail.sourceHint')}>
            <Skeleton className="h-64 rounded-control" />
          </Panel>
        </div>
        <div className={ASIDE}>
          <Panel title={t('ruleDetail.state')}>
            <SkeletonLines lines={2} />
          </Panel>
        </div>
      </div>
    </LoadingRegion>
  );
}
