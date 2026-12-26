import type { OwnRuleInfo, RuleMeta } from '@centinela/shared';
import { clsx } from 'clsx';
import { CircleX, Pencil, Power, Unplug } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Link, useParams } from 'react-router';
import { z } from 'zod';
import { ApiError } from '../api/client';
import { useRule, useUpdateRule } from '../api/hooks';
import { SeverityBadge } from '../components/ui/Badges';
import { Breakable } from '../components/ui/Breakable';
import { Button, ButtonLink } from '../components/ui/Button';
import { CopyButton } from '../components/ui/CopyButton';
import { Panel } from '../components/ui/Panel';
import { CodeBlock } from '../components/ui/CodeBlock';
import { DescriptionList } from '../components/ui/DescriptionList';
import { None } from '../components/ui/None';
import { ExternalLink } from '../components/ui/ExternalLink';
import { PageHeader } from '../components/ui/PageHeader';
import { LoadingRegion, Skeleton, SkeletonLines, SkeletonText } from '../components/ui/Skeleton';
import { EmptyState, ErrorState, RefreshFailed } from '../components/ui/States';
import { useToasts } from '../components/ui/toast-context';
import { describeError } from '../lib/error-text';
import { useSingleFlight } from '../lib/single-flight';
import { LicenseValue, RuleSource } from '../features/alerts/RulePanel';
import { RuleSummary } from '../features/alerts/AlertSummary';
import { PlaybookPanel } from '../features/alerts/playbook/PlaybookPanel';
import { usePlaybook } from '../features/alerts/playbook/use-playbook';
import { RuleExceptions } from '../features/exceptions/RuleExceptions';
import { DeleteRule } from '../features/rules/DeleteRule';
import { HistoryPanel } from '../features/rules/HistoryPanel';
import { Maturity } from '../features/rules/Maturity';
import { RuleBreadcrumb } from '../features/rules/RuleBreadcrumb';
import { useTitles } from '../features/rules/titles';
import { RuleLevel } from '../features/rules/RuleLevel';
import { originAfter } from '../features/rules/rule-path';
import { isLanguage } from '../i18n';
import { TechniqueList } from '../features/attack/TechniqueList';
import { Can } from '../features/auth/access';
import { useDocumentTitle } from '../lib/document-title';
import { useFormat } from '../lib/format';

const ruleIdSchema = z.guid();

const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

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
      <RuleBreadcrumb />
      <EmptyState title={t('ruleDetail.notFound')} />
    </section>
  );
}

/**
 * Rule detail (direction D): what the rule detects, its response guide and its YAML in the
 * column to read, as on an alert's page (S50b-05); its state and its attribution beside
 * them. Turning the rule on or off and its alerts are the page's actions, at the top right.
 */
function RuleDetail({ id }: { id: string }) {
  const { t } = useTranslation();
  const titles = useTitles();
  const detail = useRule(id);
  useDocumentTitle(
    (detail.data && titles.ofRule(detail.data.rule)) ??
      (detail.error instanceof ApiError && detail.error.status === 404
        ? t('ruleDetail.notFound')
        : t('tabTitles.rule')),
  );
  if (detail.data === undefined) {
    if (detail.isError) {
      return (
        <section>
          <RuleBreadcrumb />
          <div className="mt-6">
            <ErrorState error={detail.error} onRetry={() => detail.refetch()} />
          </div>
        </section>
      );
    }
    return <RuleDetailSkeleton />;
  }
  const { rule, source, waiting, own } = detail.data;
  return (
    <section>
      <PageHeader
        eyebrow={<RuleBreadcrumb current={titles.ofRule(rule)} />}
        title={titles.ofRule(rule)}
        description={
          <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-2">
            <SeverityBadge level={rule.level} />
            <span className="text-small text-muted">
              {t(`ruleTypes.${rule.type}`)}, {originAfter(t, rule.origin)}
            </span>
            {rule.supported ? null : <UnsupportedBadge />}
            {waiting && rule.enabled ? <WaitingBadge /> : null}
          </span>
        }
        actions={
          <>
            <ButtonLink
              to={`/alerts?${new URLSearchParams({ ruleId: rule.id, range: '30d' }).toString()}`}
            >
              {t('ruleDetail.viewAlerts')}
            </ButtonLink>
            <Can role="analyst">
              {own === null ? null : (
                <ButtonLink icon={Pencil} to={`/rules/${rule.id}/edit`}>
                  {t('ruleEditor.editTitle')}
                </ButtonLink>
              )}
              <EnableButton rule={rule} />
            </Can>
          </>
        }
      />
      {detail.isRefetchError ? (
        <RefreshFailed error={detail.error} onRetry={() => detail.refetch()} />
      ) : null}
      <div className={COLUMNS}>
        <div className="flex min-w-0 flex-col gap-4">
          <WhatItDetects rule={rule} />
          {rule.supported ? <HistoryPanel rule={rule} /> : null}
          <PlaybookPanel
            ruleId={rule.id}
            origin={rule.origin}
            headingLevel="h2"
            omit={ALREADY_SAID}
            className="rounded-panel border border-line bg-raised px-4 py-4"
          />
          <Panel title={t('ruleDetail.source')} aside={<WhereItIsFrom id={rule.id} own={own} />}>
            <CodeBlock text={source} label={t('ruleDetail.source')} className="bg-code" />
          </Panel>
        </div>
        <div className={ASIDE}>
          <StatePanel rule={rule} waiting={waiting} />
          {raisesAlerts(rule) ? <RuleExceptions rule={rule} /> : null}
          <AboutRule rule={rule} own={own} />
        </div>
      </div>
    </section>
  );
}

/** Whose text it is, with the way to change one that is not from here: a copy. */
function WhereItIsFrom({ id, own }: { id: string; own: OwnRuleInfo | null }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (own !== null) {
    const { version, changedBy: who, changedAt } = own;
    return t('ruleDetail.sourceOwn', { version, who, when: format.relative(changedAt) });
  }
  return (
    <span className="flex flex-wrap gap-x-4">
      {t('ruleDetail.sourceHint')}
      <Can role="analyst">
        <Link to={`/rules/new?from=${id}`} className={LINK}>
          {t('ruleDetail.copy')}
        </Link>
      </Can>
    </span>
  );
}

/**
 * Says that the engine cannot run the rule. One it can run, as nearly all, has no mark, here
 * as in the list (S50b-06).
 */
function UnsupportedBadge() {
  const { t } = useTranslation();
  return (
    <span className="inline-flex items-center gap-1.5 text-small text-fg">
      <CircleX aria-hidden="true" strokeWidth={2} className="size-4 text-warn" />
      {t('rules.unsupported')}
    </span>
  );
}

/** Says that no logs of its kind arrive (S29); "State" says it in full, with where to go. */
function WaitingBadge() {
  const { t } = useTranslation();
  return (
    <span className="inline-flex items-center gap-1.5 text-small text-fg">
      <Unplug aria-hidden="true" strokeWidth={2} className="size-4 text-warn" />
      {t('rules.waiting')}
    </span>
  );
}

function WhatItDetects({ rule }: { rule: RuleMeta }) {
  const { t, i18n } = useTranslation();
  const language = isLanguage(i18n.resolvedLanguage) ? i18n.resolvedLanguage : 'en';
  // With a playbook, its words in the page's language lead and the author's follow.
  const playbookLeads = Boolean(usePlaybook(rule.id, language).data);
  const logsource = rule.logsource
    ? Object.entries(rule.logsource)
        .map(([key, value]) => `${key}: ${value}`)
        .join(', ')
    : null;
  return (
    <Panel title={t('ruleDetail.whatItDetects')}>
      <RuleSummary ruleId={rule.id} description={rule.description} className="max-w-prose" />
      <DescriptionList
        className={clsx('mt-4', KV)}
        items={[
          ...(rule.description && playbookLeads
            ? [
                {
                  term: t('ruleDetail.authorSays'),
                  // The author's own words; rules are written in English.
                  value: (
                    <span lang="en" className="block max-w-prose">
                      {rule.description}
                    </span>
                  ),
                },
              ]
            : []),
          {
            term: t('rules.fields.logsource'),
            // A correlation rule reads other rules' alerts, not a log.
            value: logsource ? (
              <span className="font-mono text-small">{logsource}</span>
            ) : (
              <None feminine />
            ),
          },
          {
            term: t('alertDetail.attack'),
            value: <TechniqueList techniques={rule.techniques} tactics={rule.tactics} />,
          },
          {
            term: t('rules.fields.falsepositives'),
            value:
              rule.falsepositives.length === 0 ? (
                <None />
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
                <None feminine />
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

/** Whether Ámbar runs the rule, in one sentence, and whether it has anything to run it on. */
function StatePanel({ rule, waiting }: { rule: RuleMeta; waiting: boolean }) {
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
      <div className="flex flex-col gap-3.5">
        <p className="text-fg">{state}</p>
        {waiting && rule.enabled ? (
          <p className="text-fg">
            {t('ruleDetail.stateWaiting')}{' '}
            <Link to="/attack?view=coverage" className={`whitespace-nowrap ${LINK}`}>
              {t('ruleDetail.whatToConnect')}
            </Link>
          </p>
        ) : null}
        <Can role="analyst">{raisesAlerts(rule) ? <RuleLevel rule={rule} /> : null}</Can>
      </div>
    </Panel>
  );
}

/** Whether there is an alert of its own to give a level to, or to leave out. */
const raisesAlerts = (rule: RuleMeta) => rule.supported && !rule.buildingBlock;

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
 * and the ids that name it. One that was written here says by whom, and can be deleted.
 */
function AboutRule({ rule, own }: { rule: RuleMeta; own: OwnRuleInfo | null }) {
  const { t } = useTranslation();
  const format = useFormat();
  const [written, modified] = [rule.date, rule.modified].map((date) => date && format.day(date));
  const by = (who: string, at: string) => (
    <time dateTime={at} title={format.dateTime(at)}>
      {t('ruleEditor.versions.by', { who, when: format.relative(at) })}
    </time>
  );
  const whoWrote = ({ version, createdBy, createdAt, changedBy, changedAt }: OwnRuleInfo) => [
    { term: t('ruleDetail.writtenHere'), value: by(createdBy, createdAt) },
    ...(version === 1
      ? []
      : [{ term: t('ruleDetail.lastChange'), value: by(changedBy, changedAt) }]),
  ];
  return (
    <Panel title={t('ruleDetail.theRule')} aside={<RuleSource url={rule.url} own={own !== null} />}>
      <DescriptionList
        className={NARROW_KV}
        items={[
          { term: t('rules.fields.author'), value: rule.author ?? <None /> },
          // Whoever writes a rule here gives it none, unless it is a copy.
          ...(own !== null && rule.license === null
            ? []
            : [
                {
                  term: t('rules.fields.license'),
                  value: <LicenseValue license={rule.license} />,
                },
              ]),
          { term: t('rules.table.status'), value: <Maturity status={rule.status} /> },
          {
            term: t('rules.fields.date'),
            value:
              written && modified
                ? t('ruleDetail.dates', { date: written, modified })
                : (written ?? modified ?? <None feminine />),
          },
          ...(own === null ? [] : whoWrote(own)),
          {
            term: t('rules.fields.id'),
            value: (
              <span className="flex items-center gap-0.5">
                <span className="break-all font-mono text-small">{rule.id}</span>
                <CopyButton value={rule.id} />
              </span>
            ),
          },
          // Only the rules a correlation refers to have a name.
          ...(rule.name
            ? [
                {
                  term: t('rules.fields.name'),
                  value: (
                    <span className="font-mono text-small [overflow-wrap:anywhere]">
                      {rule.name}
                    </span>
                  ),
                },
              ]
            : []),
          // It has no file: it is kept in the database.
          ...(own === null
            ? [
                {
                  term: t('rules.fields.path'),
                  value: (
                    <span className="font-mono text-small [overflow-wrap:anywhere]">
                      <Breakable text={rule.path} />
                    </span>
                  ),
                },
              ]
            : []),
        ]}
      />
      <Can role="analyst">{own === null ? null : <DeleteRule id={rule.id} />}</Can>
    </Panel>
  );
}

const COLUMNS = 'grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_360px]';
const ASIDE = 'flex min-w-0 flex-col gap-4';
/** The terms column of the panels' lists, as wide as the mock-up's (150 px). */
const KV = 'sm:grid-cols-[minmax(9.5rem,max-content)_1fr]';
/** The same list in the narrow column. */
const NARROW_KV = 'grid-cols-[5.5rem_minmax(0,1fr)]! gap-x-3! gap-y-2!';
const ALREADY_SAID = ['whatItDetects'] as const;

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
        eyebrow={<RuleBreadcrumb />}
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
