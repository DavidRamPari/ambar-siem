import type { RuleListItem } from '@centinela/shared';
import { clsx } from 'clsx';
import { CircleX, Plus } from 'lucide-react';
import { useMemo } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { flattenPages, useRulesList } from '../api/hooks';
import { LevelPips, SeverityBadge, TechniqueChip } from '../components/ui/Badges';
import { ButtonLink } from '../components/ui/Button';
import { Truncate } from '../components/ui/Truncate';
import { DataTable, TableSkeleton, type Column } from '../components/ui/DataTable';
import { LoadMore } from '../components/ui/LoadMore';
import { None } from '../components/ui/None';
import { PageHeader } from '../components/ui/PageHeader';
import { SkeletonText } from '../components/ui/Skeleton';
import { lineWidth } from '../components/ui/skeleton-widths';
import { EmptyState, ErrorState, RefreshFailed, Updating } from '../components/ui/States';
import { Can } from '../features/auth/access';
import { Maturity } from '../features/rules/Maturity';
import { RuleFilterBar } from '../features/rules/RuleFilterBar';
import { readRuleFilters, ruleQueryParams } from '../features/rules/rule-filters';
import { originAfter, rulePlace } from '../features/rules/rule-path';
import { useFormat } from '../lib/format';
import { useDocumentTitle } from '../lib/document-title';
import { useTitles } from '../features/rules/titles';

/**
 * Rules (direction D): one toolbar of filters, then the table on the page; on a phone the
 * rows are cards that open the rule's page.
 */
export default function RulesPage() {
  const { t } = useTranslation();
  const titles = useTitles();
  useDocumentTitle(t('pages.rules.title'));
  const format = useFormat();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const search = params.toString();
  const filters = useMemo(() => readRuleFilters(new URLSearchParams(search)), [search]);
  const list = useRulesList(useMemo(() => ruleQueryParams(filters), [filters]));
  const rules = flattenPages(list.data);

  const columns: Array<Column<RuleListItem>> = [
    {
      id: 'title',
      header: t('rules.table.title'),
      cell: (rule) => (
        <div className="flex min-w-0 flex-col gap-0.5">
          <Link
            to={`/rules/${rule.id}`}
            tabIndex={-1}
            className="font-bold text-fg underline decoration-transparent underline-offset-3 hover:decoration-line-strong"
          >
            {titles.ofRule(rule)}
          </Link>
          <Truncate
            text={rulePlace(rule)}
            mono
            className="hidden text-small text-muted @3xl:block"
          />
        </div>
      ),
      // The flexible column: the path truncates instead of widening the table.
      className: 'w-full max-w-0',
      skeleton: (index) => (
        <span className="flex flex-col gap-0.5">
          <SkeletonText className={lineWidth(index)} />
          <span className="hidden text-small @3xl:block">
            <SkeletonText className="w-1/2" />
          </span>
        </span>
      ),
    },
    {
      id: 'level',
      header: t('rules.table.level'),
      cell: (rule) => <SeverityBadge level={rule.level} />,
      className: 'w-32',
    },
    {
      id: 'techniques',
      header: t('rules.table.techniques'),
      cell: (rule) => <Techniques techniques={rule.techniques} />,
      className: 'hidden @4xl:table-cell w-56',
    },
    {
      id: 'status',
      header: t('rules.table.status'),
      cell: (rule) => <Maturity status={rule.status} />,
      className: 'hidden @6xl:table-cell w-32 text-muted',
    },
    {
      id: 'origin',
      header: t('rules.table.origin'),
      cell: (rule) => t(`origins.${rule.origin}`),
      className: 'hidden @3xl:table-cell whitespace-nowrap w-24',
    },
    {
      id: 'enabled',
      header: t('rules.table.enabled'),
      // A rule Ámbar cannot run is not on, whatever its switch says; the others say on or off
      // without a mark, since nearly all of them are supported (S50b-06).
      cell: (rule) =>
        !rule.supported ? (
          <span className="inline-flex flex-col gap-0.5">
            <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
              <CircleX aria-hidden="true" strokeWidth={2} className="size-4 text-warn" />
              {t('rules.unsupported')}
            </span>
            <span className="font-mono text-small text-muted">{rule.unsupportedReason}</span>
          </span>
        ) : rule.enabled ? (
          <span className="inline-flex flex-col gap-0.5">
            {t('rules.enabled')}
            {rule.waiting ? (
              <span className="text-small text-muted">{t('rules.waiting')}</span>
            ) : null}
          </span>
        ) : (
          <span className="text-muted">{t('rules.disabled')}</span>
        ),
      className: 'hidden @xl:table-cell w-36',
    },
    {
      id: 'matches',
      header: t('rules.table.matches'),
      cell: (rule) => (
        <span className={clsx('font-mono', rule.matches === 0 && 'text-muted')}>
          {format.number(rule.matches)}
        </span>
      ),
      className: 'w-20 text-right',
    },
  ];

  return (
    <section>
      <PageHeader
        title={t('pages.rules.title')}
        description={t('pages.rules.description')}
        actions={
          <Can role="analyst">
            <ButtonLink to="/rules/new" variant="primary" icon={Plus}>
              {t('ruleEditor.newTitle')}
            </ButtonLink>
          </Can>
        }
      />
      <RuleFilterBar key={`${filters.q ?? ''}|${filters.technique ?? ''}`} filters={filters} />
      {list.data === undefined ? (
        list.isError ? (
          <ErrorState error={list.error} onRetry={() => list.refetch()} />
        ) : (
          <TableSkeleton columns={columns} label={t('rules.loading')} />
        )
      ) : (
        <>
          {list.isRefetchError ? (
            <RefreshFailed error={list.error} onRetry={() => list.refetch()} />
          ) : null}
          <Updating active={list.isPlaceholderData}>
            {rules.length === 0 ? (
              // Nobody has written one yet, unless another filter hides it.
              search === 'origin=own' ? (
                <EmptyState title={t('rules.emptyOwn')} description={t('rules.emptyOwnHint')} />
              ) : (
                <EmptyState title={t('rules.empty')} description={t('rules.emptyHint')} />
              )
            ) : (
              <>
                <DataTable
                  caption={t('rules.table.caption')}
                  columns={columns}
                  rows={rules}
                  getRowId={(rule) => rule.id}
                  rowLabel={titles.ofRule}
                  onOpen={(rule) => void navigate(`/rules/${rule.id}`)}
                  renderCard={(rule) => <RuleCard rule={rule} />}
                />
                <LoadMore
                  shown={rules.length}
                  hasMore={list.hasNextPage}
                  loading={list.isFetchingNextPage}
                  failed={list.isFetchNextPageError}
                  onLoadMore={() => void list.fetchNextPage({ cancelRefetch: false })}
                />
              </>
            )}
          </Updating>
        </>
      )}
    </section>
  );
}

/** A rule's techniques as chips: the first two, then how many more (all of them in the title). */
function Techniques({ techniques }: { techniques: readonly string[] }) {
  if (techniques.length === 0) return <None feminine />;
  const shown = techniques.slice(0, 2);
  const rest = techniques.slice(2);
  return (
    <span className="flex items-center gap-1">
      {shown.map((technique) => (
        <TechniqueChip key={technique} id={technique} />
      ))}
      {rest.length > 0 ? (
        <span className="text-small text-muted" title={rest.join(', ')}>
          <span aria-hidden="true">+{rest.length}</span>
          <span className="sr-only">{rest.join(', ')}</span>
        </span>
      ) : null}
    </span>
  );
}

/** A rule as a card on a phone (DFinalTelReglas): level and origin, title, techniques, alerts. */
function RuleCard({ rule }: { rule: RuleListItem }) {
  const { t } = useTranslation();
  const titles = useTitles();
  const format = useFormat();
  // Nearly every rule is on: a card says so only when it is not, or when it sees nothing.
  const state = !rule.supported
    ? t('rules.unsupported')
    : !rule.enabled
      ? t('rules.disabled')
      : rule.waiting
        ? t('rules.waiting')
        : null;
  return (
    <span className="flex flex-col gap-1.5">
      <span className="flex items-center justify-between gap-3">
        <span
          className={clsx(
            'inline-flex items-center gap-2 font-bold',
            rule.level === 'critical' ? 'text-sev-critical' : 'text-fg',
          )}
        >
          <LevelPips level={rule.level} />
          {t(`levels.${rule.level}`)}
        </span>
        <span className="text-right text-small text-muted">
          {state ? <span className="font-semibold text-fg">{state}, </span> : null}
          {state ? originAfter(t, rule.origin) : t(`origins.${rule.origin}`)}
        </span>
      </span>
      <span className="line-clamp-2 font-bold text-fg">{titles.ofRule(rule)}</span>
      <span className="flex items-center gap-3">
        <Techniques techniques={rule.techniques} />
        <span className="ml-auto text-small whitespace-nowrap text-muted">
          {t('attack.alertsCount', { count: rule.matches, value: format.number(rule.matches) })}
        </span>
      </span>
    </span>
  );
}
