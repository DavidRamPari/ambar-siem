import { LEVELS, type RuleListItem } from '@centinela/shared';
import { clsx } from 'clsx';
import { CircleCheck, CircleX, Search } from 'lucide-react';
import { useId, useMemo, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { flattenPages, useRulesList } from '../api/hooks';
import { LevelPips, SeverityBadge, TechniqueChip } from '../components/ui/Badges';
import { Truncate } from '../components/ui/Truncate';
import { Button } from '../components/ui/Button';
import { DataTable, TableSkeleton, type Column } from '../components/ui/DataTable';
import { SelectField, ToggleChips, controlClass } from '../components/ui/Fields';
import { LoadMore } from '../components/ui/LoadMore';
import { PageHeader } from '../components/ui/PageHeader';
import { SkeletonText } from '../components/ui/Skeleton';
import { lineWidth } from '../components/ui/skeleton-widths';
import { EmptyState, ErrorState, RefreshFailed, Updating } from '../components/ui/States';
import { readRuleFilters, ruleQueryParams, type RuleFilters } from '../features/rules/rule-filters';
import { useFormat } from '../lib/format';
import { useParamUpdater } from '../lib/search-params';
import { useDocumentTitle } from '../lib/document-title';

/**
 * Rules (direction D): one toolbar of filters, then the table on the page; on a phone the
 * rows are cards that open the rule's page.
 */
export default function RulesPage() {
  const { t } = useTranslation();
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
            {rule.title}
          </Link>
          <Truncate text={rule.path} mono className="hidden text-small text-muted @3xl:block" />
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
      cell: (rule) =>
        rule.status ? (
          <span className="font-mono text-small text-muted">{rule.status}</span>
        ) : (
          <span className="text-muted">{t('common.none')}</span>
        ),
      className: 'hidden @6xl:table-cell w-24',
    },
    {
      id: 'origin',
      header: t('rules.table.origin'),
      cell: (rule) => t(`origins.${rule.origin}`),
      className: 'hidden @3xl:table-cell whitespace-nowrap w-24',
    },
    {
      id: 'supported',
      header: t('rules.table.supported'),
      cell: (rule) =>
        rule.supported ? (
          <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
            <CircleCheck aria-hidden="true" strokeWidth={2} className="size-4 text-ok" />
            {t('rules.supported')}
          </span>
        ) : (
          <span className="inline-flex flex-col gap-0.5">
            <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
              <CircleX aria-hidden="true" strokeWidth={2} className="size-4 text-warn" />
              {t('rules.unsupported')}
            </span>
            <span className="font-mono text-small text-muted">{rule.unsupportedReason}</span>
          </span>
        ),
      className: 'hidden @xl:table-cell w-36',
    },
    {
      id: 'enabled',
      header: t('rules.table.enabled'),
      cell: (rule) =>
        rule.enabled ? (
          t('rules.enabled')
        ) : (
          <span className="text-muted">{t('rules.disabled')}</span>
        ),
      className: 'hidden @2xl:table-cell w-32',
    },
    {
      id: 'matches',
      header: t('rules.table.matches'),
      cell: (rule) => <span className="font-mono">{format.number(rule.matches)}</span>,
      className: 'w-20 text-right',
    },
  ];

  return (
    <section>
      <PageHeader title={t('pages.rules.title')} description={t('pages.rules.description')} />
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
              <EmptyState title={t('rules.empty')} description={t('rules.emptyHint')} />
            ) : (
              <>
                <DataTable
                  caption={t('rules.table.caption')}
                  columns={columns}
                  rows={rules}
                  getRowId={(rule) => rule.id}
                  rowLabel={(rule) => rule.title}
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
  const { t } = useTranslation();
  if (techniques.length === 0) return <span className="text-muted">{t('common.none')}</span>;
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
  const format = useFormat();
  const facts = [
    t(`origins.${rule.origin}`),
    rule.enabled ? t('rules.enabled') : t('rules.disabled'),
    ...(rule.supported ? [] : [t('rules.unsupported')]),
  ];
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
        <span className="text-right text-caption text-muted">{facts.join(' · ')}</span>
      </span>
      <span className="line-clamp-2 font-bold text-fg">{rule.title}</span>
      <span className="flex items-center gap-3">
        <Techniques techniques={rule.techniques} />
        <span className="ml-auto text-small whitespace-nowrap text-muted">
          {t('attack.alertsCount', { count: rule.matches, value: format.number(rule.matches) })}
        </span>
      </span>
    </span>
  );
}

/** A filter as a compact select whose options read "Origin: all", "Origin: SigmaHQ". */
function FilterSelect({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: ReadonlyArray<{ value: string; label: string }>;
  onChange: (value: string) => void;
}) {
  const { t } = useTranslation();
  return (
    <SelectField
      hideLabel
      label={label}
      value={value}
      onChange={(event) => onChange(event.target.value)}
      options={options.map((option) => ({
        value: option.value,
        label: t('rules.filters.chip', { label, value: option.label }),
      }))}
    />
  );
}

function RuleFilterBar({ filters }: { filters: RuleFilters }) {
  const { t } = useTranslation();
  const update = useParamUpdater();
  const qId = useId();
  const techniqueId = useId();
  const [q, setQ] = useState(filters.q ?? '');
  const [technique, setTechnique] = useState(filters.technique ?? '');
  const all = t('rules.filters.all');
  const booleanOptions = (yes: string, no: string) => [
    { value: '', label: all },
    { value: 'true', label: yes },
    { value: 'false', label: no },
  ];

  function submit(event: FormEvent) {
    event.preventDefault();
    update({ q: q.trim(), technique: technique.trim().toUpperCase() });
  }

  return (
    <div className="mb-4 flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <form
          role="search"
          aria-label={t('rules.filters.form')}
          onSubmit={submit}
          className="flex min-w-0 flex-[1_1_24rem] flex-wrap gap-2"
        >
          <span className="relative min-w-[12rem] flex-[1_1_14rem] max-sm:basis-full">
            <label htmlFor={qId} className="sr-only">
              {t('rules.filters.q')}
            </label>
            <Search
              aria-hidden="true"
              strokeWidth={1.8}
              className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted"
            />
            <input
              id={qId}
              type="search"
              value={q}
              onChange={(event) => setQ(event.target.value)}
              maxLength={256}
              placeholder={t('rules.filters.q')}
              className={clsx(controlClass, 'h-10 bg-raised pl-9')}
            />
          </span>
          <span className="w-[15.5rem] max-sm:min-w-0 max-sm:flex-1">
            <label htmlFor={techniqueId} className="sr-only">
              {t('rules.filters.technique')}
            </label>
            <input
              id={techniqueId}
              value={technique}
              onChange={(event) => setTechnique(event.target.value)}
              maxLength={9}
              spellCheck={false}
              autoComplete="off"
              placeholder={t('rules.filters.techniquePlaceholder')}
              className={clsx(controlClass, 'h-10 bg-raised')}
            />
          </span>
          <Button type="submit" variant="primary">
            {t('common.search')}
          </Button>
        </form>
        <div className="flex flex-wrap items-center gap-2 max-sm:grid max-sm:w-full max-sm:grid-cols-2">
          <FilterSelect
            label={t('rules.filters.origin')}
            value={filters.origin ?? ''}
            onChange={(origin) => update({ origin })}
            options={[
              { value: '', label: all },
              { value: 'sigmahq', label: t('origins.sigmahq') },
              { value: 'centinela', label: t('origins.centinela') },
            ]}
          />
          <FilterSelect
            label={t('rules.filters.supported')}
            value={filters.supported ?? ''}
            onChange={(supported) => update({ supported })}
            options={booleanOptions(t('rules.supported'), t('rules.unsupported'))}
          />
          <FilterSelect
            label={t('rules.filters.enabled')}
            value={filters.enabled ?? ''}
            onChange={(enabled) => update({ enabled })}
            options={booleanOptions(t('rules.enabled'), t('rules.disabled'))}
          />
        </div>
      </div>
      <ToggleChips
        inlineLabel
        label={t('rules.filters.level')}
        options={[...LEVELS].reverse().map((value) => ({ value, label: t(`levels.${value}`) }))}
        selected={filters.level}
        onChange={(level) => update({ level })}
      />
    </div>
  );
}
