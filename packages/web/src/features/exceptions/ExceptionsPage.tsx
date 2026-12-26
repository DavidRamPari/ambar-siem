/**
 * Exceptions (S26): the ones that are in force, and then the rules that make the most noise,
 * where the next one comes from. Those that ended are kept below, for whoever asks why
 * something was not said.
 */
import { NOISE_DAYS, type NoiseRule } from '@centinela/shared';
import { CalendarDays, ChevronRight } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { SelectField } from '../../components/ui/Fields';
import { PageHeader } from '../../components/ui/PageHeader';
import { Panel } from '../../components/ui/Panel';
import { SkeletonLines } from '../../components/ui/Skeleton';
import { EmptyState, ErrorState, RefreshFailed, Updating } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { ExceptionList } from './ExceptionList';
import { useExceptions, useNoise } from './hooks';
import { NewExceptionDrawer } from './NewException';
import { NoiseTable } from './NoiseTable';

export default function ExceptionsPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('pages.exceptions.title'));
  const [adding, setAdding] = useState<NoiseRule | null>(null);
  return (
    <section>
      <PageHeader
        title={t('pages.exceptions.title')}
        description={t('pages.exceptions.description')}
      />
      <div className="flex flex-col gap-4">
        <InForce />
        <NoisePanel onAdd={setAdding} />
        <Past />
      </div>
      {adding ? (
        <NewExceptionDrawer rule={adding} often={adding.often} onClose={() => setAdding(null)} />
      ) : null}
    </section>
  );
}

function NoisePanel({ onAdd }: { onAdd: (rule: NoiseRule) => void }) {
  const { t } = useTranslation();
  const [days, setDays] = useState<string>('30');
  const noise = useNoise(Number(days));
  return (
    <Panel
      title={t('exceptions.noise.title')}
      aside={
        <SelectField
          hideLabel
          icon={CalendarDays}
          label={t('exceptions.noise.period')}
          value={days}
          onChange={(event) => setDays(event.target.value)}
          options={NOISE_DAYS.map((value) => ({
            value: String(value),
            label: t(`exceptions.noise.days.${value}`),
          }))}
        />
      }
    >
      {noise.data === undefined ? (
        noise.isError ? (
          <ErrorState error={noise.error} onRetry={() => noise.refetch()} />
        ) : (
          <SkeletonLines lines={6} />
        )
      ) : (
        <>
          {noise.isRefetchError ? (
            <RefreshFailed error={noise.error} onRetry={() => noise.refetch()} />
          ) : null}
          <Updating active={noise.isPlaceholderData}>
            {noise.data.rules.length === 0 ? (
              <EmptyState compact title={t('exceptions.noise.empty')} />
            ) : (
              <NoiseTable noise={noise.data} onAdd={onAdd} />
            )}
          </Updating>
        </>
      )}
    </Panel>
  );
}

function InForce() {
  const { t } = useTranslation();
  const format = useFormat();
  const active = useExceptions({ state: 'active' });
  const items = active.data?.items;
  return (
    <Panel
      title={t('exceptions.list.title')}
      aside={items && items.length > 0 ? format.number(items.length) : undefined}
    >
      {items === undefined ? (
        active.isError ? (
          <ErrorState error={active.error} onRetry={() => active.refetch()} />
        ) : (
          <SkeletonLines lines={4} />
        )
      ) : items.length === 0 ? (
        <EmptyState
          compact
          title={t('exceptions.list.empty')}
          description={t('exceptions.list.emptyHint')}
        />
      ) : (
        <ExceptionList items={items} label={t('exceptions.list.title')} />
      )}
    </Panel>
  );
}

/** Asked for when it is opened: most of the time nobody needs them. */
function Past() {
  const { t } = useTranslation();
  const [opened, setOpened] = useState(false);
  const past = useExceptions({ state: 'past' }, opened);
  return (
    <details
      className="group rounded-panel border border-line bg-raised px-4 py-2"
      onToggle={(event) => {
        if (event.currentTarget.open) setOpened(true);
      }}
    >
      <summary className="-mx-1.5 flex h-10 w-fit cursor-pointer list-none items-center gap-2 rounded-control px-1.5 font-bold text-fg transition-colors duration-100 hover:bg-hover active:bg-pressed [&::-webkit-details-marker]:hidden">
        <ChevronRight
          aria-hidden="true"
          strokeWidth={2}
          className="size-4 transition-transform duration-100 group-open:rotate-90"
        />
        {t('exceptions.list.past')}
      </summary>
      <div className="mt-2 mb-2">
        {past.data === undefined ? (
          past.isError ? (
            <ErrorState error={past.error} onRetry={() => past.refetch()} />
          ) : (
            <SkeletonLines lines={3} />
          )
        ) : past.data.items.length === 0 ? (
          <p className="text-muted">{t('exceptions.list.pastEmpty')}</p>
        ) : (
          <ExceptionList items={past.data.items} label={t('exceptions.list.past')} />
        )}
      </div>
    </details>
  );
}
