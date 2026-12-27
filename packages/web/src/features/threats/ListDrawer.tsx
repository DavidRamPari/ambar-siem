/**
 * One list of threat indicators (S27): what it has, how it goes, bringing a newer file, and
 * looking for something in it. Deleting it asks first, because what it found stays in the events
 * and in the alerts, but the list does not come back.
 */
import type { IndicatorList } from '@centinela/shared';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '../../api/client';
import { Button } from '../../components/ui/Button';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { Checkbox, TextField } from '../../components/ui/Fields';
import { LoadMore } from '../../components/ui/LoadMore';
import { SkeletonLines } from '../../components/ui/Skeleton';
import { ErrorState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { useSettled } from '../../lib/use-settled';
import { Can } from '../auth/access';
import { useCan } from '../auth/hooks';
import { BringFile } from './BringFile';
import { useChangeList, useDeleteList, useIndicators } from './hooks';
import { bodyOf, draftOf } from './drafts';
import { ListFields } from './ListFields';
import { MostFound } from './MostFound';
import { ListState, WhatItHas } from './parts';

const SEARCH_DELAY_MS = 300;

export function ListDrawer({ list, onClose }: { list: IndicatorList; onClose: () => void }) {
  const { t } = useTranslation();
  const has = list.counts.address + list.counts.domain + list.counts.file > 0;
  return (
    <Drawer eyebrow={t('pages.threats.title')} title={list.name} onClose={onClose}>
      <div className="flex flex-1 flex-col gap-7">
        <Facts list={list} />
        {list.matches > 0 ? <MostFound name={list.name} /> : null}
        <Can role="analyst">
          <BringFile list={list} />
        </Can>
        {has ? <Indicators id={list.id} /> : null}
        <Can role="analyst">
          <Said key={list.id} list={list} />
        </Can>
        <DrawerFooter>
          <div className="flex flex-wrap justify-between gap-2">
            <Button onClick={onClose}>{t('common.close')}</Button>
            <Can role="analyst">
              <Delete list={list} onDone={onClose} />
            </Can>
          </div>
        </DrawerFooter>
      </div>
    </Drawer>
  );
}

function Facts({ list }: { list: IndicatorList }) {
  const { t } = useTranslation();
  const format = useFormat();
  const change = useChangeList(list.id);
  const flight = useSingleFlight();
  const can = useCan('analyst');
  const { lookBack, counts, matches, goodUntil } = list;
  const sentences = [
    matches === 0
      ? t('threats.facts.noMatches')
      : t('threats.facts.matches', { count: matches, value: format.number(matches) }),
    ...(lookBack?.state === 'done' && lookBack.events > 0
      ? [
          t('threats.facts.looked', {
            count: lookBack.events,
            value: format.number(lookBack.events),
            from: format.date(lookBack.from),
          }),
        ]
      : []),
    ...(lookBack?.state === 'too-many'
      ? [t('threats.facts.tooMany', { value: format.number(lookBack.found) })]
      : []),
    ...(goodUntil === null ? [] : [t('threats.facts.until', { date: format.date(goodUntil) })]),
    ...(counts.expired === 0
      ? []
      : [
          t('threats.facts.expired', {
            count: counts.expired,
            value: format.number(counts.expired),
          }),
        ]),
  ];
  return (
    <section className="flex flex-col gap-2">
      <p className="flex flex-wrap items-center gap-x-4 gap-y-1">
        <span className="text-lead font-bold text-fg">
          <WhatItHas list={list} />
        </span>
        <ListState list={list} />
      </p>
      <p className="max-w-prose text-muted">{sentences.join(' ')}</p>
      {list.origin === null ? null : (
        <p className="text-muted">
          {t('threats.facts.origin')} <ExternalLink href={list.origin}>{list.origin}</ExternalLink>
        </p>
      )}
      <Checkbox
        label={t('threats.facts.enabled')}
        checked={list.enabled}
        disabled={flight.busy || !can}
        onChange={(event) => {
          const enabled = event.target.checked;
          void flight.run(() => change.mutateAsync({ enabled }));
        }}
      />
      {change.isError ? <ErrorState error={change.error} /> : null}
    </section>
  );
}

/** What is said of the list, which is changed less often than what it has. */
function Said({ list }: { list: IndicatorList }) {
  const { t } = useTranslation();
  const toasts = useToasts();
  const change = useChangeList(list.id);
  const flight = useSingleFlight();
  const [draft, setDraft] = useState(() => draftOf(list));
  const body = bodyOf(draft);
  const same = JSON.stringify(draft) === JSON.stringify(draftOf(list));
  const taken = change.error instanceof ApiError && change.error.status === 409;

  function submit(event: FormEvent) {
    event.preventDefault();
    if (body === null) return;
    void flight.run(async () => {
      await change.mutateAsync(body);
      toasts.push({ title: t('threats.saved') });
    });
  }
  return (
    <form onSubmit={submit} className="flex flex-col gap-4">
      <h3 className="font-bold text-fg">{t('threats.about')}</h3>
      <ListFields
        draft={draft}
        onChange={(next) => {
          setDraft(next);
          change.reset();
        }}
      />
      {taken ? (
        <p role="alert" className="font-semibold text-danger">
          {t('threats.taken')}
        </p>
      ) : change.isError ? (
        <ErrorState error={change.error} />
      ) : null}
      <span>
        <Button type="submit" loading={flight.busy} disabled={same || body === null}>
          {t('threats.save')}
        </Button>
      </span>
    </form>
  );
}

function Indicators({ id }: { id: string }) {
  const { t } = useTranslation();
  const format = useFormat();
  const titleId = useId();
  const [q, setQ] = useState('');
  const page = useIndicators(id, useSettled(q.trim(), SEARCH_DELAY_MS));
  const items = page.data?.pages.flatMap((one) => one.items);
  return (
    <section aria-labelledby={titleId} className="flex flex-col gap-3">
      <h3 id={titleId} className="font-bold text-fg">
        {t('threats.inside.title')}
      </h3>
      <TextField
        hideLabel
        type="search"
        label={t('threats.inside.search')}
        placeholder={t('threats.inside.search')}
        value={q}
        maxLength={255}
        onChange={(event) => setQ(event.target.value)}
      />
      {items === undefined ? (
        page.isError ? (
          <ErrorState error={page.error} onRetry={() => page.refetch()} />
        ) : (
          <SkeletonLines lines={4} />
        )
      ) : items.length === 0 ? (
        <p className="text-muted">{t('threats.inside.none')}</p>
      ) : (
        <div>
          <ul className="flex flex-col">
            {items.map(({ kind, value, note, link, expiresAt }) => (
              <li key={`${kind} ${value}`} className="border-t border-line py-1.5">
                <span className="font-mono [overflow-wrap:anywhere]">{value}</span>
                {note === null && link === null && expiresAt === null ? null : (
                  <span className="block text-small text-muted [overflow-wrap:anywhere]">
                    {note}{' '}
                    {expiresAt === null
                      ? null
                      : t('threats.inside.until', { date: format.date(expiresAt) })}{' '}
                    {link === null ? null : (
                      <ExternalLink href={link}>{t('threats.known.more')}</ExternalLink>
                    )}
                  </span>
                )}
              </li>
            ))}
          </ul>
          <LoadMore
            shown={items.length}
            hasMore={page.hasNextPage}
            loading={page.isFetchingNextPage}
            failed={page.isFetchNextPageError}
            onLoadMore={() => void page.fetchNextPage({ cancelRefetch: false })}
          />
        </div>
      )}
    </section>
  );
}

function Delete({ list, onDone }: { list: IndicatorList; onDone: () => void }) {
  const { t } = useTranslation();
  const toasts = useToasts();
  const remove = useDeleteList(list.id);
  const flight = useSingleFlight();
  const [sure, setSure] = useState(false);
  if (!sure) {
    return (
      <Button variant="danger" onClick={() => setSure(true)}>
        {t('threats.delete.ask')}
      </Button>
    );
  }
  return (
    <span className="flex flex-wrap items-center justify-end gap-2">
      <span role="alert" className="text-small text-fg">
        {remove.isError ? t('threats.delete.failed') : t('threats.delete.sure')}
      </span>
      <Button onClick={() => setSure(false)}>{t('threats.cancel')}</Button>
      <Button
        variant="danger"
        loading={flight.busy}
        onClick={() =>
          void flight.run(async () => {
            await remove.mutateAsync();
            toasts.push({ title: t('threats.delete.done', { name: list.name }) });
            onDone();
          })
        }
      >
        {t('threats.delete.yes')}
      </Button>
    </span>
  );
}
