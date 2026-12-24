/**
 * Searches kept by name (S20), for everyone who uses the dashboard: the buttons beside
 * "Search" and what they open under the box. What is kept is what to look for, not when, so
 * one opens over the period that is chosen at the time.
 */
import { MAX_SAVED_SEARCHES, MAX_SEARCH_NAME_LENGTH, type SavedSearch } from '@centinela/shared';
import { Bookmark, Save, Trash2 } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { ApiError } from '../../api/client';
import { Button } from '../../components/ui/Button';
import { TextField } from '../../components/ui/Fields';
import { FOLDED_FILTERS } from '../../components/ui/FilterControls';
import { useToasts } from '../../components/ui/toast-context';
import { useErrorText } from '../../lib/error-text';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { useCan } from '../auth/hooks';
import { useDeleteSearch, useSavedSearches, useSaveSearch } from './hooks';

/** What is open under the box: the name for a new one, or the list. */
export type SavedView = 'save' | 'list' | undefined;

const PANEL_ID = 'saved-searches';

/** "Save search", while there is one that is not kept yet, and "Saved", once there are some. */
export function SavedSearchButtons({
  q,
  view,
  onView,
}: {
  q: string;
  view: SavedView;
  onView: (view: SavedView) => void;
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const saved = useSavedSearches().data?.items ?? [];
  const known = saved.some((search) => search.q === q);
  const can = useCan('analyst');
  const toggle = (next: SavedView) => onView(view === next ? undefined : next);
  return (
    <>
      {q !== '' && !known && can ? (
        <Button
          icon={Save}
          aria-expanded={view === 'save'}
          aria-controls={view === 'save' ? PANEL_ID : undefined}
          onClick={() => toggle('save')}
        >
          {t('events.saved.save')}
        </Button>
      ) : null}
      {saved.length > 0 ? (
        <Button
          icon={Bookmark}
          aria-expanded={view === 'list'}
          aria-controls={view === 'list' ? PANEL_ID : undefined}
          onClick={() => toggle('list')}
        >
          {t('events.saved.list', { value: format.number(saved.length) })}
        </Button>
      ) : null}
    </>
  );
}

export function SavedSearchPanel({
  q,
  view,
  onView,
  onSearch,
}: {
  q: string;
  view: SavedView;
  onView: (view: SavedView) => void;
  onSearch: (q: string) => void;
}) {
  const saved = useSavedSearches().data?.items ?? [];
  if (view === 'save' && q !== '') {
    return <SaveForm q={q} kept={saved.length} onDone={() => onView(undefined)} />;
  }
  if (view === 'list' && saved.length > 0) {
    return (
      <SavedList
        saved={saved}
        q={q}
        onOpen={(search) => {
          onView(undefined);
          onSearch(search.q);
        }}
      />
    );
  }
  return null;
}

function SaveForm({ q, kept, onDone }: { q: string; kept: number; onDone: () => void }) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const save = useSaveSearch();
  const flight = useSingleFlight();
  const [name, setName] = useState('');
  const field = useRef<HTMLInputElement>(null);
  const failure = useErrorText(save.error);

  useEffect(() => {
    field.current?.focus();
  }, []);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (name.trim() === '') return;
    flight.run(async () => {
      const { name: savedName } = await save.mutateAsync({ name: name.trim(), q });
      push({ title: t('events.saved.done', { name: savedName }) });
      onDone();
    });
  }

  const taken = save.error instanceof ApiError && save.error.status === 409;
  return (
    <form id={PANEL_ID} onSubmit={submit} className={FOLDED_FILTERS}>
      <div className="flex flex-wrap items-end gap-2">
        <TextField
          ref={field}
          label={t('events.saved.name')}
          value={name}
          onChange={(event) => setName(event.target.value)}
          maxLength={MAX_SEARCH_NAME_LENGTH}
          autoComplete="off"
          aria-invalid={save.isError || undefined}
          className="flex-[1_1_14rem]"
        />
        <Button type="submit" variant="primary" loading={flight.busy} disabled={name.trim() === ''}>
          {t('events.saved.confirm')}
        </Button>
        <Button variant="quiet" onClick={onDone}>
          {t('events.saved.cancel')}
        </Button>
      </div>
      {save.isError ? (
        <p role="alert" className="mt-1.5 text-small text-danger">
          {!taken
            ? `${failure.title}. ${failure.action}`
            : kept >= MAX_SAVED_SEARCHES
              ? t('events.saved.full', { value: MAX_SAVED_SEARCHES })
              : t('events.saved.taken')}
        </p>
      ) : (
        <p className="mt-1.5 text-small text-muted">{t('events.saved.hint')}</p>
      )}
    </form>
  );
}

function SavedList({
  saved,
  q,
  onOpen,
}: {
  saved: readonly SavedSearch[];
  q: string;
  onOpen: (search: SavedSearch) => void;
}) {
  const { t } = useTranslation();
  return (
    <ul
      id={PANEL_ID}
      aria-label={t('events.saved.title')}
      className={`${FOLDED_FILTERS} relative max-h-80 overflow-y-auto`}
    >
      {saved.map((search) => (
        <SavedRow
          key={search.id}
          search={search}
          current={search.q === q}
          onOpen={() => onOpen(search)}
        />
      ))}
    </ul>
  );
}

function SavedRow({
  search,
  current,
  onOpen,
}: {
  search: SavedSearch;
  current: boolean;
  onOpen: () => void;
}) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const remove = useDeleteSearch();
  const can = useCan('analyst');
  const [asking, setAsking] = useState(false);
  return (
    <li className="flex items-center gap-2 border-b border-line py-0.5 last:border-b-0">
      <button
        type="button"
        onClick={onOpen}
        aria-current={current || undefined}
        className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-3 rounded-control px-2 py-1.5 text-left transition-colors duration-100 hover:bg-hover active:bg-pressed aria-[current=true]:bg-selected"
      >
        <span className="font-semibold text-fg">{search.name}</span>
        <span className="min-w-0 truncate font-mono text-small text-muted">{search.q}</span>
      </button>
      {asking ? (
        <>
          <Button
            size="sm"
            variant="danger"
            loading={remove.isPending}
            onClick={() =>
              remove.mutate(search.id, {
                onError: () =>
                  push({
                    title: t('events.saved.notDeleted', { name: search.name }),
                    tone: 'error',
                  }),
              })
            }
          >
            {t('events.saved.confirmDelete')}
          </Button>
          <Button size="sm" variant="quiet" onClick={() => setAsking(false)}>
            {t('events.saved.cancel')}
          </Button>
        </>
      ) : can ? (
        <button
          type="button"
          aria-label={t('events.saved.delete', { name: search.name })}
          title={t('events.saved.delete', { name: search.name })}
          onClick={() => setAsking(true)}
          className="grid size-8 shrink-0 place-items-center rounded-control text-muted transition-colors duration-100 hover:bg-hover hover:text-fg active:bg-pressed"
        >
          <Trash2 aria-hidden="true" strokeWidth={1.75} className="size-4" />
        </button>
      ) : null}
    </li>
  );
}
