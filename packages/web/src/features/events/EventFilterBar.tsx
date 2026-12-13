import { OUTCOMES, SOURCE_TYPES } from '@centinela/shared';
import { Search, SlidersHorizontal } from 'lucide-react';
import { clsx } from 'clsx';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { SelectField, TextField, controlClass } from '../../components/ui/Fields';
import { useParamUpdater } from '../../lib/search-params';
import { EVENT_TEXT_FILTERS, type EventFilters, type EventTextFilter } from './event-filters';

/** The fields that wait under "More filters"; the message text is the search box. */
const MORE_FILTERS = EVENT_TEXT_FILTERS.filter((key) => key !== 'q');

/**
 * Event search in one toolbar (direction D): the message text as the search box with
 * "Search", then source and outcome, which apply at once, and "More filters" with host,
 * user, IP and action, which apply on submit. Those open by themselves when one is set
 * (a link from an alert sets them). The time range sits at the top right of the page.
 */
export function EventFilterBar({ filters }: { filters: EventFilters }) {
  const { t } = useTranslation();
  const update = useParamUpdater();
  const [text, setText] = useState(filters.text);
  const active = MORE_FILTERS.filter((key) => filters.text[key]).length;
  const [open, setOpen] = useState(active > 0);
  const moreId = useId();
  const searchId = useId();

  function submit(event: FormEvent) {
    event.preventDefault();
    const updates: Partial<Record<EventTextFilter, string>> = {};
    for (const key of EVENT_TEXT_FILTERS) updates[key] = text[key]?.trim() ?? '';
    update(updates);
  }

  return (
    <form
      role="search"
      aria-label={t('events.filters.form')}
      onSubmit={submit}
      className="mb-4 flex flex-col gap-3"
    >
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-0 flex-[1_1_12rem]">
          <label htmlFor={searchId} className="sr-only">
            {t('events.filters.q')}
          </label>
          <Search
            aria-hidden="true"
            strokeWidth={1.8}
            className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted"
          />
          <input
            id={searchId}
            type="search"
            className={clsx(controlClass, 'h-10 bg-raised pl-9 font-mono placeholder:font-sans')}
            placeholder={t('events.filters.qPlaceholder')}
            value={text.q ?? ''}
            onChange={(event) => setText({ ...text, q: event.target.value })}
            spellCheck={false}
            autoComplete="off"
            maxLength={256}
          />
        </div>
        <Button type="submit" variant="primary">
          {t('common.search')}
        </Button>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <SelectField
          hideLabel
          label={t('events.filters.source')}
          value={filters.source ?? ''}
          onChange={(event) => update({ source: event.target.value })}
          options={[
            { value: '', label: t('events.filters.allSources') },
            ...SOURCE_TYPES.map((value) => ({ value, label: t(`sources.${value}`) })),
          ]}
        />
        <SelectField
          hideLabel
          label={t('events.filters.outcome')}
          value={filters.outcome ?? ''}
          onChange={(event) => update({ outcome: event.target.value })}
          options={[
            { value: '', label: t('events.filters.allOutcomes') },
            ...OUTCOMES.map((value) => ({ value, label: t(`outcomes.${value}`) })),
          ]}
        />
        <Button
          variant="secondary"
          icon={SlidersHorizontal}
          aria-expanded={open}
          aria-controls={moreId}
          onClick={() => setOpen(!open)}
        >
          {active > 0
            ? t('events.filters.moreActive', { value: active })
            : t('events.filters.more')}
        </Button>
        <Button
          variant="quiet"
          onClick={() => {
            setText({});
            update(() => new URLSearchParams());
          }}
        >
          {t('common.reset')}
        </Button>
      </div>
      {open ? (
        <div
          id={moreId}
          className="grid animate-expand-in grid-cols-2 items-end gap-3 rounded-panel border border-line bg-raised p-3 lg:grid-cols-[repeat(4,minmax(0,1fr))_auto]"
        >
          {MORE_FILTERS.map((key) => (
            <TextField
              key={key}
              label={t(`events.filters.${key}`)}
              value={text[key] ?? ''}
              onChange={(event) => setText({ ...text, [key]: event.target.value })}
              spellCheck={false}
              autoComplete="off"
              maxLength={256}
            />
          ))}
          <Button type="submit" className="col-span-2 w-fit lg:col-span-1">
            {t('common.apply')}
          </Button>
        </div>
      ) : null}
    </form>
  );
}
