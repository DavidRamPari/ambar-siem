import { LEVELS } from '@centinela/shared';
import { clsx } from 'clsx';
import { Search } from 'lucide-react';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Checkbox, SelectField, ToggleChips, controlClass } from '../../components/ui/Fields';
import { FOLDED_FILTERS, FiltersButton, ResetFilters } from '../../components/ui/FilterControls';
import { usePhone } from '../../lib/media';
import { useParamUpdater } from '../../lib/search-params';
import type { RuleFilters } from './rule-filters';

/**
 * Rule search in one toolbar (direction D): the text and the technique apply on submit; the
 * origin, the support, the state, the level and whether it has logs, at once. On a phone all but the text wait
 * under "Filters".
 */
export function RuleFilterBar({ filters }: { filters: RuleFilters }) {
  const { t } = useTranslation();
  const update = useParamUpdater();
  const phone = usePhone();
  const qId = useId();
  const techniqueId = useId();
  const foldedId = useId();
  const [q, setQ] = useState(filters.q ?? '');
  const [technique, setTechnique] = useState(filters.technique ?? '');
  const [open, setOpen] = useState(false);
  const active =
    [
      ...[filters.technique, filters.origin, filters.supported],
      ...[filters.enabled, filters.waiting],
    ].filter(Boolean).length + filters.level.length;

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

  const techniqueField = (
    <span className="w-[15.5rem] max-sm:w-full">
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
        className={clsx(controlClass, 'h-10', !phone && 'bg-raised')}
      />
    </span>
  );
  const selects = (
    <>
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
    </>
  );
  const levels = (
    <ToggleChips
      inlineLabel={!phone}
      label={t('rules.filters.level')}
      options={[...LEVELS].reverse().map((value) => ({ value, label: t(`levels.${value}`) }))}
      selected={filters.level}
      onChange={(level) => update({ level })}
    />
  );

  const waiting = (
    <Checkbox
      className="min-h-8"
      label={t('rules.filters.waiting')}
      checked={filters.waiting === 'true'}
      onChange={(event) => update({ waiting: event.target.checked ? 'true' : undefined })}
    />
  );

  return (
    <form
      role="search"
      aria-label={t('rules.filters.form')}
      onSubmit={submit}
      className="mb-4 flex flex-col gap-3"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="relative min-w-0 flex-[1_1_12rem] sm:min-w-[12rem]">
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
        {phone ? null : techniqueField}
        <Button type="submit" variant="primary">
          {t('common.search')}
        </Button>
        {phone ? null : selects}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        {phone ? (
          <FiltersButton
            active={active}
            open={open}
            controls={foldedId}
            onToggle={() => setOpen(!open)}
          />
        ) : (
          <>
            {levels}
            <span className="ml-3">{waiting}</span>
          </>
        )}
        {filters.q || active > 0 ? (
          <ResetFilters
            onReset={() => {
              setQ('');
              setTechnique('');
              update(() => new URLSearchParams());
            }}
          />
        ) : null}
      </div>
      {phone && open ? (
        <div id={foldedId} className={clsx(FOLDED_FILTERS, 'flex flex-col gap-3')}>
          <div className="grid grid-cols-2 gap-2 *:first:col-span-2">
            {techniqueField}
            {selects}
          </div>
          {levels}
          {waiting}
        </div>
      ) : null}
    </form>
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
