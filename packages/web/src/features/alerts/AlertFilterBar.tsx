import { ALERT_STATUSES, LEVELS } from '@centinela/shared';
import { SlidersHorizontal } from 'lucide-react';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { TextField, ToggleChips } from '../../components/ui/Fields';
import { useParamUpdater } from '../../lib/search-params';
import { ALERT_TEXT_FILTERS, type AlertFilters, type AlertTextFilter } from './alert-filters';

/**
 * Filters for the alerts list, in one toolbar (direction D): status and level apply at once;
 * the host, address, user, technique and rule fields wait under "More filters" and apply on
 * submit. They open by themselves when one of them is set. The API filters field by field,
 * so the single search box of the mock-ups waits for search (S50-06).
 */
export function AlertFilterBar({ filters }: { filters: AlertFilters }) {
  const { t } = useTranslation();
  const update = useParamUpdater();
  const [text, setText] = useState(filters.text);
  const active = ALERT_TEXT_FILTERS.filter((key) => filters.text[key]).length;
  const [open, setOpen] = useState(active > 0);
  const formId = useId();

  function submit(event: FormEvent) {
    event.preventDefault();
    const updates: Partial<Record<AlertTextFilter, string>> = {};
    for (const key of ALERT_TEXT_FILTERS) updates[key] = text[key]?.trim() ?? '';
    update(updates);
  }

  return (
    <div className="mb-4 flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
        <ToggleChips
          inlineLabel
          label={t('alerts.filters.status')}
          options={ALERT_STATUSES.map((value) => ({ value, label: t(`statuses.${value}`) }))}
          selected={filters.status}
          onChange={(status) => update({ status })}
        />
        <ToggleChips
          inlineLabel
          label={t('alerts.filters.level')}
          options={[...LEVELS].reverse().map((value) => ({ value, label: t(`levels.${value}`) }))}
          selected={filters.level}
          onChange={(level) => update({ level })}
        />
        <Button
          size="sm"
          variant="secondary"
          icon={SlidersHorizontal}
          aria-expanded={open}
          aria-controls={formId}
          onClick={() => setOpen(!open)}
        >
          {active > 0
            ? t('alerts.filters.moreActive', { value: active })
            : t('alerts.filters.more')}
        </Button>
      </div>
      {open ? (
        <form
          id={formId}
          onSubmit={submit}
          aria-label={t('alerts.filters.form')}
          className="grid animate-expand-in grid-cols-2 items-end gap-3 rounded-panel border border-line bg-raised p-3 sm:grid-cols-3 lg:grid-cols-[repeat(5,minmax(0,1fr))_auto]"
        >
          {ALERT_TEXT_FILTERS.map((key) => (
            <TextField
              key={key}
              label={t(`alerts.filters.${key}`)}
              value={text[key] ?? ''}
              onChange={(event) => setText({ ...text, [key]: event.target.value })}
              spellCheck={false}
              autoComplete="off"
            />
          ))}
          <div className="col-span-2 flex gap-2 sm:col-span-3 lg:col-span-1">
            <Button type="submit" variant="primary">
              {t('common.apply')}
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
        </form>
      ) : null}
    </div>
  );
}
