import { ALERT_STATUSES, LEVELS } from '@centinela/shared';
import { clsx } from 'clsx';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { TextField, ToggleChips } from '../../components/ui/Fields';
import { FOLDED_FILTERS, FiltersButton, ResetFilters } from '../../components/ui/FilterControls';
import { usePhone } from '../../lib/media';
import { useParamUpdater } from '../../lib/search-params';
import { ALERT_TEXT_FILTERS, type AlertFilters, type AlertTextFilter } from './alert-filters';

/**
 * Filters for the alerts list, in one toolbar (direction D): status and level apply at once;
 * the host, address, user, technique and rule fields wait under "More filters" and apply on
 * submit. They open by themselves when one of them is set. The API filters field by field,
 * so the single search box of the mock-ups waits for search (S50-06).
 * On a phone the chips wait there too (`FiltersButton`).
 */
export function AlertFilterBar({ filters }: { filters: AlertFilters }) {
  const { t } = useTranslation();
  const update = useParamUpdater();
  const [text, setText] = useState(filters.text);
  const phone = usePhone();
  const activeText = ALERT_TEXT_FILTERS.filter((key) => filters.text[key]).length;
  const activeChips = filters.status.length + filters.level.length;
  const [open, setOpen] = useState(!phone && activeText > 0);
  const formId = useId();

  function submit(event: FormEvent) {
    event.preventDefault();
    const updates: Partial<Record<AlertTextFilter, string>> = {};
    for (const key of ALERT_TEXT_FILTERS) updates[key] = text[key]?.trim() ?? '';
    update(updates);
  }

  const chips = (
    <>
      <ToggleChips
        inlineLabel={!phone}
        label={t('alerts.filters.status')}
        options={ALERT_STATUSES.map((value) => ({ value, label: t(`statuses.${value}`) }))}
        selected={filters.status}
        onChange={(status) => update({ status })}
      />
      <ToggleChips
        inlineLabel={!phone}
        label={t('alerts.filters.level')}
        options={[...LEVELS].reverse().map((value) => ({ value, label: t(`levels.${value}`) }))}
        selected={filters.level}
        onChange={(level) => update({ level })}
      />
    </>
  );

  return (
    <div className="@container mb-4 flex flex-col gap-3">
      {/* Beside the open side panel there is no room for the two words before the chips. */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 @max-[60rem]:[&_[data-chips-label]]:sr-only">
        {phone ? null : chips}
        <span className="flex items-center gap-1">
          <FiltersButton
            active={phone ? activeText + activeChips : activeText}
            open={open}
            controls={formId}
            size="sm"
            onToggle={() => setOpen(!open)}
          />
          {activeText + activeChips > 0 ? (
            <ResetFilters
              size="sm"
              onReset={() => {
                setText({});
                update(() => new URLSearchParams());
              }}
            />
          ) : null}
        </span>
      </div>
      {open ? (
        <div id={formId} className={clsx(FOLDED_FILTERS, 'flex flex-col gap-3')}>
          {phone ? chips : null}
          <form
            onSubmit={submit}
            aria-label={t('alerts.filters.form')}
            className="grid grid-cols-2 items-end gap-3 sm:grid-cols-3 lg:grid-cols-[repeat(5,minmax(0,1fr))_auto]"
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
            <Button type="submit" className="w-fit">
              {t('common.apply')}
            </Button>
          </form>
        </div>
      ) : null}
    </div>
  );
}
