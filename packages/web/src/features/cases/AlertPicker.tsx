/** Alerts to choose from, for a case (S33): all of them with one box, or each with its own. */
import type { Alert } from '@centinela/shared';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Checkbox } from '../../components/ui/Fields';
import { AlertLine } from './parts';
import { useTitles } from '../rules/titles';

/** How many are seen at first. */
const FIRST = 6;

export function AlertPicker({
  alerts,
  chosen,
  onChange,
  label,
}: {
  alerts: readonly Alert[];
  chosen: ReadonlySet<string>;
  onChange: (chosen: ReadonlySet<string>) => void;
  /** Of the list, for a screen reader. */
  label: string;
}) {
  const { t } = useTranslation();
  const titles = useTitles();
  const [open, setOpen] = useState(false);
  // One more is shown rather than a button that says that there is one more.
  const shown = open || alerts.length <= FIRST + 1 ? alerts : alerts.slice(0, FIRST);
  const count = alerts.filter(({ id }) => chosen.has(id)).length;
  const all = count === alerts.length;
  function toggle(id: string) {
    const next = new Set(chosen);
    if (!next.delete(id)) next.add(id);
    onChange(next);
  }
  return (
    <div className="flex flex-col">
      {alerts.length > 1 ? (
        <Checkbox
          label={t('cases.pick.all', { count: alerts.length })}
          checked={all}
          indeterminate={!all && count > 0}
          onChange={() => {
            // Nobody chooses what they do not see.
            setOpen(true);
            onChange(new Set(all ? [] : alerts.map(({ id }) => id)));
          }}
          className="pb-2.5"
        />
      ) : null}
      <ul aria-label={label} className="flex flex-col">
        {shown.map((alert) => (
          <li
            key={alert.id}
            className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-2.5 border-t border-line py-2"
          >
            <Checkbox
              aria-label={t('cases.pick.one', { title: titles.ofAlert(alert) })}
              checked={chosen.has(alert.id)}
              onChange={() => toggle(alert.id)}
            />
            <AlertLine alert={alert} />
          </li>
        ))}
      </ul>
      {shown.length < alerts.length ? (
        <Button size="sm" variant="quiet" className="-ml-2.5 w-fit" onClick={() => setOpen(true)}>
          {t('cases.timeline.more', { count: alerts.length - shown.length })}
        </Button>
      ) : null}
    </div>
  );
}
