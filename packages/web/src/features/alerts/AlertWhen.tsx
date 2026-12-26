import { foundApart, type Alert } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { useFormat } from '../../lib/format';

/**
 * When an alert was last seen. If its events say another time than the one at which it was found,
 * that one goes under it: it is why an alert of a month ago is in the list of today (S55).
 */
export function AlertWhen({ alert, relative = false }: { alert: Alert; relative?: boolean }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { lastSeen } = alert;
  const found = foundApart(alert);
  const say = (time: string) => (relative ? format.relative(time) : format.shortDateTime(time));
  const time = (
    <time dateTime={lastSeen} title={format.dateTime(lastSeen)} className="whitespace-nowrap">
      {say(lastSeen)}
    </time>
  );
  if (found === null) return time;
  return (
    <span className="inline-flex flex-col">
      {time}
      <time dateTime={found} title={format.dateTime(found)} className="font-sans text-small">
        {t('alerts.found', { time: say(found) })}
      </time>
    </span>
  );
}
