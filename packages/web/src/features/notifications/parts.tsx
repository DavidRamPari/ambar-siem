/** What is said of a destination wherever one is shown (S34). */
import type { DeliveryError, Destination } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { StatusLine } from '../../components/ui/StatusLine';

/** The one thing that whoever looks after them has to know of this one. */
export function DestinationState({ destination }: { destination: Destination }) {
  const { t } = useTranslation();
  if (!destination.enabled) {
    return <span className="text-small text-muted">{t('notifications.state.paused')}</span>;
  }
  if (destination.failingSince !== null) {
    return <StatusLine tone="warn">{t('notifications.state.failing')}</StatusLine>;
  }
  // Until something gets there, nobody knows whether it works (S54).
  return destination.proven ? (
    <StatusLine tone="ok">{t('notifications.state.on')}</StatusLine>
  ) : (
    <StatusLine tone="warn">{t('notifications.state.untried')}</StatusLine>
  );
}

/** Why a message did not go out, and what to do about it. */
export function WhyNot({
  destination: { kind, host },
  error: { code, status },
}: {
  destination: Pick<Destination, 'kind' | 'host'>;
  error: Pick<DeliveryError, 'code' | 'status'>;
}) {
  const { t } = useTranslation();
  const said =
    code === 'gone' && kind === 'telegram'
      ? t('notifications.errors.noChat')
      : t(`notifications.errors.${code}`, { host });
  return (
    <>
      {said}
      {status === null ? null : (
        <span className="text-muted"> {t('notifications.errors.answer', { status })}</span>
      )}
    </>
  );
}
