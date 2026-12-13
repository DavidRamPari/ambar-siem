import { LoaderCircle } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { StatusLine } from '../../components/ui/StatusLine';
import { useLiveStatus } from './live-context';

/** Connection state of the live stream, as a status line (icon plus text). */
export function LiveIndicator() {
  const { t } = useTranslation();
  const status = useLiveStatus();
  return (
    <StatusLine tone={status === 'live' ? 'ok' : 'pending'}>
      {t(`live.status.${status}`)}
    </StatusLine>
  );
}

/**
 * "Live" at the top right of the Overview and Alerts (direction D): a bordered chip with a
 * dot while the stream is connected, a spinner while it reconnects.
 */
export function LivePill() {
  const { t } = useTranslation();
  const status = useLiveStatus();
  return (
    <span
      role="status"
      className="inline-flex h-10 items-center gap-2 rounded-control border border-line px-3 text-small font-bold text-fg"
    >
      {status === 'live' ? (
        <span
          aria-hidden="true"
          className="size-2 rounded-full bg-ok shadow-[0_0_0_3px_color-mix(in_srgb,var(--c-ok)_22%,transparent)]"
        />
      ) : (
        <LoaderCircle
          aria-hidden="true"
          strokeWidth={2}
          className="size-4 animate-spin text-muted"
        />
      )}
      <span>{status === 'live' ? t('live.pill') : t(`live.status.${status}`)}</span>
    </span>
  );
}
