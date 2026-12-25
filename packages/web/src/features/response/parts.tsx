/** What is said of an action wherever one is shown (S36). */
import type { DeliveryError, RunState } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { StatusLine } from '../../components/ui/StatusLine';

/** How one that somebody asked for goes: a shape and the word, never the colour alone. */
export function RunStateLine({ state }: { state: RunState }) {
  const { t } = useTranslation();
  const said = t(`cases.runs.states.${state}`);
  switch (state) {
    case 'done':
      return <StatusLine tone="ok">{said}</StatusLine>;
    case 'failed':
      return <StatusLine tone="warn">{said}</StatusLine>;
    case 'sending':
      return <StatusLine tone="pending">{said}</StatusLine>;
    case 'waiting':
      return (
        <span className="inline-flex items-baseline gap-1.5 text-small font-semibold text-fg">
          <span aria-hidden="true" className="size-[7px] self-center rounded-full bg-accent" />
          {said}
        </span>
      );
    default:
      return <span className="text-small text-muted">{said}</span>;
  }
}

/** Why the other side did not do it. */
export function WhyNotDone({
  host,
  error: { code, status },
}: {
  host: string;
  error: Pick<DeliveryError, 'code' | 'status'>;
}) {
  const { t } = useTranslation();
  return (
    <>
      {t(`actions.errors.${code}`, { host })}
      {status === null ? null : (
        <span className="text-muted"> {t('actions.errors.answer', { status })}</span>
      )}
    </>
  );
}
