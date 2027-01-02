/** The pieces of the last step of adding a host or a device: what to do there, and whether it sends. */
import { clsx } from 'clsx';
import { CircleCheck } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import type { IngestToken, SourceType } from '@centinela/shared';
import { Button } from '../../components/ui/Button';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { CopyTextButton } from '../../components/ui/CopyButton';
import { ErrorState } from '../../components/ui/States';
import { useSingleFlight } from '../../lib/single-flight';
import { useRevokeToken } from '../auth/hooks';
import { useArrival } from './use-arrival';

/** One step of the installation: its letter in a circle, a title and what to do. */
export function Step({
  letter,
  title,
  children,
}: {
  letter: string;
  title: string;
  children?: ReactNode;
}) {
  return (
    <li className="grid grid-cols-[26px_minmax(0,1fr)] gap-2.5">
      <span
        aria-hidden="true"
        className="grid size-[26px] place-items-center rounded-full border border-line-strong bg-hover text-small font-extrabold text-fg"
      >
        {letter}
      </span>
      <div className="flex min-w-0 flex-col gap-1.5">
        <h3 className="py-[3px] leading-5 font-bold text-fg">{title}</h3>
        {children}
      </div>
    </li>
  );
}

/** What is typed on the host, with a button to take it there. */
export function Commands({ text }: { text: string }) {
  const { t } = useTranslation();
  return (
    <>
      <CodeBlock text={text} className="bg-code! text-caption!" />
      <CopyTextButton size="sm" value={text} label={t('hosts.ready.copyCommands')} />
    </>
  );
}

/** What comes by itself and soon, without anybody having to do something first. */
const SOON: ReadonlySet<SourceType> = new Set(['journald', 'linux_auth', 'windows_event']);

/** Whether its first events are here, which this says by itself (S54). */
export function Arrival({
  host,
  token,
  waiting,
  refused,
  meanwhile,
}: {
  host: string;
  /** The key that it was given now; a device has none. */
  token?: string;
  /** What it says until something arrives, and when what arrives cannot be read. */
  waiting: string;
  refused: string;
  /** What helps while nothing arrives. */
  meanwhile?: ReactNode;
}) {
  const { t } = useTranslation();
  const { arrived, withOlder, allRefused, missing: awaited, older } = useArrival(host, token);
  const missing = awaited.map((source) => t(`sources.${source}`)).join(', ');
  const soon = awaited.every((source) => SOON.has(source));
  return (
    <>
      <p
        role="status"
        className={clsx(
          'flex items-start gap-2 rounded-control border px-3 py-2.5 text-small',
          arrived
            ? 'border-line bg-hover font-bold text-fg'
            : allRefused || withOlder
              ? 'border-line bg-hover text-fg'
              : 'border-dashed border-line-strong text-muted',
        )}
      >
        {arrived && missing === '' ? (
          <CircleCheck
            aria-hidden="true"
            strokeWidth={2}
            className="mt-0.5 size-4 shrink-0 text-ok"
          />
        ) : null}
        {missing !== ''
          ? t(soon ? 'hosts.ready.partlySoon' : 'hosts.ready.partly', { host, logs: missing })
          : arrived
            ? t('hosts.ready.arrived', { host })
            : withOlder
              ? t('hosts.ready.withOlder', { host })
              : allRefused
                ? refused
                : waiting}
      </p>
      {arrived && older.length > 0 ? <OlderKeys host={host} keys={older} /> : null}
      {arrived ? null : meanwhile}
    </>
  );
}

/** Now that the new one works, the ones of before are only for whoever has a copy of them. */
function OlderKeys({ host, keys }: { host: string; keys: readonly IngestToken[] }) {
  const { t } = useTranslation();
  const revoke = useRevokeToken();
  const flight = useSingleFlight();
  return (
    <div className="flex flex-col gap-2 text-small">
      <p className="text-fg">{t('hosts.ready.older', { host, count: keys.length })}</p>
      <Button
        size="sm"
        className="w-fit"
        loading={flight.busy}
        onClick={() =>
          flight.run(async () => {
            for (const { id } of keys) await revoke.mutateAsync(id);
          })
        }
      >
        {t('hosts.ready.revokeOlder', { count: keys.length })}
      </Button>
      {revoke.isError ? <ErrorState error={revoke.error} /> : null}
    </div>
  );
}
