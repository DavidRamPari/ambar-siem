/** The pieces of the last step of adding a host or a device: what to do there, and whether it sends. */
import { clsx } from 'clsx';
import { CircleCheck } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { CopyTextButton } from '../../components/ui/CopyButton';
import { useHosts } from './hooks';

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

/** How often it is asked whether the host has arrived, while somebody waits for it. */
export const ARRIVAL_MS = 5_000;

/** Whether its first events are here, which this says by itself (S54). */
export function Arrival({
  host,
  waiting,
  refused,
  meanwhile,
}: {
  host: string;
  /** What it says until something arrives, and when what arrives cannot be read. */
  waiting: string;
  refused: string;
  /** What helps while nothing arrives. */
  meanwhile?: ReactNode;
}) {
  const { t } = useTranslation();
  const seen = useHosts(ARRIVAL_MS).data?.items.find(
    ({ name }) => name.toLowerCase() === host.toLowerCase(),
  );
  // One that was retired and is added again has events of before, which say nothing (S67).
  const sends = seen !== undefined && seen.status !== 'waiting';
  const arrived = sends && seen.eventsLast24h > 0;
  const allRefused = sends && !arrived && seen.linesRejected > 0;
  // What does come hides that another of the logs that were chosen does not (S68).
  const missing = arrived ? seen.awaited.map((source) => t(`sources.${source}`)).join(', ') : '';
  return (
    <>
      <p
        role="status"
        className={clsx(
          'flex items-start gap-2 rounded-control border px-3 py-2.5 text-small',
          arrived
            ? 'border-line bg-hover font-bold text-fg'
            : allRefused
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
          ? t('hosts.ready.partly', { host, logs: missing })
          : arrived
            ? t('hosts.ready.arrived', { host })
            : allRefused
              ? refused
              : waiting}
      </p>
      {arrived ? null : meanwhile}
    </>
  );
}
