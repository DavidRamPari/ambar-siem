import type { NormalizedEvent, Outcome } from '@centinela/shared';
import { clsx } from 'clsx';
import { CircleCheck, CircleHelp, CircleX } from 'lucide-react';
import { useTranslation } from 'react-i18next';

const ICONS = { success: CircleCheck, failure: CircleX, unknown: CircleHelp } as const;

/** Outcome shape: a check, a cross or a question mark; the label carries the meaning. */
export function OutcomeIcon({ outcome, className }: { outcome: Outcome; className?: string }) {
  const Icon = ICONS[outcome];
  return (
    <Icon
      aria-hidden="true"
      strokeWidth={2}
      className={clsx(
        'size-4 shrink-0',
        className ?? 'self-center',
        outcome === 'success' && 'text-ok',
        outcome === 'failure' && 'text-danger',
        outcome === 'unknown' && 'text-muted',
      )}
    />
  );
}

/**
 * The outcome in a list. Only the mark is coloured: a failed sign-in is an everyday line of a
 * log, and a column of bold red words read as a page of errors (S50b-02).
 *
 * What went well in a visit to a web is that the server answered it. "Success" beside an attack
 * read as one that had worked (S92).
 */
export function OutcomeLabel({
  event: { outcome, category },
}: {
  event: Pick<NormalizedEvent, 'outcome' | 'category'>;
}) {
  const { t } = useTranslation();
  return (
    <span
      className={clsx(
        // The label's baseline is its text's, not the icon's: it shares a row with other cells.
        'inline-flex items-baseline gap-1.5 whitespace-nowrap text-fg',
      )}
    >
      <OutcomeIcon outcome={outcome} />
      {category === 'web' ? t(`outcomes.web.${outcome}`) : t(`outcomes.${outcome}`)}
    </span>
  );
}
