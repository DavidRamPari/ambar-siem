import type { AlertStatus, Level } from '@centinela/shared';
import { levelWeight } from '../../lib/levels';
import { clsx } from 'clsx';
import { CircleCheck, Eye } from 'lucide-react';
import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';

const PIP_COLOR: Readonly<Record<Level, string>> = {
  informational: 'bg-sev-informational',
  low: 'bg-sev-low',
  medium: 'bg-sev-medium',
  high: 'bg-sev-high',
  critical: 'bg-sev-critical',
};

/**
 * Five pips, as many filled as the level's weight: severity reads as a quantity, so a
 * column of levels is a bar chart even without colour (docs/decisions/S7b.md).
 */
export function LevelPips({ level, size = 'md' }: { level: Level; size?: 'md' | 'lg' }) {
  const filled = levelWeight(level);
  return (
    <span
      aria-hidden="true"
      className={clsx('inline-flex self-center', size === 'lg' ? 'gap-1' : 'gap-0.5')}
    >
      {[1, 2, 3, 4, 5].map((pip) => (
        <span
          key={pip}
          className={clsx(
            'rounded-[1px]',
            size === 'lg' ? 'h-3.5 w-1.5' : 'h-3 w-1',
            pip <= filled ? PIP_COLOR[level] : 'bg-sev-off',
          )}
        />
      ))}
    </span>
  );
}

/** Severity: pips plus the level's name; never colour alone (ARCHITECTURE §11). */
export function SeverityBadge({ level, size = 'md' }: { level: Level; size?: 'md' | 'lg' }) {
  const { t } = useTranslation();
  return (
    <span
      className={clsx(
        'inline-flex items-baseline gap-2 whitespace-nowrap font-semibold',
        size === 'lg' ? 'text-body' : 'text-small',
        level === 'critical' ? 'text-sev-critical' : 'text-fg',
      )}
      data-level={level}
    >
      <LevelPips level={level} size={size} />
      {t(`levels.${level}`)}
    </span>
  );
}

/**
 * Alert status. New is an amber dot and its name, without a chip: most rows of the list are
 * new, and a column of identical chips was the loudest thing on the page (S50b-04).
 * Acknowledged is a neutral chip with an eye (DESIGN.md §6 replaced S7b-05's blue), since
 * someone is on it; closed steps back.
 */
export function StatusBadge({ status }: { status: AlertStatus }) {
  const { t } = useTranslation();
  const label = t(`statuses.${status}`);
  if (status === 'new') {
    return (
      <span
        data-status={status}
        className="inline-flex items-baseline gap-1.5 whitespace-nowrap text-small font-semibold text-fg"
      >
        <span aria-hidden="true" className="size-1.5 self-center rounded-full bg-accent-edge" />
        {label}
      </span>
    );
  }
  if (status === 'acknowledged') {
    return (
      <span
        data-status={status}
        className="inline-flex items-baseline gap-1.5 whitespace-nowrap rounded-badge bg-acked px-2 py-0.5 text-small font-semibold text-acked-fg"
      >
        <Eye aria-hidden="true" strokeWidth={2} className="size-3.5 shrink-0 self-center" />
        {label}
      </span>
    );
  }
  return (
    <span
      data-status={status}
      className="inline-flex items-baseline gap-1.5 whitespace-nowrap text-small text-muted"
    >
      <CircleCheck
        aria-hidden="true"
        strokeWidth={1.75}
        className="size-3.5 shrink-0 self-center"
      />
      {label}
    </span>
  );
}

export function Badge({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1 whitespace-nowrap rounded-badge border border-line-strong px-1.5 py-0.5 text-small text-fg',
        className,
      )}
    >
      {children}
    </span>
  );
}

/** An ATT&CK technique id, in the monospaced chip of direction D. */
export function TechniqueChip({ id, className }: { id: string; className?: string }) {
  return (
    <span
      className={clsx(
        'inline-flex items-center rounded-badge border border-line bg-chip px-1.5 font-mono text-caption leading-5 whitespace-nowrap text-fg',
        className,
      )}
    >
      {id}
    </span>
  );
}
