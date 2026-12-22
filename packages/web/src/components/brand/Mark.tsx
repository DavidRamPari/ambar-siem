/**
 * The Ámbar mark (docs/decisions/S49.md): the tower that keeps watch and, behind it, its
 * light. At 20 px and below it draws `TOWER_SMALL`, the version made for small sizes; the
 * light keeps a gap from the tower, so the mark also works in one colour.
 */
import { clsx } from 'clsx';
import { TOWER, TOWER_SMALL } from './mark-paths';
import { TowerLight } from './TowerLight';

interface MarkProps {
  /** Rendered height in pixels; the width follows the drawing. */
  size?: number;
  /** One-colour version in `currentColor`. */
  mono?: boolean;
  /** The tower's light is on: a live alert just arrived. Above 20 px only. */
  lit?: boolean;
  className?: string;
  /** Accessible name; without it the mark is decorative. */
  title?: string;
}

const SMALL_MAX = 20;

export function Mark({ size = 24, mono = false, lit = false, className, title }: MarkProps) {
  const small = size <= SMALL_MAX;
  const [x, y, w, h] = TOWER.box;
  const paths = small ? TOWER_SMALL : TOWER;
  const light = mono ? 'currentColor' : 'var(--c-brand-light)';
  return (
    <svg
      width={small ? size : (size * w) / h}
      height={size}
      viewBox={small ? '0 0 16 16' : `${x} ${y} ${w} ${h}`}
      className={clsx('shrink-0', !small && 'overflow-visible', className)}
      role={title ? 'img' : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      focusable="false"
    >
      {small ? <path d={TOWER_SMALL.light} fill={light} /> : <TowerLight lit={lit} fill={light} />}
      <path d={paths.ink} fill={mono ? 'currentColor' : 'var(--c-brand-ink)'} />
    </svg>
  );
}
