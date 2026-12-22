/**
 * The tower's light, and its glow while it is on (S50b-07). The light is on for the moments
 * a live alert is new, the same ones its row is tinted for: the mark is a warning light, and
 * this is what it warns of. The glow comes and goes in 150 ms and does not move or repeat.
 * Decorative: the alert itself is announced by its notification.
 */
import { clsx } from 'clsx';
import { useId } from 'react';
import { TOWER } from './mark-paths';

/** How far the glow reaches, in modules of the drawing: a little over twice the light. */
const GLOW_RADIUS = 10;

export function TowerLight({ lit, fill }: { lit: boolean; fill: string }) {
  const id = useId();
  const [cx, cy] = TOWER.lightAt;
  return (
    <>
      <radialGradient id={id} gradientUnits="userSpaceOnUse" cx={cx} cy={cy} r={GLOW_RADIUS}>
        <stop offset="0.3" stopColor={fill} stopOpacity="0.65" />
        <stop offset="1" stopColor={fill} stopOpacity="0" />
      </radialGradient>
      <circle
        cx={cx}
        cy={cy}
        r={GLOW_RADIUS}
        fill={`url(#${id})`}
        data-lit={lit || undefined}
        className={clsx(
          'transition-opacity duration-150 ease-out',
          lit ? 'opacity-100' : 'opacity-0',
        )}
      />
      <path d={TOWER.light} fill={fill} />
    </>
  );
}
