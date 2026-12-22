import { clsx } from 'clsx';
import { useTranslation } from 'react-i18next';
import { LETTERS, WORDMARK, layout, topOf } from './corridor';
import { lockupGeometry } from './lockup';
import { TOWER } from './mark-paths';
import { TowerLight } from './TowerLight';

const PAD = 0.1;

/** The letters of a word in Corridor: strokes in the ink colour, accents in the light's. */
function Letters({ word }: { word: string }) {
  return layout(word, LETTERS).items.map(({ x, char }, index) => {
    const glyph = LETTERS[char];
    if (!glyph) return null;
    return (
      <g key={index} transform={`translate(${x} 0)`}>
        <path d={glyph.d} fill="none" stroke="var(--c-brand-ink)" strokeWidth={1} />
        {glyph.dot ? (
          <rect x={glyph.dot.x} y={glyph.dot.y} width={1} height={1} fill="var(--c-brand-light)" />
        ) : null}
        {glyph.accent ? (
          <polygon
            points={glyph.accent.map(([px, py]) => `${px},${py}`).join(' ')}
            fill="var(--c-brand-light)"
          />
        ) : null}
      </g>
    );
  });
}

/**
 * `Ámbar` in Corridor letters (docs/decisions/S49.md): the strokes in the ink colour and the
 * accent in the colour of the light. `height` runs from the tip of the accent to the
 * baseline. Decorative; the lockup carries the accessible name.
 */
export function Wordmark({ height = 20, className }: { height?: number; className?: string }) {
  const { width } = layout(WORDMARK, LETTERS);
  const top = topOf(WORDMARK, LETTERS);
  const boxHeight = 7 - top;
  return (
    <svg
      height={height}
      width={(height * (width + 2 * PAD)) / (boxHeight + 2 * PAD)}
      viewBox={`${-PAD} ${top - PAD} ${width + 2 * PAD} ${boxHeight + 2 * PAD}`}
      className={clsx('shrink-0', className)}
      aria-hidden="true"
      focusable="false"
    >
      <Letters word={WORDMARK} />
    </svg>
  );
}

/**
 * The primary lockup: the tower with its light, then the word, in one drawing so the tower's
 * top meets the tip of the accent and its base the baseline. The product name is text.
 */
const LOCKUP_HEIGHT = { md: 26, rail: 30, lg: 54, xl: 64 } as const;

export function Lockup({
  size = 'md',
  lit = false,
  className,
}: {
  /** 26 px; 30 px in the side bar and 64 px on the sign-in page (DESIGN.md §5, S50-05). */
  size?: keyof typeof LOCKUP_HEIGHT;
  /** The tower's light is on: a live alert just arrived. */
  lit?: boolean;
  className?: string;
}) {
  const { t } = useTranslation();
  const geometry = lockupGeometry();
  const height = LOCKUP_HEIGHT[size];
  return (
    <span className={clsx('inline-flex items-center', className)}>
      <svg
        height={height}
        width={(height * (geometry.width + 2 * PAD)) / (geometry.height + 2 * PAD)}
        viewBox={`${-PAD} ${geometry.top - PAD} ${geometry.width + 2 * PAD} ${geometry.height + 2 * PAD}`}
        // The glow reaches past the drawing's box.
        className="shrink-0 overflow-visible"
        aria-hidden="true"
        focusable="false"
      >
        <g
          transform={`translate(${geometry.towerX} ${geometry.towerY}) scale(${geometry.towerScale})`}
        >
          <TowerLight lit={lit} fill="var(--c-brand-light)" />
          <path d={TOWER.ink} fill="var(--c-brand-ink)" />
        </g>
        <g transform={`translate(${geometry.wordX} 0)`}>
          <Letters word={WORDMARK} />
        </g>
      </svg>
      <span className="sr-only">{t('app.name')}</span>
    </span>
  );
}
