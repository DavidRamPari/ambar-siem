/**
 * The brand as standalone SVG text, for the files in `public/brand/` and the favicon
 * (docs/decisions/S49.md). Same geometry as `Mark`, `Wordmark` and `Lockup`.
 */
import { LETTERS, WORDMARK, layout } from './corridor';
import { lockupGeometry } from './lockup';
import { TOWER, TOWER_SMALL } from './mark-paths';

/** The brand's colours (docs/decisions/S49.md). */
export const BRAND_COLORS = {
  /** Marfil: the tower and the letters on dark backgrounds. */
  ivory: '#F4EEDF',
  /** Ámbar: the light and the accent on dark backgrounds. */
  amber: '#F0A83F',
  /** Ébano: the tower and the letters on light backgrounds. */
  ebony: '#17130F',
  /** Ámbar hondo: the light and the accent on light backgrounds (3.9 to 1 on white). */
  deepAmber: '#B8701A',
  /** Azul noche: the tile of the app icon and the favicon. */
  night: '#0A0E13',
} as const;

interface Colors {
  /** The tower and the letters. */
  ink: string;
  /** The light and the accent. */
  light: string;
}

const ON_DARK: Colors = { ink: BRAND_COLORS.ivory, light: BRAND_COLORS.amber };
const ON_LIGHT: Colors = { ink: BRAND_COLORS.ebony, light: BRAND_COLORS.deepAmber };
const MONO: Colors = { ink: 'currentColor', light: 'currentColor' };

/** Four decimals at most, without trailing zeros. */
function n(value: number): string {
  return String(Number(value.toFixed(4)));
}

function towerShapes(colors: Colors, paths: { ink: string; light: string }): string {
  return `<path fill="${colors.light}" d="${paths.light}"/><path fill="${colors.ink}" d="${paths.ink}"/>`;
}

function letterShapes(colors: Colors): string {
  return layout(WORDMARK, LETTERS)
    .items.map(({ x, char }) => {
      const glyph = LETTERS[char];
      if (!glyph) return '';
      const accent = glyph.accent
        ? `<polygon fill="${colors.light}" points="${glyph.accent.map(([px, py]) => `${px},${py}`).join(' ')}"/>`
        : '';
      return `<g transform="translate(${n(x)} 0)"><path fill="none" stroke="${colors.ink}" stroke-width="1" d="${glyph.d}"/>${accent}</g>`;
    })
    .join('');
}

const SVG_OPEN = '<svg xmlns="http://www.w3.org/2000/svg"';

/** The mark alone, its box tight around tower and light. */
export function markSvg(colors: Colors = ON_DARK): string {
  const [x, y, w, h] = TOWER.box;
  return `${SVG_OPEN} viewBox="${x} ${y} ${w} ${h}">${towerShapes(colors, TOWER)}</svg>\n`;
}

/**
 * The mark on a rounded square tile: the app icon. `small` draws the 16 px version on its
 * 16-unit grid (the favicon); otherwise the full drawing is centred with a margin.
 */
export function iconSvg(small: boolean): string {
  if (small) {
    return `${SVG_OPEN} viewBox="0 0 16 16"><rect width="16" height="16" rx="3" fill="${BRAND_COLORS.night}"/>${towerShapes(ON_DARK, TOWER_SMALL)}</svg>\n`;
  }
  // A 32-unit tile with the 22-module mark scaled to 24 units, centred.
  const [x, y, w, h] = TOWER.box;
  const scale = 24 / h;
  const dx = (32 - w * scale) / 2 - x * scale;
  const dy = (32 - h * scale) / 2 - y * scale;
  return `${SVG_OPEN} viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="${BRAND_COLORS.night}"/><g transform="translate(${n(dx)} ${n(dy)}) scale(${n(scale)})">${towerShapes(ON_DARK, TOWER)}</g></svg>\n`;
}

/** Tower and word side by side, as `Lockup` draws them; transparent background. */
export function lockupSvg(colors: Colors): string {
  const g = lockupGeometry();
  const pad = 0.1;
  return [
    `${SVG_OPEN} viewBox="${n(-pad)} ${n(g.top - pad)} ${n(g.width + 2 * pad)} ${n(g.height + 2 * pad)}">`,
    `<g transform="translate(${n(g.towerX)} ${n(g.towerY)}) scale(${n(g.towerScale)})">${towerShapes(colors, TOWER)}</g>`,
    `<g transform="translate(${n(g.wordX)} 0)">${letterShapes(colors)}</g>`,
    '</svg>\n',
  ].join('');
}

/** Every brand file, by name: `favicon.svg` goes in `public/`, the rest in `public/brand/`. */
export function brandFiles(): Record<string, string> {
  return {
    'ambar-mark-on-dark.svg': markSvg(ON_DARK),
    'ambar-mark-on-light.svg': markSvg(ON_LIGHT),
    'ambar-mark-mono.svg': markSvg(MONO),
    'ambar-lockup-on-dark.svg': lockupSvg(ON_DARK),
    'ambar-lockup-on-light.svg': lockupSvg(ON_LIGHT),
    'ambar-lockup-mono.svg': lockupSvg(MONO),
    'ambar-icon.svg': iconSvg(false),
    'favicon.svg': iconSvg(true),
  };
}
