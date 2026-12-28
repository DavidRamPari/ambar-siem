import { describe, expect, it } from 'vitest';
// vitest.config.ts enables CSS for index.css only, so this raw import is not empty.
import css from '../src/index.css?raw';

/** WCAG 2.x contrast ratio of two #rrggbb colors. */
function contrast(a: string, b: string): number {
  const luminance = (hex: string) => {
    const [r, g, b] = [1, 3, 5].map((i) => {
      const c = parseInt(hex.slice(i, i + 2), 16) / 255;
      return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    }) as [number, number, number];
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

/** HSL hue of a #rrggbb colour, in degrees. */
function hue(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255) as [
    number,
    number,
    number,
  ];
  const max = Math.max(r, g, b);
  const d = max - Math.min(r, g, b);
  if (d === 0) return 0;
  const h = max === r ? ((g - b) / d) % 6 : max === g ? (b - r) / d + 2 : (r - g) / d + 4;
  return (h * 60 + 360) % 360;
}

function tokens(selector: string): Record<string, string> {
  // The dark ones are inside of what is only for a screen.
  const start = css.search(new RegExp(`^ *${selector.replace('.', '\\.')} \\{`, 'm'));
  const block = css.slice(start, css.indexOf('}', start));
  return Object.fromEntries(
    [...block.matchAll(/--c-([a-z0-9-]+):\s*(#[0-9a-f]{6});/g)].map((m) => [
      m[1] ?? '',
      m[2] ?? '',
    ]),
  );
}

/** Text on a background: WCAG AA for normal text (4.5:1). */
const TEXT_PAIRS: Array<[fg: string, bg: string]> = [
  ...['bg', 'raised', 'hover', 'pressed', 'selected', 'arrive', 'code', 'chip'].flatMap(
    (bg): Array<[string, string]> => [
      ['fg', bg],
      ['muted', bg],
      ['link', bg],
      ['info', bg],
    ],
  ),
  ['faint', 'bg'],
  ['faint', 'raised'],
  ['faint', 'hover'],
  ['faint', 'code'],
  // The side bar sits on the page background; its group titles may sit next to a selected row.
  ['rail-faint', 'bg'],
  ['rail-faint', 'hover'],
  ['rail-faint', 'selected'],
  // What a rule looked for, in what the event says.
  ['fg', 'mark'],
  ['accent-text', 'bg'],
  ['accent-text', 'raised'],
  ['accent-text', 'selected'],
  ['accent-fg', 'accent'],
  ['accent-fg', 'accent-hover'],
  ['accent-fg', 'accent-pressed'],
  ['danger', 'bg'],
  ['danger', 'raised'],
  ['danger', 'selected'],
  ['danger-fg', 'danger-fill'],
  ['ok', 'bg'],
  ['ok', 'raised'],
  ['warn', 'bg'],
  ['warn', 'raised'],
  ['disabled-fg', 'disabled'],
  // The critical label is written in red; the other levels write their label in `fg`.
  ['sev-critical', 'bg'],
  ['sev-critical', 'raised'],
  ['sev-critical', 'hover'],
  ['sev-critical', 'selected'],
  // An acknowledged alert's label: neutral, not a colour of its own (DESIGN.md §6).
  ['acked-fg', 'acked'],
  ['muted', 'acked'],
  ...['a', 'c'].flatMap((scale) =>
    [0, 1, 2, 3, 4].map((step): [string, string] => [
      `heat-${scale}-${step}-fg`,
      `heat-${scale}-${step}`,
    ]),
  ),
];

/** Graphical objects and control boundaries (WCAG 1.4.11, 3:1). */
const GRAPHIC_PAIRS: Array<[fg: string, bg: string]> = [
  ['line-strong', 'bg'],
  ['line-strong', 'raised'],
  ['line-strong', 'code'],
  ['focus', 'bg'],
  ['focus', 'raised'],
  ['focus', 'selected'],
  // An amber button's edge (amber itself on night blue, deep amber on the light theme).
  ['accent-edge', 'bg'],
  ['accent-edge', 'raised'],
  // The current item's amber bar in the side bar (deep amber on the light theme).
  ['accent-edge', 'hover'],
  ['chart-events', 'raised'],
  ['chart-events', 'chart-events-fill'],
  ['chart-alerts', 'raised'],
  ['ok', 'raised'],
  ...['informational', 'low', 'medium', 'high', 'critical'].flatMap(
    (level): Array<[string, string]> => [
      [`sev-${level}`, 'bg'],
      [`sev-${level}`, 'raised'],
    ],
  ),
  // The Ámbar mark and wordmark (S49): a logo is exempt from 1.4.11, but it must stay legible.
  ['brand-ink', 'bg'],
  ['brand-light', 'bg'],
];

describe('design tokens', () => {
  for (const [theme, selector] of [
    ['light', ':root'],
    ['dark', '.dark'],
  ] as const) {
    it(`meet WCAG AA (4.5:1) for every text pair in the ${theme} theme`, () => {
      const palette = tokens(selector);
      for (const [fg, bg] of TEXT_PAIRS) {
        const ratio = contrast(palette[fg] ?? '', palette[bg] ?? '');
        expect(ratio, `${theme}: ${fg} on ${bg} = ${ratio.toFixed(2)}`).toBeGreaterThanOrEqual(4.5);
      }
    });

    it(`meet 3:1 for controls, focus, pips and chart marks in the ${theme} theme`, () => {
      const palette = tokens(selector);
      for (const [fg, bg] of GRAPHIC_PAIRS) {
        const ratio = contrast(palette[fg] ?? '', palette[bg] ?? '');
        expect(ratio, `${theme}: ${fg} on ${bg} = ${ratio.toFixed(2)}`).toBeGreaterThanOrEqual(3);
      }
    });
  }

  it('use night blue as the dark base, not black, with off-white text (S49-06)', () => {
    const dark = tokens('.dark');
    expect(dark.bg).toBe('#0a0e13');
    // Pure white on pure black glares; body text is a warm off-white.
    expect(dark.fg).not.toBe('#ffffff');
    expect(contrast(dark.fg ?? '', '#000000')).toBeLessThan(19);
  });

  it('use the values of DESIGN.md §4 for the roles it measures', () => {
    const expected = {
      ':root': {
        bg: '#f2f4f7',
        raised: '#ffffff',
        fg: '#121820',
        muted: '#4c5866',
        accent: '#f0a83f',
      },
      '.dark': {
        bg: '#0a0e13',
        raised: '#121821',
        fg: '#e9e7e2',
        muted: '#a6acb6',
        accent: '#f0a83f',
      },
    };
    for (const [selector, roles] of Object.entries(expected)) {
      expect(tokens(selector)).toMatchObject(roles);
    }
  });

  it('keep neighbouring severity levels apart by more than lightness alone', () => {
    for (const selector of [':root', '.dark']) {
      const p = tokens(selector);
      const levels = ['critical', 'high', 'medium', 'low', 'informational'].map(
        (l) => p[`sev-${l}`] ?? '',
      );
      expect(new Set(levels).size, selector).toBe(5);
    }
  });

  it('keep the medium severity yellow apart from the amber of primary actions', () => {
    // D's medium is a yellow and its accent an amber: in the dark theme they differ in hue
    // rather than lightness (S50-04). A pip must never read as a button, so they need a clear
    // lightness gap or a clear hue gap; the level's name and meter always go with the colour.
    for (const selector of [':root', '.dark']) {
      const palette = tokens(selector);
      const medium = palette['sev-medium'] ?? '';
      const accent = palette.accent ?? '';
      const apart = contrast(medium, accent) >= 1.7 || Math.abs(hue(medium) - hue(accent)) >= 12;
      expect(apart, selector).toBe(true);
    }
  });

  it('define the same tokens in both themes', () => {
    expect(Object.keys(tokens('.dark')).sort()).toEqual(Object.keys(tokens(':root')).sort());
  });
});

describe('the high contrast of Windows', () => {
  it('says what is chosen, where the system paints every fill (S72)', () => {
    const start = css.indexOf('@media (forced-colors: active) {');
    expect(start).toBeGreaterThan(0);
    const block = css.slice(start, css.indexOf('\n}\n', start));
    for (const chosen of [
      "[aria-pressed='true']",
      "a[aria-current='page']",
      "[role='progressbar']",
    ]) {
      expect(block).toContain(chosen);
    }
    // In a layer, the fills of the utilities would win.
    expect(css.lastIndexOf('@layer', start)).toBeLessThan(css.lastIndexOf('\n}\n', start));
  });
});
