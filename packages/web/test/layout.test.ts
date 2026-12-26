/**
 * Scroll containers are positioned (S7b-18). Visually hidden text (`sr-only`) is absolutely
 * positioned; inside a scroll box that is not itself positioned, it escapes the box's
 * clipping and widens the whole page (the full ATT&CK matrix did, in every browser).
 * jsdom does no layout, so the rule is checked on the class names in the source.
 */
import { describe, expect, it } from 'vitest';

const sources = import.meta.glob<string>('../src/**/*.tsx', {
  query: '?raw',
  import: 'default',
  eager: true,
});

describe('scroll containers', () => {
  it('are positioned, so absolute descendants scroll and clip with them', () => {
    const offending: string[] = [];
    for (const [file, text] of Object.entries(sources)) {
      for (const [literal] of text.matchAll(
        /(['"`])[^'"`\n]*\boverflow-(?:x-|y-)?(?:auto|scroll)\b[^'"`\n]*\1/g,
      )) {
        if (!/\b(?:relative|absolute|fixed|sticky)\b/.test(literal))
          offending.push(`${file}: ${literal}`);
      }
    }
    expect(offending).toEqual([]);
  });
});

describe('hidden tables', () => {
  it('are hidden by a box around them, since a table ignores the height of sr-only', () => {
    // The 24 rows of a chart's table left 200 px of blank page under the overview (S50b-03).
    const offending = Object.entries(sources)
      .filter(([, text]) => /<table[^>]*\bsr-only\b/.test(text))
      .map(([file]) => file);
    expect(offending).toEqual([]);
  });
});

describe('on a phone, where there is less room than text (S51-06)', () => {
  it('a search that shares its row goes to the next one before it is too narrow', () => {
    // The one of the risk page was left with 12 px to write in, and its button off the screen.
    const searches = Object.values(sources).flatMap((text) =>
      Array.from(text.matchAll(/role="search"[^>]*?className="([^"]*)"/g), ([, names]) => names),
    );
    expect(searches.length).toBeGreaterThan(1);
    expect(searches.filter((names) => /\bflex-1\b(?!.*\bbasis-)/.test(names ?? ''))).toEqual([]);
  });

  it('a choice is as tall as its text, which can take two lines', () => {
    const fields = sources['../src/components/ui/Fields.tsx'];
    expect(fields).toContain("compact ? 'min-h-7 px-2.5 py-0.5' : 'min-h-8 px-3 py-1'");
  });

  it('the hint of the search of events is one line, without half of a second one', () => {
    expect(sources['../src/features/events/SearchBox.tsx']).toContain('placeholder:truncate');
  });
});
