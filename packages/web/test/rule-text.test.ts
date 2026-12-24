/** What the text of a rule is written with (S30), apart from its page. */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { forgetText, keepText, readKeptText } from '../src/features/rules/editor/kept-text';
import { indent, newLine, rangeOf, type } from '../src/features/rules/editor/typing';
import { randomUuid } from '../src/lib/uuid';

describe('a random id', () => {
  it('is a UUID of version 4, also where the page is not on HTTPS', () => {
    // There `crypto` has no `randomUUID`.
    const none = vi.spyOn(crypto, 'randomUUID').mockImplementation(() => {
      throw new TypeError('crypto.randomUUID is not a function');
    });
    try {
      const ids = Array.from({ length: 200 }, randomUuid);
      for (const id of ids) {
        expect(id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      }
      expect(new Set(ids).size).toBe(ids.length);
    } finally {
      none.mockRestore();
    }
  });
});

describe('a text that is half done', () => {
  beforeEach(() => window.sessionStorage.clear());
  afterEach(() => vi.restoreAllMocks());

  it('is kept by what it is the text of', () => {
    keepText('new:', { text: 'title: a', version: null });
    keepText('one', { text: 'title: b', version: 3 });
    expect(readKeptText('new:')).toEqual({ text: 'title: a', version: null });
    expect(readKeptText('one')).toEqual({ text: 'title: b', version: 3 });
    expect(readKeptText('two')).toBeNull();
    forgetText('one');
    expect(readKeptText('one')).toBeNull();
  });

  it.each(['{', '1', '{"text":1,"version":null}', '{"text":"a","version":0}'])(
    'is not taken from what something else wrote: %s',
    (stored) => {
      window.sessionStorage.setItem('ambar.rule-text.one', stored);
      expect(readKeptText('one')).toBeNull();
    },
  );

  it('is only on the screen where nothing can be stored', () => {
    const blocked = () => {
      throw new DOMException('blocked', 'SecurityError');
    };
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(blocked);
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(blocked);
    vi.spyOn(Storage.prototype, 'removeItem').mockImplementation(blocked);
    expect(() => keepText('one', { text: 'a', version: null })).not.toThrow();
    expect(() => forgetText('one')).not.toThrow();
    expect(readKeptText('one')).toBeNull();
  });
});

describe('typing', () => {
  /** A field with `|` where the cursor is, or around what is selected. */
  function field(marked: string): HTMLTextAreaElement {
    const area = document.createElement('textarea');
    document.body.append(area);
    const [before = '', middle, after] = marked.split('|');
    area.value = before + (middle ?? '') + (after ?? '');
    const end = after === undefined ? before.length : before.length + (middle ?? '').length;
    area.setSelectionRange(before.length, end);
    return area;
  }
  const shown = ({ value, selectionStart: start, selectionEnd: end }: HTMLTextAreaElement) =>
    start === end
      ? `${value.slice(0, start)}|${value.slice(start)}`
      : `${value.slice(0, start)}|${value.slice(start, end)}|${value.slice(end)}`;
  afterEach(() => document.body.replaceChildren());

  it('writes where the cursor is, and says so as a key does', () => {
    const area = field('a|b|c');
    const said = vi.fn();
    area.addEventListener('input', said);
    type(area, 'xyz');
    expect(shown(area)).toBe('axyz|c');
    expect(said).toHaveBeenCalledOnce();
  });

  it.each([
    ['a: 1|', 'a: 1\n|'],
    ['    a: 1|', '    a: 1\n    |'],
    ['a:|', 'a:\n    |'],
    ['    a: |', '    a: \n        |'],
    // In the middle of a line, what is before the cursor counts.
    ['    a|: 1', '    a\n    |: 1'],
    ['a:|\nb: 1', 'a:\n    |\nb: 1'],
  ])('begins a line where it goes: %j', (before, after) => {
    const area = field(before);
    newLine(area);
    expect(shown(area)).toBe(after);
  });

  it.each([
    ['|a', false, '    |a'],
    ['  |a', false, '    |a'],
    ['    |a', false, '        |a'],
    ['      a|', true, '  a|'],
    ['  a|', true, 'a|'],
    ['a|', true, 'a|'],
    ['|a\n\n  b|', false, '|    a\n\n      b|'],
    ['x\n    |a\n  b|\ny', true, 'x\n|a\nb|\ny'],
  ])('goes in and out by steps: %j', (before, out, after) => {
    const area = field(before);
    indent(area, out);
    expect(shown(area)).toBe(after);
  });

  it('knows where a line is', () => {
    const text = 'one\ntwo\n\nfour';
    const lineAt = (line: number) => {
      const { start, end } = rangeOf(text, line);
      return text.slice(start, end);
    };
    expect([1, 2, 3, 4, 9].map(lineAt)).toEqual(['one', 'two', '', 'four', 'four']);
  });
});
