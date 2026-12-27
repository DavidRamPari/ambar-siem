// @vitest-environment node
/**
 * Two things of every button and link that no page has to be opened for (S71):
 *
 * - What it is called has what is seen of it (WCAG 2.5.3). Whoever speaks to their computer
 *   says what they read: with "End it" on the button and "End the key" as its name, nothing
 *   happened.
 * - It is at least 24 px (WCAG 2.5.8, DESIGN.md). A rem is 14 px here, so `size-6`, which is
 *   24 px anywhere else, was 21.
 */
import { readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import en from '../src/i18n/en.json';
import es from '../src/i18n/es.json';

const src = join(import.meta.dirname, '../src');

/** What is pressed: `<button>`, `<a>`, and our own components that draw one. */
const PRESSED = /^(button|a|\w*Button|\w*Link)$/;

interface Control {
  where: string;
  tag: string;
  opening: ts.JsxOpeningLikeElement;
  children: readonly ts.JsxChild[];
}

function controls(): Control[] {
  const found: Control[] = [];
  const files = readdirSync(src, { recursive: true, encoding: 'utf8' });
  for (const file of files.filter((name) => name.endsWith('.tsx')).sort()) {
    const path = join(src, file);
    const text = readFileSync(path, 'utf8');
    const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const visit = (node: ts.Node): void => {
      const opening = ts.isJsxElement(node)
        ? node.openingElement
        : ts.isJsxSelfClosingElement(node)
          ? node
          : undefined;
      const tag = opening?.tagName.getText() ?? '';
      if (opening && PRESSED.test(tag)) {
        const { line } = source.getLineAndCharacterOfPosition(opening.getStart());
        found.push({
          where: `${relative(src, path)}:${String(line + 1)}`,
          tag,
          opening,
          children: ts.isJsxElement(node) ? node.children : [],
        });
      }
      node.forEachChild(visit);
    };
    visit(source);
  }
  return found;
}

function attribute({ opening }: Control, name: string): ts.JsxAttribute | undefined {
  return opening.attributes.properties
    .filter(ts.isJsxAttribute)
    .find((each) => each.name.getText() === name);
}

/** The keys of the texts under a node, one list for each way that a condition can go. */
function keysOf(node: ts.Node): string[][] {
  if (ts.isConditionalExpression(node))
    return [...keysOf(node.whenTrue), ...keysOf(node.whenFalse)];
  if (ts.isStringLiteralLike(node)) return [[node.text]];
  if (ts.isCallExpression(node) && node.expression.getText() === 't') {
    const key = node.arguments[0];
    return key ? keysOf(key).map((keys) => keys.map((each) => `t:${each}`)) : [];
  }
  return [];
}

/** What is read in a control that has a name of its own: only its plain texts count. */
function seenOf(children: readonly ts.JsxChild[]): string[][] {
  return children.flatMap((child) =>
    ts.isJsxExpression(child) && child.expression ? keysOf(child.expression) : [],
  );
}

const said = (text: string) =>
  text
    .replace(/\{\{[^}]*\}\}/g, ' ')
    .replace(/[^\p{L}\p{N} ]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();

function read(language: unknown, key: string): string | undefined {
  let at = language;
  for (const part of key.replace(/^t:/, '').split('.')) {
    if (typeof at !== 'object' || at === null) return undefined;
    at = (at as Record<string, unknown>)[part];
  }
  return typeof at === 'string' ? at : undefined;
}

describe('buttons and links', () => {
  const all = controls();

  it('are found in the source', () => {
    expect(all.length).toBeGreaterThan(150);
  });

  it.each([
    ['English', en],
    ['Spanish', es],
  ])('are called what is seen of them, in %s', (_, language) => {
    const compared: string[] = [];
    const wrong: string[] = [];
    for (const control of all) {
      const label = attribute(control, 'aria-label')?.initializer;
      if (!label || !ts.isJsxExpression(label) || !label.expression) continue;
      const names = keysOf(label.expression);
      const seen = seenOf(control.children);
      // A name for each way that the condition goes, or one for all of them.
      seen.forEach((keys, index) => {
        const name = (names.length === seen.length ? names[index] : names[0]) ?? [];
        const [text, called] = [keys, name].map((list) =>
          said(list.map((key) => read(language, key) ?? '').join(' ')),
        );
        if (!text || !called) return;
        compared.push(control.where);
        if (!called.includes(text))
          wrong.push(`${control.where} is seen as "${text}", called "${called}"`);
      });
    }
    expect(wrong).toEqual([]);
    expect(compared.length).toBeGreaterThan(20);
  });

  it('are at least 24 px', () => {
    const small = all
      .filter((control) => ['button', 'a'].includes(control.tag))
      .filter((control) => {
        const classes = attribute(control, 'className')?.getText() ?? '';
        return /(?<![\w:-])(size|h|min-h)-[0-6](\.5)?(?![\w.])/.test(classes);
      })
      .map(({ where }) => where);
    expect(small).toEqual([]);
  });
});
