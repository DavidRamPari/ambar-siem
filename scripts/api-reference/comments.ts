/**
 * What the comments of `packages/shared` say of each schema and of each of its fields. They are
 * written for whoever reads the code, and they are what whoever reads the reference needs too, so
 * nobody has to write them twice.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import * as shared from '@centinela/shared';
import ts from 'typescript';

/**
 * By the name of the constant, or by it and the way to a field: `alertSchema.entities.ips`. What
 * can be one of several things has a number for each: `statusProblemSchema#3.hosts`.
 */
export type Comments = ReadonlyMap<string, string>;

/** The one of a field, whose way has a number also where the code says nothing but `nullable`. */
export function commentAt(comments: Comments, path: string): string | undefined {
  const found = comments.get(path);
  // What is said of all of them is not said of each.
  if (found !== undefined || /#\d+$/.test(path)) return found;
  for (const { index, 0: number } of path.matchAll(/#\d+/g)) {
    const without = path.slice(0, index) + path.slice(index + number.length);
    const comment = commentAt(comments, without);
    if (comment !== undefined) return comment;
  }
  return undefined;
}

/** They say what many fields are made of, and nothing of any of them. */
const OF_NO_FIELD = new Set([
  'utcTimestampSchema',
  'isoTimestampParamSchema',
  'filterStringSchema',
]);

/** Sessions and sections are for whoever works in the repository. */
const REFERENCE = /\s*\((?:[^()]*\b(?:S\d+[a-z]?|R\d+)\b[^()]*|[^()]*§[^()]*)\)/g;

function commentOf(node: ts.Node): string | undefined {
  const comments = ts
    .getJSDocCommentsAndTags(node)
    .filter(ts.isJSDoc)
    .map((one) => ts.getTextOfJSDocComment(one.comment) ?? '');
  return clean(comments.join(' '));
}

/** The compiler gives no comment to one of the things of a list, but it knows where they are. */
function commentBefore(node: ts.Expression): string | undefined {
  const text = node.getSourceFile().text;
  const comments = (ts.getLeadingCommentRanges(text, node.getFullStart()) ?? [])
    .map(({ pos, end }) => text.slice(pos, end))
    .filter((comment) => comment.startsWith('/**'))
    .map((comment) => comment.slice(3, -2).replace(/^\s*\*/gm, ''));
  return clean(comments.join(' '));
}

function clean(written: string): string | undefined {
  const text = written
    .replace(/\s+/g, ' ')
    .replace(REFERENCE, '')
    // The name of the project from before, which the code keeps.
    .replaceAll('Centinela', 'Ámbar')
    // A constant is worth what it says.
    .replace(/`([A-Z][A-Z0-9_]+)`/g, (all, name: string) => {
      const value = (shared as Record<string, unknown>)[name];
      if (typeof value !== 'number') return all;
      const unit = /_(DAYS|HOURS)$/.exec(name)?.[1]?.toLowerCase();
      return `${value.toLocaleString('en-US')}${unit === undefined ? '' : ` ${unit}`}`;
    })
    .trim();
  return text === '' ? undefined : text;
}

/** `alertSchema` of `alertSchema.extend(…).refine(…)`. */
function rootOf(node: ts.Expression): string | undefined {
  if (ts.isIdentifier(node)) return node.text;
  if (ts.isCallExpression(node) || ts.isPropertyAccessExpression(node)) {
    return rootOf(node.expression);
  }
  return undefined;
}

/** `z.union([…])` and `z.discriminatedUnion('kind', […])`. */
function isUnion({ expression }: ts.CallExpression): boolean {
  return ts.isPropertyAccessExpression(expression) && /union$/i.test(expression.name.text);
}

export function readComments(folder: string): Comments {
  const comments = new Map<string, string>();
  const constants = new Map<string, ts.Expression>();
  const files = readdirSync(folder)
    .filter((file) => file.endsWith('.ts'))
    .map((file) => {
      const text = readFileSync(join(folder, file), 'utf8');
      return ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
    });
  for (const file of files) {
    for (const statement of file.statements) {
      if (!ts.isVariableStatement(statement)) continue;
      for (const { name, initializer } of statement.declarationList.declarations) {
        if (!ts.isIdentifier(name) || initializer === undefined) continue;
        constants.set(name.text, initializer);
        const comment = commentOf(statement);
        if (comment !== undefined) comments.set(name.text, comment);
      }
    }
  }

  /** The fields inside of an expression, wherever they are in it. */
  const read = (node: ts.Node, path: string, inside: ReadonlySet<string>): void => {
    if (
      ts.isPropertyAssignment(node) &&
      (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name))
    ) {
      const here = `${path}.${node.name.text}`;
      // What it is made of has a comment too, when the field has none of its own.
      const madeOf = rootOf(node.initializer) ?? '';
      const comment =
        commentOf(node) ?? (OF_NO_FIELD.has(madeOf) ? undefined : comments.get(madeOf));
      if (comment !== undefined && !comments.has(here)) comments.set(here, comment);
      read(node.initializer, here, inside);
      return;
    }
    if (ts.isCallExpression(node) && isUnion(node)) {
      const options = node.arguments.find(ts.isArrayLiteralExpression)?.elements ?? [];
      options.forEach((option, index) => {
        const here = `${path}#${index}`;
        const comment = commentBefore(option);
        if (comment !== undefined) comments.set(here, comment);
        read(option, here, inside);
      });
      return;
    }
    // `...common`, and what `alertSchema.extend(…)` had already.
    if (ts.isIdentifier(node) && !inside.has(node.text)) {
      const constant = constants.get(node.text);
      if (constant !== undefined) read(constant, path, new Set([...inside, node.text]));
      return;
    }
    ts.forEachChild(node, (child) => read(child, path, inside));
  };
  for (const [name, initializer] of constants) read(initializer, name, new Set([name]));
  return comments;
}
