/**
 * The text of a rule as somebody writes it (S30, ARCHITECTURE §5.12): what it says, on which line
 * each part is, and what is wrong with it as YAML, in terms of what has to be done about it.
 */
import type { RuleProblem, RuleProblemCode } from '@centinela/shared';
import {
  isAlias,
  isMap,
  isScalar,
  isSeq,
  LineCounter,
  parseAllDocuments,
  visit,
  type Document,
  type YAMLError,
} from 'yaml';
import { MAX_YAML_VALUES, valuesIn } from './rules/expanded.js';
import { RULE_YAML } from './rules/yaml.js';
import { isPlainObject } from './sigma/parts.js';

/** The keys and the positions that lead to a part of the text. */
export type Path = ReadonlyArray<string | number>;

export interface ReadText {
  readonly doc: Record<string, unknown>;
  /** The line of a part or, when it is not there, of the closest one that it would be in. */
  readonly lineOf: (path: Path) => number | null;
}

type Problem = Omit<RuleProblem, 'severity'>;

/** What the errors of YAML that people make come from; for the others, what the parser says. */
const YAML_CODES: ReadonlyMap<string, RuleProblemCode> = new Map([
  ['TAB_AS_INDENT', 'yaml-tab'],
  ['BAD_INDENT', 'yaml-indent'],
  // `title: This: that`, and what begins with a character that YAML keeps for itself.
  ['BLOCK_AS_IMPLICIT_KEY', 'yaml-quotes'],
  ['BAD_SCALAR_START', 'yaml-quotes'],
  ['BAD_ALIAS', 'yaml-quotes'],
  ['TAG_RESOLVE_FAILED', 'yaml-quotes'],
  // `"C:\Windows"`.
  ['BAD_DQ_ESCAPE', 'yaml-escape'],
  ['DUPLICATE_KEY', 'yaml-repeated'],
  ['RESOURCE_EXHAUSTION', 'too-much'],
]);

/** Aliases of the same part of a text: more than anybody writes, and less than what fills a memory. */
const MAX_ALIASES = 100;

/** The line of a text as it is written, without what is around it. */
const written = (text: string, line: number): string => (text.split('\n')[line - 1] ?? '').trim();

function yamlProblem(error: YAMLError, text: string, lines: LineCounter): Problem {
  const { line } = lines.linePos(error.pos[0]);
  const code = YAML_CODES.get(error.code) ?? 'yaml';
  const detail = code === 'yaml' ? error.message : written(text, line);
  return { code, detail, suggestion: null, line };
}

/** `*foo*` without quotes, which YAML takes for a reference to something called `foo*`. */
function unresolved(document: Document.Parsed, lines: LineCounter): Problem[] {
  const found: Problem[] = [];
  visit(document, {
    Alias(_key, node) {
      if (node.resolve(document) !== undefined) return;
      const line = node.range ? lines.linePos(node.range[0]).line : null;
      found.push({ code: 'yaml-quotes', detail: `*${node.source}`, suggestion: null, line });
    },
  });
  return found;
}

function offsetOf(document: Document.Parsed, path: Path): number | null {
  let node: unknown = document.contents;
  let offset: number | null = null;
  for (const step of path) {
    if (isAlias(node)) node = node.resolve(document);
    if (isMap(node)) {
      const pair = node.items.find(({ key }) => isScalar(key) && String(key.value) === step);
      if (pair === undefined) return offset;
      offset = isScalar(pair.key) ? (pair.key.range?.[0] ?? offset) : offset;
      node = pair.value;
    } else if (isSeq(node) && typeof step === 'number') {
      const item = node.items[step] as { range?: [number, number, number] | null } | undefined;
      offset = item?.range?.[0] ?? offset;
      node = item;
    } else {
      return offset;
    }
  }
  return offset;
}

/** What a text says, or why it says nothing. */
export function readText(text: string): ReadText | { problems: Problem[] } {
  const lines = new LineCounter();
  const documents = parseAllDocuments(text, { ...RULE_YAML, lineCounter: lines });
  const nothing = (code: RuleProblemCode): { problems: Problem[] } => ({
    problems: [{ code, detail: null, suggestion: null, line: null }],
  });
  if (!Array.isArray(documents) || documents[0] === undefined) return nothing('not-a-rule');
  const [document] = documents;
  // One mistake is often followed by others that come from it: the first is the one to look at.
  const [wrong] = documents
    .flatMap(({ errors, warnings }) => [...errors, ...warnings])
    .sort((one, other) => one.pos[0] - other.pos[0]);
  if (wrong !== undefined) return { problems: [yamlProblem(wrong, text, lines)] };
  if (documents.length > 1) {
    const second = documents[1]?.range[0];
    const line = second === undefined ? null : lines.linePos(second).line;
    return { problems: [{ code: 'yaml-several', detail: null, suggestion: null, line }] };
  }
  const missing = unresolved(document, lines);
  if (missing.length > 0) return { problems: missing };
  // A list that many aliases stand for: few characters, and hundreds of thousands of values.
  if (valuesIn(document) > MAX_YAML_VALUES) return nothing('too-much');
  let doc: unknown;
  try {
    doc = document.toJS({ maxAliasCount: MAX_ALIASES });
  } catch {
    // Aliases of aliases, which are few in the text and millions when they are read.
    return nothing('too-much');
  }
  if (!isPlainObject(doc)) return nothing('not-a-rule');
  return {
    doc,
    lineOf(path) {
      const offset = offsetOf(document, path);
      return offset === null ? null : lines.linePos(offset).line;
    },
  };
}
