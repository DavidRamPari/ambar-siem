/**
 * How the text of a rule is read: YAML 1.2, which is what the Sigma specification names, but for
 * the numbers that begin with a zero. YAML 1.2 makes 429 of `00000429` and forgets the zeros, and
 * a rule that writes one is looking for that text: the keyboards of Windows, the codes of a
 * device. YAML 1.1, which pySigma and SigmaHQ's own checks use, reads a text there too, whenever
 * one of the digits is an 8 or a 9 (S57).
 */
import {
  isScalar,
  parseAllDocuments,
  visit,
  YAMLParseError,
  type Document,
  type DocumentOptions,
  type EmptyStream,
  type ParseOptions,
  type ScalarTag,
  type SchemaOptions,
  type Tags,
} from 'yaml';

const WHOLE = /^[-+]?(?:0|[1-9][0-9]*)$/;

/** The whole numbers in base ten; those in another one have a `format`. */
const isWhole = (tag: Tags[number]): tag is ScalarTag =>
  typeof tag === 'object' &&
  tag.collection === undefined &&
  tag.tag === 'tag:yaml.org,2002:int' &&
  tag.format === undefined;

type RuleYamlOptions = ParseOptions & DocumentOptions & SchemaOptions;

/**
 * The keys of a map are not compared as it is read: `repeatedKeys` says which ones are there
 * twice, and whoever reads a text with these asks it (`readRuleYaml`).
 */
export const RULE_YAML: RuleYamlOptions = {
  uniqueKeys: false,
  prettyErrors: false,
  customTags: (tags) => tags.map((tag) => (isWhole(tag) ? { ...tag, test: WHOLE } : tag)),
};

const REPEATED_KEY = 'Map keys must be unique';

/**
 * A key that a map has twice is an error of its document (ARCHITECTURE §5.1), with the same code
 * as when the keys are compared while the text is read, and at the key itself. Here each key is
 * looked up once. Comparing each one with all of those before it takes the square of how many
 * there are, and a rule of 60,000 characters can be one map of 15,000 keys: it took three seconds
 * each time that it was read, and it is read again whenever a rule changes (version-0.4.4 review,
 * R12).
 *
 * Two keys are the same when they are values that are equal, however each one is written: `a`
 * and `"a"` are, and `1` and `"1"` are not. A key that is a list or a map is like no other.
 */
export function repeatedKeys<D extends Document.Parsed>(document: D): D {
  const found: YAMLParseError[] = [];
  visit(document, {
    Map(_key, map) {
      const seen = new Set<unknown>();
      for (const { key } of map.items) {
        if (!isScalar(key)) continue;
        const { value } = key;
        // What is not a number is not equal to itself.
        if (typeof value === 'number' && Number.isNaN(value)) continue;
        if (!seen.has(value)) {
          seen.add(value);
          continue;
        }
        const at = key.range?.[0] ?? 0;
        found.push(new YAMLParseError([at, at + 1], 'DUPLICATE_KEY', REPEATED_KEY));
      }
    },
  });
  if (found.length === 0) return document;
  // Among the other errors by where they are, as they would have been, for whoever takes the
  // first: each one before the first of the others that is at its place or after it. In one pass
  // over both, since a text can have thousands of them.
  found.sort((one, other) => one.pos[0] - other.pos[0]);
  const others = [...document.errors];
  document.errors.length = 0;
  let next = 0;
  for (const error of others) {
    for (; next < found.length; next += 1) {
      const repeated = found[next];
      if (repeated === undefined || repeated.pos[0] > error.pos[0]) break;
      document.errors.push(repeated);
    }
    document.errors.push(error);
  }
  for (; next < found.length; next += 1) {
    const repeated = found[next];
    if (repeated !== undefined) document.errors.push(repeated);
  }
  return document;
}

/** The documents of the text of a rule, each with its errors. */
export function readRuleYaml(
  text: string,
  options: RuleYamlOptions = {},
): Document.Parsed[] | EmptyStream {
  const documents = parseAllDocuments(text, { ...RULE_YAML, ...options });
  for (const document of documents) repeatedKeys(document);
  return documents;
}
