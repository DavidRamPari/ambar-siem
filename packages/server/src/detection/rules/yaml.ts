/**
 * How the text of a rule is read: YAML 1.2, which is what the Sigma specification names, but for
 * the numbers that begin with a zero. YAML 1.2 makes 429 of `00000429` and forgets the zeros, and
 * a rule that writes one is looking for that text: the keyboards of Windows, the codes of a
 * device. YAML 1.1, which pySigma and SigmaHQ's own checks use, reads a text there too, whenever
 * one of the digits is an 8 or a 9 (S57).
 */
import type { DocumentOptions, ParseOptions, ScalarTag, SchemaOptions, Tags } from 'yaml';

const WHOLE = /^[-+]?(?:0|[1-9][0-9]*)$/;

/** The whole numbers in base ten; those in another one have a `format`. */
const isWhole = (tag: Tags[number]): tag is ScalarTag =>
  typeof tag === 'object' &&
  tag.collection === undefined &&
  tag.tag === 'tag:yaml.org,2002:int' &&
  tag.format === undefined;

export const RULE_YAML: ParseOptions & DocumentOptions & SchemaOptions = {
  uniqueKeys: true,
  prettyErrors: false,
  customTags: (tags) => tags.map((tag) => (isWhole(tag) ? { ...tag, test: WHOLE } : tag)),
};
