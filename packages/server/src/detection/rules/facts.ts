/**
 * What a rule is and what it looks for, read from its text alone: to compare two versions of it
 * (S31), and to know with which one its guide was read (S60).
 */
import type { Level, LogSource } from '@centinela/shared';
import { parse as parseYaml } from 'yaml';
import { ruleHeaderSchema } from './schema.js';

export interface RuleFacts {
  id: string;
  title: string;
  level: Level;
  /** Below `rules/sigma/`. */
  path: string;
  /** What it looks for and where, as text that is the same when they are. */
  logic: string;
  logsource: LogSource;
}

/** The facts of a rule file; throws with its path when it is not one. */
export function readFacts(path: string, text: string): RuleFacts {
  const header = ruleHeaderSchema.safeParse(parseYaml(text, { uniqueKeys: true }));
  if (!header.success) {
    throw new Error(`${path} is not a rule: ${header.error.issues[0]?.message ?? 'invalid'}`);
  }
  const { id, title, level, detection, correlation, logsource = {} } = header.data;
  const { product, service, category } = logsource;
  return {
    id: id.toLowerCase(),
    title,
    level,
    path,
    logic: JSON.stringify([product, service, category, detection, correlation]),
    logsource: {
      ...(product !== undefined && { product }),
      ...(service !== undefined && { service }),
      ...(category !== undefined && { category }),
    },
  };
}
