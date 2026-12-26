/**
 * What a rule alerts of, in one sentence (S54): the first one of the summary of its playbook. The
 * titles of the rules are in English and written for whoever knows them, so the lists say this
 * under each one, in the language of the reader.
 */
import { MAX_IN_SHORT_LENGTH } from '@centinela/shared';

/** What can come before a full stop that does not end a sentence. */
const SHORTENED = /(?:^|[\s(])(?:p\.\s?ej|e\.g|i\.e|etc|vs|ej|n\.\s?º|no|art|cf)$/i;

export function firstSentence(summary: string): string {
  // The marks of code are for a page that draws them.
  const text = summary.replaceAll('`', '').replace(/\s+/g, ' ').trim();
  for (const { index } of text.matchAll(/[.!?](?=\s+["'«“(¿¡]?[\p{Lu}\p{N}]|$)/gu)) {
    if (SHORTENED.test(text.slice(0, index))) continue;
    return cut(text.slice(0, index + 1));
  }
  return cut(text);
}

/** At the end of a word, when a sentence is longer than what a list has room for. */
function cut(sentence: string): string {
  if (sentence.length <= MAX_IN_SHORT_LENGTH) return sentence;
  const room = sentence.slice(0, MAX_IN_SHORT_LENGTH - 1);
  return `${room.slice(0, Math.max(room.lastIndexOf(' '), 1)).trimEnd()}…`;
}
