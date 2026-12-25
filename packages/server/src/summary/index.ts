/**
 * Asks the AI of the configuration for a summary (S37, ARCHITECTURE §7.8), in the language that
 * nearly all of them have in common: the chat completions that OpenAI made, which the services
 * of others and the programs that run a model in the own network answer too. What answers is not
 * trusted: there is a time limit, a redirect is not followed, and of the answer only the text of
 * the first choice is taken, as text.
 */
import type { SummaryWriter } from '@centinela/shared';
import { z } from 'zod';
import type { Fetch } from '../connectors/http.js';
import { DeliveryFailure } from '../notify/failure.js';
import { failureOf, post } from '../notify/http.js';
import type { SummarySettings } from './settings.js';

/** Under the minute that a proxy waits for an answer. A model on a small machine is slow. */
export const SUMMARY_TIMEOUT_MS = 50_000;
/** Of an answer with everything that it brings besides the text. */
const MAX_ANSWER_CHARS = 200_000;

const answerSchema = z.object({
  choices: z.tuple([z.object({ message: z.object({ content: z.string() }) })], z.unknown()),
});

export interface Summaries {
  readonly writer: SummaryWriter;
  /** What the AI wrote, with the labels that it was given. Throws a `DeliveryFailure`. */
  write(told: { instructions: string; facts: string }, signal?: AbortSignal): Promise<string>;
}

/** Without what some models think aloud before, and without what is not text. */
export function cleaned(text: string): string {
  const thought = /^\s*<think>/.test(text) ? text.lastIndexOf('</think>') : -1;
  return (thought === -1 ? text : text.slice(thought + '</think>'.length))
    .replace(/\r\n?/g, '\n')
    .replace(/[^\P{C}\n]/gu, '')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

/** The first `max` characters, to the end of a word. */
export function cut(text: string, max: number): string {
  if (text.length <= max) return text;
  const part = text.slice(0, max - 1);
  const end = part.search(/\s\S*$/);
  return `${(end === -1 ? part : part.slice(0, end)).trimEnd()}…`;
}

export function createSummaries(
  { url, model, key, writer }: SummarySettings,
  {
    fetch = (address, init) => globalThis.fetch(address, init),
    timeoutMs = SUMMARY_TIMEOUT_MS,
  }: { fetch?: Fetch; timeoutMs?: number } = {},
): Summaries {
  return {
    writer,
    async write({ instructions, facts }, signal) {
      const answer = await post({
        fetch,
        url: `${url}/chat/completions`,
        headers: key === null ? {} : { Authorization: `Bearer ${key}` },
        body: JSON.stringify({
          model,
          messages: [
            { role: 'system', content: instructions },
            { role: 'user', content: facts },
          ],
        }),
        now: new Date(),
        signal,
        timeoutMs,
        maxChars: MAX_ANSWER_CHARS,
      });
      if (!answer.ok) throw failureOf(answer);
      let said: unknown;
      try {
        said = JSON.parse(answer.text);
      } catch {
        said = undefined;
      }
      const parsed = answerSchema.safeParse(said);
      const text = parsed.success ? cleaned(parsed.data.choices[0].message.content) : '';
      if (text === '') throw new DeliveryFailure('unreadable', answer.status);
      return text;
    },
  };
}
