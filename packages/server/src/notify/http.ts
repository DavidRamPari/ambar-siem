/**
 * A POST to a destination (S34). As with the connectors (S17-07), what answers is not trusted:
 * there is a time limit, a redirect is never followed, since it would take the message to an
 * address that nobody wrote, and of the answer only its status is kept, and a little of its
 * body for the kinds that say something there.
 */
import type { DeliveryErrorCode } from '@centinela/shared';
import { retryAfterMs, type Fetch } from '../connectors/http.js';
import { version } from '../version.js';
import { DeliveryFailure, connectionFailure } from './failure.js';

export const SEND_TIMEOUT_MS = 15_000;
/** What is read of an answer; the ones that say something are far shorter. */
const MAX_ANSWER_CHARS = 4096;

function codeFor(status: number): DeliveryErrorCode {
  if (status === 408 || status === 429) return 'busy';
  if (status === 401 || status === 403) return 'not_allowed';
  if (status === 404 || status === 410) return 'gone';
  return status >= 500 ? 'failing' : 'refused';
}

export interface Answer {
  status: number;
  ok: boolean;
  text: string;
  retryAfterMs: number | undefined;
}

/** The first characters of a body; the rest is not read. */
async function firstChars(response: Response, max: number): Promise<string> {
  if (response.body === null) return '';
  const decoder = new TextDecoder();
  let text = '';
  // Leaving the loop cancels what is left of the body.
  for await (const chunk of response.body as AsyncIterable<Uint8Array>) {
    text += decoder.decode(chunk, { stream: true });
    if (text.length >= max) break;
  }
  return text.slice(0, max);
}

export interface PostOptions {
  fetch: Fetch;
  url: string;
  body: string;
  headers?: Record<string, string>;
  now: Date;
  signal?: AbortSignal | undefined;
  /** For who takes longer to answer, and says more, than a message is worth (S37). */
  timeoutMs?: number;
  maxChars?: number;
}

/** Sends `body`, which is JSON, and says what was answered, whatever it is. */
export async function post(options: PostOptions): Promise<Answer> {
  const { timeoutMs = SEND_TIMEOUT_MS, maxChars = MAX_ANSWER_CHARS } = options;
  const timeout = AbortSignal.timeout(timeoutMs);
  try {
    const response = await options.fetch(options.url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'User-Agent': `Ambar/${version}`,
        ...options.headers,
      },
      body: options.body,
      signal: options.signal === undefined ? timeout : AbortSignal.any([timeout, options.signal]),
      redirect: 'manual',
    });
    return {
      status: response.status,
      ok: response.status >= 200 && response.status < 300,
      text: await firstChars(response, maxChars),
      retryAfterMs: retryAfterMs(response.headers.get('retry-after'), options.now),
    };
  } catch (err) {
    throw connectionFailure(err);
  }
}

/** The failure that an answer is, unless it is a good one. */
export function failureOf(answer: Answer, code?: DeliveryErrorCode): DeliveryFailure {
  return new DeliveryFailure(code ?? codeFor(answer.status), answer.status, answer.retryAfterMs);
}

/**
 * For a message a yes is said by the status, and nothing that comes after it is used. So nobody
 * waits for it: an answer that did not end would be taken for nobody having answered, and the
 * message that was taken would be sent again.
 */
const untilAYes =
  (fetch: Fetch): Fetch =>
  async (url, init) => {
    const response = await fetch(url, init);
    if (response.status < 200 || response.status >= 300) return response;
    await response.body?.cancel().catch(() => undefined);
    return new Response(null, { status: response.status, headers: response.headers });
  };

/** Sends a message as `post` does, and of a yes reads nothing: its `text` is empty. */
export const postMessage = (options: PostOptions): Promise<Answer> =>
  post({ ...options, fetch: untilAYes(options.fetch) });

/** Sends a message; anything that is not a 2xx is a failure. */
export async function postOrFail(options: PostOptions): Promise<void> {
  const answer = await postMessage(options);
  if (!answer.ok) throw failureOf(answer);
}
