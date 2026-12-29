/**
 * The text of a request as it comes, inflated, without holding any of it (S69). `express.text`
 * holds all of it, so it has to refuse one that is long. Here whoever takes the pieces decides
 * what to keep, and the rest is read off the connection and not looked at: whoever sends reads
 * the answer only once they have sent everything.
 */
import type { IncomingMessage } from 'node:http';
import { TextDecoder } from 'node:util';
import { createGunzip } from 'node:zlib';
import { HttpError } from '../http/problem.js';

export interface ReadTextOptions {
  gzip: boolean;
  /** How many bytes are read, once they are inflated. What there is after them is not. */
  maxBytes: number;
}

export interface TextRead {
  bytes: number;
  /** Whether that was all of it. */
  whole: boolean;
}

/** The decoder of what a request says that its text is, or of UTF-8 when it does not say it. */
function decoderOf(contentType: string | undefined): TextDecoder {
  const charset = /;\s*charset="?([^\s;"]+)/i.exec(contentType ?? '')?.[1] ?? 'utf-8';
  try {
    return new TextDecoder(charset);
  } catch {
    throw new HttpError(415, 'Unsupported charset');
  }
}

/**
 * When all of a request has come, whatever was read of it. An answer that goes before that closes
 * the connection of whoever does not keep it open, and what they still had to send finds nobody:
 * for them it was never answered, so they send it all again (S86). Node closes by itself a request
 * that takes more than five minutes.
 */
export async function allSent(req: IncomingMessage): Promise<void> {
  if (req.complete || req.destroyed) return;
  await new Promise<void>((resolve) => {
    req.once('end', resolve);
    req.once('close', resolve);
  });
}

/** Gives each piece to `take`. When that throws, no more of the request is read. */
export async function readText(
  req: IncomingMessage,
  { gzip, maxBytes }: ReadTextOptions,
  take: (text: string) => void,
): Promise<TextRead> {
  const decoder = decoderOf(req.headers['content-type']);
  return new Promise((resolve, reject) => {
    const gunzip = gzip ? req.pipe(createGunzip()) : undefined;
    const body = gunzip ?? req;
    let bytes = 0;
    let done = false;
    const finish = (settle: () => void) => {
      if (done) return;
      done = true;
      if (gunzip !== undefined) {
        req.unpipe(gunzip);
        gunzip.destroy();
      }
      req.resume();
      settle();
    };
    const give = (text: string) => {
      try {
        take(text);
      } catch (err) {
        finish(() => reject(err instanceof Error ? err : new Error(String(err))));
      }
    };
    body.on('data', (chunk: Buffer) => {
      if (done) return;
      bytes += chunk.length;
      give(decoder.decode(chunk, { stream: true }));
      if (bytes > maxBytes) finish(() => resolve({ bytes, whole: false }));
    });
    body.on('end', () => {
      if (done) return;
      give(decoder.decode());
      finish(() => resolve({ bytes, whole: true }));
    });
    body.on('error', () => {
      const why = gzip ? 'The body is not gzip, or it ends early' : 'The body ended early';
      finish(() => reject(new HttpError(400, why)));
    });
    // Whoever sent it left. The one that inflates waits for the rest, which is not coming.
    req.on('close', () => {
      if (!req.complete) finish(() => reject(new HttpError(400, 'The body ended early')));
    });
  });
}
