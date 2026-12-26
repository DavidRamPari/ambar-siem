/** Asking a service of this machine for a summary (S37): over HTTP, as it is done with a real one. */
import { createServer, type RequestListener, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { DeliveryFailure } from '../../src/notify/failure.js';
import { cleaned, createSummaries, cut } from '../../src/summary/index.js';

const TOLD = { instructions: 'Write it', facts: 'CASE 1' };

describe('createSummaries', () => {
  let server: Server | undefined;
  afterEach(
    () =>
      new Promise((done) => {
        server?.closeAllConnections();
        if (server) server.close(done);
        else done(undefined);
      }),
  );

  async function start(answer: RequestListener, key: string | null = null) {
    const asked: { url: string | undefined; auth: string | undefined }[] = [];
    server = createServer((req, res) => {
      asked.push({ url: req.url, auth: req.headers.authorization });
      req.resume().on('end', () => answer(req, res));
    });
    await new Promise<void>((ready) => server?.listen(0, '127.0.0.1', ready));
    const host = `127.0.0.1:${(server.address() as AddressInfo).port}`;
    const writer = { host, model: 'small', inside: true };
    const settings = { url: `http://${host}/v1`, model: 'small', key, writer };
    return { asked, summaries: createSummaries(settings, { timeoutMs: 300 }) };
  }
  const codeOf = (promise: Promise<string>) =>
    promise.then(
      (text) => text,
      (err: unknown) => (err instanceof DeliveryFailure ? err.code : err),
    );
  const saying =
    (content: string): RequestListener =>
    (_req, res) =>
      res.end(JSON.stringify({ choices: [{ message: { content } }, { message: {} }] }));

  it('asks where the API begins, with the key when there is one', async () => {
    const { summaries, asked } = await start(saying(' It was HOST-1. '), 'local');
    expect(await summaries.write(TOLD)).toBe('It was HOST-1.');
    expect(asked).toEqual([{ url: '/v1/chat/completions', auth: 'Bearer local' }]);
  });

  it('does not wait for ever, nor when whoever asked went away', async () => {
    const { summaries, asked } = await start(() => undefined);
    expect(await codeOf(summaries.write(TOLD))).toBe('unreachable');
    const gone = new AbortController();
    const writing = codeOf(summaries.write(TOLD, gone.signal));
    gone.abort();
    expect(await writing).toBe('unreachable');
    expect(asked[0]?.auth).toBeUndefined();
  });

  it('does not go where it is sent', async () => {
    const { summaries, asked } = await start((_req, res) =>
      res.writeHead(307, { Location: '/v1/other' }).end(),
    );
    expect(await codeOf(summaries.write(TOLD))).toBe('refused');
    expect(asked).toHaveLength(1);
  });

  it('reads no more than it has to', async () => {
    const { summaries } = await start(saying('x'.repeat(300_000)));
    expect(await codeOf(summaries.write(TOLD))).toBe('unreadable');
  });
});

describe('what is kept of a text', () => {
  it('is without what was thought aloud, and without what is not seen', () => {
    expect(cleaned('<think>one</think> two </think>\nIt was.')).toBe('It was.');
    expect(cleaned('He wrote <think> in it.')).toBe('He wrote <think> in it.');
    expect(cleaned('a\u0000b\u200b\u202ec\r\nd\n\n\n\ne\ud800')).toBe('abc\nd\n\ne');
  });

  it('ends with a word', () => {
    expect(cut('one two', 7)).toBe('one two');
    expect(cut('one two three', 9)).toBe('one two…');
    expect(cut('x'.repeat(20), 9)).toBe(`${'x'.repeat(8)}…`);
  });
});
