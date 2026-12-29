/** The text of a request as it comes (S69), over a connection. */
import { createServer, request, type IncomingMessage, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import { HttpError } from '../../src/http/problem.js';
import {
  allSent,
  readText,
  type ReadTextOptions,
  type TextRead,
} from '../../src/ingest/read-text.js';

const MB = 1024 * 1024;

describe('readText', () => {
  let server: Server | undefined;
  afterEach(async () => {
    server?.closeAllConnections();
    await new Promise((resolve) => server?.close(resolve));
    server = undefined;
  });

  interface Sent {
    /** What came of the call: what it read, or why not. */
    read: Promise<TextRead | Error>;
    /** The pieces that it gave. */
    pieces: string[];
    /** What whoever sends it was answered; undefined when the connection closed first. */
    answer: Promise<number | undefined>;
    leave(): void;
  }

  /** Sends pieces to a server that reads them; the last one ends the request unless `open`. */
  async function send(
    pieces: Buffer[],
    options: Partial<ReadTextOptions> & {
      type?: string;
      take?: (text: string) => void;
      open?: boolean;
    } = {},
  ): Promise<Sent> {
    const given: string[] = [];
    let settle: (read: TextRead | Error) => void;
    const read = new Promise<TextRead | Error>((resolve) => (settle = resolve));
    const listening = createServer((req: IncomingMessage, res) => {
      void readText(req, { gzip: false, maxBytes: 100 * MB, ...options }, (text) => {
        given.push(text);
        options.take?.(text);
      })
        .catch((err: unknown) => err as Error)
        .then((result) => {
          settle(result);
          res.end();
        });
    });
    server = listening;
    await new Promise<void>((resolve) => listening.listen(0, '127.0.0.1', resolve));
    const client = request({
      host: '127.0.0.1',
      port: (listening.address() as AddressInfo).port,
      method: 'POST',
      headers: { 'content-type': options.type ?? 'text/plain' },
    });
    const answer = new Promise<number | undefined>((resolve) => {
      client.on('response', (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      client.on('error', () => resolve(undefined));
    });
    for (const piece of pieces) {
      client.write(piece);
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    if (options.open !== true) client.end();
    return { read, pieces: given, answer, leave: () => client.destroy() };
  }

  it('joins a character that came in two pieces', async () => {
    const bytes = Buffer.from('año\nñu');
    const sent = await send([bytes.subarray(0, 2), bytes.subarray(2)]);
    expect(await sent.read).toEqual({ bytes: bytes.length, whole: true });
    expect(sent.pieces.join('')).toBe('año\nñu');
  });

  it('inflates what comes in pieces', async () => {
    const packed = gzipSync('uno\ndos\n'.repeat(5_000));
    const half = packed.length >> 1;
    const sent = await send([packed.subarray(0, half), packed.subarray(half)], { gzip: true });
    expect(await sent.read).toEqual({ bytes: 40_000, whole: true });
    expect(sent.pieces.join('')).toBe('uno\ndos\n'.repeat(5_000));
  });

  it('reads the text that the request says that it is, and refuses one that nobody knows', async () => {
    const sent = await send([Buffer.from([0x61, 0xf1, 0x6f])], {
      type: 'text/plain; charset="ISO-8859-1"',
    });
    await sent.read;
    expect(sent.pieces.join('')).toBe('año');
    server?.closeAllConnections();
    const refused = await (await send([], { type: 'text/plain; charset=klingon' })).read;
    expect(refused).toBeInstanceOf(HttpError);
    expect(refused).toMatchObject({ status: 415 });
  });

  it('reads no more than it is told, inflates no more, and answers', async () => {
    // A gigabyte of zeros in a megabyte.
    const member = gzipSync(Buffer.alloc(MB));
    const bomb = Buffer.concat(Array.from({ length: 1_024 }, () => member));
    const sent = await send([bomb], { gzip: true, maxBytes: 3 * MB });
    const read = await sent.read;
    expect(read).toMatchObject({ whole: false });
    const given = sent.pieces.reduce((sum, piece) => sum + piece.length, 0);
    expect(given).toBeGreaterThan(3 * MB);
    expect(given).toBeLessThan(4 * MB);
    expect(await sent.answer).toBe(200);
  });

  it('gives nothing more once whoever takes it cannot take it', async () => {
    const sent = await send([Buffer.from('one'), Buffer.from('two')], {
      take: () => {
        throw new Error('no room');
      },
    });
    expect(await sent.read).toEqual(new Error('no room'));
    expect(sent.pieces).toEqual(['one']);
    expect(await sent.answer).toBe(200);
  });

  it.each([
    ['is not gzip', Buffer.from('plain text')],
    ['is gzip up to its middle', gzipSync('x'.repeat(10_000)).subarray(0, 20)],
  ])('says so when the body %s', async (_name, body) => {
    const read = await (await send([body], { gzip: true })).read;
    expect(read).toBeInstanceOf(HttpError);
    expect(read).toMatchObject({ status: 400 });
  });

  it.each([false, true])(
    'does not wait for whoever left before the end (gzip: %s)',
    async (gzip) => {
      const whole = Buffer.from('uno\ndos\n'.repeat(5_000));
      const body = gzip ? gzipSync(whole) : whole;
      const sent = await send([body.subarray(0, body.length >> 1)], { gzip, open: true });
      sent.leave();
      const read = await sent.read;
      expect(read).toBeInstanceOf(HttpError);
      expect(read).toMatchObject({ status: 400 });
    },
  );

  // S86. A part of it is read, and then somebody waits for the rest before they answer.
  it.each([
    ['ends it', false],
    ['leaves', true],
  ])('is over for `allSent` when whoever sends %s', async (_name, leaves) => {
    let over = false;
    let seen: () => void;
    const begun = new Promise<void>((resolve) => (seen = resolve));
    const listening = createServer((req: IncomingMessage, res) => {
      req.once('data', () => {
        req.resume();
        seen();
        void allSent(req).then(async () => {
          over = true;
          // Once more, when there is nothing left to wait for.
          await allSent(req);
          res.end();
        });
      });
    });
    server = listening;
    await new Promise<void>((resolve) => listening.listen(0, '127.0.0.1', resolve));
    const { port } = listening.address() as AddressInfo;
    const client = request({ host: '127.0.0.1', port, method: 'POST' });
    const answer = new Promise<number | undefined>((resolve) => {
      client.on('response', (res) => resolve(res.resume().statusCode));
      client.on('error', () => resolve(undefined));
    });
    client.write('uno');
    await begun;
    expect(over).toBe(false);
    if (leaves) client.destroy(new Error('left'));
    else client.end('dos');
    expect(await answer).toBe(leaves ? undefined : 200);
    while (!over) await new Promise((resolve) => setTimeout(resolve, 5));
  });
});
