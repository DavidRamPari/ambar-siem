import { once } from 'node:events';
import { createServer, type AddressInfo } from 'node:net';
import { delay, http, HttpResponse } from 'msw';
import { expect, it } from 'vitest';
import { server } from './setup';

const oneTurn = () => new Promise((resolve) => setImmediate(resolve));

/**
 * A page that asks for something again leaves the request that it had. With MSW 3.0.3 the
 * connection of the one that was left went to the network, where nothing listens on a
 * developer's machine, and now and then the next request went down with it: on a busy
 * machine a list stayed as it was (S67-11). Here something listens, and counts who comes.
 */
it('does not go to the network when a request is left', async () => {
  let arrived = 0;
  const network = createServer((socket) => {
    arrived += 1;
    socket.destroy();
  }).listen(0, '127.0.0.1');
  await once(network, 'listening');
  const url = `http://127.0.0.1:${String((network.address() as AddressInfo).port)}/api/alerts`;
  server.use(
    http.get(url, async () => {
      await delay(10);
      return HttpResponse.json({});
    }),
  );

  try {
    for (let i = 0; i < 20; i += 1) {
      const left = new AbortController();
      const request = fetch(url, { signal: left.signal });
      await oneTurn();
      left.abort();
      await expect(request).rejects.toThrow('aborted');
      const next = await fetch(url);
      expect(await next.json()).toEqual({});
    }
    expect(arrived).toBe(0);
  } finally {
    network.close();
  }
});
