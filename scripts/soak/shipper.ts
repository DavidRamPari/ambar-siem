/**
 * Sends the lines of one file as Fluent Bit does with the configuration that Ámbar writes: what
 * there is every few seconds, one request at a time, again when it was not taken, and later when
 * it is told to wait.
 */
import { setTimeout as sleep } from 'node:timers/promises';
import { ingestSummarySchema, type SourceType } from '@centinela/shared';

/** Under the 5 MB of a request with the longest lines that the generator writes. */
const MAX_BATCH_LINES = 1_000;
const RETRY_MS = 1_000;

export interface Sent {
  /** Lines that the server took, and those that it could not read. */
  accepted: number;
  rejected: number;
  requests: number;
  /** Times that it was told to wait, and times that nobody answered. */
  waits: number;
  failures: number;
  /** How long each request that was taken needed. */
  tookMs: number[];
}

export const nothingSent = (): Sent => ({
  accepted: 0,
  rejected: 0,
  requests: 0,
  waits: 0,
  failures: 0,
  tookMs: [],
});

export interface Shipper {
  /** Lines to send, in order. */
  add(lines: readonly string[]): void;
  /** Sends what there is; one that is sending already goes on with what was added. */
  flush(): Promise<void>;
}

export function createShipper(
  { url, token, host, source }: { url: string; token: string; host: string; source: SourceType },
  sent: Sent,
): Shipper {
  const waiting: string[] = [];
  let sending: Promise<void> | undefined;

  async function send(lines: readonly string[]): Promise<void> {
    for (;;) {
      const began = performance.now();
      const answer = await fetch(`${url}/api/ingest?source=${source}&host=${host}&ack=stored`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'text/plain' },
        body: lines.join('\n'),
      }).catch(() => undefined);
      sent.requests += 1;
      if (answer?.ok === true) {
        const { accepted, rejected } = ingestSummarySchema.parse(await answer.json());
        sent.tookMs.push(performance.now() - began);
        sent.accepted += accepted;
        sent.rejected += rejected;
        return;
      }
      const said = await answer?.text().catch(() => '');
      const later = Number(answer?.headers.get('Retry-After'));
      if (answer !== undefined && later > 0) {
        sent.waits += 1;
        await sleep(later * 1000);
      } else if (answer !== undefined && answer.status < 500) {
        // Asking again would not change it.
        throw new Error(`${source} of ${host}: ${answer.status} ${said ?? ''}`);
      } else {
        sent.failures += 1;
        await sleep(RETRY_MS);
      }
    }
  }

  return {
    add(lines) {
      for (const line of lines) waiting.push(line);
    },
    flush() {
      sending ??= (async () => {
        while (waiting.length > 0) await send(waiting.splice(0, MAX_BATCH_LINES));
      })().finally(() => {
        sending = undefined;
      });
      return sending;
    },
  };
}
