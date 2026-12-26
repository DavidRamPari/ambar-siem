/**
 * Webhooks signed as the Standard Webhooks specification says: those of the notifications (S34)
 * and those of the actions (S36). Whoever gets one can check that it is ours, that it is of now
 * and, by its id, whether it is one that came before.
 */
import { createHmac, randomBytes } from 'node:crypto';
import { webhookAddressSchema } from '@centinela/shared';
import { z } from 'zod';
import { postOrFail, type PostOptions } from './http.js';

/** The secret with which a webhook is signed is kept with its address. */
export const storedWebhookSchema = z.strictObject({
  url: webhookAddressSchema,
  secret: z.string().startsWith('whsec_'),
});
export type StoredWebhook = z.infer<typeof storedWebhookSchema>;

/** A key for the signatures of a webhook: 32 bytes, as the specification writes them. */
export const newSigningSecret = (): string => `whsec_${randomBytes(32).toString('base64')}`;

export function signatureOf(secret: string, id: string, seconds: number, body: string): string {
  const key = Buffer.from(secret.replace(/^whsec_/, ''), 'base64');
  const signed = createHmac('sha256', key).update(`${id}.${seconds}.${body}`).digest('base64');
  return `v1,${signed}`;
}

/** Sends `body` once, signed; anything that is not a 2xx is a `DeliveryFailure`. */
export async function postSigned(
  { url, secret }: StoredWebhook,
  /** The same each time that the same thing is sent. */
  id: string,
  options: Pick<PostOptions, 'body' | 'now' | 'fetch' | 'signal'>,
): Promise<void> {
  const seconds = Math.floor(options.now.getTime() / 1000);
  await postOrFail({
    ...options,
    url,
    headers: {
      'webhook-id': id,
      'webhook-timestamp': String(seconds),
      'webhook-signature': signatureOf(secret, id, seconds, options.body),
    },
  });
}
