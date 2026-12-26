/**
 * Keyset pagination cursors (ARCHITECTURE §9): base64url of `ts|id`, where `ts` is the
 * sort timestamp of the last item on the page (ISO 8601, UTC) and `id` its UUID. The next
 * page continues strictly after `(ts, id)` in descending order, so rows inserted while a
 * client pages never shift or duplicate the rows it has not seen yet. The one of a list that has
 * the most severe first (S54) is `ts|id|weight`, and continues after `(weight, ts, id)`.
 */
import { LEVELS } from '@centinela/shared';
import { z } from 'zod';

export interface KeysetPosition {
  ts: string;
  id: string;
  /** Of the level, in a list that has the most severe first. */
  weight?: number | undefined;
}

const positionSchema = z.object({
  ts: z.iso.datetime(),
  id: z.uuid(),
  weight: z.coerce.number().int().min(1).max(LEVELS.length).optional(),
});

export function encodeCursor({ ts, id, weight }: KeysetPosition): string {
  const text = [ts, id, ...(weight === undefined ? [] : [weight])].join('|');
  return Buffer.from(text, 'utf8').toString('base64url');
}

/** The position in a cursor, or undefined when the cursor was not produced by the server. */
export function decodeCursor(cursor: string): KeysetPosition | undefined {
  const [ts, id, weight, ...more] = Buffer.from(cursor, 'base64url').toString('utf8').split('|');
  const parsed = positionSchema.safeParse({ ts, id, ...(weight !== undefined && { weight }) });
  return parsed.success && more.length === 0 ? parsed.data : undefined;
}
