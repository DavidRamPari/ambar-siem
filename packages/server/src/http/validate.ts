import { isStorable } from '@centinela/shared';
import type { z } from 'zod';
import { HttpError, zodFieldErrors } from './problem.js';

/**
 * Parse untrusted input (query, params, body) with a zod schema, or throw a `400`
 * problem listing the invalid fields.
 */
export function validate<T extends z.ZodType>(
  schema: T,
  input: unknown,
  what = 'request',
): z.infer<T> {
  const result = schema.safeParse(input);
  if (!result.success) {
    throw new HttpError(400, `Invalid ${what}`, zodFieldErrors(result.error));
  }
  const path = unstorableIn(input);
  if (path !== undefined) {
    throw new HttpError(400, `Invalid ${what}`, [
      { path, message: 'has a null character or half of another one' },
    ]);
  }
  return result.data;
}

/**
 * Where a text is that PostgreSQL cannot keep nor compare (`isStorable`), whatever the schema of
 * its field says. Without this the query fails, and the answer is a 500.
 */
function unstorableIn(input: unknown): string | undefined {
  const left: { path: string; value: unknown }[] = [{ path: '', value: input }];
  for (let next = left.pop(); next !== undefined; next = left.pop()) {
    const { path, value } = next;
    if (typeof value === 'string' && !isStorable(value)) return path;
    if (typeof value !== 'object' || value === null) continue;
    for (const [key, inner] of Object.entries(value)) {
      if (!isStorable(key)) return path;
      left.push({ path: path === '' ? key : `${path}.${key}`, value: inner });
    }
  }
  return undefined;
}
