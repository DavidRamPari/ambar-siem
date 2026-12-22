/** Requests and answers of the mock API, in the shapes of the server's. */
import type { Problem } from '@centinela/shared';
import { HttpResponse } from 'msw';
import type { z } from 'zod';

export function problem(
  status: number,
  title: string,
  detail?: string,
  errors?: Problem['errors'],
) {
  const body: Problem = {
    type: 'about:blank',
    title,
    status,
    ...(detail ? { detail } : {}),
    ...(errors ? { errors } : {}),
  };
  return HttpResponse.json(body, {
    status,
    headers: { 'Content-Type': 'application/problem+json' },
  });
}

export function validationProblem(error: z.ZodError) {
  return problem(
    400,
    'Bad Request',
    'The request is invalid.',
    error.issues.map((issue) => ({ path: issue.path.join('.'), message: issue.message })),
  );
}

/** Query string as an object; repeated keys become arrays (as Express parses them). */
export function queryObject(request: Request): Record<string, string | string[]> {
  const params = new URL(request.url).searchParams;
  const out: Record<string, string | string[]> = {};
  for (const key of new Set(params.keys())) {
    const values = params.getAll(key);
    out[key] = values.length > 1 ? values : (values[0] ?? '');
  }
  return out;
}

export async function jsonBody(request: Request): Promise<unknown> {
  try {
    return (await request.json()) as unknown;
  } catch {
    return undefined;
  }
}
