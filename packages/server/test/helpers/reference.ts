/**
 * Holds every answer of the API in the tests against what its reference says of it
 * (`@centinela/shared/endpoints`): the status, the fields and nothing more than them, and that
 * what was sent is what it says that can be sent. So the reference cannot say something else than
 * what the server does, wherever a test asks for it.
 */
import { problemSchema } from '@centinela/shared';
import { AREAS, type Endpoint } from '@centinela/shared/endpoints';
import express, { type Express } from 'express';
import { TestRunner, expect } from 'vitest';
import { z } from 'zod';

interface Known {
  method: string;
  parts: string[];
  route: string;
  endpoint: Endpoint;
}

const known: Known[] = AREAS.flatMap(
  ({ endpoints }) =>
    Object.entries(endpoints).map(([route, endpoint]) => {
      const [method = '', path = ''] = route.split(' ');
      return { method, parts: path.split('/').slice(1), route, endpoint };
    }),
  // `/cases/people` before `/cases/:id`.
).toSorted((a, b) => variables(a) - variables(b));
function variables({ parts }: Known): number {
  return parts.filter((part) => part.startsWith(':')).length;
}

/** The endpoint that a request is for, if there is one. */
export function endpointOf(method: string, path: string): Known | undefined {
  const asked = path.replace(/^\/api\//, '').split('/');
  return known.find(
    (one) =>
      one.method === method &&
      one.parts.length === asked.length &&
      one.parts.every((part, i) => part.startsWith(':') || part === asked[i]),
  );
}

export function holdToReference(app: Express): Express {
  const outer = express();
  outer.disable('x-powered-by');
  outer.use((req, res, next) => {
    const found = endpointOf(req.method, req.path);
    if (found === undefined) {
      next();
      return;
    }
    const { route, endpoint } = found;
    const json = res.json.bind(res);
    res.json = (body: unknown) => {
      // As it travels.
      const sent = JSON.parse(JSON.stringify(body)) as unknown;
      const wrong = res.statusCode >= 400 && res.statusCode !== endpoint.answersToo?.status;
      const schema = wrong ? problemSchema : endpoint.answer;
      // What a test prepares before it begins has no test to say it to.
      const check = TestRunner.getCurrentTest() === undefined ? expect : expect.soft;
      if (res.statusCode < 400) {
        check(res.statusCode, route).toBe(endpoint.status ?? 200);
        // What it took is what the reference says that it takes.
        const took = endpoint.query?.safeParse(req.query).error?.issues;
        check(took ?? [], `the query of ${route}`).toEqual([]);
        if (endpoint.body instanceof z.ZodType) {
          check(
            endpoint.body.safeParse(req.body).error?.issues ?? [],
            `the body of ${route}`,
          ).toEqual([]);
        }
      }
      check(schema, `${route} says that it answers with JSON`).toBeInstanceOf(z.ZodType);
      if (schema instanceof z.ZodType) {
        const read = schema.safeParse(sent);
        check(read.error?.issues ?? [], route).toEqual([]);
        // What the schema does not know is not in what it reads.
        if (read.success) check(sent, route).toEqual(read.data);
      }
      return json(body);
    };
    next();
  });
  outer.use(app);
  return outer;
}
