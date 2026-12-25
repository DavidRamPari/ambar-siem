/**
 * Who may do what (S32, ARCHITECTURE §9): each route of the API names the least role that it
 * takes, before the handlers that read anything else of the request.
 *
 * `assertRoles` goes over the routes when the server starts and refuses to go on when one has
 * no role: a route that somebody adds later is not open to everybody by being forgotten.
 */
import { hasRole, type Role } from '@centinela/shared';
import type { RequestHandler, Router } from 'express';
import { HttpError } from '../http/problem.js';
import { authOf, notForKeys } from './guard.js';

const least = new WeakMap<object, Role>();

/**
 * For a route behind the session: `403` unless its account has `role` or more. With
 * `peopleOnly`, the key of a program is not enough whatever its role (S41).
 */
export function allow(role: Role, { peopleOnly = false } = {}): RequestHandler {
  const handler: RequestHandler = (_req, res, next) => {
    if (peopleOnly && 'key' in authOf(res).with) throw notForKeys();
    if (!hasRole(authOf(res).session.account.role, role)) {
      throw new HttpError(403, 'Your role does not allow this', [
        { path: 'role', message: `needs ${role}` },
      ]);
    }
    next();
  };
  least.set(handler, role);
  return handler;
}

/** One route of the API; `role` is undefined when none of its handlers is of `allow`. */
export interface RouteRole {
  method: string;
  path: string;
  role: Role | undefined;
}

/** What Express keeps of a router, as far as it is read here. */
interface Layer {
  method?: string;
  handle: { stack?: Layer[] };
  route?: { path: string; stack: Layer[] };
}

/** Every route of `router` and of those inside it. */
export function routesOf(router: Router): RouteRole[] {
  const routes: RouteRole[] = [];
  const read = (layers: readonly Layer[]) => {
    for (const { route, handle } of layers) {
      if (route !== undefined) {
        // `router.get(…)` and its like make a route for each call, with one method.
        // `router.route(…)` has several, each with its own handlers and those of `all`, which
        // have no method: the role of one method says nothing of the others.
        const named = route.stack.flatMap(({ method }) => (method === undefined ? [] : [method]));
        const methods = named.length === 0 ? [undefined] : [...new Set(named)];
        for (const method of methods) {
          const own = route.stack.filter((layer) => (layer.method ?? method) === method);
          routes.push({
            method: (method ?? 'all').toUpperCase(),
            path: route.path,
            role: own.map((layer) => least.get(layer.handle)).find((role) => role !== undefined),
          });
        }
      } else if (handle.stack !== undefined) {
        read(handle.stack);
      }
    }
  };
  read(router.stack as unknown as Layer[]);
  return routes;
}

/** Throws when a route other than those of `open` does not say who may use it. */
export function assertRoles(router: Router, open: ReadonlySet<string>): void {
  const forgotten = routesOf(router)
    .filter(({ role }) => role === undefined)
    .map(({ method, path }) => `${method} ${path}`)
    .filter((route) => !open.has(route));
  if (forgotten.length > 0) {
    throw new Error(`these routes do not say which role they need: ${forgotten.join(', ')}`);
  }
}
