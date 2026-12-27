import { availableParallelism } from 'node:os';
import { defaultClientConditions, defaultServerConditions } from 'vite';

/**
 * Workspace packages export their TypeScript sources under the `@centinela/source`
 * condition, so tests, the dev server and typechecking never need a prior build.
 */
export const SOURCE_CONDITION = '@centinela/source';

export const nodeSourceResolve = {
  resolve: { conditions: [SOURCE_CONDITION, ...defaultServerConditions] },
  ssr: { resolve: { conditions: [SOURCE_CONDITION, ...defaultServerConditions] } },
};

export const browserSourceResolve = {
  resolve: { conditions: [SOURCE_CONDITION, ...defaultClientConditions] },
};

/**
 * How many files of tests run at once, for the config of each package. They wait almost half of
 * the time, for PostgreSQL above all, and by default there is one worker less than processors: on
 * two of them, one file at a time (S67-09).
 */
export const testWorkers = { maxWorkers: availableParallelism() + 1 };
