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

/** How the tests of each package run. */
export const testRun = {
  /**
   * How many files at once. They wait almost half of the time, for PostgreSQL above all, and by
   * default there is one worker less than processors: on two of them, one file at a time (S67-09).
   */
  maxWorkers: availableParallelism() + 1,
  /**
   * What ends a test that hangs. A limit that a slow machine can reach says nothing of the code,
   * and one of GitHub's took two minutes with a test that takes 37 seconds here (S67-10).
   */
  testTimeout: 300_000,
  hookTimeout: 300_000,
};
