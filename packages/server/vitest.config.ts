import { defineProject } from 'vitest/config';
import { nodeSourceResolve, testRun } from '../../vitest.shared.js';

export default defineProject({
  ...nodeSourceResolve,
  test: {
    ...testRun,
    name: 'server',
    environment: 'node',
    // Database tests create their own schema (test/helpers/db.ts) and may run in parallel.
    include: ['test/**/*.test.ts'],
  },
});
