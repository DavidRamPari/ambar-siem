import { defineProject } from 'vitest/config';
import { nodeSourceResolve, testRun } from '../../vitest.shared.js';

export default defineProject({
  ...nodeSourceResolve,
  test: {
    ...testRun,
    name: 'loggen',
    environment: 'node',
    include: ['test/**/*.test.ts'],
  },
});
