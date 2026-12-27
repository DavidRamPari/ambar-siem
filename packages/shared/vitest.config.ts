import { defineProject } from 'vitest/config';
import { nodeSourceResolve, testWorkers } from '../../vitest.shared.js';

export default defineProject({
  ...nodeSourceResolve,
  test: {
    ...testWorkers,
    name: 'shared',
    environment: 'node',
    include: ['test/**/*.test.ts'],
  },
});
