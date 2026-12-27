import { availableParallelism } from 'node:os';
import { defineConfig } from 'vitest/config';

// `npm test` at the root runs every workspace; each package keeps its own config.
export default defineConfig({
  test: {
    projects: ['packages/*'],
    // They wait almost half of the time, for PostgreSQL above all, and by default there is one
    // worker less than processors: on two of them, one file at a time (S67-09).
    maxWorkers: availableParallelism() + 1,
  },
});
