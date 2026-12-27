import { defineConfig } from 'vitest/config';

// `npm test` at the root runs every workspace; each package keeps its own config, with how many
// files run at once in it: Vitest does not take that from here (S67-10).
export default defineConfig({
  test: {
    projects: ['packages/*'],
  },
});
