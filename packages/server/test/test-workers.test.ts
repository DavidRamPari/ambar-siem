/**
 * How many files of tests run at once, as Vitest understands it. The number was in the
 * configuration of the root, where nothing reads it, and the tests went on one file at a time
 * with everybody thinking that they did not (S67-10).
 */
import { availableParallelism } from 'node:os';
import { expect, it } from 'vitest';
import { createVitest } from 'vitest/node';
import { repoRoot } from '../src/paths.js';

it('runs one file more than there are processors, in every package', async () => {
  const vitest = await createVitest('test', { root: repoRoot, watch: false });
  const workers = vitest.projects.map(({ name, config }) => `${name} ${config.maxWorkers}`);
  await vitest.close();
  const packages = ['collector', 'loggen', 'server', 'shared', 'web'];
  expect(workers.toSorted()).toEqual(packages.map((p) => `${p} ${availableParallelism() + 1}`));
});
