/**
 * `npm run fuzz -- [--seconds 60] [--seed <number>] [--long]`
 *
 * Reads lines that nobody wrote a test for (packages/server/test/parsers/deformed.ts) with every
 * parser and every rule, until the time is over or one of them makes a reader fail or go on for
 * ever. Then it writes that line and ends with 1. The tests read a thousand of each log each time
 * that they run; this is for a night.
 *
 * With `--long` it looks for what takes the square of the length of a text instead
 * (packages/server/test/parsers/growth.ts). It measures time, so nothing else should be running.
 */
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { createDetector } from '../packages/server/src/detection/index.js';
import { repoRoot } from '../packages/server/src/paths.js';
import { createDeformer, readDeformed } from '../packages/server/test/parsers/deformed.js';
import { createGrower } from '../packages/server/test/parsers/growth.js';

const { values } = parseArgs({
  options: {
    seconds: { type: 'string', default: '60' },
    seed: { type: 'string', default: String(Date.now() % 1_000_000_000) },
    long: { type: 'boolean', default: false },
  },
});
const seed = Number(values.seed);
const until = Date.now() + Number(values.seconds) * 1000;
if (!Number.isInteger(seed) || Number.isNaN(until)) {
  console.error('Usage: npm run fuzz -- [--seconds <number>] [--seed <whole number>] [--long]');
  process.exit(2);
}

const AT_ONCE = 400;
const detector = createDetector({ rulesDir: join(repoRoot, 'rules') });
let read = 0;

if (values.long) {
  const grower = createGrower(seed, detector);
  while (Date.now() < until) {
    const found = grower.next();
    read += 1;
    if (found === null) continue;
    console.log(JSON.stringify({ seed, ...found }, null, 2));
    process.exit(1);
  }
  console.log(
    `${read} long texts in ${grower.places} places, from the seed ${seed}: ` +
      'the time of each one grows as its length',
  );
  process.exit(0);
}

const deformer = createDeformer(seed);
const { sources } = deformer;
while (Date.now() < until) {
  const lines = Array.from({ length: AT_ONCE }, (_, i) =>
    deformer.next(sources[(read + i) % sources.length] ?? 'syslog'),
  );
  const problem = readDeformed(lines, detector);
  if (problem !== null) {
    console.log(JSON.stringify({ seed, ...problem }, null, 2));
    process.exit(1);
  }
  read += lines.length;
}
console.log(
  `${read} lines of ${sources.length} logs, from the seed ${seed}: each one was read or refused`,
);
