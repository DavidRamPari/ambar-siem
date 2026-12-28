/**
 * `npm run fuzz -- [--seconds 60] [--seed <number>]`
 *
 * Reads lines that nobody wrote a test for (packages/server/test/parsers/deformed.ts) with every
 * parser and every rule, until the time is over or one of them makes a reader fail or go on for
 * ever. Then it writes that line and ends with 1. The tests read a thousand of each log each time
 * that they run; this is for a night.
 */
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { createDetector } from '../packages/server/src/detection/index.js';
import { repoRoot } from '../packages/server/src/paths.js';
import { createDeformer, readDeformed } from '../packages/server/test/parsers/deformed.js';

const { values } = parseArgs({
  options: {
    seconds: { type: 'string', default: '60' },
    seed: { type: 'string', default: String(Date.now() % 1_000_000_000) },
  },
});
const seed = Number(values.seed);
const until = Date.now() + Number(values.seconds) * 1000;
if (!Number.isInteger(seed) || Number.isNaN(until)) {
  console.error('Usage: npm run fuzz -- [--seconds <number>] [--seed <whole number>]');
  process.exit(2);
}

const AT_ONCE = 400;
const deformer = createDeformer(seed);
const { sources } = deformer;
const detector = createDetector({ rulesDir: join(repoRoot, 'rules') });
let read = 0;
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
