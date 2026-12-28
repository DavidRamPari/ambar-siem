/** No line makes a reader fail nor go on for ever (S74). `npm run fuzz` reads many more. */
import { join } from 'node:path';
import { SOURCE_TYPES } from '@centinela/shared';
import { describe, expect, it } from 'vitest';
import { createDetector } from '../../src/detection/index.js';
import { repoRoot } from '../../src/paths.js';
import { createDeformer, readDeformed } from './deformed.js';

const LINES = 1_000;
const deformer = createDeformer(74);
const detector = createDetector({ rulesDir: join(repoRoot, 'rules') });

describe('a line that nobody expected', () => {
  it('is made of each log that Ámbar reads', () => {
    expect([...deformer.sources].sort()).toEqual([...SOURCE_TYPES].sort());
    // The same ones each time, so that one that goes wrong can be looked at again.
    const some = (seed: number) => {
      const one = createDeformer(seed);
      return Array.from({ length: 20 }, () => one.next('caddy_access').line);
    };
    expect(some(1)).toEqual(some(1));
    expect(some(1)).not.toEqual(some(2));
  });

  it.each(deformer.sources)('is read or refused, and nothing else: %s', (source) => {
    const lines = Array.from({ length: LINES }, () => deformer.next(source));
    expect(readDeformed(lines, detector)).toBeNull();
  });
});
