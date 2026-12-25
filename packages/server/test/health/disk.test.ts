import { tmpdir } from 'node:os';
import { describe, expect, it } from 'vitest';
import { diskRoom } from '../../src/health/disk.js';

describe('diskRoom', () => {
  it('says the room of the disk of a folder, and nothing of one that is not there', async () => {
    const room = await diskRoom(tmpdir());
    expect(room?.total).toBeGreaterThan(1e6);
    expect(room?.free).toBeGreaterThan(0);
    expect(room?.free).toBeLessThanOrEqual(room?.total ?? 0);
    expect(await diskRoom('/there/is/nothing/here')).toBeNull();
  });
});
