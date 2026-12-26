import { describe, expect, it } from 'vitest';
import { createFailureLog } from '../src/failure-log.js';

describe('createFailureLog', () => {
  it('says when it begins to fail and when it works again, and nothing in between', async () => {
    const said: string[] = [];
    const say = (level: string) => (_context: object, message: string) => {
      said.push(`${level}: ${message}`);
    };
    const watched = createFailureLog({ error: say('error'), info: say('info') }, 'no work');
    const fine = () => watched(Promise.resolve(1));
    const bad = () => watched(Promise.reject(new Error('down')));
    await fine();
    expect(said).toEqual([]);
    await bad();
    await bad();
    await bad();
    expect(said).toEqual(['error: no work']);
    await fine();
    await fine();
    await bad();
    expect(said).toEqual(['error: no work', 'info: it works again', 'error: no work']);
  });
});
