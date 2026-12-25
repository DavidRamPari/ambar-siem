// @vitest-environment node
import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import { MOCK_ROLE_OF } from '../src/features/auth/account-mocks';

/** The server's own tests compare the same table with its routes (S32). */
it('refuses in the mock what each role cannot do, as the contract says', () => {
  const contract = readFileSync(new URL('../../../docs/ARCHITECTURE.md', import.meta.url), 'utf8');
  for (const role of ['analyst', 'admin'] as const) {
    const row = contract.split('\n').find((line) => line.startsWith(`| \`${role}\` | `)) ?? '';
    const endpoints = [...row.matchAll(/`((?:GET|POST|PUT|PATCH|DELETE) [^`]+)`/g)];
    expect(endpoints.length).toBeGreaterThan(10);
    expect(MOCK_ROLE_OF[role]).toEqual(endpoints.map(([, endpoint]) => endpoint));
  }
});
