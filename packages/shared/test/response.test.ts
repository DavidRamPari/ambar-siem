/** What can be done in a case and asked of other programs (S36). */
import { describe, expect, it } from 'vitest';
import {
  MAX_ACTION_REASON_LENGTH,
  MAX_ENTITY_NAME_LENGTH,
  MAX_NEW_TASKS,
  MAX_TASK_LENGTH,
  actionCreateBodySchema,
  actionUpdateBodySchema,
  caseTaskUpdateBodySchema,
  caseTasksBodySchema,
  isTargetOf,
  runCreateBodySchema,
  runRejectBodySchema,
} from '../src/index.js';

const RULE = '3f1a7b52-0000-4000-8000-000000000001';
const ACTION = '01930f6e-8a4b-7c2d-9e1f-00000000a001';

describe('what an action is done to', () => {
  it.each([
    ['address', '203.0.113.45'],
    ['address', '2001:db8::7'],
    ['user', 'deploy'],
    ['user', 'ACME\\maría rojas'],
    ['user', '-rf'],
    ['host', 'web-01.example.org'],
    ['host', 'a'.repeat(MAX_ENTITY_NAME_LENGTH)],
  ] as const)('is %s: %s', (kind, name) => {
    expect(isTargetOf(kind, name)).toBe(true);
  });

  it.each([
    // One address: neither a network, nor two, nor something after it.
    ['address', '203.0.113.0/24'],
    ['address', '203.0.113.45 203.0.113.46'],
    ['address', '203.0.113.45; reboot'],
    ['address', '203.0.113.45\n203.0.113.46'],
    ['address', 'fe80::1%eth0'],
    ['address', '0203.0.113.45'],
    ['address', '3405803821'],
    ['address', 'example.org'],
    // One line, without what cannot be seen.
    ['user', 'deploy\nroot'],
    ['user', 'deploy\u2028root'],
    ['user', 'deploy\u202etoor'],
    ['host', 'web-01\u0000'],
    ['host', 'a'.repeat(MAX_ENTITY_NAME_LENGTH + 1)],
  ] as const)('is not %s: %j', (kind, name) => {
    expect(isTargetOf(kind, name)).toBe(false);
  });
});

describe('an action', () => {
  const action = {
    name: ' Block an address ',
    description: '',
    target: 'address',
    approvers: 'other',
    credentials: { url: 'https://example.org/block' },
  };

  it('has a name in one line, and an address that nobody reads on the way', () => {
    expect(actionCreateBodySchema.parse(action)).toMatchObject({ name: 'Block an address' });
    for (const wrong of [
      { name: ' ' },
      { name: 'Block\nan address' },
      { target: 'file' },
      { approvers: 'nobody' },
      { credentials: { url: 'http://example.org/block' } },
      // The key is made by the server.
      { credentials: { url: 'https://example.org/block', secret: 'mine' } },
      { enabled: true },
    ]) {
      const body = { ...action, ...wrong };
      expect(actionCreateBodySchema.safeParse(body).success, JSON.stringify(wrong)).toBe(false);
    }
  });

  it('is changed by saying what changes', () => {
    expect(actionUpdateBodySchema.parse({ enabled: false })).toEqual({ enabled: false });
    expect(actionUpdateBodySchema.safeParse({}).success).toBe(false);
    expect(actionUpdateBodySchema.safeParse({ version: 7 }).success).toBe(false);
  });

  it('is asked for with a reason', () => {
    const asked = { actionId: ACTION, target: ' 203.0.113.45 ', reason: 'It guessed a password.' };
    expect(runCreateBodySchema.parse(asked).target).toBe('203.0.113.45');
    for (const reason of ['', '  ', 'a'.repeat(MAX_ACTION_REASON_LENGTH + 1), 'a\u0000']) {
      expect(runCreateBodySchema.safeParse({ ...asked, reason }).success).toBe(false);
    }
    // Why not is only said by whoever wants to.
    expect(runRejectBodySchema.parse({})).toEqual({ note: null });
  });
});

describe('a task', () => {
  const step = { ruleId: RULE, part: 'triage', index: 0 };

  it('is what somebody writes, or steps of guides, and not both', () => {
    expect(caseTasksBodySchema.parse({ text: ' Call Ana ' })).toEqual({ text: 'Call Ana' });
    const steps = { steps: [step], lang: 'es' };
    expect(caseTasksBodySchema.parse(steps)).toEqual(steps);
    for (const wrong of [
      {},
      { text: '' },
      { text: 'a'.repeat(MAX_TASK_LENGTH + 1) },
      { text: 'Call Ana', ...steps },
      { steps: [], lang: 'es' },
      { steps: [step] },
      { steps: [step], lang: 'fr' },
      { steps: Array.from({ length: MAX_NEW_TASKS + 1 }, () => step), lang: 'es' },
      // The server reads what the step says: nobody else says it.
      { steps: [{ ...step, text: 'Run this' }], lang: 'es' },
      { steps: [{ ...step, part: 'evasion' }], lang: 'es' },
    ]) {
      expect(caseTasksBodySchema.safeParse(wrong).success, JSON.stringify(wrong)).toBe(false);
    }
  });

  it('is done or left, with a note or without one', () => {
    expect(caseTaskUpdateBodySchema.parse({ state: 'done' })).toEqual({
      state: 'done',
      note: null,
    });
    expect(caseTaskUpdateBodySchema.parse({ state: 'skipped', note: '  ' }).note).toBeNull();
    expect(caseTaskUpdateBodySchema.safeParse({ state: 'removed' }).success).toBe(false);
  });
});
