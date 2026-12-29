import { describe, expect, it } from 'vitest';
import { isSharedAccount, sessionAccount } from '../src/index.js';

describe('the account of one session (S82)', () => {
  it.each([
    ['sshd_4148', { before: 'sshd_', after: '' }],
    ['DWM-3', { before: 'DWM-', after: '' }],
    ['UMFD-0', { before: 'UMFD-', after: '' }],
    ['WinRM VA_3_ANDES_maria', { before: 'WinRM VA_', after: '_ANDES_maria' }],
    [' sshd_12 ', { before: 'sshd_', after: '' }],
  ])('%s has a number that is another in the next one', (name, parts) => {
    expect(sessionAccount(name)).toEqual(parts);
  });

  it.each([
    'sshd',
    'sshd_',
    'sshd_admin',
    'sshd_12a',
    'my sshd_12',
    'DWM',
    'dwm-x',
    'WinRM VA_3',
    '',
  ])('%s is not one', (name) => {
    expect(sessionAccount(name)).toBeUndefined();
  });
});

describe('an account that is nobody', () => {
  it.each(['root', 'SYSTEM', 'Servicio de red', 'WS-0142$', 'DWM-3', 'sshd_4148', '-'])(
    'is %s',
    (name) => {
      expect(isSharedAccount(name)).toBe(true);
    },
  );

  it.each(['maria', 'Administrator', 'sshd_admin', 'WinRM VA_3_ANDES_maria'])(
    'is not %s',
    (name) => {
      expect(isSharedAccount(name)).toBe(false);
    },
  );
});
