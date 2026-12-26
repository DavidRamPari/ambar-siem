/** The actions of the mock API (S36), which its cases ask for. */
import type { Action } from '@centinela/shared';

const at = (daysAgo: number) => new Date(Date.now() - daysAgo * 24 * 60 * 60 * 1000).toISOString();

export const BLOCK_ADDRESS_ID = '01930f6e-8a4b-7c2d-9e1f-ac7100000001';

export const firstActions = (): Action[] => [
  {
    id: BLOCK_ADDRESS_ID,
    name: 'Block an address',
    description: 'The firewall drops what comes from it for a day, and then lets it in again.',
    target: 'address',
    approvers: 'other',
    enabled: true,
    host: 'firewall.example.org',
    lastRun: { at: at(3), state: 'done' },
    createdAt: at(40),
    updatedAt: at(40),
  },
  {
    id: '01930f6e-8a4b-7c2d-9e1f-ac7100000002',
    name: 'Disable a user',
    description: 'Closes the account in the directory and ends its sessions. Undo it there.',
    target: 'user',
    approvers: 'other',
    enabled: true,
    host: 'directory.example.org',
    lastRun: null,
    createdAt: at(40),
    updatedAt: at(12),
  },
];
