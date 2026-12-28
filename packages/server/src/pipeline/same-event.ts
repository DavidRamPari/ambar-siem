/**
 * What tells an event from the others of its log (S80). A line has no name of its own, so it is
 * what it says: when, of which machine, and the line.
 */
import type { NormalizedEvent } from '@centinela/shared';

export const saidBy = ({ ts, host, message }: Pick<NormalizedEvent, 'ts' | 'host' | 'message'>) =>
  `${Date.parse(ts)} ${host}\n${message}`;
