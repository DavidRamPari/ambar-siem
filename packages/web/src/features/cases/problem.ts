/** Why the server did not take a change of a case, in words (S33). */
import { CASE_CONFLICTS } from '@centinela/shared';
import type { TFunction } from 'i18next';
import { ApiError } from '../../api/client';
import { describeError } from '../../lib/error-text';

export function caseProblem(t: TFunction, error: unknown): string {
  const first = error instanceof ApiError ? error.problem?.errors?.[0] : undefined;
  const conflict = CASE_CONFLICTS.find((reason) => reason === first?.path);
  if (conflict === undefined) return describeError(t, error).action;
  // For alerts that are in other cases, the message is their numbers.
  return t(`cases.conflicts.${conflict}`, { cases: first?.message });
}
