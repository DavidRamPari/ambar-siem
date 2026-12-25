/** Why the server refused something about an account, as its problem says it (S32). */
import { ACCOUNT_CONFLICTS } from '@centinela/shared';
import type { TFunction } from 'i18next';
import { ApiError } from '../../api/client';

/** The `path` of the first of its errors, or undefined. */
export function reasonOf(error: unknown): string | undefined {
  return error instanceof ApiError ? error.problem?.errors?.[0]?.path : undefined;
}

/** Minutes to wait after a `429`, at least one. */
export function minutesOf(error: unknown): number {
  const seconds = error instanceof ApiError ? (error.retryAfterSeconds ?? 60) : 60;
  return Math.max(1, Math.ceil(seconds / 60));
}

/**
 * What to say when a password, or a code, written again was not right, or when an account
 * cannot be changed so. Undefined for any other error, which is shown as everywhere else.
 */
export function confirmProblem(t: TFunction, error: unknown): string | undefined {
  const reason = reasonOf(error);
  if (error instanceof ApiError && error.status === 429) {
    return reason === 'code-locked'
      ? t('auth.login.code.locked', { minutes: minutesOf(error) })
      : t('auth.account.password.locked', { minutes: minutesOf(error) });
  }
  if (reason === 'password-wrong') return t('auth.account.password.wrong');
  if (reason === 'code-wrong') return t('auth.account.secondFactor.wrong');
  if (reason === 'code-needed') return t('auth.keys.missing');
  if (reason === 'code-unreadable') return t('auth.login.code.unreadable');
  const conflict = ACCOUNT_CONFLICTS.find((known) => known === reason);
  return conflict && t(`auth.accounts.conflicts.${conflict}`);
}
