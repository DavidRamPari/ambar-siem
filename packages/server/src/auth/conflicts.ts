import type { AccountConflict } from '@centinela/shared';
import { HttpError } from '../http/problem.js';

const MESSAGES: Record<AccountConflict, string> = {
  'username-taken': 'another account has this user name',
  'too-many': 'there are too many accounts',
  'own-account': 'somebody else has to do this to your account',
  configuration: 'this account is of the configuration',
  'second-factor-required': 'the configuration asks for a second factor',
  'last-administrator': 'nobody else could enter as an administrator',
};

/** `409`: why an account cannot be changed so. */
export function conflict(reason: AccountConflict, message = MESSAGES[reason]): HttpError {
  return new HttpError(409, 'The account cannot be changed so', [{ path: reason, message }]);
}
