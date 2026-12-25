import {
  MAX_KEYS_PER_ACCOUNT,
  MAX_PASSKEYS_PER_ACCOUNT,
  type AccountConflict,
} from '@centinela/shared';
import { HttpError } from '../http/problem.js';

const MESSAGES: Record<AccountConflict, string> = {
  'username-taken': 'another account has this user name',
  'too-many': 'there are too many accounts',
  'own-account': 'somebody else has to do this to your account',
  configuration: 'this account is of the configuration',
  'second-factor-required': 'the configuration asks for a second factor',
  'last-administrator': 'nobody else could enter as an administrator',
  'too-many-keys': `at most ${MAX_KEYS_PER_ACCOUNT} keys that work; end one first`,
  'too-many-passkeys': `at most ${MAX_PASSKEYS_PER_ACCOUNT} passkeys; remove one first`,
  'passkey-taken': 'that passkey is of an account already',
};

/** `409`: why an account cannot be changed so. */
export function conflict(reason: AccountConflict, message = MESSAGES[reason]): HttpError {
  return new HttpError(409, 'The account cannot be changed so', [{ path: reason, message }]);
}
