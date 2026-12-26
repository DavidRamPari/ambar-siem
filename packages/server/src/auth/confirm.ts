/**
 * Asking again for the password, and for a code when the account has the second factor, before
 * something that gives more than a session does (S32, S41): whoever finds a browser open does not
 * take the account with it.
 */
import type { Request } from 'express';
import type { Pool } from 'pg';
import { HttpError } from '../http/problem.js';
import { checkAccountPassword } from './account-password.js';
import { accountById, type SignInAccount } from './accounts.js';
import type { Config } from '../config.js';
import type { PasswordWork } from './password.js';
import { lockedOut, type Refusals } from './refusals.js';
import type { SecondFactors } from './second-factor.js';

type SignedIn = { id: string; username: string };

export interface Confirmations {
  /** The account of the request, once `password` is the one it has. */
  confirm(req: Request, signedIn: SignedIn, password: string): Promise<SignInAccount>;
  /** The same, with a code of the second factor for the accounts that have it. */
  confirmBoth(
    req: Request,
    signedIn: SignedIn,
    password: string,
    code: string | undefined,
  ): Promise<SignInAccount>;
}

export function createConfirmations(options: {
  config: Config;
  pool: Pool;
  passwords: PasswordWork;
  refusals: Refusals;
  secondFactors: SecondFactors;
}): Confirmations {
  const { pool, refusals, secondFactors } = options;

  async function confirm(
    req: Request,
    { id, username }: SignedIn,
    password: string,
  ): Promise<SignInAccount> {
    refusals.check(req, username);
    const account = await accountById(pool, id);
    const passwordOk = await checkAccountPassword(options, account, password);
    // Those that were sent with this one may have failed while it was checked.
    refusals.check(req, username);
    if (account !== undefined && passwordOk) {
      refusals.clear(req, username);
      return account;
    }
    const answer = new HttpError(403, 'That is not your password', [
      { path: 'password-wrong', message: 'write the one that you sign in with' },
    ]);
    return refusals.refuse(req, username, answer, { reason: 'confirm' });
  }

  return {
    confirm,
    async confirmBoth(req, signedIn, password, code) {
      const account = await confirm(req, signedIn, password);
      if (account.secondFactor === null) return account;
      if (code === undefined) {
        throw new HttpError(403, 'A code of the second factor is needed', [
          { path: 'code-needed', message: 'send it as "code"' },
        ]);
      }
      const checked = await secondFactors.check(pool, account, code);
      if (checked.ok) return account;
      if (checked.reason === 'code-locked') throw lockedOut(checked.retryAfterMs, checked.reason);
      const answer = new HttpError(403, 'The code is not right', [
        { path: checked.reason, message: 'try with the next one, or with a recovery code' },
      ]);
      return refusals.refuse(req, account.username, answer, { reason: checked.reason });
    },
  };
}
