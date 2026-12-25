/**
 * `npm run accounts` (entry point: `cli/accounts.ts`): what the dashboard cannot do because
 * nobody can enter. Whoever runs it has the server and its database already.
 *
 *   npm run accounts -- list
 *   npm run accounts -- second-factor-off <user name>
 *   npm run accounts -- temporary-password <user name>
 */
import type { Pool } from 'pg';
import { withTransaction } from '../db/sql.js';
import {
  accountForSignIn,
  listAccounts,
  removeSecondFactor,
  writePassword,
  type SignInAccount,
} from './accounts.js';
import { recordAudit } from './audit.js';
import { hashPassword } from './password.js';
import { randomCode } from './random-code.js';

export const USAGE = `Usage: npm run accounts -- <command>

  list                             the accounts, and which ones have a second factor
  second-factor-off <user name>    for whoever lost the phone and the recovery codes
  temporary-password <user name>   for the first sign-in, within a week; not for the account of
                                   ADMIN_USERNAME, whose password is in ADMIN_PASSWORD_HASH

With Docker Compose:

  docker compose exec server node packages/server/dist/auth/cli/accounts.js <command>
`;

export interface AccountsCommandIo {
  pool: Pool;
  out: (text: string) => void;
  err: (text: string) => void;
}

/** Who did it: nobody is signed in on the command line. */
const COMMAND = { actor: null, origin: null };

/** Returns the exit code: 0 done, 1 not possible, 2 bad arguments. */
export async function accountsCommand(
  [command, username, ...rest]: string[],
  { pool, out, err }: AccountsCommandIo,
): Promise<number> {
  if (command === undefined || command === '--help' || command === '-h') {
    out(USAGE);
    return 0;
  }
  if (command === 'list' && username === undefined) {
    for (const account of await listAccounts(pool)) {
      const state = account.disabledAt === null ? '' : ', disabled';
      const codes = account.secondFactor ? 'second factor on' : 'no second factor';
      out(`${account.username}: ${account.role}, ${codes}${state}\n`);
    }
    return 0;
  }
  const work = Object.hasOwn(WORK, command) ? WORK[command] : undefined;
  if (work === undefined || username === undefined || rest.length > 0) {
    err(USAGE);
    return 2;
  }
  const account = await accountForSignIn(pool, username);
  if (account === undefined) {
    err('There is no account with that user name.\n');
    return 1;
  }
  return work(account, { pool, out, err });
}

type Work = (account: SignInAccount, io: AccountsCommandIo) => Promise<number>;

const WORK: Record<string, Work | undefined> = {
  'second-factor-off': async ({ id, username }, { pool, out }) => {
    await withTransaction(pool, async (client) => {
      const before = await removeSecondFactor(client, id);
      if (before?.secondFactor !== true) return;
      await recordAudit(client, {
        ...COMMAND,
        action: 'account.second_factor_off',
        target: id,
        details: { username },
      });
    });
    out(`${username} signs in with the password alone now.\n`);
    return 0;
  },

  'temporary-password': async ({ id, username }, { pool, out, err }) => {
    const password = randomCode();
    const passwordHash = await hashPassword(password);
    const written = await withTransaction(pool, async (client) => {
      const result = await writePassword(client, id, { passwordHash, temporary: true });
      if (result.ok) {
        await recordAudit(client, {
          ...COMMAND,
          action: 'account.password',
          target: id,
          details: { username },
        });
      }
      return result;
    });
    if (!written.ok) {
      err('The password of that account is in ADMIN_PASSWORD_HASH (npm run hash-password).\n');
      return 1;
    }
    out(`Temporary password of ${username}, for one sign-in within a week:\n${password}\n`);
    return 0;
  },
};
