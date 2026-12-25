import { DEV_ADMIN_PASSWORD_HASH, type Config } from '../config.js';
import type { SignInAccount } from './accounts.js';
import type { PasswordWork } from './password.js';

/**
 * Whether `password` is the one of `account`. The one of the configuration is in
 * ADMIN_PASSWORD_HASH. A name that nobody has, and an account that no password opens, take as
 * long as the others and are always wrong.
 */
export async function checkAccountPassword(
  { config, passwords }: { config: Pick<Config, 'admin'>; passwords: PasswordWork },
  account: SignInAccount | undefined,
  password: string,
): Promise<boolean> {
  const own =
    account?.origin === 'configuration' ? config.admin?.passwordHash : account?.passwordHash;
  const hash = own ?? config.admin?.passwordHash ?? DEV_ADMIN_PASSWORD_HASH;
  const right = await passwords.verify(hash, password);
  return right && hash === own;
}
