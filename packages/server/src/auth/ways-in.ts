import type { Queryable } from './audit.js';
import { unlinkIdentity } from './identities.js';
import { removePasskeys } from './passkeys.js';

/**
 * Ends what opens an account besides its password: its passkeys, and with whom of the provider it
 * is connected (S40). Whoever only knew the password of before could have made them.
 */
export async function closeOtherWaysIn(client: Queryable, accountId: string): Promise<void> {
  await removePasskeys(client, accountId);
  await unlinkIdentity(client, accountId);
}
