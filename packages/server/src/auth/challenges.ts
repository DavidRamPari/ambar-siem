/**
 * What a passkey has to sign, once (S40, ARCHITECTURE §12.3). Without it, whoever recorded one
 * answer could send it again.
 *
 * Whoever opens the sign-in page can ask for one, so nothing is kept of those that are given: the
 * server seals in it until when it is good and what for, and knows it when it comes back. Only
 * those that a passkey signed are written down, until nobody could use them any more.
 */
import { createHash, randomBytes } from 'node:crypto';
import { deriveKey, seal, unseal } from '../security/seal.js';
import type { Queryable } from './audit.js';

/** For how long one is good: somebody may have to look for their phone. */
const GOOD_MS = 5 * 60_000;

export interface Challenge {
  hash: Buffer;
  until: Date;
}

export interface Challenges {
  issue(purpose: string): string;
  /** Undefined when it is not of here, is for something else, or is too old. */
  read(challenge: string, purpose: string): Challenge | undefined;
  /** False when it was used already. */
  spend(db: Queryable, challenge: Challenge): Promise<boolean>;
}

export function createChallenges({
  sessionSecret,
  now = () => Date.now(),
}: {
  sessionSecret: string;
  now?: () => number;
}): Challenges {
  const key = deriveKey(sessionSecret, 'centinela challenges v1');
  const ownerOf = (purpose: string) => `centinela:challenge:v1:${purpose}`;
  return {
    issue: (purpose) =>
      seal(
        key,
        `${now() + GOOD_MS}:${randomBytes(16).toString('base64url')}`,
        ownerOf(purpose),
      ).toString('base64url'),

    read(challenge, purpose) {
      const text = unseal(key, Buffer.from(challenge, 'base64url'), ownerOf(purpose));
      if (text === undefined) return undefined;
      const until = new Date(Number(text.split(':')[0]));
      if (until.getTime() < now()) return undefined;
      return { hash: createHash('sha256').update(text, 'utf8').digest(), until };
    },

    async spend(db, { hash, until }) {
      await db.query('DELETE FROM spent_challenges WHERE expires_at < $1', [new Date(now())]);
      const { rowCount } = await db.query(
        `INSERT INTO spent_challenges (hash, expires_at) VALUES ($1, $2)
         ON CONFLICT (hash) DO NOTHING`,
        [hash, until],
      );
      return rowCount === 1;
    },
  };
}
