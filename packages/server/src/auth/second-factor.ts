/**
 * The second factor of an account (S32, ARCHITECTURE §12.1): the codes of an authenticator app,
 * and ten recovery codes for the day that the phone is not there.
 *
 * - The secret is sealed under a key derived from SESSION_SECRET and bound to its account, so a
 *   copy of the database gives no codes. With another SESSION_SECRET it cannot be read: the
 *   recovery codes still work, since they need no key, and an administrator can turn it off.
 * - Turning it on takes two requests. The first gives a secret and keeps nothing: the browser
 *   gives it back, sealed, with a code that says that the app has it.
 * - Another phone, or other recovery codes, take a code of the one that there is, besides the
 *   password: either of them is a way in without it.
 * - A code signs in once, and neither it nor an earlier one again.
 */
import { createHash, randomBytes } from 'node:crypto';
import type { SecondFactorDraft, SignInReason } from '@centinela/shared';
import { deriveKey, seal, unseal, type SealedColumn } from '../security/seal.js';
import type { SignInAccount } from './accounts.js';
import { countRecoveryCodes, spendCodeTry, takeRecoveryCode, takeStep } from './accounts.js';
import type { Queryable } from './audit.js';
import { randomCode, readCode } from './random-code.js';
import { SECRET_BYTES, matchingStep, otpauthUri, toBase32 } from './totp.js';

const RECOVERY_CODES = 10;
/** How long a secret that was given waits for its first code. */
const DRAFT_MS = 15 * 60_000;

const PURPOSE = 'centinela second factor v1';
const ownerOf = (accountId: string) => `centinela:second-factor:v1:${accountId}`;
export const SECOND_FACTORS: SealedColumn = {
  purpose: PURPOSE,
  table: 'accounts',
  column: 'second_factor',
  row: ['id'],
  belongsTo: ({ id = '' }) => ownerOf(id),
};
/**
 * A draft is for the first second factor of its account, or to take the place of the one that
 * there is. The second kind is given for a code of that one, so the first kind does not do it.
 */
const draftOf = (accountId: string, replaces: boolean) =>
  `centinela:second-factor-draft:v1:${accountId}:${replaces ? 'another' : 'first'}`;

function hashRecoveryCode(accountId: string, code: string): Buffer {
  return createHash('sha256').update(`recovery-code:${accountId}:${code}`, 'utf8').digest();
}

export type CodeCheck =
  | { ok: true; with: 'app' }
  | { ok: true; with: 'recovery-code'; left: number }
  | { ok: false; reason: Extract<SignInReason, 'code-wrong' | 'code-unreadable'> }
  | { ok: false; reason: Extract<SignInReason, 'code-locked'>; retryAfterMs: number };

export interface SecondFactors {
  /** A new secret for an account. Nothing is kept. */
  draft(account: Pick<SignInAccount, 'id' | 'username' | 'secondFactor'>): SecondFactorDraft;
  /**
   * What to keep when `code` is of the app that has the secret of `draft`; undefined when it is
   * not, or when the draft is of another account, too old, or was given while the account had no
   * second factor and now `has` one.
   */
  accept(
    account: { id: string; has: boolean },
    draft: string,
    code: string,
  ): { sealed: Buffer; step: number } | undefined;
  /** Whether what somebody typed signs in to `account`, and spends it. */
  check(db: Queryable, account: SignInAccount, typed: string): Promise<CodeCheck>;
  recoveryCodes(accountId: string): { codes: string[]; hashes: Buffer[] };
}

export interface SecondFactorOptions {
  sessionSecret: string;
  /** Wrong codes in a row before the account has to wait, and how long the first time. */
  limits: { max: number; lockMs: number };
  now?: () => number;
}

export function createSecondFactors({
  sessionSecret,
  limits,
  now = Date.now,
}: SecondFactorOptions): SecondFactors {
  const key = deriveKey(sessionSecret, PURPOSE);

  async function checkApp(
    db: Queryable,
    { id, secondFactor }: SignInAccount,
    code: string,
  ): Promise<CodeCheck> {
    const secret = secondFactor && unseal(key, secondFactor, ownerOf(id));
    if (secret === undefined || secret === null) return { ok: false, reason: 'code-unreadable' };
    const waits = await spendCodeTry(db, id, limits);
    if (waits !== null) return { ok: false, reason: 'code-locked', retryAfterMs: waits };
    const step = matchingStep(Buffer.from(secret, 'base64'), code, now());
    if (step !== undefined && (await takeStep(db, id, step))) return { ok: true, with: 'app' };
    return { ok: false, reason: 'code-wrong' };
  }

  return {
    draft({ id, username, secondFactor }) {
      const secret = randomBytes(SECRET_BYTES);
      const until = now() + DRAFT_MS;
      const owner = draftOf(id, secondFactor !== null);
      return {
        secret: toBase32(secret).replace(/(.{4})(?=.)/g, '$1 '),
        uri: otpauthUri(secret, username),
        draft: seal(key, `${until}:${secret.toString('base64')}`, owner).toString('base64url'),
      };
    },

    accept({ id, has }, draft, code) {
      const text = unseal(key, Buffer.from(draft, 'base64url'), draftOf(id, has));
      const separator = text?.indexOf(':') ?? -1;
      if (text === undefined || Number(text.slice(0, separator)) < now()) return undefined;
      const secret = text.slice(separator + 1);
      const step = matchingStep(Buffer.from(secret, 'base64'), code.replace(/[\s-]/g, ''), now());
      if (step === undefined) return undefined;
      return { sealed: seal(key, secret, ownerOf(id)), step };
    },

    async check(db, account, typed) {
      const digits = typed.replace(/[\s-]/g, '');
      if (/^\d{6}$/.test(digits)) return checkApp(db, account, digits);
      // A recovery code has 80 random bits, so nobody finds one by trying: only whoever fails
      // from an address waits, and the owner can always use theirs.
      const hash = hashRecoveryCode(account.id, readCode(typed));
      if (!(await takeRecoveryCode(db, account.id, hash)))
        return { ok: false, reason: 'code-wrong' };
      return { ok: true, with: 'recovery-code', left: await countRecoveryCodes(db, account.id) };
    },

    recoveryCodes(accountId) {
      const codes = Array.from({ length: RECOVERY_CODES }, randomCode);
      return { codes, hashes: codes.map((code) => hashRecoveryCode(accountId, readCode(code))) };
    },
  };
}
