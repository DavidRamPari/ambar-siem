/** Passwords with argon2id (the native `argon2` module): hashing, checking and what is refused. */
import { MIN_PASSWORD_LENGTH, type PasswordProblem } from '@centinela/shared';
import argon2 from 'argon2';
import { DEV_ADMIN_PASSWORD } from '../config.js';
import { HttpError } from '../http/problem.js';

/** argon2id with the library defaults: 64 MiB, 3 iterations, 4 lanes. */
export function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, { type: argon2.argon2id });
}

/** False for a wrong password and for a hash argon2 cannot read (never throws). */
export async function verifyPassword(hash: string, password: string): Promise<boolean> {
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false;
  }
}

/**
 * True when `hash` was made from the development password, even with another salt.
 * Production refuses to start in that case (the configuration only catches the exact
 * development hash, because checking a password needs the asynchronous argon2 module).
 */
export function isDevPassword(hash: string): Promise<boolean> {
  return verifyPassword(hash, DEV_ADMIN_PASSWORD);
}

/** Fewer different characters than this is a key held down, or two of them. */
const MIN_DIFFERENT = 5;

/**
 * Why a person cannot take `password`, or undefined. The length is what counts; the others are
 * the first that somebody tries. No capitals or symbols are asked for: that makes passwords
 * that are hard to remember and not harder to guess (NIST SP 800-63B).
 */
export function passwordProblem(
  password: string,
  { username, current }: { username: string; current: string },
): PasswordProblem | undefined {
  if ([...password].length < MIN_PASSWORD_LENGTH) return 'too-short';
  if (password === current) return 'same';
  if (username.length >= 3 && password.toLowerCase().includes(username.toLowerCase())) {
    return 'has-username';
  }
  return new Set(password).size < MIN_DIFFERENT ? 'repeated' : undefined;
}

const PROBLEMS: Record<PasswordProblem, string> = {
  'too-short': 'it is too short',
  same: 'it is the one that you have',
  'has-username': 'it has your user name in it',
  repeated: 'it repeats the same few characters',
};

/** Throws a `400` that says why, when a person cannot take `password`. */
export function refusePassword(
  password: string,
  context: { username: string; current: string },
): void {
  const problem = passwordProblem(password, context);
  if (problem === undefined) return;
  throw new HttpError(400, 'Choose another password', [
    { path: problem, message: PROBLEMS[problem] },
  ]);
}

/** Each argon2id run holds 64 MiB for about 150 ms; more at once wait for a retry. */
export const MAX_CONCURRENT_PASSWORD_CHECKS = 4;

/** Every password that the API checks or hashes goes through one of these. */
export interface PasswordWork {
  verify(hash: string, password: string): Promise<boolean>;
  hash(password: string): Promise<string>;
}

/** Throws a `503` when `max` are running already. */
export function createPasswordWork(max = MAX_CONCURRENT_PASSWORD_CHECKS): PasswordWork {
  let running = 0;
  async function run<T>(work: () => Promise<T>): Promise<T> {
    if (running >= max) throw new PasswordWorkBusy();
    running += 1;
    try {
      return await work();
    } finally {
      running -= 1;
    }
  }
  return {
    verify: (hash, password) => run(() => verifyPassword(hash, password)),
    hash: (password) => run(() => hashPassword(password)),
  };
}

class PasswordWorkBusy extends HttpError {
  constructor() {
    super(503, 'Sign-in is busy; retry in a moment', undefined, { 'Retry-After': '1' });
  }
}
