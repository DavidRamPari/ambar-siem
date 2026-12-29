/**
 * What OpenSSH writes on a Windows (S83, ARCHITECTURE §4.4). It is the program of Linux and it says
 * the same. There it is a line of auth.log, and here an event of a log of its own, whose data has
 * which of its programs wrote it (`process`) and what it said (`payload`).
 *
 * The Security log has an event 4625 for each password that failed, and it does not say from which
 * address. For an account that does not exist it does not say which one either, only `NOUSER`.
 */
import type { FieldValue } from '@centinela/shared';
import { classifyAuthMessage, SSHD_PROGRAMS, type Classified } from '../linux-auth-messages.js';
import { textOf } from './fields.js';

export const OPENSSH_PROVIDER = 'OpenSSH';

/** Whether it was the server that wrote it: `ssh-agent` and `sftp-server` write there too. */
export const isSshd = (program: string | undefined): boolean =>
  program !== undefined && SSHD_PROGRAMS.has(program.toLowerCase());

/**
 * `ANDES\\maria` is maria, as in every event of a Windows. sshd writes a `\` twice, and once the one
 * that begins what stands for a letter (`mu\303\261oz`, in its older versions).
 */
function accountOf(typed: string): { name: string; domain?: string } {
  const cut = typed.lastIndexOf('\\\\');
  const name = typed.slice(cut + 2);
  return cut <= 0 || name === '' ? { name: typed } : { name, domain: typed.slice(0, cut) };
}

/** The message as the one of auth.log is read; undefined when it is none of those. */
export function opensshMessage(
  fields: Readonly<Record<string, FieldValue>>,
): Classified | undefined {
  const program = textOf(fields, 'process');
  const message = textOf(fields, 'payload');
  if (!isSshd(program) || message === undefined) return undefined;
  const said = classifyAuthMessage(program, message);
  if (said?.user === undefined) return said;
  const { name, domain } = accountOf(said.user);
  return { ...said, user: name, fields: { ...said.fields, 'user.domain': domain } };
}
