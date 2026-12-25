/**
 * Sends one mail of plain text to an SMTP server (S34-05, RFC 5321). It does what a notification
 * needs and no more: TLS always, from the first byte or with STARTTLS, a user name and a
 * password when the server asks for them, and a text for a few addresses.
 *
 * - Without TLS nothing is said: a server that does not offer STARTTLS is a failure, and what
 *   it sent before TLS is forgotten, also if somebody put it there to be taken for an answer
 *   given after.
 * - What is not of the configuration goes in base64, in the body and in the subject, so no
 *   text can end a line and begin another command or another header.
 */
import { connect as connectTcp, type Socket } from 'node:net';
import { connect as connectTls } from 'node:tls';
import type { DeliveryErrorCode, EmailSettings } from '@centinela/shared';
import { DeliveryFailure, connectionFailure } from './failure.js';

export const SMTP_TIMEOUT_MS = 20_000;
/** An answer is some lines; one that does not end is a failure. */
const MAX_ANSWER_CHARS = 16_384;

export interface Mail {
  /** Unique, for the servers that take the same mail twice for one. */
  id: string;
  subject: string;
  text: string;
  date: Date;
}

export interface SmtpOptions {
  settings: EmailSettings;
  password: string;
  mail: Mail;
  signal?: AbortSignal | undefined;
  timeoutMs?: number;
  /** For the tests, whose server has a certificate that nobody signed. */
  ca?: string;
}

interface Reply {
  code: number;
  lines: string[];
}

/** Asks and reads one answer at a time over a socket, which STARTTLS changes for another. */
class Conversation {
  private received = '';
  private waiting: { resolve: (reply: Reply) => void; reject: (err: Error) => void } | undefined;
  private failure: Error | undefined;

  constructor(private socket: Socket) {
    this.listen(socket);
  }

  private readonly onData = (chunk: Buffer) => {
    this.received += chunk.toString('latin1');
    if (this.received.length > MAX_ANSWER_CHARS) this.fail(new DeliveryFailure('failing'));
    else this.settle();
  };
  private readonly onEnd = () => this.fail(new DeliveryFailure('unreachable'));
  private readonly onError = (err: Error) => this.fail(connectionFailure(err));

  private listen(socket: Socket): void {
    socket.on('data', this.onData).on('end', this.onEnd).on('error', this.onError);
  }

  fail(err: Error): void {
    this.failure ??= err;
    this.waiting?.reject(this.failure);
    this.waiting = undefined;
    this.socket.destroy();
  }

  /** An answer is all of its lines: the last one has a space after the number. */
  private settle(): void {
    if (this.waiting === undefined) return;
    const end = /^(\d{3})(?: [^\n]*)?\r?\n/m.exec(this.received);
    if (end === null) return;
    const until = end.index + end[0].length;
    const lines = this.received.slice(0, until).trimEnd().split(/\r?\n/);
    this.received = this.received.slice(until);
    const { resolve } = this.waiting;
    this.waiting = undefined;
    resolve({ code: Number(end[1]), lines: lines.map((line) => line.slice(4)) });
  }

  private answer(): Promise<Reply> {
    return new Promise((resolve, reject) => {
      if (this.failure) reject(this.failure);
      else {
        this.waiting = { resolve, reject };
        this.settle();
      }
    });
  }

  /** Waits for an answer whose number begins with one of `expected`. */
  async expect(expected: string, asked: DeliveryErrorCode = 'refused'): Promise<Reply> {
    const reply = await this.answer();
    if (!expected.includes(String(reply.code)[0] ?? '')) throw failureFor(reply, asked);
    return reply;
  }

  async ask(command: string, expected: string, asked?: DeliveryErrorCode): Promise<Reply> {
    this.socket.write(`${command}\r\n`, 'latin1');
    return this.expect(expected, asked);
  }

  /** Goes on over TLS. Nothing that came before it is read after. */
  async secure(host: string, ca: string | undefined, over: AbortSignal): Promise<void> {
    const plain = this.socket;
    plain.off('data', this.onData).off('end', this.onEnd).off('error', this.onError);
    this.received = '';
    this.socket = await overTls(host, { socket: plain, ca }, over);
    this.listen(this.socket);
  }

  close(): void {
    this.socket.destroy();
  }
}

/**
 * What an answer that is not the one expected means. 4xx is «not now». 5xx is «no», and what
 * comes after the number says of what (RFC 3463): 5.1 of the address, 5.7 of who sends it. A
 * server that does not say it is taken to speak of what it was asked, which is `asked`.
 */
function failureFor(
  { code, lines: [text = ''] }: Reply,
  asked: DeliveryErrorCode,
): DeliveryFailure {
  if (code < 500) return new DeliveryFailure('busy', code);
  const [, subject] = /^5\.(\d)\./.exec(text) ?? [];
  if (subject === '7') return new DeliveryFailure('not_allowed', code);
  return new DeliveryFailure(subject === '1' ? 'gone' : asked, code);
}

/**
 * The socket once it is ready. One that is not when `over` says that the time is up is closed
 * here: nobody else has it yet, and a server that takes a connection and never answers would
 * keep one more of them open after each try.
 */
function whenReady(
  socket: Socket,
  ready: 'connect' | 'secureConnect',
  over: AbortSignal,
): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const stop = () => {
      socket.destroy();
      reject(new DeliveryFailure('unreachable'));
    };
    const failed = (err: Error) => {
      over.removeEventListener('abort', stop);
      reject(connectionFailure(err));
    };
    socket.once('error', failed);
    socket.once(ready, () => {
      socket.off('error', failed);
      over.removeEventListener('abort', stop);
      resolve(socket);
    });
    if (over.aborted) stop();
    else over.addEventListener('abort', stop, { once: true });
  });
}

function overTls(
  host: string,
  options: { port?: number; socket?: Socket; ca?: string | undefined },
  over: AbortSignal,
): Promise<Socket> {
  const socket = connectTls({
    host,
    // An address has no name to ask for; its certificate has to have the address.
    ...(/^[\d.]+$|:/.test(host) ? {} : { servername: host }),
    minVersion: 'TLSv1.2',
    ...(options.port === undefined ? {} : { port: options.port }),
    ...(options.socket === undefined ? {} : { socket: options.socket }),
    ...(options.ca === undefined ? {} : { ca: options.ca }),
  });
  return whenReady(socket, 'secureConnect', over);
}

function overTcp(host: string, port: number, over: AbortSignal): Promise<Socket> {
  return whenReady(connectTcp({ host, port }), 'connect', over);
}

const base64 = (text: string) => Buffer.from(text, 'utf8').toString('base64');

/** A header with any letters, in words that leave its lines under 76 letters (RFC 2047). */
export function encodedHeader(text: string): string {
  const words: string[] = [];
  let word = '';
  for (const letter of text) {
    // 45 bytes are 60 letters of base64, and 72 with what goes around them. The first word
    // shares its line with the name of the header.
    if (Buffer.byteLength(word + letter) > (words.length === 0 ? 36 : 45)) {
      words.push(word);
      word = '';
    }
    word += letter;
  }
  return [...words, word].map((part) => `=?UTF-8?B?${base64(part)}?=`).join('\r\n ');
}

/** The mail as it goes, with its headers. */
export function mailSource({ from, to }: EmailSettings, { id, subject, text, date }: Mail): string {
  const lines = base64(text.replace(/\r?\n/g, '\r\n')).match(/.{1,76}/g) ?? [];
  return [
    `From: ${encodedHeader('Ámbar')} <${from}>`,
    `To: ${to.map((address) => `<${address}>`).join(',\r\n ')}`,
    `Subject: ${encodedHeader(subject)}`,
    `Date: ${date.toUTCString().replace('GMT', '+0000')}`,
    `Message-ID: <${id}@${from.slice(from.lastIndexOf('@') + 1)}>`,
    // So that no mailbox answers it by itself.
    'Auto-Submitted: auto-generated',
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=utf-8',
    'Content-Transfer-Encoding: base64',
    '',
    ...lines,
  ].join('\r\n');
}

/** Ámbar introduces itself without the name of its machine, which nobody has to know. */
const GREETING = 'EHLO [127.0.0.1]';

async function signIn(
  talk: Conversation,
  offered: readonly string[],
  username: string,
  password: string,
): Promise<void> {
  const ways = offered
    .filter((line) => /^AUTH[ =]/i.test(line))
    .flatMap((line) => line.slice(5).toUpperCase().split(/\s+/));
  if (ways.includes('PLAIN')) {
    await talk.ask(`AUTH PLAIN ${base64(`\0${username}\0${password}`)}`, '2', 'not_allowed');
  } else if (ways.includes('LOGIN')) {
    await talk.ask('AUTH LOGIN', '3', 'not_allowed');
    await talk.ask(base64(username), '3', 'not_allowed');
    await talk.ask(base64(password), '2', 'not_allowed');
  } else {
    // It wants something else, such as OAuth, or no user at all.
    throw new DeliveryFailure('not_allowed');
  }
}

/** Sends `mail`, or throws a `DeliveryFailure`. */
export async function sendMail(options: SmtpOptions): Promise<void> {
  const { settings, password, mail, ca, signal } = options;
  const { host, port, security, username, from, to } = settings;
  let talk: Conversation | undefined;
  const timeout = AbortSignal.timeout(options.timeoutMs ?? SMTP_TIMEOUT_MS);
  const over = signal === undefined ? timeout : AbortSignal.any([timeout, signal]);

  async function send(): Promise<void> {
    talk = new Conversation(
      security === 'tls'
        ? await overTls(host, { port, ca }, over)
        : await overTcp(host, port, over),
    );
    await talk.expect('2');
    let offered = (await talk.ask(GREETING, '2')).lines;
    if (security === 'starttls') {
      if (!offered.some((line) => /^STARTTLS\b/i.test(line))) {
        throw new DeliveryFailure('certificate');
      }
      await talk.ask('STARTTLS', '2');
      await talk.secure(host, ca, over);
      offered = (await talk.ask(GREETING, '2')).lines;
    }
    if (username !== '') await signIn(talk, offered, username, password);
    await talk.ask(`MAIL FROM:<${from}>`, '2', 'not_allowed');
    for (const address of to) await talk.ask(`RCPT TO:<${address}>`, '2', 'gone');
    await talk.ask('DATA', '3');
    // No line of it begins with a dot: they are headers and base64.
    await talk.ask(`${mailSource(settings, mail)}\r\n.`, '2').catch((err: unknown) => {
      // The server has read the mail, and a no for its policy (5.7) is now a no to what the mail
      // says: a filter that takes it for spam answers so. Another password would not change
      // it, and as `not_allowed` it would never go out as the short message that it takes.
      const ofTheMail = err instanceof DeliveryFailure && err.code === 'not_allowed';
      throw ofTheMail ? new DeliveryFailure('refused', err.status) : err;
    });
    // It has the mail; how the goodbye ends does not matter.
    await talk.ask('QUIT', '2345').catch(() => undefined);
  }

  const ended = new Promise<never>((_, reject) => {
    const stop = () => {
      const failure = new DeliveryFailure('unreachable');
      talk?.fail(failure);
      reject(failure);
    };
    if (over.aborted) stop();
    else over.addEventListener('abort', stop, { once: true });
  });
  try {
    await Promise.race([send(), ended]);
  } finally {
    talk?.close();
  }
}
