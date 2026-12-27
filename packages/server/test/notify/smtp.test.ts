/**
 * The mail of a notification (S34) against a server that speaks SMTP in this machine, with TLS
 * from the first byte and with STARTTLS.
 */
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type AddressInfo, type Server, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer as createTlsServer, TLSSocket } from 'node:tls';
import type { DeliveryErrorCode, EmailSettings } from '@centinela/shared';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { encodedHeader, mailSource, sendMail } from '../../src/notify/smtp.js';
import { failureFrom } from './failures.js';

const PASSWORD = 'an app password with ñ';
const mail = {
  id: '01930f6e-8a4b-7c2d-9e1f-000000000001',
  subject: '[Ámbar] Alerta crítica en app-01',
  text: 'Alerta crítica en app-01\n\nLinux Reverse Shell Indicator\n.\nVer la alerta: https://ambar.example.org/',
  date: new Date('2026-12-24T13:40:00.000Z'),
};
const settings = (change: Partial<EmailSettings> = {}): EmailSettings => ({
  host: '127.0.0.1',
  port: 1,
  security: 'tls',
  username: 'ambar@example.org',
  from: 'ambar@example.org',
  to: ['ana@example.org', 'luis@example.org'],
  ...change,
});

let dir: string;
let cert: string;
let key: string;
beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'ambar-smtp-'));
  const file = (name: string) => join(dir, name);
  execFileSync(
    'openssl',
    [
      ...['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes'],
      ...['-days', '2', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'],
      ...['-keyout', file('key.pem'), '-out', file('cert.pem')],
    ],
    { stdio: 'pipe' },
  );
  cert = readFileSync(file('cert.pem'), 'utf8');
  key = readFileSync(file('key.pem'), 'utf8');
});
afterAll(() => rmSync(dir, { recursive: true, force: true }));

interface Behaviour {
  /** What is answered to a command that begins so, in the place of what is usual. */
  answers?: Record<string, string>;
  /** What it says that it can do, besides its name. */
  offers?: string[];
  /** Written right after the answer to STARTTLS, before TLS begins. */
  injected?: string;
  silent?: boolean;
}

interface Running {
  port: number;
  /** Each line that it got, with the mark `<TLS>` where TLS began. */
  heard: string[];
  close: () => void;
}

const open: Running[] = [];
afterEach(() => {
  for (const server of open.splice(0)) server.close();
});

/** An SMTP server that writes down what it hears. */
async function start(security: 'tls' | 'starttls', does: Behaviour = {}): Promise<Running> {
  const heard: string[] = [];
  const sockets = new Set<Socket>();
  function serve(socket: Socket, greet: boolean): void {
    sockets.add(socket);
    socket.on('error', () => undefined);
    let received = '';
    let inData = false;
    const say = (text: string) => socket.write(`${text}\r\n`);
    const offers =
      does.offers ??
      (security === 'starttls' && !(socket instanceof TLSSocket)
        ? ['STARTTLS']
        : ['AUTH PLAIN LOGIN']);
    if (greet && !does.silent) say(does.answers?.['greeting'] ?? '220 mail.example.org');
    const onData = (chunk: Buffer) => {
      if (does.silent) return;
      received += chunk.toString('latin1');
      for (let end = received.indexOf('\r\n'); end !== -1; end = received.indexOf('\r\n')) {
        const line = received.slice(0, end);
        received = received.slice(end + 2);
        heard.push(line);
        if (inData) {
          if (line !== '.') continue;
          inData = false;
          say(does.answers?.['.'] ?? '250 2.0.0 queued');
          continue;
        }
        const special = Object.entries(does.answers ?? {}).find(([begins]) =>
          line.startsWith(begins),
        );
        if (special) say(special[1]);
        else if (line.startsWith('EHLO')) {
          say(
            ['mail.example.org', ...offers]
              .map((text, i, all) => `250${i === all.length - 1 ? ' ' : '-'}${text}`)
              .join('\r\n'),
          );
        } else if (line === 'STARTTLS') {
          socket.off('data', onData);
          socket.write(`220 go on\r\n${does.injected ?? ''}`);
          heard.push('<TLS>');
          serve(new TLSSocket(socket, { isServer: true, cert, key }), false);
        } else if (line === 'AUTH LOGIN' || heard.at(-2) === 'AUTH LOGIN') say('334 dXNlcg==');
        else if (heard.at(-3) === 'AUTH LOGIN' || line.startsWith('AUTH PLAIN'))
          say('235 2.7.0 ok');
        else if (line === 'DATA') {
          inData = true;
          say('354 go on');
        } else if (line === 'QUIT') socket.end('221 bye\r\n');
        else say('250 2.1.0 ok');
      }
    };
    socket.on('data', onData);
  }
  const server: Server =
    security === 'tls'
      ? createTlsServer({ cert, key }, (socket) => serve(socket, true))
      : createServer((socket) => serve(socket, true));
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const running = {
    port: (server.address() as AddressInfo).port,
    heard,
    close: () => {
      for (const socket of sockets) socket.destroy();
      server.close();
    },
  };
  open.push(running);
  return running;
}

const send = (running: Running, change: Partial<EmailSettings> = {}, timeoutMs = 5_000) =>
  sendMail({
    settings: settings({ port: running.port, ...change }),
    password: PASSWORD,
    mail,
    ca: cert,
    timeoutMs,
  });

/** The mail that a server got, without its headers, as whoever opens it reads it. */
function bodyOf(heard: readonly string[]): string {
  const lines = heard.slice(heard.indexOf('DATA') + 1, heard.indexOf('.'));
  const encoded = lines.slice(lines.indexOf('') + 1).join('');
  return Buffer.from(encoded, 'base64').toString('utf8');
}

describe('a mail', () => {
  it('goes over TLS to each address, with the user and the password', async () => {
    const server = await start('tls');
    await send(server);
    const plain = Buffer.from(`\0ambar@example.org\0${PASSWORD}`, 'utf8').toString('base64');
    expect(server.heard.slice(0, 6)).toEqual([
      'EHLO [127.0.0.1]',
      `AUTH PLAIN ${plain}`,
      'MAIL FROM:<ambar@example.org>',
      'RCPT TO:<ana@example.org>',
      'RCPT TO:<luis@example.org>',
      'DATA',
    ]);
    expect(bodyOf(server.heard)).toBe(mail.text.replaceAll('\n', '\r\n'));
    expect(server.heard.at(-1)).toBe('QUIT');
  });

  it('says nothing before STARTTLS but its greeting, and greets again after', async () => {
    const server = await start('starttls');
    await send(server, { security: 'starttls' });
    expect(server.heard.slice(0, 4)).toEqual([
      'EHLO [127.0.0.1]',
      'STARTTLS',
      '<TLS>',
      'EHLO [127.0.0.1]',
    ]);
    expect(server.heard[4]).toMatch(/^AUTH PLAIN /);
    expect(bodyOf(server.heard)).toContain('Linux Reverse Shell Indicator');
  });

  it('signs in the other way with a server that has only that one', async () => {
    const server = await start('tls', { offers: ['SIZE 35882577', 'AUTH LOGIN XOAUTH2'] });
    await send(server);
    expect(server.heard.slice(1, 4)).toEqual([
      'AUTH LOGIN',
      Buffer.from('ambar@example.org').toString('base64'),
      Buffer.from(PASSWORD, 'utf8').toString('base64'),
    ]);
  });

  it('does not sign in when there is no user', async () => {
    const server = await start('tls', { offers: [] });
    await send(server, { username: '' });
    expect(server.heard[1]).toBe('MAIL FROM:<ambar@example.org>');
  });
});

describe('a server that is not who it says, or lets others speak for it', () => {
  it('gets nothing without a certificate that somebody trusts', async () => {
    const server = await start('tls');
    const failure = await failureFrom(
      sendMail({ settings: settings({ port: server.port }), password: PASSWORD, mail }),
    );
    expect(failure.code).toBe('certificate');
    expect(server.heard).toEqual([]);
  });

  it('gets no password when it does not offer STARTTLS', async () => {
    const server = await start('starttls', { offers: ['AUTH PLAIN'] });
    expect((await failureFrom(send(server, { security: 'starttls' }))).code).toBe('certificate');
    expect(server.heard).toEqual(['EHLO [127.0.0.1]']);
  });

  it('is not believed in what was written before TLS', async () => {
    // Somebody in the middle answers for the server what will be asked after.
    const server = await start('starttls', {
      injected: '250-mail.example.org\r\n250 AUTH LOGIN\r\n',
    });
    const outcome = await send(server, { security: 'starttls' }).then(
      () => 'sent',
      (err: { code: string }) => err.code,
    );
    // Either TLS does not begin, or it does and what was written before is not an answer.
    if (outcome === 'sent') expect(server.heard).not.toContain('AUTH LOGIN');
    else expect(['unreachable', 'certificate']).toContain(outcome);
  });
});

describe('a server that says no', () => {
  it.each<[Record<string, string>, DeliveryErrorCode, number]>([
    [{ greeting: '554 no' }, 'refused', 554],
    [{ 'AUTH PLAIN': '535 5.7.8 Username and Password not accepted' }, 'not_allowed', 535],
    [{ 'AUTH PLAIN': '535 no' }, 'not_allowed', 535],
    [{ 'AUTH PLAIN': '454 4.7.0 Temporary authentication failure' }, 'busy', 454],
    [{ 'MAIL FROM': '550 no' }, 'not_allowed', 550],
    [{ 'RCPT TO:<luis': '550 5.1.1 User unknown' }, 'gone', 550],
    [{ 'RCPT TO:<luis': '550 no' }, 'gone', 550],
    [{ 'RCPT TO:<ana': '554 5.7.1 Relay access denied' }, 'not_allowed', 554],
    [{ '.': '552 5.2.3 Message too big' }, 'refused', 552],
    // The filter of the server, once it has read the mail: it is not the password.
    [{ '.': '554 5.7.1 Message rejected as spam' }, 'refused', 554],
    [{ '.': '421 4.3.0 Try again later' }, 'busy', 421],
  ])('is understood: %o', async (answers, code, status) => {
    const server = await start('tls', { answers });
    expect(await failureFrom(send(server))).toMatchObject({ code, status });
    // Half a mail is not left there.
    expect(server.heard).not.toContain('QUIT');
  });

  it('is not waited for longer than its time, nor read without end', async () => {
    const silent = await start('tls', { silent: true });
    expect((await failureFrom(send(silent, {}, 300))).code).toBe('unreachable');
    const endless = await start('tls', { answers: { greeting: `220-${'x'.repeat(20_000)}` } });
    expect((await failureFrom(send(endless))).code).toBe('failing');
    const nobody = await start('tls');
    nobody.close();
    expect((await failureFrom(send(nobody))).code).toBe('unreachable');
  });

  it('that never begins TLS is not left with a connection that nobody closes', async () => {
    // It takes the connection and says nothing: no greeting, and no answer to the handshake.
    const sockets = new Set<Socket>();
    const mute = createServer((socket) => {
      sockets.add(socket);
      socket.on('error', () => undefined).on('data', () => undefined);
      socket.on('close', () => sockets.delete(socket));
    });
    await new Promise<void>((resolve) => mute.listen(0, '127.0.0.1', resolve));
    const { port } = mute.address() as AddressInfo;
    const running: Running = {
      port,
      heard: [],
      close: () => {
        for (const socket of sockets) socket.destroy();
        mute.close();
      },
    };
    open.push(running);
    for (const security of ['tls', 'starttls'] as const) {
      const failure = await failureFrom(send(running, { security }, 300));
      expect(failure.code).toBe('unreachable');
    }
    // A destination that fails is tried again without end, and each try would leave one more.
    await vi.waitFor(() => expect(sockets.size).toBe(0), { timeout: 20_000 });
  });

  it('that wants another way to sign in gets no password', async () => {
    const server = await start('tls', { offers: ['AUTH XOAUTH2'] });
    expect((await failureFrom(send(server))).code).toBe('not_allowed');
    expect(server.heard).toEqual(['EHLO [127.0.0.1]']);
  });
});

describe('the source of a mail', () => {
  const source = (change: object) => mailSource(settings(), { ...mail, ...change });

  it('has its headers, and is told apart from one that a person wrote', () => {
    const [headers = ''] = source({}).split('\r\n\r\n');
    expect(headers.split('\r\n')).toEqual([
      'From: =?UTF-8?B?w4FtYmFy?= <ambar@example.org>',
      'To: <ana@example.org>,',
      ' <luis@example.org>',
      'Subject: =?UTF-8?B?W8OBbWJhcl0gQWxlcnRhIGNyw610aWNhIGVuIGFwcC0wMQ==?=',
      'Date: Thu, 24 Dec 2026 13:40:00 +0000',
      'Message-ID: <01930f6e-8a4b-7c2d-9e1f-000000000001@example.org>',
      'Auto-Submitted: auto-generated',
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=utf-8',
      'Content-Transfer-Encoding: base64',
    ]);
  });

  it('cannot get another header or another command from what it says', () => {
    const hostile = 'x\r\nBcc: evil@example.net\r\n\r\n.\r\nMAIL FROM:<evil@example.net>';
    const written = source({ subject: hostile, text: hostile });
    expect(written).not.toMatch(/evil|Bcc/);
    for (const line of written.split('\r\n')) {
      expect(line.length).toBeLessThanOrEqual(76);
      expect(line).not.toBe('.');
    }
  });

  it('cuts a long subject in words, never in the middle of a letter', () => {
    const subject = `${'ñ'.repeat(60)}🏰${'a'.repeat(50)}`;
    const words = encodedHeader(subject).split('\r\n ');
    expect(words.length).toBeGreaterThan(3);
    const read = words.map((word) => {
      expect(word.length).toBeLessThanOrEqual(75);
      const text = Buffer.from(word.slice(10, -2), 'base64').toString('utf8');
      expect(text).not.toContain('\ufffd');
      return text;
    });
    expect(read.join('')).toBe(subject);
  });
});
