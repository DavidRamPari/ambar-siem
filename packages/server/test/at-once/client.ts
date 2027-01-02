/**
 * Who talks to the server in the run where everything happens at once: people with a session, and
 * machines with a token. An answer is never an exception here: a server that was ended in the
 * middle of a request answers nothing, and that is one of the things that are tried.
 */
import type { SourceType } from '@centinela/shared';

export type Json = Record<string, unknown>;

export interface Answer {
  /** 0 when nobody answered: the connection was refused, cut or took too long. */
  status: number;
  body: Json;
}

/** Longer than anything that the server does for one request, a hunt apart. */
const REQUEST_MS = 120_000;

async function answerOf(request: Promise<Response>): Promise<Answer> {
  try {
    const response = await request;
    const text = await response.text();
    let body: Json = {};
    try {
      const read: unknown = text === '' ? {} : JSON.parse(text);
      if (typeof read === 'object' && read !== null) body = read as Json;
    } catch {
      body = { text };
    }
    return { status: response.status, body };
  } catch {
    return { status: 0, body: {} };
  }
}

export const isOk = ({ status }: Answer): boolean => status >= 200 && status < 300;
/** The server did not say whether it did it: it has to be asked, or sent again. */
export const isUnknown = ({ status }: Answer): boolean => status === 0 || status >= 500;

export function idOf(value: unknown): string {
  const id = (value as Json | undefined)?.id;
  return typeof id === 'string' ? id : '';
}
export const itemsOf = ({ body }: Answer): Json[] =>
  Array.isArray(body.items) ? (body.items as Json[]) : [];

/** Somebody with a session of the dashboard. */
export class Person {
  private cookies: string[] = [];
  constructor(
    private readonly base: string,
    readonly username: string,
    private readonly password: string,
  ) {}

  /** Again after the server started again without its sessions, or the first time. */
  async signIn(): Promise<Answer> {
    this.cookies = [];
    const headers = { 'content-type': 'application/json' };
    const body = JSON.stringify({ username: this.username, password: this.password });
    try {
      const response = await fetch(`${this.base}/auth/login`, {
        method: 'POST',
        headers,
        body,
        signal: AbortSignal.timeout(REQUEST_MS),
      });
      if (response.ok) {
        this.cookies = response.headers.getSetCookie().map((one) => one.split(';')[0] ?? '');
      }
      return await answerOf(Promise.resolve(response));
    } catch {
      return { status: 0, body: {} };
    }
  }

  async ask(method: string, path: string, body?: unknown): Promise<Answer> {
    const first = await this.once(method, path, body);
    // A session can end with the server that had it; the person signs in and asks again.
    if (first.status !== 401) return first;
    const again = await this.signIn();
    return isOk(again) ? this.once(method, path, body) : first;
  }

  get = (path: string): Promise<Answer> => this.ask('GET', path);

  private once(method: string, path: string, body?: unknown): Promise<Answer> {
    const csrf = this.cookies.find((one) => one.includes('csrf'))?.split('=')[1] ?? '';
    const text = typeof body === 'string';
    return answerOf(
      fetch(`${this.base}${path}`, {
        method,
        headers: {
          cookie: this.cookies.join('; '),
          'x-csrf-token': decodeURIComponent(csrf),
          ...(body === undefined
            ? {}
            : { 'content-type': text ? 'text/plain' : 'application/json' }),
        },
        ...(body === undefined ? {} : { body: text ? body : JSON.stringify(body) }),
        signal: AbortSignal.timeout(REQUEST_MS),
      }),
    );
  }
}

export interface Delivery {
  source: SourceType;
  host: string;
  lines: readonly string[];
}

/** What a machine sends with its token, as a shipper does or waiting for the rules. */
export function deliver(
  base: string,
  token: string,
  { source, host, lines }: Delivery,
  ack: 'stored' | 'evaluated' = 'stored',
): Promise<Answer> {
  return answerOf(
    fetch(`${base}/ingest?source=${source}&host=${host}&ack=${ack}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'text/plain' },
      body: lines.join('\n'),
      signal: AbortSignal.timeout(REQUEST_MS),
    }),
  );
}
