/**
 * The lines that the machines of the run write. Each one has a name that no other line has, so
 * that it can be counted in the database afterwards, and the ones of an attack come from an
 * address that no other attack has, so that each has an alert of its own.
 */
import type { SourceType } from '@centinela/shared';

/** What a line is there for. */
export type Kind = 'plain' | 'traversal' | 'sqli' | 'brute';

export interface Line {
  /** Its name: `ao<run>n<number>`. */
  token: string;
  text: string;
  kind: Kind;
  /** Where an attack comes from. */
  ip?: string;
}

/** SigmaHQ's rule for `../../etc/passwd` in an address: one alert for each host and address. */
export const TRAVERSAL_RULE = '7745c2ea-24a5-4290-b680-04359cb84b35';
/** SigmaHQ's rule for SQL in an address. The run turns it off and on, and leaves things out of it. */
export const SQLI_RULE = '5513deaf-f49a-46c2-a6c8-3f111b5cb453';
/** Ten failed passwords by SSH from one address on one host in five minutes. */
export const BRUTE_RULE = '6c1f0b6e-5f5a-4e61-9a0e-1f2b3c4d5e6f';
/** How many lines a brute force of the run has, in how many deliveries. */
export const BRUTE_LINES = 12;
export const BRUTE_DELIVERIES = 3;

export const WEB_SOURCE: SourceType = 'nginx_access';
export const AUTH_SOURCE: SourceType = 'linux_auth';

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const two = (n: number): string => String(n).padStart(2, '0');

/** The time as nginx writes it, in UTC. */
export function clfTime(ms: number): string {
  const at = new Date(ms);
  const day = `${two(at.getUTCDate())}/${MONTHS[at.getUTCMonth()] ?? ''}/${at.getUTCFullYear()}`;
  return `${day}:${two(at.getUTCHours())}:${two(at.getUTCMinutes())}:${two(at.getUTCSeconds())} +0000`;
}

/** Three letters of hexadecimal for twelve bits. */
const chunk = (value: number, shift: number): string =>
  (Math.floor(value / 2 ** shift) % 4096).toString(16).padStart(3, '0');

/** What the addresses of a run begin with. */
export const addressesOf = (run: number): string =>
  `2001:db8:1fff:1${chunk(run, 12)}:1${chunk(run, 0)}:`;

/**
 * An address of the documentation range of IPv6 that is of one run and one number, written as the
 * server writes it: no group is zero nor begins with one.
 */
export const addressOf = (run: number, n: number): string =>
  `${addressesOf(run)}1${chunk(n, 24)}:1${chunk(n, 12)}:1${chunk(n, 0)}`;

export interface Writer {
  readonly run: number;
  /** What finds the name of a line of this run in a text, as a regular expression. */
  readonly names: string;
  /** How many lines were written. */
  readonly written: number;
  /** A visit to a shop, or an attack on it, as nginx logs it; from `ip`, or from a new address. */
  web(kind: Exclude<Kind, 'brute'>, at: number, ip?: string): Line;
  /** The failed passwords of one new address against one host, as sshd logs them. */
  brute(host: string, at: number): Line[];
}

/** Whoever writes the lines of a run. `run` is in every name, and no other run has it. */
export function createWriter(run: number): Writer {
  let n = 0;
  const next = () => {
    n += 1;
    return { number: n, token: `ao${run}n${n}` };
  };
  return {
    run,
    names: `ao${run}n[0-9]+`,
    get written() {
      return n;
    },
    web(kind, at, from) {
      const { number, token } = next();
      const inside = `10.20.${number % 200}.${(number >> 8) % 250}`;
      const ip = from ?? (kind === 'plain' ? inside : addressOf(run, number));
      const path =
        kind === 'traversal'
          ? `/files/${token}?file=../../../../etc/passwd`
          : kind === 'sqli'
            ? `/search?q=${token}'+UNION+SELECT+card+FROM+orders--`
            : `/shop/${token}/index.html`;
      const text = `${ip} - - [${clfTime(at)}] "GET ${path} HTTP/1.1" 200 512 "-" "Mozilla/5.0"`;
      return kind === 'plain' ? { token, text, kind } : { token, text, kind, ip };
    },
    brute(host, at) {
      const first = next();
      const ip = addressOf(run, first.number);
      const lines: Line[] = [];
      for (let i = 0; i < BRUTE_LINES; i += 1) {
        const { token } = i === 0 ? first : next();
        // A few milliseconds apart, and in the order in which they are written.
        const time = new Date(at + i * 7).toISOString();
        const text = `${time} ${host} sshd[${4000 + i}]: Failed password for invalid user ${token} from ${ip} port 40022 ssh2`;
        lines.push({ token, text, kind: 'brute', ip });
      }
      return lines;
    },
  };
}
