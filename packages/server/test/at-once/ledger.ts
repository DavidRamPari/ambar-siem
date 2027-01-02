/**
 * What there has to be in the server when the run ends: a note of each thing that was asked of it
 * and of what it answered. An answer that never came leaves two things that can be true.
 */
import type { Answer, Delivery } from './client.js';
import { isOk, isUnknown } from './client.js';
import type { Line } from './lines.js';

/** Lines that went together. */
export interface Shipment {
  delivery: Delivery;
  lines: Line[];
  /** Somebody uploaded it as a file: what is there already is not stored again. */
  upload: boolean;
  /** The server said that it has them. */
  acked: boolean;
  /** Times that it was sent and nobody said whether it was taken. */
  unknown: number;
}

/** The failed passwords of one address, in several deliveries. */
export interface Brute {
  ip: string;
  host: string;
  shipments: Shipment[];
}

/** Something that one person at a time changes, and what it can be now. */
export interface Thing<T> {
  /** What the last answer said, and what was asked for in each change that nobody answered. */
  possible: T[];
  /** Somebody is changing it. */
  busy: boolean;
}

export interface AlertNote extends Thing<string> {
  id: string;
  /** It is in a case, which closes it and opens it. */
  inCase: boolean;
}

export interface CaseNote {
  id: string;
  /** Each comment that was written, and whether the server said that it has it. */
  comments: Array<{ text: string; sure: boolean }>;
  state: Thing<'open' | 'closed'>;
}

export interface ExceptionNote {
  id: string;
  ip: string;
  state: Thing<'active' | 'ended'>;
}

/** What was asked for, by what it is called in the audit log. */
export interface Asked {
  /** Answered with a yes. */
  done: number;
  /** Not answered, or answered that the server failed: done or not. */
  unknown: number;
}

export interface Ledger {
  shipments: Shipment[];
  brutes: Brute[];
  alerts: Map<string, AlertNote>;
  cases: CaseNote[];
  exceptions: ExceptionNote[];
  /** Whether the rule that is turned off and on is on. */
  sqli: Thing<boolean>;
  asked: Map<string, Asked>;
  /** Answers that nothing explains: each one is a line of the report. */
  odd: string[];
  /** How many requests were made, and how many of them nobody answered. */
  requests: number;
  unanswered: number;
}

export const newLedger = (): Ledger => ({
  shipments: [],
  brutes: [],
  alerts: new Map(),
  cases: [],
  exceptions: [],
  sqli: { possible: [true], busy: false },
  asked: new Map(),
  odd: [],
  requests: 0,
  unanswered: 0,
});

/** Writes down an answer to something that the audit log names. Whether it was a yes. */
export function note(ledger: Ledger, action: string, answer: Answer, what: string): boolean {
  ledger.requests += 1;
  const asked = ledger.asked.get(action) ?? { done: 0, unknown: 0 };
  ledger.asked.set(action, asked);
  if (isOk(answer)) asked.done += 1;
  else if (isUnknown(answer)) {
    asked.unknown += 1;
    if (answer.status === 0) ledger.unanswered += 1;
  } else if (answer.status !== 409 && answer.status !== 429) {
    // A 409 says that it cannot be done as things are, which two people at once can cause.
    ledger.odd.push(`${what}: ${answer.status} ${JSON.stringify(answer.body).slice(0, 300)}`);
  }
  return isOk(answer);
}

/** What a thing is after a change to `value` that was answered with `answer`. */
export function changed<T>(thing: Thing<T>, value: T, answer: Answer): void {
  if (isOk(answer)) thing.possible = [value];
  else if (isUnknown(answer) && !thing.possible.includes(value)) thing.possible.push(value);
}
