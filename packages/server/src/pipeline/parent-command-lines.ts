/**
 * The whole command line of the process that started another one, for the events of Sysmon
 * for Linux (S15b, ARCHITECTURE §4.7).
 *
 * Sysmon for Linux 1.6.0 logs its first word and nothing else: the shell that `git -p help`
 * opens has `git` in `ParentCommandLine`. No rule that asks what the parent was told to do
 * can match that. But the parent has an event of its own, where `CommandLine` is whole, and
 * both events name it the same way. So the child's is completed with it before it is stored:
 *
 * - Only from the event of that very process: the same host, process GUID and process ID. The
 *   GUID is not enough, because Sysmon gives the same one to every start within a second of a
 *   program that is not moved in memory, such as python3 on Ubuntu (microsoft/Sysmon-Linux#84).
 *   And only from the same source: what is read from `/var/log/syslog`, where any user of the
 *   host can write, never completes what journald vouches for.
 * - Only when what Sysmon logged is how the whole begins, so it is never contradicted.
 * - What Sysmon logged stays, in `process.parent.command_line_logged`, which also says that
 *   the event was completed, and in the event's line, which nothing touches.
 *
 * A process whose parent Sysmon could not name (`-`) is left as it is: there is nothing to
 * join by, and a guess could blame the wrong process (S15-06).
 *
 * The starts are kept in memory, those used last the longest. A service may have started
 * weeks before the server did, so a parent that is not there is looked up among the stored
 * events, once.
 */
import {
  PARENT_COMMAND_LINE_LOGGED,
  type NormalizedEvent,
  type SourceType,
} from '@centinela/shared';
import { oldestKey } from '../oldest-key.js';
import type { EventCompleter } from './types.js';

/** What names a process: Sysmon's GUID and the process ID, on one host, through one source. */
export interface ProcessKey {
  readonly source: SourceType;
  readonly host: string;
  readonly guid: string;
  readonly pid: string;
}

/** The stored start of each process it finds, in any order. */
export type ProcessStartReader = (
  wanted: readonly ProcessKey[],
) => Promise<ReadonlyArray<ProcessKey & { readonly commandLine: string }>>;

export interface ParentCommandLinesOptions {
  /** Looks for parents that are not in memory; without it only those seen here complete. */
  readStarts?: ProcessStartReader;
  /** Called when looking for them fails. Nothing else does: the events stay as logged. */
  onError?: (err: unknown) => void;
  /** Characters kept in memory, names included. */
  maxCharacters?: number;
  /** Milliseconds, to wait before looking again after a failure. */
  now?: () => number;
}

/** About 16 MB: the starts of some 60,000 processes with a command line of the usual length. */
export const MAX_CHARACTERS = 8_000_000;
/** Rules read this much of a value (ARCHITECTURE §5.6), so the rest would never matter. */
const MAX_COMMAND_LINE = 8192;
/**
 * Parents looked up for one batch of events, which waits for them: a tenth of a second at
 * most among 300,000 stored processes. Those left are looked up with a later batch.
 */
export const MAX_LOOKUPS = 200;
/** In one question. More of them together take longer than apart. */
export const LOOKUPS_AT_ONCE = 50;
/** A database that did not answer is not asked again for this long. */
export const LOOKUP_PAUSE_MS = 60_000;
/**
 * Ended processes kept, for a child that is logged after its parent ended. Sysmon logs the
 * end of a thread as that of its process, so one of these may go on (S15b).
 */
const MAX_ENDED = 1000;

const ZERO_GUID = '{00000000-0000-0000-0000-000000000000}';
/** Anything else is not from Sysmon, and is not looked for. */
const GUID = /^\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}$/;
const PID = /^\d{1,10}$/;

const nameOf = ({ source, host, guid, pid }: ProcessKey) => `${source} ${host} ${guid} ${pid}`;

/**
 * A text of its own, to keep. What a parser reads from a line is a piece of it, and V8 holds the
 * whole line for as long as a piece of 13 characters or more is held: the limit counted the
 * command lines, and what stayed in memory were the events that they came in. Joined to a
 * space and cut again, the piece is of a new text that has nothing else.
 */
const own = (text: string) => ` ${text}`.slice(1);

/** A value as Sysmon logged it; undefined when it has none. */
function logged(event: NormalizedEvent, field: string): string | undefined {
  const value = event.fields[field];
  if (value === undefined || value === null || value === '' || value === '-') return undefined;
  return String(value);
}

function keyOf(
  event: NormalizedEvent,
  guidField: string,
  pidField: string,
): ProcessKey | undefined {
  const guid = logged(event, guidField);
  const pid = logged(event, pidField);
  if (guid === undefined || pid === undefined || guid === ZERO_GUID) return undefined;
  if (!GUID.test(guid) || !PID.test(pid)) return undefined;
  return { source: event.source, host: event.host, guid, pid };
}

const isFromSysmonForLinux = (event: NormalizedEvent) =>
  event.logsources.some(({ product, service }) => product === 'linux' && service === 'sysmon');

/**
 * Command lines by process, up to a number of characters. The ones used longest ago leave
 * first, and before them those of processes that ended.
 */
class CommandLines {
  private readonly running = new Map<string, string>();
  private readonly ended = new Map<string, string>();
  private characters = 0;

  constructor(private readonly maxCharacters: number) {}

  get(name: string): string | undefined {
    const value = this.running.get(name);
    if (value === undefined) return this.ended.get(name);
    // The last of a `Map` is the one set last.
    this.running.delete(name);
    this.running.set(name, value);
    return value;
  }

  set(name: string, value: string): void {
    this.remove(this.running, name);
    this.remove(this.ended, name);
    this.running.set(name, value);
    this.characters += name.length + value.length;
    this.trim();
  }

  end(name: string): void {
    const value = this.running.get(name);
    if (value === undefined) return;
    this.running.delete(name);
    this.ended.set(name, value);
    if (this.ended.size > MAX_ENDED) this.removeOldest(this.ended);
  }

  private trim(): void {
    while (this.characters > this.maxCharacters) {
      this.removeOldest(this.ended.size > 0 ? this.ended : this.running);
    }
  }

  private removeOldest(from: Map<string, string>): void {
    const name = oldestKey(from);
    if (name !== undefined) this.remove(from, name);
  }

  private remove(from: Map<string, string>, name: string): void {
    const value = from.get(name);
    if (value === undefined) return;
    from.delete(name);
    this.characters -= name.length + value.length;
  }
}

/** Puts the whole command line in the event, when it goes on from what was logged. */
function completeWith(event: NormalizedEvent, whole: string): void {
  const short = logged(event, 'ParentCommandLine');
  if (short === undefined || !whole.startsWith(`${short} `)) return;
  event.fields.ParentCommandLine = whole;
  event.fields['process.parent.command_line'] = whole;
  event.fields[PARENT_COMMAND_LINE_LOGGED] = short;
}

export function createParentCommandLines(options: ParentCommandLinesOptions = {}): EventCompleter {
  const { readStarts, onError } = options;
  const now = options.now ?? Date.now;
  const known = new CommandLines(options.maxCharacters ?? MAX_CHARACTERS);
  let nextLookupAt = 0;

  const remember = (key: ProcessKey, commandLine: string) =>
    known.set(own(nameOf(key)), own(commandLine.slice(0, MAX_COMMAND_LINE)));

  /** Looks up parents that are not in memory, and remembers those that are nowhere too. */
  async function lookUp(wanted: ReadonlyMap<string, ProcessKey>): Promise<void> {
    if (readStarts === undefined || wanted.size === 0 || now() < nextLookupAt) return;
    const all = [...wanted.values()].slice(0, MAX_LOOKUPS);
    for (let from = 0; from < all.length; from += LOOKUPS_AT_ONCE) {
      const keys = all.slice(from, from + LOOKUPS_AT_ONCE);
      let found;
      try {
        found = await readStarts(keys);
      } catch (err) {
        nextLookupAt = now() + LOOKUP_PAUSE_MS;
        onError?.(err);
        return;
      }
      for (const key of keys) remember(key, '');
      for (const { commandLine, ...key } of found) remember(key, commandLine);
    }
  }

  return {
    async complete(events): Promise<void> {
      const waiting: Array<{ event: NormalizedEvent; key: ProcessKey }> = [];
      for (const event of events) {
        if (!isFromSysmonForLinux(event)) continue;
        const own = keyOf(event, 'ProcessGuid', 'ProcessId');
        if (event.action === 'process_end') {
          if (own !== undefined) known.end(nameOf(own));
          continue;
        }
        if (event.action !== 'process_start') continue;
        const parent = keyOf(event, 'ParentProcessGuid', 'ParentProcessId');
        if (parent !== undefined && logged(event, 'ParentCommandLine') !== undefined) {
          const whole = known.get(nameOf(parent));
          if (whole === undefined) waiting.push({ event, key: parent });
          else completeWith(event, whole);
        }
        if (own !== undefined) remember(own, logged(event, 'CommandLine') ?? '');
      }

      // A parent logged after its child, in the same batch, is in memory by now.
      const missing = new Map<string, ProcessKey>();
      for (const { key } of waiting) {
        const name = nameOf(key);
        if (known.get(name) === undefined) missing.set(name, key);
      }
      await lookUp(missing);
      for (const { event, key } of waiting) {
        const whole = known.get(nameOf(key));
        if (whole !== undefined) completeWith(event, whole);
      }
    },
  };
}
