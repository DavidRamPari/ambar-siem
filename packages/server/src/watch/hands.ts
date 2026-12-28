/**
 * What the server has in its hands, in memory that another thread can read (S74, ARCHITECTURE
 * §7.9). Whoever is stuck cannot say in what, so each line is put here before it is read, and the
 * id of each event before the rules look at it.
 */
import { createHash } from 'node:crypto';

/** Of a longer line, how it begins and how long it is are enough to know it again. */
const TEXT_BYTES = 65_536;
const NAME_BYTES = 1_024;
const HEADER_BYTES = 32;

/** Where each number of the header is. */
const BEATS = 0;
const WHAT = 1;
const LENGTH = 2;
const TEXT_END = 3;
const NAME_END = 4;

const NOTHING = 0;
const LINE = 1;
const EVENT = 2;

/** A line that was being read, by what is needed to know it when it comes again. */
export interface HeldLine {
  what: 'line';
  source: string;
  host: string;
  length: number;
  digest: string;
  /** How it begins, for whoever has to look at it. */
  sample: string;
}
export type Held = HeldLine | { what: 'event'; id: string } | { what: 'nothing' };

const SAMPLE_LENGTH = 1_000;
const digestOf = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');

const scratch = Buffer.alloc(TEXT_BYTES);
/** What a line is known by, besides its length. */
export const digestOfLine = (text: string): string =>
  digestOf(scratch.subarray(0, scratch.write(text, 0, TEXT_BYTES)));

export class Hands {
  private readonly header: Int32Array;
  private readonly name: Buffer;
  private readonly text: Buffer;

  constructor(readonly memory = new SharedArrayBuffer(HEADER_BYTES + NAME_BYTES + TEXT_BYTES)) {
    this.header = new Int32Array(memory, 0, HEADER_BYTES / Int32Array.BYTES_PER_ELEMENT);
    this.name = Buffer.from(memory, HEADER_BYTES, NAME_BYTES);
    this.text = Buffer.from(memory, HEADER_BYTES + NAME_BYTES, TEXT_BYTES);
  }

  /** Whose are the lines that come next. */
  from(source: string, host: string): void {
    this.header[NAME_END] = this.name.write(`${source}\0${host}`, 0, NAME_BYTES);
  }

  /**
   * Another line, or another event, is the server going on: a thousand that each take a while are
   * not one that never ends, and the loop that reads them gives no turn to the timer that says so.
   */
  line(text: string): void {
    this.header[LENGTH] = text.length;
    this.header[TEXT_END] = this.text.write(text, 0, TEXT_BYTES);
    Atomics.store(this.header, WHAT, LINE);
    this.beat();
  }

  event(id: string): void {
    this.header[TEXT_END] = this.text.write(id, 0, 'latin1');
    Atomics.store(this.header, WHAT, EVENT);
    this.beat();
  }

  nothing(): void {
    Atomics.store(this.header, WHAT, NOTHING);
  }

  /** The server went on. */
  beat(): void {
    Atomics.add(this.header, BEATS, 1);
  }

  get beats(): number {
    return Atomics.load(this.header, BEATS);
  }

  get held(): Held {
    const what = Atomics.load(this.header, WHAT);
    const bytes = this.text.subarray(0, this.header[TEXT_END]);
    if (what === EVENT) return { what: 'event', id: bytes.toString('latin1') };
    if (what !== LINE) return { what: 'nothing' };
    const [source = '', host = ''] = this.name
      .toString('utf8', 0, this.header[NAME_END])
      .split('\0');
    return {
      what: 'line',
      source,
      host,
      length: this.header[LENGTH] ?? 0,
      digest: digestOf(bytes),
      sample: bytes.toString('utf8').slice(0, SAMPLE_LENGTH),
    };
  }
}
